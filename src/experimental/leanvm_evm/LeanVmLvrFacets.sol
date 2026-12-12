// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {LeanVmTypes} from "./LeanVmTypes.sol";
import {LeanVmFieldSol} from "./LeanVmFieldSol.sol";
import {LeanVmWhirShared, LeanVmWhirStepBase} from "./LeanVmWhirEngine.sol";
import {LeanVmBusTableShared, LeanVmBusTableStepBase} from "./LeanVmBusTableEngine.sol";
import {LeanVmKeccakGkrStepBase} from "./LeanVmKeccakGkrEngine.sol";
import {LeanVmVerifierStorage} from "./LeanVmVerifierStorage.sol";

/// @notice DELEGATECALL Facet 1: Code Openings Setup & Generic WHIR Resumable Sub-Machine (< 24,576 B EIP-170).
contract LeanVmLvrWhirFacet is LeanVmVerifierStorage {
    function stepWhirFacet(bytes32 sid, bytes calldata chunk, uint32 maxWork) external {
        SessionMeta storage s = _sessions[sid];
        uint8 ph = s.phase;
        if (ph <= PH_CODE_DUMMY_SAMPLES) {
            _stepCodeSetup(sid, s, chunk, maxWork);
        } else {
            _stepWhir(sid, s, chunk, maxWork);
        }
    }

    function _stepCodeSetup(bytes32 sid, SessionMeta storage s, bytes calldata chunk, uint32 maxWork) internal {
        LeanVmWhirStepBase we = whirStep;
        LeanVmTypes.SpongeState memory sp = _sponges[sid];
        WhirSession storage w = _whir[sid];
        uint8 ph = s.phase;

        if (ph == PH_CODE_HEADER) {
            require(chunk.length == 48, "code hdr len");
            bool ok;
            uint256[] memory halves;
            (ok, sp, halves) = we.stepObserveScalars(sp, chunk[0:32], 2);
            require(ok, "code root");
            bytes32 root = LeanVmFieldSol.digestFromHalves(halves[0], halves[1]);
            require(root == LeanVmTypes.GUEST_WHIR_ROOT, "guest root mismatch");
            (ok, sp,) = we.stepGrindAndSamples(sp, chunk[32:48], LeanVmTypes.OOD_GRINDING_BITS, 0);
            require(ok, "code ood grind");

            _sponges[sid] = sp;
            w.isCode = true;
            w.logN = uint8(LeanVmTypes.LOG_GUEST_WORDS);
            w.lanes = 64;
            w.logInvRate = uint8(LeanVmTypes.LOG_INVERSE_RATE);
            w.curRoot = root;
            delete w.topOodZ;
            s.subCursor = 0;
            s.phase = PH_CODE_OOD_SAMPLES;
            return;
        }

        if (ph == PH_CODE_OOD_SAMPLES) {
            require(chunk.length == 0, "no chunk");
            uint256 rem = 23 - s.subCursor;
            uint256 take = maxWork < rem ? maxWork : rem;
            uint256[] memory out;
            (sp, out) = we.stepSamples(sp, take);
            _sponges[sid] = sp;
            for (uint256 i; i < take; ++i) w.topOodZ.push(out[i]);
            s.subCursor += uint16(take);
            if (s.subCursor == 23) {
                s.subCursor = 0;
                s.phase = PH_CODE_OOD_VAL_AND_BATCH;
            }
            return;
        }

        if (ph == PH_CODE_OOD_VAL_AND_BATCH) {
            require(chunk.length == 32, "ood val len");
            bool ok;
            uint256[] memory oodArr;
            (ok, sp, oodArr) = we.stepObserveScalars(sp, chunk[0:16], 1);
            require(ok, "oodV");
            w.topOodV = oodArr[0];
            (ok, sp,) = we.stepGrindAndSamples(sp, chunk[16:32], LeanVmTypes.BATCH_GRINDING_BITS, 0);
            require(ok, "batch grind");
            _sponges[sid] = sp;
            s.subCursor = 0;
            s.phase = PH_CODE_DUMMY_SAMPLES;
            return;
        }

        require(chunk.length == 0, "no chunk");
        uint256 rem = 17 - s.subCursor;
        uint256 take = maxWork < rem ? maxWork : rem;
        uint256[] memory out;
        (sp, out) = we.stepSamples(sp, take);
        _sponges[sid] = sp;
        s.subCursor += uint16(take);
        if (s.subCursor == 17) {
            uint256 batchAlpha = out[take - 1];
            uint256 nClaims = s.hasDef ? 3 : 2;
            uint256[] memory vals = new uint256[](nClaims);
            vals[0] = s.busValue;
            if (s.hasDef) {
                vals[1] = s.defValue;
                vals[2] = w.topOodV;
            } else {
                vals[1] = w.topOodV;
            }
            (uint256[] memory sc, uint256 target) = we.evalPowersAndDot(batchAlpha, vals);
            _initWhirState(w, sc, target);
            s.subCursor = 0;
            s.phase = PH_WHIR_FOLD;
        }
    }

    function _stepWhir(bytes32 sid, SessionMeta storage s, bytes calldata chunk, uint32 maxWork) internal {
        LeanVmWhirStepBase we = whirStep;
        LeanVmTypes.SpongeState memory sp = _sponges[sid];
        WhirSession storage w = _whir[sid];
        (, LeanVmTypes.WhirConfig memory cfg) = LeanVmTypes.deriveWhirConfig(w.logN, w.logInvRate);
        uint8 ph = s.phase;

        if (ph == PH_WHIR_FOLD) {
            uint256 fc = cfg.folds[w.level];
            uint256 rem = fc - w.foldDone;
            uint256 take = maxWork < rem ? maxWork : rem;
            (bool ok, LeanVmTypes.SpongeState memory sp2, uint256 newCl, uint256[] memory als, uint256[] memory bts) =
                we.stepWhirFoldRounds(sp, chunk, w.claim, take);
            require(ok, "whir fold");
            _sponges[sid] = sp2;
            w.claim = newCl;
            for (uint256 i; i < take; ++i) {
                w.allAlphas.push(als[i]);
                w.rAlphas.push(als[i]);
                w.rBetas.push(bts[i]);
            }
            w.foldDone += uint8(take);
            if (w.foldDone == fc) {
                w.mu = w.logN - uint8(w.allAlphas.length);
                delete w.highOrFolded;
                s.subCursor = 0;
                s.phase = (w.level == w.nLevels - 1) ? PH_WHIR_FINAL_FOLDED : PH_WHIR_LVL_META;
            }
            return;
        }

        if (ph == PH_WHIR_FINAL_FOLDED) {
            uint256 total = (uint256(1) << w.mu) + cfg.folds[w.level];
            uint256 rem = total - s.subCursor;
            uint256 take = maxWork < rem ? maxWork : rem;
            (bool ok, LeanVmTypes.SpongeState memory sp2, uint256[] memory out) = we.stepObserveScalars(sp, chunk, take);
            require(ok, "final folded");
            _sponges[sid] = sp2;
            for (uint256 i; i < take; ++i) w.highOrFolded.push(out[i]);
            s.subCursor += uint16(take);
            if (s.subCursor == total) {
                s.subCursor = 0;
                s.phase = PH_WHIR_QUERIES;
            }
            return;
        }

        if (ph == PH_WHIR_LVL_META) {
            uint256 fc = cfg.folds[w.level];
            require(chunk.length == (3 + fc) * 16, "lvl meta len");
            bool ok;
            uint256[] memory arr;
            (ok, sp, arr) = we.stepObserveScalars(sp, chunk[0:(2 + fc) * 16], 2 + fc);
            require(ok, "lvl meta obs");
            bytes32 nextRoot = LeanVmFieldSol.digestFromHalves(arr[0], arr[1]);
            for (uint256 i; i < fc; ++i) w.highOrFolded.push(arr[2 + i]);
            (ok, sp,) = we.stepGrindAndSamples(sp, chunk[(2 + fc) * 16:], LeanVmTypes.OOD_GRINDING_BITS, 0);
            require(ok, "lvl ood grind");
            _sponges[sid] = sp;
            w.pendingAcc2 = uint256(nextRoot);
            delete w.curOodZ;
            s.subCursor = 0;
            s.phase = PH_WHIR_LVL_OOD_SAMPLES;
            return;
        }

        if (ph == PH_WHIR_LVL_OOD_SAMPLES) {
            require(chunk.length == 0, "no chunk");
            uint256 rem = w.mu - s.subCursor;
            uint256 take = maxWork < rem ? maxWork : rem;
            uint256[] memory out;
            (sp, out) = we.stepSamples(sp, take);
            _sponges[sid] = sp;
            for (uint256 i; i < take; ++i) w.curOodZ.push(out[i]);
            s.subCursor += uint16(take);
            if (s.subCursor == w.mu) {
                s.subCursor = 0;
                s.phase = PH_WHIR_LVL_OOD_VAL;
            }
            return;
        }

        if (ph == PH_WHIR_LVL_OOD_VAL) {
            require(chunk.length == 16, "lvl oodV len");
            (bool ok, LeanVmTypes.SpongeState memory sp2, uint256[] memory out) = we.stepObserveScalars(sp, chunk, 1);
            require(ok, "lvl oodV");
            _sponges[sid] = sp2;
            w.pendingAcc = out[0];
            s.phase = PH_WHIR_QUERIES;
            return;
        }

        if (ph == PH_WHIR_QUERIES) {
            bool isFinal = (w.level == w.nLevels - 1);
            uint256 height = uint256(w.mu) + cfg.logInvRates[w.level];
            (bool ok, LeanVmTypes.SpongeState memory sp2, uint64[] memory qs, uint256 lam) =
                we.stepSampleQueriesAndLam(sp, chunk, height, cfg.queries[w.level], !isFinal);
            require(ok, "whir queries");
            _sponges[sid] = sp2;
            delete w.curQueries;
            for (uint256 i; i < qs.length; ++i) w.curQueries.push(qs[i]);
            w.lam = lam;
            s.phase = PH_WHIR_MERKLE;
            return;
        }

        if (ph == PH_WHIR_MERKLE) {
            bool isFinal = (w.level == w.nLevels - 1);
            uint256 lvl = w.level;
            uint256 fc = cfg.folds[lvl];
            uint256 height = uint256(w.mu) + cfg.logInvRates[lvl];
            uint256 leafWords = lvl == 0 ? (uint256(1) << fc) : (uint256(2) << fc);
            uint256 rowWords = lvl == 0 ? uint256(w.lanes) : leafWords;
            bool doFoldAll = maxWork >= w.curQueries.length;

            (bool ok, bytes32[] memory bHashes, uint256 batchedOut) = we.stepWhirMerkle(
                chunk,
                w.curRoot,
                height,
                w.curQueries,
                lvl,
                rowWords,
                leafWords,
                maxWork,
                doFoldAll,
                w.mu,
                w.rAlphas,
                w.rBetas,
                w.highOrFolded,
                w.lam,
                isFinal
            );
            require(ok, "whir merkle");

            if (doFoldAll) {
                if (isFinal) {
                    s.subCursor = 0;
                    s.phase = PH_WHIR_FINAL_SC;
                } else {
                    w.claim ^= we.evalMul(w.lam, w.pendingAcc);
                    uint256 lam2 = we.evalMul(w.lam, w.lam);
                    w.claim ^= we.evalMul(lam2, batchedOut);
                    _storeGluedAndAdvanceLevel(s, w, lam2);
                }
            } else {
                delete w.batchHashes;
                for (uint256 i; i < bHashes.length; ++i) w.batchHashes.push(bHashes[i]);
                w.batchSize = uint16(maxWork);
                if (!isFinal) {
                    w.claim ^= we.evalMul(w.lam, w.pendingAcc);
                    w.pendingAcc = 0;
                }
                s.subCursor = 0;
                s.phase = PH_WHIR_FOLD_BATCH;
            }
            return;
        }

        if (ph == PH_WHIR_FOLD_BATCH) {
            bool isFinal = (w.level == w.nLevels - 1);
            uint256 lvl = w.level;
            uint256 fc = cfg.folds[lvl];
            uint256 leafWords = lvl == 0 ? (uint256(1) << fc) : (uint256(2) << fc);
            uint256 rowWords = lvl == 0 ? uint256(w.lanes) : leafWords;
            uint256 bIdx = s.subCursor;
            uint256 qStart = bIdx * w.batchSize;
            uint256 qLen = w.curQueries.length;
            uint256 qCount = qLen - qStart;
            if (qCount > w.batchSize) qCount = w.batchSize;

            (bool ok, uint256 part) = we.stepWhirFoldBatch(
                chunk,
                w.batchHashes[bIdx],
                w.curQueries,
                qStart,
                qCount,
                lvl,
                rowWords,
                leafWords,
                w.mu,
                w.rAlphas,
                w.rBetas,
                w.highOrFolded,
                w.lam,
                isFinal
            );
            require(ok, "whir fold batch");
            if (!isFinal) w.pendingAcc ^= part;
            s.subCursor = uint16(bIdx + 1);
            if (s.subCursor == w.batchHashes.length) {
                if (isFinal) {
                    s.subCursor = 0;
                    s.phase = PH_WHIR_FINAL_SC;
                } else {
                    uint256 lam2 = we.evalMul(w.lam, w.lam);
                    w.claim ^= we.evalMul(lam2, w.pendingAcc);
                    _storeGluedAndAdvanceLevel(s, w, lam2);
                }
            }
            return;
        }

        if (ph == PH_WHIR_FINAL_SC) {
            uint256 rem = w.mu - s.subCursor;
            uint256 take = maxWork < rem ? maxWork : rem;
            uint256[] memory noEqs;
            (bool ok, LeanVmTypes.SpongeState memory sp2, uint256[] memory pt, uint256 newCl) =
                we.stepSumcheckRounds(sp, chunk, w.claim, 3, take, false, noEqs);
            require(ok, "whir final sc");
            _sponges[sid] = sp2;
            w.claim = newCl;
            for (uint256 i; i < take; ++i) w.tail.push(pt[i]);
            s.subCursor += uint16(take);
            if (s.subCursor == w.mu) {
                s.subCursor = 0;
                s.subCursor2 = 0;
                w.pendingAcc = 0;
                s.phase = PH_WHIR_TERM_BASIS;
            }
            return;
        }

        _stepWhirTerminal(sid, s, w, we, cfg.folds[0], chunk, maxWork);
    }

    function _stepWhirTerminal(
        bytes32 sid,
        SessionMeta storage s,
        WhirSession storage w,
        LeanVmWhirStepBase we,
        uint256 lf,
        bytes calldata chunk,
        uint32 maxWork
    ) internal {
        require(chunk.length == 0, "no chunk");
        uint8 ph = s.phase;

        if (ph == PH_WHIR_TERM_BASIS) {
            uint256[] memory rotPt = _whirRotPoint(w, lf);
            if (w.isCode) {
                uint256[] memory bp = new uint256[](23);
                for (uint256 i; i < 23; ++i) bp[i] = s.busPoint[i];
                uint256 wt = we.evalMul(w.scales[0], we.evalEq(bp, rotPt));
                if (s.hasDef) {
                    uint256[] memory dp = new uint256[](23);
                    for (uint256 i; i < 23; ++i) dp[i] = s.defPoint[i];
                    wt ^= we.evalMul(w.scales[1], we.evalEq(dp, rotPt));
                    wt ^= we.evalMul(w.scales[2], we.evalEq(w.topOodZ, rotPt));
                } else {
                    wt ^= we.evalMul(w.scales[1], we.evalEq(w.topOodZ, rotPt));
                }
                w.pendingAcc = wt;
                s.subCursor = 0;
                s.subCursor2 = 0;
                s.phase = PH_WHIR_TERM_GLUED;
            } else {
                ExecSession storage e = _exec[sid];
                LeanVmWhirShared.ExecWhirInput memory wIn;
                wIn.logMemory = e.logMemory;
                wIn.qkVar = e.qkVar;
                wIn.qkIndex = e.qkIndex;
                wIn.claimValues = e.claimValues;
                wIn.claimKind = e.claimKind;
                wIn.claimVars = e.claimVars;
                wIn.claimIndices = e.claimIndices;
                wIn.gkrPoint = e.gkrPoint;
                wIn.tsPoint = e.tsPoint;
                wIn.pubChallenge = e.pubCh;
                wIn.oodZ = e.execOodZ;
                uint256 nCol = e.claimValues.length;
                uint256 rem = nCol - s.subCursor;
                uint256 take = maxWork < rem ? maxWork : rem;
                (uint256 wtPart, uint256 qkEqAbove) =
                    we.evalExecutionBasisNoRing(wIn, w.scales, rotPt, s.subCursor, take);
                if (s.subCursor == 0) {
                    w.pendingAcc = wtPart;
                    w.pendingAcc2 = qkEqAbove;
                } else {
                    w.pendingAcc ^= wtPart;
                }
                s.subCursor += uint16(take);
                if (s.subCursor == nCol) {
                    w.lam = 0;
                    s.subCursor = 0;
                    s.phase = PH_WHIR_TERM_RING;
                }
            }
            return;
        }

        if (ph == PH_WHIR_TERM_RING) {
            ExecSession storage e = _exec[sid];
            uint256[] memory rotPt = _whirRotPoint(w, lf);
            uint256[] memory qkLow = new uint256[](e.qkVar);
            for (uint256 i; i < e.qkVar; ++i) qkLow[i] = rotPt[i];
            uint256 rem = 64 - s.subCursor;
            uint256 take = maxWork < rem ? maxWork : rem;
            w.lam ^= we.stepRingWeightBatch(e.kecAt, qkLow, e.rsCoeffs, s.subCursor, take);
            s.subCursor += uint16(take);
            if (s.subCursor == 64) {
                uint256 rsW = we.evalMul(w.pendingAcc2, w.lam);
                w.pendingAcc ^= we.evalMul(w.scales[0], rsW);
                s.subCursor = 0;
                s.subCursor2 = 0;
                s.phase = PH_WHIR_TERM_GLUED;
            }
            return;
        }

        // PH_WHIR_TERM_GLUED
        uint256 g = s.subCursor;
        uint256 qStart = s.subCursor2;
        uint256[] memory fullPt = _whirFullPoint(w);
        uint256 subLen = w.logN - w.gFoldStart[g];
        uint256[] memory subPt = new uint256[](subLen);
        for (uint256 i; i < subLen; ++i) subPt[i] = fullPt[w.gFoldStart[g] + i];

        if (qStart == 0) {
            w.pendingAcc ^= we.evalMul(w.gLam[g], we.evalEq(w.gOodZ[g], subPt));
        }
        uint64[] memory gqs = w.gQueries[g];
        uint256 rem = gqs.length - qStart;
        uint256 take = maxWork < rem ? maxWork : rem;
        uint256 indPart = we.stepInducedWeightBatch(w.gMu[g], gqs, qStart, take, w.gLam[g], subPt);
        w.pendingAcc ^= we.evalMul(w.gLam2[g], indPart);
        s.subCursor2 += uint16(take);

        if (s.subCursor2 == gqs.length) {
            s.subCursor2 = 0;
            s.subCursor = uint16(g + 1);
            if (s.subCursor == w.nLevels - 1) {
                uint256 lowLen = uint256(1) << w.mu;
                uint256[] memory fLow = new uint256[](lowLen);
                for (uint256 i; i < lowLen; ++i) fLow[i] = w.highOrFolded[i];
                uint256 mleVal = we.evalMultilinearAndEq(fLow, w.tail);
                require(we.evalMul(w.pendingAcc, mleVal) == w.claim, "whir terminal");

                if (w.isCode) {
                    require(s.codeFrontPos == s.codeBackPos, "code unconsumed");
                    s.subCursor = 0;
                    s.phase = PH_EXEC_INIT;
                } else {
                    require(s.execFrontPos == s.execBackPos, "exec unconsumed");
                    bytes32 computed = keccak256(
                        abi.encode(
                            "LVR1",
                            s.totalProofLen,
                            s.nativeLen,
                            s.headerHash,
                            s.codeFrontAcc,
                            s.codeBackAcc,
                            s.execFrontAcc,
                            s.execBackAcc
                        )
                    );
                    require(computed == s.proofCommitment, "commitment mismatch");
                    s.verified = true;
                    s.phase = PH_DONE;
                    verifiedSessions[sid] = true;
                }
            }
        }
    }

    function _storeGluedAndAdvanceLevel(SessionMeta storage s, WhirSession storage w, uint256 lam2) internal {
        uint256 lvl = w.level;
        w.gFoldStart[lvl] = uint8(w.allAlphas.length);
        w.gMu[lvl] = w.mu;
        w.gLam[lvl] = w.lam;
        w.gLam2[lvl] = lam2;
        delete w.gOodZ[lvl];
        for (uint256 i; i < w.curOodZ.length; ++i) w.gOodZ[lvl].push(w.curOodZ[i]);
        delete w.gQueries[lvl];
        for (uint256 i; i < w.curQueries.length; ++i) w.gQueries[lvl].push(w.curQueries[i]);

        w.curRoot = bytes32(w.pendingAcc2);
        w.level = uint8(lvl + 1);
        w.foldDone = 0;
        delete w.rAlphas;
        delete w.rBetas;
        s.subCursor = 0;
        s.phase = PH_WHIR_FOLD;
    }

    function _whirFullPoint(WhirSession storage w) internal view returns (uint256[] memory pt) {
        uint256 al = w.allAlphas.length;
        uint256 tl = w.tail.length;
        pt = new uint256[](al + tl);
        unchecked {
            for (uint256 i; i < al; ++i) pt[i] = w.allAlphas[i];
            for (uint256 i; i < tl; ++i) pt[al + i] = w.tail[i];
        }
    }

    function _whirRotPoint(WhirSession storage w, uint256 lf) internal view returns (uint256[] memory rot) {
        uint256[] memory pt = _whirFullPoint(w);
        uint256 n = pt.length;
        rot = new uint256[](n);
        unchecked {
            for (uint256 i; i < n - lf; ++i) rot[i] = pt[lf + i];
            for (uint256 i; i < lf; ++i) rot[n - lf + i] = pt[i];
        }
    }
}

/// @notice DELEGATECALL Facet 2: Execution Setup, Bus GKR & Table Sumcheck (< 24,576 B EIP-170).
contract LeanVmLvrBusFacet is LeanVmVerifierStorage {
    function stepBusFacet(bytes32 sid, bytes calldata chunk, uint32 maxWork) external {
        SessionMeta storage s = _sessions[sid];
        LeanVmWhirStepBase we = whirStep;
        LeanVmBusTableStepBase be = busStep;
        LeanVmTypes.SpongeState memory sp = _sponges[sid];
        ExecSession storage e = _exec[sid];
        uint8 ph = s.phase;

        if (ph == PH_EXEC_INIT) {
            require(chunk.length == 176, "exec init len");
            sp = we.initSponge(LeanVmTypes.GUEST_IV, s.execStmt);
            bool ok;
            uint256[] memory ann;
            (ok, sp, ann) = we.stepObserveScalars(sp, chunk[0:128], 8);
            require(ok, "ann obs");
            for (uint256 i; i < 8; ++i) require((ann[i] >> 128) == 0, "ann hi");
            uint64 lm = uint64(ann[0]);
            uint64[6] memory trs;
            for (uint256 i; i < 6; ++i) trs[i] = uint64(ann[1 + i]);
            uint64 lir = uint64(ann[7]);
            require(lir >= LeanVmTypes.MIN_LOG_INV_RATE && lir <= LeanVmTypes.MAX_LOG_INV_RATE && lm <= 30, "ann range");

            (bool lOk, LeanVmBusTableShared.LayoutSummary memory ly,,,) = be.computeLayout(uint8(lm), trs);
            require(lOk, "layout");
            e.logMemory = ly.logMemory;
            e.logInvRate = uint8(lir);
            e.stackLog = ly.stackLog;
            e.stackLanes = ly.stackLanes;
            e.pushDepth = ly.pushDepth;
            e.qkVar = ly.qkVar;
            e.qkIndex = ly.qkIndex;
            e.tableRows = trs;
            e.th = ly.tableLogHeights;

            uint256[] memory halves;
            (ok, sp, halves) = we.stepObserveScalars(sp, chunk[128:160], 2);
            require(ok, "exec root");
            e.execRoot = LeanVmFieldSol.digestFromHalves(halves[0], halves[1]);
            (ok, sp,) = we.stepGrindAndSamples(sp, chunk[160:176], LeanVmTypes.OOD_GRINDING_BITS, 0);
            require(ok, "exec ood grind");
            _sponges[sid] = sp;
            delete e.execOodZ;
            s.subCursor = 0;
            s.phase = PH_EXEC_OOD_SAMPLES;
            return;
        }

        if (ph == PH_EXEC_OOD_SAMPLES) {
            require(chunk.length == 0, "no chunk");
            uint256 rem = e.stackLog - s.subCursor;
            uint256 take = maxWork < rem ? maxWork : rem;
            uint256[] memory out;
            (sp, out) = we.stepSamples(sp, take);
            _sponges[sid] = sp;
            for (uint256 i; i < take; ++i) e.execOodZ.push(out[i]);
            s.subCursor += uint16(take);
            if (s.subCursor == e.stackLog) {
                s.subCursor = 0;
                s.phase = PH_EXEC_OOD_VAL;
            }
            return;
        }

        if (ph == PH_EXEC_OOD_VAL) {
            uint32 gBits = LeanVmTypes.grindingBits(uint256(1) << e.pushDepth);
            uint256 expectedLen = gBits > 0 ? 32 : 16;
            require(chunk.length == expectedLen, "exec oodV len");
            bool ok;
            uint256[] memory oodArr;
            (ok, sp, oodArr) = we.stepObserveScalars(sp, chunk[0:16], 1);
            require(ok, "exec oodV");
            e.execOodV = oodArr[0];
            if (gBits > 0) {
                (ok, sp,) = we.stepGrindAndSamples(sp, chunk[16:32], gBits, 0);
                require(ok, "bus grind");
            }
            _sponges[sid] = sp;
            delete e.weights;
            s.subCursor = 0;
            s.phase = PH_BUS_WEIGHTS;
            return;
        }

        if (ph == PH_BUS_WEIGHTS) {
            require(chunk.length == 0, "no chunk");
            uint256 rem = 17 - s.subCursor;
            uint256 take = maxWork < rem ? maxWork : rem;
            uint256[] memory out;
            (sp, out) = we.stepSamples(sp, take);
            _sponges[sid] = sp;
            for (uint256 i; i < take; ++i) {
                if (s.subCursor + i < 16) e.weights.push(out[i]);
                else e.beta = out[i];
            }
            s.subCursor += uint16(take);
            if (s.subCursor == 17) {
                s.subCursor = 0;
                s.phase = PH_BUS_GKR_ROOTS;
            }
            return;
        }

        if (ph == PH_BUS_GKR_ROOTS) {
            require(chunk.length == 32, "gkr roots len");
            (bool ok, LeanVmTypes.SpongeState memory sp2, uint256[] memory out) = we.stepObserveScalars(sp, chunk, 2);
            require(ok && out[1] != 0, "gkr roots");
            _sponges[sid] = sp2;
            e.gkrVals = [out[0], out[0], out[1]];
            e.gkrLayer = e.pushDepth;
            delete e.gkrPoint;
            s.phase = PH_BUS_GKR_START_LAYER;
            return;
        }

        if (ph == PH_BUS_GKR_START_LAYER) {
            require(chunk.length == 0, "gkr comb chunk");
            uint256[] memory cArr;
            (sp, cArr) = we.stepSamples(sp, 1);
            _sponges[sid] = sp;
            e.gkrComb = cArr[0];
            e.gkrClaim = be.evalPoly3(e.gkrVals, cArr[0]);
            delete e.gkrX;
            s.subCursor = 0;
            s.phase = (e.gkrPoint.length == 0) ? PH_BUS_GKR_CHILDREN : PH_BUS_GKR_SC;
            return;
        }

        if (ph == PH_BUS_GKR_SC) {
            uint256 step = (e.gkrLayer & 1) == 1 ? 1 : 2;
            uint256 count = (uint256(1) << step) + 1;
            uint256 rem = e.gkrPoint.length - s.subCursor;
            uint256 take = maxWork < rem ? maxWork : rem;
            uint256[] memory eqSlice = new uint256[](take);
            for (uint256 i; i < take; ++i) eqSlice[i] = e.gkrPoint[s.subCursor + i];
            (bool ok, LeanVmTypes.SpongeState memory sp2, uint256[] memory pt, uint256 newCl) =
                we.stepSumcheckRounds(sp, chunk, e.gkrClaim, count, take, true, eqSlice);
            require(ok, "gkr sc");
            _sponges[sid] = sp2;
            e.gkrClaim = newCl;
            for (uint256 i; i < take; ++i) e.gkrX.push(pt[i]);
            s.subCursor += uint16(take);
            if (s.subCursor == e.gkrPoint.length) {
                s.subCursor = 0;
                s.phase = PH_BUS_GKR_CHILDREN;
            }
            return;
        }

        if (ph == PH_BUS_GKR_CHILDREN) {
            uint256 step = (e.gkrLayer & 1) == 1 ? 1 : 2;
            bool isLast = (e.gkrLayer == step);
            (bool ok, LeanVmTypes.SpongeState memory sp2, uint256[] memory y, uint256[3] memory nxtVals) =
                be.stepGkrLayerChildren(sp, chunk, step, isLast, e.gkrClaim, e.gkrComb);
            require(ok, "gkr children");
            _sponges[sid] = sp2;
            e.gkrVals = nxtVals;
            uint256[] memory oldX = e.gkrX;
            delete e.gkrPoint;
            for (uint256 i; i < step; ++i) e.gkrPoint.push(y[i]);
            for (uint256 i; i < oldX.length; ++i) e.gkrPoint.push(oldX[i]);
            e.gkrLayer -= step;
            s.phase = (e.gkrLayer == 0) ? PH_BUS_FRAMEWORK : PH_BUS_GKR_START_LAYER;
            return;
        }

        if (ph == PH_BUS_FRAMEWORK) {
            require(chunk.length == 224, "bus fw len");
            bool ok;
            uint256[] memory fw;
            (ok, sp, fw) = we.stepObserveScalars(sp, chunk[0:80], 5);
            require(ok, "fw obs");
            e.mem0 = fw[0];
            e.mem1 = fw[1];
            e.memFin = fw[2];
            e.bcFin = fw[3];
            e.bcShare = fw[4];

            uint256[] memory slotPt;
            uint256 scCl;
            uint256[] memory noEqs;
            (ok, sp, slotPt, scCl) = we.stepSumcheckRounds(sp, chunk[80:208], e.bcShare, 3, 4, false, noEqs);
            require(ok, "bc sc");

            uint256[] memory bvArr;
            (ok, sp, bvArr) = we.stepObserveScalars(sp, chunk[208:224], 1);
            require(ok, "bcVal");
            require(be.checkBytecodeShare(slotPt, e.weights, bvArr[0], scCl), "bc share");
            require(bvArr[0] == s.busValue, "bc val mismatch");
            for (uint256 i; i < 19; ++i) require(e.gkrPoint[i] == s.busPoint[i], "bc pt low");
            for (uint256 i; i < 4; ++i) require(slotPt[i] == s.busPoint[19 + i], "bc pt slot");
            _sponges[sid] = sp;
            s.subCursor = 0;
            s.phase = PH_BUS_TOTALS;
            return;
        }

        if (ph == PH_BUS_TOTALS) {
            require(chunk.length == 0, "bus totals chunk");
            if (maxWork >= 3 && s.subCursor == 0) {
                for (uint256 side; side < 3; ++side) {
                    e.busTotals[side] = be.evalBusTotalSide(
                        e.logMemory,
                        e.tableRows,
                        e.th,
                        e.gkrPoint,
                        e.gkrVals[side],
                        e.weights,
                        e.beta,
                        e.mem0,
                        e.mem1,
                        e.memFin,
                        e.bcFin,
                        e.bcShare,
                        side
                    );
                }
                s.subCursor = 3;
            } else {
                uint256 side = s.subCursor;
                e.busTotals[side] = be.evalBusTotalSide(
                    e.logMemory,
                    e.tableRows,
                    e.th,
                    e.gkrPoint,
                    e.gkrVals[side],
                    e.weights,
                    e.beta,
                    e.mem0,
                    e.mem1,
                    e.memFin,
                    e.bcFin,
                    e.bcShare,
                    side
                );
                s.subCursor = uint16(side + 1);
            }
            if (s.subCursor == 3) {
                uint256[] memory xiArr;
                (sp, xiArr) = we.stepSamples(sp, 1);
                _sponges[sid] = sp;
                e.xi = xiArr[0];
                uint256[] memory v5 = new uint256[](5);
                v5[2] = e.busTotals[0];
                v5[3] = e.busTotals[1];
                v5[4] = e.busTotals[2];
                (, uint256 tsTarget) = we.evalPowersAndDot(e.xi, v5);
                e.tsClaim = tsTarget;
                delete e.tsChs;
                s.subCursor = 0;
                s.phase = PH_TABLE_SC;
            }
            return;
        }

        if (ph == PH_TABLE_SC) {
            uint256 nRounds = 0;
            for (uint256 t; t < 6; ++t) if (e.th[t] > nRounds) nRounds = e.th[t];
            uint256 rem = nRounds - s.subCursor;
            uint256 take = maxWork < rem ? maxWork : rem;
            uint256[] memory noEqs;
            (bool ok, LeanVmTypes.SpongeState memory sp2, uint256[] memory pt, uint256 newCl) =
                we.stepSumcheckRounds(sp, chunk, e.tsClaim, 4, take, false, noEqs);
            require(ok, "table sc");
            _sponges[sid] = sp2;
            e.tsClaim = newCl;
            for (uint256 i; i < take; ++i) e.tsChs.push(pt[i]);
            s.subCursor += uint16(take);
            if (s.subCursor == nRounds) {
                delete e.tsPoint;
                for (uint256 i; i < nRounds; ++i) e.tsPoint.push(e.tsChs[nRounds - 1 - i]);
                delete e.allEvals;
                s.subCursor = 0;
                s.phase = PH_TABLE_EVALS;
            }
            return;
        }

        if (ph == PH_TABLE_EVALS) {
            uint256 rem = 189 - s.subCursor;
            uint256 take = maxWork < rem ? maxWork : rem;
            (bool ok, LeanVmTypes.SpongeState memory sp2, uint256[] memory out) = we.stepObserveScalars(sp, chunk, take);
            require(ok, "table evals");
            _sponges[sid] = sp2;
            for (uint256 i; i < take; ++i) e.allEvals.push(out[i]);
            s.subCursor += uint16(take);
            if (s.subCursor == 189) {
                s.subCursor = 0;
                s.phase = PH_TABLE_CHECK;
            }
            return;
        }

        // PH_TABLE_CHECK: chunkable per side (maxWork == 1 for Solidity) or single-shot (maxWork >= 3 for HR)
        require(chunk.length == 0, "no chunk");
        if (maxWork >= 3 && s.subCursor == 0) {
            uint256[6] memory f0 = be.evalTableFormSide(e.logMemory, e.th, e.gkrPoint, e.weights, e.beta, e.allEvals, 0);
            uint256[6] memory f1 = be.evalTableFormSide(e.logMemory, e.th, e.gkrPoint, e.weights, e.beta, e.allEvals, 1);
            uint256[6] memory f2 = be.evalTableFormSide(e.logMemory, e.th, e.gkrPoint, e.weights, e.beta, e.allEvals, 2);
            uint256 term = be.evalTableTerminalFromSides(e.th, e.gkrPoint, e.tsPoint, e.xi, e.allEvals, f0, f1, f2);
            require(term == e.tsClaim, "table terminal");
            uint256[] memory pubArr;
            (sp, pubArr) = we.stepSamples(sp, 1);
            _sponges[sid] = sp;
            e.pubCh = pubArr[0];
            _populateColumnClaims(s, e, be);
            s.subCursor = 0;
            s.phase = PH_KECCAK_SETUP;
            return;
        }

        if (s.subCursor == 0) {
            e.tblF0 = be.evalTableFormSide(e.logMemory, e.th, e.gkrPoint, e.weights, e.beta, e.allEvals, 0);
            s.subCursor = 1;
            return;
        }
        if (s.subCursor == 1) {
            e.tblF1 = be.evalTableFormSide(e.logMemory, e.th, e.gkrPoint, e.weights, e.beta, e.allEvals, 1);
            s.subCursor = 2;
            return;
        }
        if (s.subCursor == 2) {
            e.tblF2 = be.evalTableFormSide(e.logMemory, e.th, e.gkrPoint, e.weights, e.beta, e.allEvals, 2);
            s.subCursor = 3;
            return;
        }
        uint256 termFin =
            be.evalTableTerminalFromSides(e.th, e.gkrPoint, e.tsPoint, e.xi, e.allEvals, e.tblF0, e.tblF1, e.tblF2);
        require(termFin == e.tsClaim, "table terminal");
        uint256[] memory pubArr2;
        (sp, pubArr2) = we.stepSamples(sp, 1);
        _sponges[sid] = sp;
        e.pubCh = pubArr2[0];
        _populateColumnClaims(s, e, be);
        s.subCursor = 0;
        s.phase = PH_KECCAK_SETUP;
    }

    function _populateColumnClaims(SessionMeta storage s, ExecSession storage e, LeanVmBusTableStepBase be) internal {
        (,, uint8[] memory allVars, uint64[] memory allIndices, bool[] memory allPresent) =
            be.computeLayout(e.logMemory, e.tableRows);
        (uint256 pv0, uint256 pv1) = be.evalPubLine(s.execStmt, e.pubCh);

        delete e.claimValues;
        delete e.claimKind;
        delete e.claimVars;
        delete e.claimIndices;

        e.claimValues.push(e.mem0);
        e.claimKind.push(0);
        e.claimVars.push(allVars[0]);
        e.claimIndices.push(allIndices[0]);
        e.claimValues.push(e.mem1);
        e.claimKind.push(0);
        e.claimVars.push(allVars[1]);
        e.claimIndices.push(allIndices[1]);
        e.claimValues.push(e.memFin);
        e.claimKind.push(0);
        e.claimVars.push(allVars[2]);
        e.claimIndices.push(allIndices[2]);
        e.claimValues.push(e.bcFin);
        e.claimKind.push(0);
        e.claimVars.push(allVars[3]);
        e.claimIndices.push(allIndices[3]);

        uint256 evOff = 0;
        for (uint256 t; t < 6; ++t) {
            uint256 base = LeanVmTypes.globalColumnBase(t);
            uint256 wLen = LeanVmTypes.tableWidth(t);
            for (uint256 loc; loc < wLen; ++loc) {
                uint256 col = base + loc;
                if (allPresent[col]) {
                    e.claimValues.push(e.allEvals[evOff + loc]);
                    e.claimKind.push(1);
                    e.claimVars.push(allVars[col]);
                    e.claimIndices.push(allIndices[col]);
                }
            }
            evOff += wLen;
        }
        e.claimValues.push(pv0);
        e.claimKind.push(2);
        e.claimVars.push(allVars[0]);
        e.claimIndices.push(allIndices[0]);
        e.claimValues.push(pv1);
        e.claimKind.push(2);
        e.claimVars.push(allVars[1]);
        e.claimIndices.push(allIndices[1]);
    }
}

/// @notice DELEGATECALL Facet 3: Keccak GKR (12 layers + opening) & Ring Switch (< 24,576 B EIP-170).
contract LeanVmLvrKeccakFacet is LeanVmVerifierStorage {
    function stepKeccakFacet(bytes32 sid, bytes calldata chunk, uint32 maxWork) external {
        SessionMeta storage s = _sessions[sid];
        LeanVmWhirStepBase we = whirStep;
        LeanVmKeccakGkrStepBase ke = keccakStep;
        LeanVmTypes.SpongeState memory sp = _sponges[sid];
        ExecSession storage e = _exec[sid];
        uint8 ph = s.phase;

        if (ph == PH_KECCAK_SETUP) {
            uint256 rem = 8 - s.subCursor;
            if (rem > 0) {
                require(chunk.length == 0, "kec setup chunk");
                uint256 take = maxWork < rem ? maxWork : rem;
                uint256[] memory out;
                (sp, out) = we.stepSamples(sp, take);
                _sponges[sid] = sp;
                for (uint256 i; i < take; ++i) {
                    if (s.subCursor + i < 7) e.wCh7[s.subCursor + i] = out[i];
                    else e.firstSegCh = out[i];
                }
                s.subCursor += uint16(take);
                return;
            }
            require(chunk.length == 16, "kec committed len");
            bool ok;
            uint256[] memory cArr;
            (ok, sp, cArr) = we.stepObserveScalars(sp, chunk, 1);
            require(ok, "kec committed");
            _sponges[sid] = sp;
            e.kecCommitted = cArr[0];

            uint256[] memory kOut = new uint256[](35);
            for (uint256 i; i < 35; ++i) kOut[i] = e.allEvals[61 + LeanVmTypes.KECCAK_OUT + i];
            uint256[] memory kIn = new uint256[](23);
            for (uint256 i; i < 23; ++i) kIn[i] = e.allEvals[61 + LeanVmTypes.KECCAK_INW + i];
            uint256[] memory kLow4 = new uint256[](4);
            for (uint256 i; i < 4; ++i) kLow4[i] = e.tsPoint[i];

            (e.kecOutVal, e.kecInVal, e.kecMu) = ke.evalKeccakInitialClaims(e.wCh7, kOut, kIn, kLow4);
            e.kecClaimVal = e.kecCommitted ^ we.evalMul(e.firstSegCh, e.kecOutVal);
            delete e.kecPt;
            uint256 packBits = e.th[5] - 4;
            for (uint256 i; i < packBits; ++i) e.kecPt.push(e.tsPoint[4 + i]);
            e.kecPt.push(e.firstSegCh);
            e.kecLayer = 0;
            delete e.kecProd;
            s.subCursor = 0;
            s.phase = PH_KECCAK_PROD;
            return;
        }

        if (ph == PH_KECCAK_PROD) {
            uint256 rem = 47 - s.subCursor;
            uint256 take = maxWork < rem ? maxWork : rem;
            (bool ok, LeanVmTypes.SpongeState memory sp2, uint256[] memory out) = we.stepObserveScalars(sp, chunk, take);
            require(ok, "kec prod");
            _sponges[sid] = sp2;
            for (uint256 i; i < take; ++i) e.kecProd.push(out[i]);
            s.subCursor += uint16(take);
            if (s.subCursor == 47) {
                s.subCursor = 0;
                s.phase = PH_KECCAK_SAMPLE_S;
            }
            return;
        }

        if (ph == PH_KECCAK_SAMPLE_S) {
            uint256 packBits = e.th[5] - 4;
            require(
                ke.stepKeccakProductCheck(
                    e.kecLayer,
                    e.kecPt[packBits],
                    e.kecClaimVal,
                    e.kecMu,
                    e.kecProd,
                    e.kecLayer == 0,
                    e.wCh7,
                    e.kecPrevLocal,
                    e.kecPrevBeta
                ),
                "kec product"
            );
            (bool ok, LeanVmTypes.SpongeState memory sp2, uint256[16] memory newMu, uint256 v2) =
                ke.stepKeccakSampleS(sp, chunk, e.kecProd);
            require(ok, "kec sample s");
            _sponges[sid] = sp2;
            e.kecNewMu = newMu;
            e.kecV2 = v2;
            delete e.gkrX;
            s.subCursor = 0;
            s.phase = PH_KECCAK_SC1;
            return;
        }

        if (ph == PH_KECCAK_SC1) {
            uint256 total = e.kecPt.length;
            uint256 rem = total - s.subCursor;
            uint256 take = maxWork < rem ? maxWork : rem;
            uint256[] memory eqSlice = new uint256[](take);
            for (uint256 i; i < take; ++i) eqSlice[i] = e.kecPt[s.subCursor + i];
            (bool ok, LeanVmTypes.SpongeState memory sp2, uint256[] memory pt, uint256 newCl) =
                we.stepSumcheckRounds(sp, chunk, e.kecV2, 3, take, true, eqSlice);
            require(ok, "kec sc1");
            _sponges[sid] = sp2;
            e.kecV2 = newCl;
            for (uint256 i; i < take; ++i) e.gkrX.push(pt[i]);
            s.subCursor += uint16(take);
            if (s.subCursor == total) {
                delete e.kecPt;
                for (uint256 i; i < e.gkrX.length; ++i) e.kecPt.push(e.gkrX[i]);
                s.subCursor = 0;
                s.phase = PH_KECCAK_SC2;
            }
            return;
        }

        if (ph == PH_KECCAK_SC2) {
            uint256 rem = 11 - s.subCursor;
            uint256 take = maxWork < rem ? maxWork : rem;
            uint256[] memory noEqs;
            (bool ok, LeanVmTypes.SpongeState memory sp2, uint256[] memory pt, uint256 newCl) =
                we.stepSumcheckRounds(sp, chunk, e.kecV2, 4, take, false, noEqs);
            require(ok, "kec sc2");
            _sponges[sid] = sp2;
            e.kecV2 = newCl;
            for (uint256 i; i < take; ++i) e.kecCurLocal[s.subCursor + i] = pt[i];
            s.subCursor += uint16(take);
            if (s.subCursor == 11) {
                s.subCursor = 0;
                s.phase = PH_KECCAK_T3;
            }
            return;
        }

        if (ph == PH_KECCAK_T3) {
            require(chunk.length == 48, "kec t3 len");
            (bool ok, LeanVmTypes.SpongeState memory sp2, uint256[] memory out) = we.stepObserveScalars(sp, chunk, 3);
            require(ok, "kec t3");
            _sponges[sid] = sp2;
            e.kecT3 = [out[0], out[1], out[2]];
            e.kecAtLocal = 0;
            s.subCursor = 0;
            s.phase = PH_KECCAK_ATLOCAL;
            return;
        }

        if (ph == PH_KECCAK_ATLOCAL) {
            require(chunk.length == 0, "no chunk");
            bool isFirst = (e.kecLayer == 0);
            uint256 total = isFirst ? 35 : 64;
            uint256 rem = total - s.subCursor;
            uint256 take = maxWork < rem ? maxWork : rem;
            e.kecAtLocal ^= ke.stepKeccakAtLocalBatch(
                isFirst, e.wCh7, e.kecPrevLocal, e.kecPrevBeta, e.kecCurLocal, s.subCursor, take
            );
            s.subCursor += uint16(take);
            if (s.subCursor == total) {
                s.subCursor = 0;
                s.phase = PH_KECCAK_FINISH_LAYER;
            }
            return;
        }

        if (ph == PH_KECCAK_FINISH_LAYER) {
            (bool ok, LeanVmTypes.SpongeState memory sp2, uint256 nextVal, uint256 beta) =
                ke.stepKeccakFinishLayer(sp, chunk, e.kecAtLocal, e.kecNewMu, e.kecT3, e.kecV2);
            require(ok, "kec finish layer");
            _sponges[sid] = sp2;
            e.kecClaimVal = nextVal;
            e.kecMu = e.kecNewMu;
            e.kecPrevLocal = e.kecCurLocal;
            e.kecPrevBeta = beta;
            e.kecLayer += 1;
            if (e.kecLayer == 12) {
                s.phase = PH_KECCAK_OPEN_START;
            } else {
                delete e.kecProd;
                s.subCursor = 0;
                s.phase = PH_KECCAK_PROD;
            }
            return;
        }

        if (ph == PH_KECCAK_OPEN_START) {
            require(chunk.length == 0, "kec open start");
            uint256[] memory gArr;
            (sp, gArr) = we.stepSamples(sp, 1);
            _sponges[sid] = sp;
            e.kecGamma = gArr[0];
            e.kecOpenVal = e.kecClaimVal ^ we.evalMul(e.kecGamma, e.kecCommitted ^ we.evalMul(e.kecGamma, e.kecInVal));
            delete e.kecAt;
            s.subCursor = 0;
            s.phase = PH_KECCAK_OPEN_SC;
            return;
        }

        if (ph == PH_KECCAK_OPEN_SC) {
            uint256 total = uint256(e.th[5]) + 6;
            uint256 rem = total - s.subCursor;
            uint256 take = maxWork < rem ? maxWork : rem;
            uint256[] memory noEqs;
            (bool ok, LeanVmTypes.SpongeState memory sp2, uint256[] memory pt, uint256 newCl) =
                we.stepSumcheckRounds(sp, chunk, e.kecOpenVal, 3, take, false, noEqs);
            require(ok, "kec open sc");
            _sponges[sid] = sp2;
            e.kecOpenVal = newCl;
            for (uint256 i; i < take; ++i) e.kecAt.push(pt[i]);
            s.subCursor += uint16(take);
            if (s.subCursor == total) {
                delete e.kecSlices;
                s.subCursor = 0;
                s.phase = PH_KECCAK_OPEN_SLICES;
            }
            return;
        }

        if (ph == PH_KECCAK_OPEN_SLICES) {
            uint256 rem = 64 - s.subCursor;
            uint256 take = maxWork < rem ? maxWork : rem;
            (bool ok, LeanVmTypes.SpongeState memory sp2, uint256[] memory out) = we.stepObserveScalars(sp, chunk, take);
            require(ok, "kec slices");
            _sponges[sid] = sp2;
            for (uint256 i; i < take; ++i) e.kecSlices.push(out[i]);
            s.subCursor += uint16(take);
            if (s.subCursor == 64) {
                e.kecOpenDot = 0;
                s.subCursor = 0;
                s.phase = PH_KECCAK_OPEN_CHECK;
            }
            return;
        }

        if (ph == PH_KECCAK_OPEN_CHECK) {
            require(chunk.length == 0, "no chunk");
            uint256 logSteps = e.th[5];
            uint256[] memory inst = new uint256[](logSteps);
            for (uint256 i; i < logSteps; ++i) inst[i] = e.tsPoint[i];

            if (s.subCursor == 0 && maxWork >= 64) {
                e.kecOpenDot ^= ke.stepKeccakOpeningBatch(
                    logSteps,
                    inst,
                    e.firstSegCh,
                    e.wCh7,
                    e.kecMu,
                    e.kecPt,
                    e.kecPrevLocal,
                    e.kecPrevBeta,
                    e.kecAt,
                    e.kecSlices,
                    e.kecGamma,
                    0,
                    64,
                    3
                );
                s.subCursor = 66;
            } else if (s.subCursor == 0) {
                e.kecOpenDot ^= ke.stepKeccakOpeningBatch(
                    logSteps,
                    inst,
                    e.firstSegCh,
                    e.wCh7,
                    e.kecMu,
                    e.kecPt,
                    e.kecPrevLocal,
                    e.kecPrevBeta,
                    e.kecAt,
                    e.kecSlices,
                    e.kecGamma,
                    0,
                    0,
                    1
                );
                s.subCursor = 1;
            } else if (s.subCursor == 1) {
                e.kecOpenDot ^= ke.stepKeccakOpeningBatch(
                    logSteps,
                    inst,
                    e.firstSegCh,
                    e.wCh7,
                    e.kecMu,
                    e.kecPt,
                    e.kecPrevLocal,
                    e.kecPrevBeta,
                    e.kecAt,
                    e.kecSlices,
                    e.kecGamma,
                    0,
                    0,
                    2
                );
                s.subCursor = 2;
            } else {
                uint256 shStart = s.subCursor - 2;
                uint256 rem = 64 - shStart;
                uint256 take = maxWork < rem ? maxWork : rem;
                e.kecOpenDot ^= ke.stepKeccakOpeningBatch(
                    logSteps,
                    inst,
                    e.firstSegCh,
                    e.wCh7,
                    e.kecMu,
                    e.kecPt,
                    e.kecPrevLocal,
                    e.kecPrevBeta,
                    e.kecAt,
                    e.kecSlices,
                    e.kecGamma,
                    shStart,
                    take,
                    0
                );
                s.subCursor += uint16(take);
            }

            if (s.subCursor == 66) {
                require(e.kecOpenDot == e.kecOpenVal, "kec opening");
                s.subCursor = 0;
                s.phase = PH_RING_SAMPLES;
            }
            return;
        }

        if (ph == PH_RING_SAMPLES) {
            if (s.subCursor == 0 && chunk.length == 16) {
                bool ok;
                (ok, sp,) = we.stepGrindAndSamples(sp, chunk, LeanVmTypes.BATCH_GRINDING_BITS, 0);
                require(ok, "ring grind");
                uint256 take = maxWork < 17 ? maxWork : 17;
                uint256[] memory out;
                (sp, out) = we.stepSamples(sp, take);
                _sponges[sid] = sp;
                for (uint256 i; i < take; ++i) {
                    if (i < 16) e.rsCh[i] = out[i];
                    else e.rsTarget = out[i];
                }
                s.subCursor = uint16(take);
                if (s.subCursor == 17) {
                    s.subCursor = 0;
                    s.phase = PH_RING_COMPUTE;
                }
                return;
            }
            require(chunk.length == 0 && s.subCursor > 0, "ring samples chunk");
            uint256 rem = 17 - s.subCursor;
            uint256 take = maxWork < rem ? maxWork : rem;
            uint256[] memory out;
            (sp, out) = we.stepSamples(sp, take);
            _sponges[sid] = sp;
            for (uint256 i; i < take; ++i) {
                if (s.subCursor + i < 16) e.rsCh[s.subCursor + i] = out[i];
                else e.rsTarget = out[i];
            }
            s.subCursor += uint16(take);
            if (s.subCursor == 17) {
                s.subCursor = 0;
                s.phase = PH_RING_COMPUTE;
            }
            return;
        }

        // PH_RING_COMPUTE
        require(chunk.length == 0, "no chunk");
        uint256[8] memory f;
        uint256[8] memory g;
        for (uint256 i; i < 8; ++i) {
            f[i] = e.rsCh[i];
            g[i] = e.rsCh[8 + i];
        }
        if (s.subCursor == 0) {
            e.rsCoeffs = ke.computeRingCoeffs(f, g);
            s.subCursor = 1;
            return;
        }
        if (s.subCursor == 1) {
            e.kecOpenDot = ke.computeRingTarget(f, g, e.kecSlices);
            if (maxWork < 2) {
                s.subCursor = 2;
                return;
            }
        }
        uint256 batchAlpha = e.rsTarget;
        e.rsTarget = e.kecOpenDot;

        uint256 nCol = e.claimValues.length;
        uint256[] memory allVals = new uint256[](nCol + 2);
        allVals[0] = e.rsTarget;
        for (uint256 i; i < nCol; ++i) allVals[1 + i] = e.claimValues[i];
        allVals[1 + nCol] = e.execOodV;

        (uint256[] memory sc, uint256 target) = we.evalPowersAndDot(batchAlpha, allVals);

        WhirSession storage w = _whir[sid];
        w.isCode = false;
        w.logN = e.stackLog;
        w.lanes = e.stackLanes;
        w.logInvRate = e.logInvRate;
        w.curRoot = e.execRoot;
        _initWhirState(w, sc, target);
        s.subCursor = 0;
        s.phase = PH_WHIR_FOLD;
    }
}
