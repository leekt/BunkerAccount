// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {LeanVmTypes} from "./LeanVmTypes.sol";
import {LeanVmComputeBase, LeanVmComputeSol, LeanVmComputeHR} from "./LeanVmCompute.sol";

/// @notice Shared WHIR math & types inherited by both Full and Step WHIR engines.
abstract contract LeanVmWhirShared is LeanVmComputeBase {
    struct ExecWhirInput {
        LeanVmTypes.SpongeState sponge;
        bytes32 root;
        uint8 stackLog;
        uint16 stackLanes;
        uint8 logInvRate;
        uint8 logMemory;
        uint8[6] tableLogHeights;
        // Placement info for stacked claims (all 139 claims reconstructed deterministically from these!)
        uint8 qkVar;
        uint64 qkIndex;
        uint256 rsTarget;
        uint256[] rsPoint;
        uint256[64] rsCoeffs;
        // Compact claim descriptors: each entry has (value, kind, subIdx, varBits, index)
        // kind: 0=gkrPrefix, 1=tsPrefix, 2=pubLine, 3=ood
        uint256[] claimValues;
        uint8[] claimKind;
        uint8[] claimVars;
        uint64[] claimIndices;
        uint256[] gkrPoint;
        uint256[] tsPoint;
        uint256 pubChallenge;
        uint256[] oodZ;
        uint256 oodV;
    }

    struct GluedLevel {
        uint256 lam;
        uint256 lam2;
        uint8 foldStart;
        uint8 mu;
        uint256[] oodZ;
        uint64[] queries;
        uint256[] qWeights;
    }

    // -------------------------------------------------------------------------
    // Shared WHIR math helpers
    // -------------------------------------------------------------------------

    function _inducedWeight(uint256 mu, uint64[] memory queries, uint256[] memory qWeights, uint256[] memory point)
        internal
        pure
        returns (uint256 total)
    {
        SubspaceData memory sub = _subspaceNew(mu);
        unchecked {
            for (uint256 q; q < queries.length; ++q) {
                uint64[] memory what = _subspaceAt(sub, queries[q]);
                uint256 prod = qWeights[q];
                for (uint256 k; k < mu; ++k) {
                    prod = _eMul(prod, 1 ^ _eMulK(point[k], 1 ^ what[k]));
                }
                total ^= prod;
            }
        }
    }

    function _ringWeight(
        uint256[] memory rsPoint,
        uint256[] memory rPrime,
        uint256[64] memory coeffs,
        uint256 kStart,
        uint256 kCount
    ) internal pure returns (uint256 total) {
        unchecked {
            uint256 n = rsPoint.length;
            uint256[] memory frob = new uint256[](n);
            for (uint256 i; i < n; ++i) {
                uint256 v = rsPoint[i];
                for (uint256 s; s < kStart; ++s) v = _eSquare(v);
                frob[i] = v;
            }
            for (uint256 k = kStart; k < kStart + kCount; ++k) {
                uint256 prod = coeffs[k];
                for (uint256 i; i < n; ++i) {
                    prod = _eMul(prod, 1 ^ frob[i] ^ rPrime[i]);
                    frob[i] = _eSquare(frob[i]);
                }
                total ^= prod;
            }
        }
    }

    /// @notice Fast execution stacked-basis evaluation reusing prefix eq_eval across all columns of each table!
    function _evalExecutionBasis(ExecWhirInput memory execIn, uint256[] memory scales, uint256[] memory rotPt)
        internal
        pure
        returns (uint256 weight)
    {
        unchecked {
            uint256[] memory qkLow = new uint256[](execIn.qkVar);
            for (uint256 i; i < execIn.qkVar; ++i) qkLow[i] = rotPt[i];
            uint256 rsW = _eMul(
                _eqAbove(execIn.qkVar, execIn.qkIndex, rotPt),
                _ringWeight(execIn.rsPoint, qkLow, execIn.rsCoeffs, 0, 64)
            );
            weight = _eMul(scales[0], rsW);

            uint256 gkrLen = execIn.gkrPoint.length;
            uint256[] memory gkrPref = new uint256[](gkrLen + 1);
            gkrPref[0] = 1;
            for (uint256 i; i < gkrLen; ++i) {
                gkrPref[i + 1] = _eMul(gkrPref[i], 1 ^ execIn.gkrPoint[i] ^ rotPt[i]);
            }

            uint256 tsLen = execIn.tsPoint.length;
            uint256[] memory tsPref = new uint256[](tsLen + 1);
            tsPref[0] = 1;
            for (uint256 i; i < tsLen; ++i) {
                tsPref[i + 1] = _eMul(tsPref[i], 1 ^ execIn.tsPoint[i] ^ rotPt[i]);
            }

            uint256 pubEq = 1 ^ execIn.pubChallenge ^ rotPt[0];
            for (uint256 i = 1; i < execIn.logMemory; ++i) {
                pubEq = _eMul(pubEq, 1 ^ rotPt[i]);
            }

            uint256 nCol = execIn.claimValues.length;
            for (uint256 i; i < nCol; ++i) {
                uint8 v = execIn.claimVars[i];
                uint8 k = execIn.claimKind[i];
                uint256 lowEq = k == 0 ? gkrPref[v] : (k == 1 ? tsPref[v] : pubEq);
                uint256 fullEq = _eMul(lowEq, _eqAbove(v, execIn.claimIndices[i], rotPt));
                weight ^= _eMul(scales[1 + i], fullEq);
            }

            weight ^= _eMul(scales[1 + nCol], _eqEval(execIn.oodZ, rotPt));
        }
    }
}

/// @notice Full LVO1/LVC1 WHIR Verification Engine (< 24,576 B EIP-170).
abstract contract LeanVmWhirFullBase is LeanVmWhirShared {
    function verifyFixedOpenings(
        uint256[23] calldata busPoint,
        uint256 busValue,
        uint256[23] calldata defPoint,
        uint256 defValue,
        bool hasDef,
        bytes calldata codeOpenings
    ) external view returns (bool) {
        bytes32 stmt = LeanVmTypes.openingStatement(busPoint, busValue, defPoint, defValue, hasDef);
        TranscriptMem memory tr = _trInit(codeOpenings, LeanVmTypes.BYTECODE_OPENING_IV_HASH, stmt);

        (bool ok, uint256[] memory halves) = _trNextScalars(tr, 2);
        if (!ok) return false;
        bytes32 root = _digestFromHalves(halves[0], halves[1]);
        if (root != LeanVmTypes.GUEST_WHIR_ROOT) return false;

        uint256[] memory oodZ;
        uint256 oodV;
        (ok, oodZ, oodV) = _trReadOod(tr, LeanVmTypes.LOG_GUEST_WORDS, LeanVmTypes.OOD_GRINDING_BITS);
        if (!ok) return false;

        if (!_trGrindCheck(tr, LeanVmTypes.BATCH_GRINDING_BITS)) return false;
        _spongeSamples(tr.sponge, 16);

        uint256 nClaims = hasDef ? 3 : 2;
        uint256[] memory scales = _powers(_spongeSample(tr.sponge), nClaims);
        uint256 target = _eMul(scales[0], busValue);
        if (hasDef) {
            target ^= _eMul(scales[1], defValue) ^ _eMul(scales[2], oodV);
        } else {
            target ^= _eMul(scales[1], oodV);
        }

        uint256[] memory bp = new uint256[](23);
        uint256[] memory dp = new uint256[](23);
        unchecked {
            for (uint256 i; i < 23; ++i) {
                bp[i] = busPoint[i];
                dp[i] = defPoint[i];
            }
        }

        uint256 lanes = 1 << LeanVmTypes.INITIAL_FOLDING_FACTOR; // 64
        (ok,) = _verifyWhirCore(
            tr,
            LeanVmTypes.LOG_GUEST_WORDS,
            lanes,
            LeanVmTypes.LOG_INVERSE_RATE,
            target,
            root,
            true,
            scales,
            bp,
            dp,
            hasDef,
            oodZ,
            _emptyExecInput()
        );
        if (!ok) return false;
        return tr.front == tr.back;
    }

    // -------------------------------------------------------------------------
    // 2. Full LVO1 WHIR Verification: Execution Stacked Opening
    // -------------------------------------------------------------------------

    function verifyExecutionWhir(ExecWhirInput calldata input, bytes calldata execSlice) external view returns (bool) {
        TranscriptMem memory tr;
        tr.proof = execSlice;
        tr.front = 0;
        tr.back = execSlice.length;
        tr.sponge = input.sponge;

        // Stacked claims order: [ring_switch, ...col_claims, ood]
        uint256 nCol = input.claimValues.length;
        uint256 nClaims = nCol + 2;
        if (nClaims > LeanVmTypes.MAX_STACKED_CLAIMS) return false;

        uint256[] memory scales = _powers(_spongeSample(tr.sponge), nClaims);
        uint256 target = _eMul(scales[0], input.rsTarget);
        unchecked {
            for (uint256 i; i < nCol; ++i) {
                target ^= _eMul(scales[1 + i], input.claimValues[i]);
            }
            target ^= _eMul(scales[1 + nCol], input.oodV);
        }

        uint256[] memory emptyArr;
        (bool ok,) = _verifyWhirCore(
            tr,
            input.stackLog,
            input.stackLanes,
            input.logInvRate,
            target,
            input.root,
            false,
            scales,
            emptyArr,
            emptyArr,
            false,
            input.oodZ,
            input
        );
        if (!ok) return false;
        return tr.front == tr.back;
    }

    function _emptyExecInput() private pure returns (ExecWhirInput memory empty) {}

    function _verifyWhirCore(
        TranscriptMem memory tr,
        uint256 logN,
        uint256 lanes,
        uint256 logInvRate,
        uint256 target,
        bytes32 root,
        bool isFixed,
        uint256[] memory scales,
        uint256[] memory fixedBp,
        uint256[] memory fixedDp,
        bool fixedHasDef,
        uint256[] memory topOodZ,
        ExecWhirInput memory execIn
    ) private view returns (bool ok, uint256 finalClaim) {
        LeanVmTypes.WhirConfig memory cfg;
        (ok, cfg) = LeanVmTypes.deriveWhirConfig(logN, logInvRate);
        if (!ok) return (false, 0);

        uint256 claim = target;
        uint256[] memory allAlphas = new uint256[](logN);
        uint256 alphaLen = 0;
        GluedLevel[] memory glued = new GluedLevel[](cfg.nLevels - 1);
        bytes32 curRoot = root;

        unchecked {
            for (uint256 lvl; lvl < cfg.nLevels; ++lvl) {
                uint256 fc = cfg.folds[lvl];
                uint256 lr = cfg.logInvRates[lvl];
                uint256[] memory rAlphas = new uint256[](fc);
                uint256[] memory rBetas = new uint256[](fc);

                for (uint256 r; r < fc; ++r) {
                    uint256[] memory tbl;
                    (ok, tbl) = _trNextScalars(tr, 4);
                    if (!ok) return (false, 0);
                    if (!_trGrindCheck(tr, LeanVmTypes.FOLD_GRINDING_BITS)) return (false, 0);
                    uint256 alpha = _spongeSample(tr.sponge);
                    uint256 beta = _spongeSample(tr.sponge);
                    // claim = u0 + beta * c0 + alpha * (u0 + claim + alpha * w + beta * (c0 + c1))
                    uint256 inner = tbl[0] ^ claim ^ _eMul(alpha, tbl[1]) ^ _eMul(beta, tbl[2] ^ tbl[3]);
                    claim = tbl[0] ^ _eMul(beta, tbl[2]) ^ _eMul(alpha, inner);
                    allAlphas[alphaLen++] = alpha;
                    rAlphas[r] = alpha;
                    rBetas[r] = beta;
                }

                uint256 mu = logN - alphaLen;
                SubspaceData memory sub = _subspaceNew(mu);
                uint256 height = mu + lr;
                uint256 leafWords = lvl == 0 ? (1 << fc) : (2 << fc);
                uint256 rowWords = lvl == 0 ? lanes : leafWords;

                if (lvl == cfg.nLevels - 1) {
                    uint256[] memory folded;
                    (ok, folded) = _trNextScalars(tr, (1 << mu) + fc);
                    if (!ok) return (false, 0);
                    if (!_trGrindCheck(tr, LeanVmTypes.QUERY_GRINDING_BITS)) return (false, 0);
                    uint64[] memory queries = _sampleQueries(tr.sponge, height, cfg.queries[lvl]);
                    uint256[] memory rowOffs;
                    uint16[] memory qToU;
                    (ok, rowOffs, qToU) = _trMerkle(tr, curRoot, height, queries, rowWords, leafWords);
                    if (!ok) return (false, 0);

                    for (uint256 q; q < queries.length; ++q) {
                        uint64 x = queries[q];
                        uint256[] memory laneVals = _extractLanes(tr.proof, rowOffs[qToU[q]], lvl, rowWords, leafWords);
                        uint256 val = _foldRow(laneVals, x, rAlphas, rBetas, fc);
                        uint256 exp = _novelEval(folded, _subspaceAt(sub, x));
                        if (val != exp) return (false, 0);
                    }

                    uint256[] memory tail;
                    uint256[] memory noEqs;
                    (ok, tail, claim) = _trSumcheck(tr, claim, 3, mu, false, noEqs);
                    if (!ok) return (false, 0);

                    // Build point = alphas || tail, and rotated point = point[laneFolds..] || point[..laneFolds]
                    uint256[] memory point = new uint256[](logN);
                    for (uint256 i; i < alphaLen; ++i) point[i] = allAlphas[i];
                    for (uint256 i; i < mu; ++i) point[alphaLen + i] = tail[i];

                    uint256 lf = cfg.folds[0];
                    uint256[] memory rotPt = new uint256[](logN);
                    for (uint256 i; i < logN - lf; ++i) rotPt[i] = point[lf + i];
                    for (uint256 i; i < lf; ++i) rotPt[logN - lf + i] = point[i];

                    uint256 weight;
                    if (isFixed) {
                        weight = _eMul(scales[0], _eqEval(fixedBp, rotPt));
                        if (fixedHasDef) {
                            weight ^= _eMul(scales[1], _eqEval(fixedDp, rotPt))
                            ^ _eMul(scales[2], _eqEval(topOodZ, rotPt));
                        } else {
                            weight ^= _eMul(scales[1], _eqEval(topOodZ, rotPt));
                        }
                    } else {
                        weight = _evalExecutionBasis(execIn, scales, rotPt);
                    }

                    // Add glued OOD & induced query weights
                    for (uint256 g; g < glued.length; ++g) {
                        GluedLevel memory gl = glued[g];
                        uint256 subLen = logN - gl.foldStart;
                        uint256[] memory subPt = new uint256[](subLen);
                        for (uint256 i; i < subLen; ++i) subPt[i] = point[gl.foldStart + i];
                        weight ^= _eMul(gl.lam, _eqEval(gl.oodZ, subPt));
                        weight ^= _eMul(gl.lam2, _inducedWeight(gl.mu, gl.queries, gl.qWeights, subPt));
                    }

                    uint256[] memory foldedLow = new uint256[](1 << mu);
                    for (uint256 i; i < (1 << mu); ++i) foldedLow[i] = folded[i];
                    uint256 terminal = _eMul(weight, _multilinearEval(foldedLow, tail));
                    return (terminal == claim, claim);
                }

                // Non-final level
                uint256[] memory halves;
                (ok, halves) = _trNextScalars(tr, 2);
                if (!ok) return (false, 0);
                bytes32 nextRoot = _digestFromHalves(halves[0], halves[1]);

                uint256[] memory high;
                (ok, high) = _trNextScalars(tr, fc);
                if (!ok) return (false, 0);

                uint256[] memory oodZ;
                uint256 oodV;
                (ok, oodZ, oodV) = _trReadOod(tr, mu, LeanVmTypes.OOD_GRINDING_BITS);
                if (!ok) return (false, 0);

                if (!_trGrindCheck(tr, LeanVmTypes.QUERY_GRINDING_BITS)) return (false, 0);
                uint64[] memory queries = _sampleQueries(tr.sponge, height, cfg.queries[lvl]);
                uint256 lam = _spongeSample(tr.sponge);
                uint256[] memory qWeights = _powers(lam, queries.length);

                uint256[] memory rowOffs;
                uint16[] memory qToU;
                (ok, rowOffs, qToU) = _trMerkle(tr, curRoot, height, queries, rowWords, leafWords);
                if (!ok) return (false, 0);

                uint256 batched = 0;
                for (uint256 q; q < queries.length; ++q) {
                    uint64 x = queries[q];
                    uint64[] memory what = _subspaceAt(sub, x);
                    uint256 corr = _eMulK(_novelEval(high, what), what[mu]);
                    uint256[] memory laneVals = _extractLanes(tr.proof, rowOffs[qToU[q]], lvl, rowWords, leafWords);
                    uint256 foldedVal = _foldRow(laneVals, x, rAlphas, rBetas, fc);
                    batched ^= _eMul(qWeights[q], foldedVal ^ corr);
                }

                claim ^= _eMul(lam, oodV);
                uint256 lam2 = _eMul(lam, lam);
                claim ^= _eMul(lam2, batched);
                glued[lvl] = GluedLevel({
                    lam: lam,
                    lam2: lam2,
                    foldStart: uint8(alphaLen),
                    mu: uint8(mu),
                    oodZ: oodZ,
                    queries: queries,
                    qWeights: qWeights
                });
                curRoot = nextRoot;
            }
        }
        return (false, 0);
    }
}

/// @notice Stateless Resumable LVR1 WHIR Step Engine (< 24,576 B EIP-170).
abstract contract LeanVmWhirStepBase is LeanVmWhirShared {
    function initSponge(bytes32 iv, bytes32 pub) external view returns (LeanVmTypes.SpongeState memory) {
        return _spongeInit(iv, pub);
    }

    function stepSamples(LeanVmTypes.SpongeState calldata spIn, uint256 count)
        external
        view
        returns (LeanVmTypes.SpongeState memory sp, uint256[] memory out)
    {
        sp = spIn;
        out = _spongeSamples(sp, count);
    }

    function stepGrindAndSamples(
        LeanVmTypes.SpongeState calldata spIn,
        bytes calldata chunk,
        uint32 grindBits,
        uint256 count
    ) external view returns (bool ok, LeanVmTypes.SpongeState memory sp, uint256[] memory out) {
        TranscriptMem memory tr;
        tr.proof = chunk;
        tr.front = 0;
        tr.back = chunk.length;
        tr.sponge = spIn;
        if (!_trGrindCheck(tr, grindBits)) return (false, sp, out);
        if (tr.front != chunk.length) return (false, sp, out);
        out = _spongeSamples(tr.sponge, count);
        return (true, tr.sponge, out);
    }

    function stepObserveScalars(LeanVmTypes.SpongeState calldata spIn, bytes calldata chunk, uint256 count)
        external
        view
        returns (bool ok, LeanVmTypes.SpongeState memory sp, uint256[] memory out)
    {
        if (chunk.length != count * 16) return (false, sp, out);
        TranscriptMem memory tr;
        tr.proof = chunk;
        tr.front = 0;
        tr.back = chunk.length;
        tr.sponge = spIn;
        (ok, out) = _trNextScalars(tr, count);
        sp = tr.sponge;
    }

    function stepWhirFoldRounds(
        LeanVmTypes.SpongeState calldata spIn,
        bytes calldata chunk,
        uint256 claimIn,
        uint256 nRounds
    )
        external
        view
        returns (
            bool ok,
            LeanVmTypes.SpongeState memory sp,
            uint256 claim,
            uint256[] memory alphas,
            uint256[] memory betas
        )
    {
        // Each fold round consumes 4 scalars + 1 grinding nonce = 5 scalars = 80 bytes
        if (chunk.length != nRounds * 80) return (false, sp, 0, alphas, betas);
        TranscriptMem memory tr;
        tr.proof = chunk;
        tr.front = 0;
        tr.back = chunk.length;
        tr.sponge = spIn;
        claim = claimIn;
        alphas = new uint256[](nRounds);
        betas = new uint256[](nRounds);
        unchecked {
            for (uint256 r; r < nRounds; ++r) {
                uint256[] memory tbl;
                (ok, tbl) = _trNextScalars(tr, 4);
                if (!ok) return (false, sp, 0, alphas, betas);
                if (!_trGrindCheck(tr, LeanVmTypes.FOLD_GRINDING_BITS)) return (false, sp, 0, alphas, betas);
                uint256 alpha = _spongeSample(tr.sponge);
                uint256 beta = _spongeSample(tr.sponge);
                uint256 inner = tbl[0] ^ claim ^ _eMul(alpha, tbl[1]) ^ _eMul(beta, tbl[2] ^ tbl[3]);
                claim = tbl[0] ^ _eMul(beta, tbl[2]) ^ _eMul(alpha, inner);
                alphas[r] = alpha;
                betas[r] = beta;
            }
        }
        return (tr.front == chunk.length, tr.sponge, claim, alphas, betas);
    }

    function stepSampleQueriesAndLam(
        LeanVmTypes.SpongeState calldata spIn,
        bytes calldata chunk,
        uint256 height,
        uint256 count,
        bool sampleLam
    ) external view returns (bool ok, LeanVmTypes.SpongeState memory sp, uint64[] memory queries, uint256 lam) {
        if (chunk.length != 16) return (false, sp, queries, 0);
        TranscriptMem memory tr;
        tr.proof = chunk;
        tr.front = 0;
        tr.back = chunk.length;
        tr.sponge = spIn;
        if (!_trGrindCheck(tr, LeanVmTypes.QUERY_GRINDING_BITS)) return (false, sp, queries, 0);
        queries = _sampleQueries(tr.sponge, height, count);
        if (sampleLam) {
            lam = _spongeSample(tr.sponge);
        }
        return (tr.front == chunk.length, tr.sponge, queries, lam);
    }

    /// @notice Verifies pruned Merkle multi-proof on a bounded backward slice and computes batch hashes
    /// for chunked query folding (each batch <= batchSize queries). If `doFoldAll` is true, folds all queries
    /// immediately in this same call (Handrolled 1-tx fast path!).
    function stepWhirMerkle(
        bytes calldata backChunk,
        bytes32 root,
        uint256 height,
        uint64[] calldata queries,
        uint256 level,
        uint256 rowWords,
        uint256 leafWords,
        uint256 batchSize,
        bool doFoldAll,
        uint256 mu,
        uint256[] calldata rAlphas,
        uint256[] calldata rBetas,
        uint256[] calldata highOrFolded,
        uint256 lam,
        bool isFinal
    ) external pure returns (bool ok, bytes32[] memory batchHashes, uint256 batchedOut) {
        TranscriptMem memory tr;
        tr.proof = backChunk;
        tr.front = 0;
        tr.back = backChunk.length;
        uint256[] memory rowOffs;
        uint16[] memory qToU;
        (ok, rowOffs, qToU) = _trMerkle(tr, root, height, queries, rowWords, leafWords);
        if (!ok || tr.back != 0) return (false, batchHashes, 0);

        unchecked {
            uint256 qLen = queries.length;
            if (doFoldAll) {
                SubspaceData memory sub = _subspaceNew(mu);
                uint256 fc = rAlphas.length;
                if (isFinal) {
                    for (uint256 q; q < qLen; ++q) {
                        uint64 x = queries[q];
                        uint256[] memory laneVals =
                            _extractLanes(tr.proof, rowOffs[qToU[q]], level, rowWords, leafWords);
                        uint256 val = _foldRow(laneVals, x, rAlphas, rBetas, fc);
                        if (val != _novelEval(highOrFolded, _subspaceAt(sub, x))) return (false, batchHashes, 0);
                    }
                    return (true, batchHashes, 0);
                } else {
                    uint256 qw = 1;
                    uint256 acc = 0;
                    for (uint256 q; q < qLen; ++q) {
                        uint64 x = queries[q];
                        uint64[] memory what = _subspaceAt(sub, x);
                        uint256 corr = _eMulK(_novelEval(highOrFolded, what), what[mu]);
                        uint256[] memory laneVals =
                            _extractLanes(tr.proof, rowOffs[qToU[q]], level, rowWords, leafWords);
                        uint256 fv = _foldRow(laneVals, x, rAlphas, rBetas, fc);
                        acc ^= _eMul(qw, fv ^ corr);
                        if (q + 1 < qLen) qw = _eMul(qw, lam);
                    }
                    return (true, batchHashes, acc);
                }
            }

            // Otherwise compute batchHashes binding query rows for chunked folding txs
            uint256 nBatches = (qLen + batchSize - 1) / batchSize;
            batchHashes = new bytes32[](nBatches);
            uint256 rowBytes = 8 * rowWords;
            bytes memory proof = tr.proof;
            for (uint256 b; b < nBatches; ++b) {
                uint256 qStart = b * batchSize;
                uint256 qEnd = qStart + batchSize;
                if (qEnd > qLen) qEnd = qLen;
                uint256 cnt = qEnd - qStart;
                bytes memory buf = new bytes(cnt * rowBytes);
                for (uint256 i; i < cnt; ++i) {
                    uint256 srcOff = rowOffs[qToU[qStart + i]];
                    uint256 dstOff = i * rowBytes;
                    assembly ("memory-safe") {
                        mcopy(add(add(buf, 0x20), dstOff), add(add(proof, 0x20), srcOff), rowBytes)
                    }
                }
                batchHashes[b] = keccak256(buf);
            }
            return (true, batchHashes, 0);
        }
    }

    function stepWhirFoldBatch(
        bytes calldata batchRows,
        bytes32 expectedHash,
        uint64[] calldata queries,
        uint256 qStart,
        uint256 qCount,
        uint256 level,
        uint256 rowWords,
        uint256 leafWords,
        uint256 mu,
        uint256[] calldata rAlphas,
        uint256[] calldata rBetas,
        uint256[] calldata highOrFolded,
        uint256 lam,
        bool isFinal
    ) external pure returns (bool ok, uint256 partialBatched) {
        if (keccak256(batchRows) != expectedHash) return (false, 0);
        uint256 rowBytes = 8 * rowWords;
        if (batchRows.length != qCount * rowBytes) return (false, 0);

        bytes memory rowsMem = batchRows;
        SubspaceData memory sub = _subspaceNew(mu);
        uint256 fc = rAlphas.length;
        unchecked {
            if (isFinal) {
                for (uint256 i; i < qCount; ++i) {
                    uint64 x = queries[qStart + i];
                    uint256[] memory laneVals = _extractLanes(rowsMem, i * rowBytes, level, rowWords, leafWords);
                    uint256 val = _foldRow(laneVals, x, rAlphas, rBetas, fc);
                    if (val != _novelEval(highOrFolded, _subspaceAt(sub, x))) return (false, 0);
                }
                return (true, 0);
            } else {
                uint256 qw = _ePow(lam, uint64(qStart));
                uint256 acc = 0;
                for (uint256 i; i < qCount; ++i) {
                    uint64 x = queries[qStart + i];
                    uint64[] memory what = _subspaceAt(sub, x);
                    uint256 corr = _eMulK(_novelEval(highOrFolded, what), what[mu]);
                    uint256[] memory laneVals = _extractLanes(rowsMem, i * rowBytes, level, rowWords, leafWords);
                    uint256 fv = _foldRow(laneVals, x, rAlphas, rBetas, fc);
                    acc ^= _eMul(qw, fv ^ corr);
                    if (i + 1 < qCount) qw = _eMul(qw, lam);
                }
                return (true, acc);
            }
        }
    }

    function stepSumcheckRounds(
        LeanVmTypes.SpongeState calldata spIn,
        bytes calldata chunk,
        uint256 claimIn,
        uint256 count,
        uint256 nRounds,
        bool hasEq,
        uint256[] calldata eqs
    ) external view returns (bool ok, LeanVmTypes.SpongeState memory sp, uint256[] memory point, uint256 claim) {
        TranscriptMem memory tr;
        tr.proof = chunk;
        tr.front = 0;
        tr.back = chunk.length;
        tr.sponge = spIn;
        (ok, point, claim) = _trSumcheck(tr, claimIn, count, nRounds, hasEq, eqs);
        if (!ok || tr.front != chunk.length) return (false, sp, point, 0);
        return (true, tr.sponge, point, claim);
    }

    function stepInducedWeightBatch(
        uint256 mu,
        uint64[] calldata queries,
        uint256 qStart,
        uint256 qCount,
        uint256 lam,
        uint256[] calldata subPoint
    ) external pure returns (uint256 partialTotal) {
        SubspaceData memory sub = _subspaceNew(mu);
        uint256 qw = _ePow(lam, uint64(qStart));
        unchecked {
            for (uint256 i; i < qCount; ++i) {
                uint64[] memory what = _subspaceAt(sub, queries[qStart + i]);
                uint256 prod = qw;
                for (uint256 k; k < mu; ++k) {
                    prod = _eMul(prod, 1 ^ _eMulK(subPoint[k], 1 ^ what[k]));
                }
                partialTotal ^= prod;
                if (i + 1 < qCount) qw = _eMul(qw, lam);
            }
        }
    }

    function stepRingWeightBatch(
        uint256[] calldata rsPoint,
        uint256[] calldata rPrime,
        uint256[64] calldata coeffs,
        uint256 kStart,
        uint256 kCount
    ) external pure returns (uint256) {
        return _ringWeight(rsPoint, rPrime, coeffs, kStart, kCount);
    }

    function evalExecutionBasisNoRing(
        ExecWhirInput calldata execIn,
        uint256[] calldata scales,
        uint256[] calldata rotPt,
        uint256 colStart,
        uint256 colCount
    ) external pure returns (uint256 weight, uint256 qkEqAbove) {
        unchecked {
            if (colStart == 0) {
                qkEqAbove = _eqAbove(execIn.qkVar, execIn.qkIndex, rotPt);
            }
            uint256 gkrLen = execIn.gkrPoint.length;
            uint256[] memory gkrPref = new uint256[](gkrLen + 1);
            gkrPref[0] = 1;
            for (uint256 i; i < gkrLen; ++i) {
                gkrPref[i + 1] = _eMul(gkrPref[i], 1 ^ execIn.gkrPoint[i] ^ rotPt[i]);
            }
            uint256 tsLen = execIn.tsPoint.length;
            uint256[] memory tsPref = new uint256[](tsLen + 1);
            tsPref[0] = 1;
            for (uint256 i; i < tsLen; ++i) {
                tsPref[i + 1] = _eMul(tsPref[i], 1 ^ execIn.tsPoint[i] ^ rotPt[i]);
            }
            uint256 pubEq = 1 ^ execIn.pubChallenge ^ rotPt[0];
            for (uint256 i = 1; i < execIn.logMemory; ++i) {
                pubEq = _eMul(pubEq, 1 ^ rotPt[i]);
            }
            uint256 nCol = execIn.claimValues.length;
            uint256 colEnd = colStart + colCount;
            if (colEnd > nCol) colEnd = nCol;
            for (uint256 i = colStart; i < colEnd; ++i) {
                uint8 v = execIn.claimVars[i];
                uint8 k = execIn.claimKind[i];
                uint256 lowEq = k == 0 ? gkrPref[v] : (k == 1 ? tsPref[v] : pubEq);
                uint256 fullEq = _eMul(lowEq, _eqAbove(v, execIn.claimIndices[i], rotPt));
                weight ^= _eMul(scales[1 + i], fullEq);
            }
            if (colEnd == nCol) {
                weight ^= _eMul(scales[1 + nCol], _eqEval(execIn.oodZ, rotPt));
            }
        }
    }

    function evalMultilinearAndEq(uint256[] calldata mle, uint256[] calldata tail) external pure returns (uint256) {
        return _multilinearEval(mle, tail);
    }

    function evalEq(uint256[] calldata a, uint256[] calldata b) external pure returns (uint256) {
        return _eqEval(a, b);
    }

    function evalPowersAndDot(uint256 base, uint256[] calldata vals)
        external
        pure
        returns (uint256[] memory sc, uint256 target)
    {
        sc = _powers(base, vals.length);
        target = _dot(sc, vals);
    }

    function evalMul(uint256 a, uint256 b) external pure returns (uint256) {
        return _eMul(a, b);
    }
}

contract LeanVmWhirFullSol is LeanVmWhirFullBase, LeanVmComputeSol {}

contract LeanVmWhirFullHR is LeanVmWhirFullBase, LeanVmComputeHR {
    constructor(address keccakFHr) LeanVmComputeHR(keccakFHr) {}
}

contract LeanVmWhirStepSol is LeanVmWhirStepBase, LeanVmComputeSol {}

contract LeanVmWhirStepHR is LeanVmWhirStepBase, LeanVmComputeHR {
    constructor(address keccakFHr) LeanVmComputeHR(keccakFHr) {}
}
