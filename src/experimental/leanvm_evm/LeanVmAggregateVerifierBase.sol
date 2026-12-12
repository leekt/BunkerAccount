// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ILeanSphincsAggregateVerifier} from "kernel-7579-plugins/interfaces/ILeanSphincsAggregateVerifier.sol";
import {LeanVmTypes} from "./LeanVmTypes.sol";
import {LeanVmFieldSol} from "./LeanVmFieldSol.sol";
import {LeanVmWhirFullBase, LeanVmWhirShared, LeanVmWhirStepBase} from "./LeanVmWhirEngine.sol";
import {LeanVmBusTableFullBase, LeanVmBusTableShared, LeanVmBusTableStepBase} from "./LeanVmBusTableEngine.sol";
import {LeanVmKeccakGkrFullBase, LeanVmKeccakGkrShared, LeanVmKeccakGkrStepBase} from "./LeanVmKeccakGkrEngine.sol";
import {LeanVmVerifierStorage} from "./LeanVmVerifierStorage.sol";
import {LeanVmLvrWhirFacet, LeanVmLvrBusFacet, LeanVmLvrKeccakFacet} from "./LeanVmLvrFacets.sol";

/// @notice Complete leanVM (144b-signatures) LVO1 Aggregate Verifier supporting ALL 3 delivery modes:
///   1. Inline calldata (`LVO1`)
///   2. Code storage (`LVC1` via `EXTCODECOPY` with leading 0x00 STOP byte + keccak256 check)
///   3. Resumable chunked-calldata verification (`LVR1`), with every deployed contract strictly < 24,576 B (EIP-170).
abstract contract LeanVmAggregateVerifierBase is LeanVmVerifierStorage, ILeanSphincsAggregateVerifier {
    LeanVmWhirFullBase public immutable WHIR_FULL;
    LeanVmBusTableFullBase public immutable BUS_FULL;
    LeanVmKeccakGkrFullBase public immutable KECCAK_FULL;

    address public immutable FACET_WHIR;
    address public immutable FACET_BUS;
    address public immutable FACET_KECCAK;

    struct VerifierModules {
        address whirFull;
        address busFull;
        address keccakFull;
        address whirStepAddr;
        address busStepAddr;
        address keccakStepAddr;
        address facetWhir;
        address facetBus;
        address facetKeccak;
    }

    constructor(VerifierModules memory m) {
        WHIR_FULL = LeanVmWhirFullBase(m.whirFull);
        BUS_FULL = LeanVmBusTableFullBase(m.busFull);
        KECCAK_FULL = LeanVmKeccakGkrFullBase(m.keccakFull);
        whirStep = LeanVmWhirStepBase(m.whirStepAddr);
        busStep = LeanVmBusTableStepBase(m.busStepAddr);
        keccakStep = LeanVmKeccakGkrStepBase(m.keccakStepAddr);
        FACET_WHIR = m.facetWhir;
        FACET_BUS = m.facetBus;
        FACET_KECCAK = m.facetKeccak;
    }

    // -------------------------------------------------------------------------
    // 1. ILeanSphincsAggregateVerifier Entrypoint (ALL 3 Delivery Modes!)
    // -------------------------------------------------------------------------

    function verifyAggregate(bytes calldata claims, bytes calldata proof) external view override returns (bool) {
        if (proof.length < 4) return false;
        bytes4 tag = bytes4(proof[0:4]);

        if (tag == LeanVmTypes.ENVELOPE_LVR1) {
            if (proof.length != 68) return false;
            bytes32 batchId = bytes32(proof[4:36]);
            bytes32 proofCommitment = bytes32(proof[36:68]);
            return verifiedSessions[computeSessionId(batchId, keccak256(claims), proofCommitment)];
        }

        if (tag == LeanVmTypes.ENVELOPE_LVC1) {
            (bool ok, bytes memory fullProof) = LeanVmTypes.readProofFromLVC1(proof);
            if (!ok) return false;
            (bool verified,,,,) = _verifyLvo1Memory(claims, fullProof);
            return verified;
        }

        if (tag == LeanVmTypes.ENVELOPE_LVO1) {
            (bool verified,,,,) = _verifyLvo1Memory(claims, proof);
            return verified;
        }

        return false;
    }

    /// @notice Profiled full verification helper (returns exact EVM gas per major phase).
    function verifyLvo1Profiled(bytes calldata claims, bytes calldata proof)
        external
        view
        returns (bool ok, uint256 gCodeWhir, uint256 gBusTable, uint256 gKeccakRing, uint256 gExecWhir)
    {
        return _verifyLvo1Memory(claims, proof);
    }

    function _verifyLvo1Memory(bytes memory claims, bytes memory envelope)
        internal
        view
        returns (bool ok, uint256 gCodeWhir, uint256 gBusTable, uint256 gKeccakRing, uint256 gExecWhir)
    {
        if (envelope.length > LeanVmTypes.MAX_PROOF_BYTES || envelope.length < 8 + 384 + 384) {
            return (false, 0, 0, 0, 0);
        }
        if (!LeanVmTypes.validClaims(claims)) return (false, 0, 0, 0, 0);
        if (envelope[0] != 0x4c || envelope[1] != 0x56 || envelope[2] != 0x4f || envelope[3] != 0x31) {
            return (false, 0, 0, 0, 0);
        }

        uint32 nativeLen = uint32(uint8(envelope[4])) | (uint32(uint8(envelope[5])) << 8)
            | (uint32(uint8(envelope[6])) << 16) | (uint32(uint8(envelope[7])) << 24);
        if (nativeLen < 384 || uint256(8) + uint256(nativeLen) + 384 > envelope.length) return (false, 0, 0, 0, 0);

        (uint256[23] memory dp, uint256 dv, bool hasDef) = _parsePointAndScalar(envelope, 8);
        if (!hasDef && dv != 0) return (false, 0, 0, 0, 0);

        uint256 restOff = 8 + uint256(nativeLen);
        (uint256[23] memory bp, uint256 bv,) = _parsePointAndScalar(envelope, restOff);

        bytes memory codeOpenings = _slice(envelope, restOff + 384, envelope.length - (restOff + 384));
        bytes memory execution = _slice(envelope, 8 + 384, uint256(nativeLen) - 384);

        uint256 g0 = gasleft();
        if (!WHIR_FULL.verifyFixedOpenings(bp, bv, dp, dv, hasDef, codeOpenings)) return (false, 0, 0, 0, 0);
        gCodeWhir = g0 - gasleft();

        bytes32 stmt = LeanVmTypes.aggregateStatement(claims, dp, dv);
        g0 = gasleft();
        LeanVmBusTableShared.BusAndTableFullResult memory bt = BUS_FULL.verifyBusAndTableFull(stmt, bp, bv, execution);
        gBusTable = g0 - gasleft();
        if (!bt.ok) return (false, gCodeWhir, gBusTable, 0, 0);

        bytes memory execRem1 = _slice(execution, bt.frontAfter, execution.length - bt.frontAfter);
        g0 = gasleft();
        LeanVmKeccakGkrShared.KeccakAndRingResult memory kr =
            KECCAK_FULL.verifyKeccakAndRingSwitchFull(bt.sponge, bt.keccakPoint, bt.keccakVals, execRem1);
        gKeccakRing = g0 - gasleft();
        if (!kr.ok) return (false, gCodeWhir, gBusTable, gKeccakRing, 0);

        bytes memory execRem2 = _slice(execRem1, kr.frontAfter, execRem1.length - kr.frontAfter);
        LeanVmWhirShared.ExecWhirInput memory wIn = LeanVmWhirShared.ExecWhirInput({
            sponge: kr.sponge,
            root: bt.root,
            stackLog: bt.layout.stackLog,
            stackLanes: bt.layout.stackLanes,
            logInvRate: bt.logInvRate,
            logMemory: bt.layout.logMemory,
            tableLogHeights: bt.layout.tableLogHeights,
            qkVar: bt.layout.qkVar,
            qkIndex: bt.layout.qkIndex,
            rsTarget: kr.rsTarget,
            rsPoint: kr.rsPoint,
            rsCoeffs: kr.rsCoeffs,
            claimValues: bt.claimValues,
            claimKind: bt.claimKind,
            claimVars: bt.claimVars,
            claimIndices: bt.claimIndices,
            gkrPoint: bt.gkrPoint,
            tsPoint: bt.tsPoint,
            pubChallenge: bt.pubChallenge,
            oodZ: bt.oodZ,
            oodV: bt.oodV
        });
        g0 = gasleft();
        bool wOk = WHIR_FULL.verifyExecutionWhir(wIn, execRem2);
        gExecWhir = g0 - gasleft();
        return (wOk, gCodeWhir, gBusTable, gKeccakRing, gExecWhir);
    }

    function _parsePointAndScalar(bytes memory buf, uint256 off)
        internal
        pure
        returns (uint256[23] memory pt, uint256 val, bool anyNonZero)
    {
        unchecked {
            for (uint256 i; i < 23; ++i) {
                uint256 c = LeanVmFieldSol.readScalar(buf, off + 16 * i);
                pt[i] = c;
                if (c != 0) anyNonZero = true;
            }
            val = LeanVmFieldSol.readScalar(buf, off + 368);
        }
    }

    function _slice(bytes memory src, uint256 start, uint256 len) internal pure returns (bytes memory out) {
        out = new bytes(len);
        assembly ("memory-safe") {
            mcopy(add(out, 0x20), add(add(src, 0x20), start), len)
        }
    }

    // -------------------------------------------------------------------------
    // 2. Resumable Chunked-Calldata (`LVR1`) Entrypoints
    // -------------------------------------------------------------------------

    function computeSessionId(bytes32 batchId, bytes32 claimsHash, bytes32 proofCommitment)
        public
        view
        returns (bytes32)
    {
        return keccak256(abi.encode(address(this), block.chainid, batchId, claimsHash, proofCommitment));
    }

    function getSessionProgress(bytes32 sessionId)
        external
        view
        returns (
            uint8 phase,
            uint16 subCursor,
            uint16 subCursor2,
            uint32 codeFrontPos,
            uint32 codeBackPos,
            uint32 execFrontPos,
            uint32 execBackPos,
            bool verified
        )
    {
        SessionMeta storage s = _sessions[sessionId];
        return
            (
                s.phase,
                s.subCursor,
                s.subCursor2,
                s.codeFrontPos,
                s.codeBackPos,
                s.execFrontPos,
                s.execBackPos,
                s.verified
            );
    }

    function getWhirProgress(bytes32 sessionId)
        external
        view
        returns (
            bool isCode,
            uint8 logN,
            uint8 nLevels,
            uint8 level,
            uint8 foldDone,
            uint8 mu,
            uint16 batchSize,
            uint256 qLen
        )
    {
        WhirSession storage w = _whir[sessionId];
        return (w.isCode, w.logN, w.nLevels, w.level, w.foldDone, w.mu, w.batchSize, w.curQueries.length);
    }

    function getExecProgress(bytes32 sessionId)
        external
        view
        returns (uint8 stackLog, uint8 pushDepth, uint256 gkrLayer, uint8 kecLayer, uint8[6] memory th)
    {
        ExecSession storage e = _exec[sessionId];
        return (e.stackLog, e.pushDepth, e.gkrLayer, e.kecLayer, e.th);
    }

    function initSession(
        bytes32 batchId,
        bytes calldata claims,
        bytes32 proofCommitment,
        bytes calldata headerBytes,
        uint32 totalProofLen
    ) external returns (bytes32 sessionId) {
        require(LeanVmTypes.validClaims(claims), "invalid claims");
        require(totalProofLen <= LeanVmTypes.MAX_PROOF_BYTES, "proof too large");
        require(headerBytes.length == 776, "bad header len");
        require(bytes4(headerBytes[0:4]) == LeanVmTypes.ENVELOPE_LVO1, "bad tag");

        uint32 nativeLen = uint32(uint8(headerBytes[4])) | (uint32(uint8(headerBytes[5])) << 8)
            | (uint32(uint8(headerBytes[6])) << 16) | (uint32(uint8(headerBytes[7])) << 24);
        require(nativeLen >= 384 && uint256(8) + uint256(nativeLen) + 384 <= uint256(totalProofLen), "bad lens");

        bytes memory hdrMem = headerBytes;
        (uint256[23] memory dp, uint256 dv, bool hasDef) = _parsePointAndScalar(hdrMem, 8);
        require(hasDef || dv == 0, "bad deferred");
        (uint256[23] memory bp, uint256 bv,) = _parsePointAndScalar(hdrMem, 392);

        sessionId = computeSessionId(batchId, keccak256(claims), proofCommitment);
        SessionMeta storage s = _sessions[sessionId];
        require(!s.active, "session exists");

        s.active = true;
        s.phase = PH_CODE_HEADER;
        s.totalProofLen = totalProofLen;
        s.nativeLen = nativeLen;
        s.execLen = nativeLen - 384;
        s.codeLen = totalProofLen - 8 - nativeLen - 384;
        s.codeBackPos = s.codeLen;
        s.execBackPos = s.execLen;
        s.headerHash = keccak256(headerBytes);
        s.proofCommitment = proofCommitment;
        s.hasDef = hasDef;
        s.defValue = dv;
        s.busValue = bv;
        s.defPoint = dp;
        s.busPoint = bp;

        s.codeStmt = LeanVmTypes.openingStatement(bp, bv, dp, dv, hasDef);
        s.execStmt = LeanVmTypes.aggregateStatement(claims, dp, dv);

        _sponges[sessionId] = whirStep.initSponge(LeanVmTypes.BYTECODE_OPENING_IV_HASH, s.codeStmt);
    }

    function stepSession(bytes32 sessionId, uint32 expectedOffset, bool isBack, bytes calldata chunk, uint32 maxWork)
        external
    {
        SessionMeta storage s = _sessions[sessionId];
        require(s.active && !s.verified && s.phase != PH_DONE, "inactive or done");
        require(maxWork > 0, "zero work");

        uint8 ph = s.phase;
        if (ph == PH_WHIR_FOLD_BATCH) {
            require(expectedOffset == type(uint32).max && !isBack, "fold batch expects aux");
        } else if (chunk.length > 0) {
            bool inCode = ph < PH_EXEC_INIT && (ph < PH_WHIR_FOLD || _whir[sessionId].isCode);
            if (inCode) {
                if (!isBack) {
                    require(expectedOffset == s.codeFrontPos, "code front offset");
                    require(uint256(s.codeFrontPos) + chunk.length <= s.codeBackPos, "code front overlap");
                    s.codeFrontPos += uint32(chunk.length);
                    s.codeFrontAcc = keccak256(
                        abi.encodePacked(s.codeFrontAcc, expectedOffset, uint32(chunk.length), keccak256(chunk))
                    );
                } else {
                    require(chunk.length <= s.codeBackPos, "code back underflow");
                    uint32 newBack = s.codeBackPos - uint32(chunk.length);
                    require(expectedOffset == newBack && newBack >= s.codeFrontPos, "code back offset");
                    s.codeBackPos = newBack;
                    s.codeBackAcc = keccak256(
                        abi.encodePacked(s.codeBackAcc, expectedOffset, uint32(chunk.length), keccak256(chunk))
                    );
                }
            } else {
                if (!isBack) {
                    require(expectedOffset == s.execFrontPos, "exec front offset");
                    require(uint256(s.execFrontPos) + chunk.length <= s.execBackPos, "exec front overlap");
                    s.execFrontPos += uint32(chunk.length);
                    s.execFrontAcc = keccak256(
                        abi.encodePacked(s.execFrontAcc, expectedOffset, uint32(chunk.length), keccak256(chunk))
                    );
                } else {
                    require(chunk.length <= s.execBackPos, "exec back underflow");
                    uint32 newBack = s.execBackPos - uint32(chunk.length);
                    require(expectedOffset == newBack && newBack >= s.execFrontPos, "exec back offset");
                    s.execBackPos = newBack;
                    s.execBackAcc = keccak256(
                        abi.encodePacked(s.execBackAcc, expectedOffset, uint32(chunk.length), keccak256(chunk))
                    );
                }
            }
        } else {
            require(!isBack, "empty back");
        }

        address facet;
        bytes memory callData;
        if (ph <= PH_WHIR_TERM_GLUED) {
            facet = FACET_WHIR;
            callData = abi.encodeCall(LeanVmLvrWhirFacet.stepWhirFacet, (sessionId, chunk, maxWork));
        } else if (ph <= PH_TABLE_CHECK) {
            facet = FACET_BUS;
            callData = abi.encodeCall(LeanVmLvrBusFacet.stepBusFacet, (sessionId, chunk, maxWork));
        } else {
            facet = FACET_KECCAK;
            callData = abi.encodeCall(LeanVmLvrKeccakFacet.stepKeccakFacet, (sessionId, chunk, maxWork));
        }

        (bool ok, bytes memory ret) = facet.delegatecall(callData);
        if (!ok) {
            assembly ("memory-safe") {
                revert(add(ret, 0x20), mload(ret))
            }
        }
    }
}
