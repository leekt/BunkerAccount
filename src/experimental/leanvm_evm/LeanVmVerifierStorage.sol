// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {LeanVmTypes} from "./LeanVmTypes.sol";
import {LeanVmWhirFullBase, LeanVmWhirStepBase} from "./LeanVmWhirEngine.sol";
import {LeanVmBusTableFullBase, LeanVmBusTableStepBase} from "./LeanVmBusTableEngine.sol";
import {LeanVmKeccakGkrFullBase, LeanVmKeccakGkrStepBase} from "./LeanVmKeccakGkrEngine.sol";

/// @notice Shared storage layout inherited by `LeanVmAggregateVerifierBase` and its 3 DELEGATECALL LVR1 facets.
abstract contract LeanVmVerifierStorage {
    // Resumable LVR1 phases
    uint8 internal constant PH_CODE_HEADER = 1;
    uint8 internal constant PH_CODE_OOD_SAMPLES = 2;
    uint8 internal constant PH_CODE_OOD_VAL_AND_BATCH = 3;
    uint8 internal constant PH_CODE_DUMMY_SAMPLES = 4;

    uint8 internal constant PH_WHIR_FOLD = 10;
    uint8 internal constant PH_WHIR_FINAL_FOLDED = 11;
    uint8 internal constant PH_WHIR_LVL_META = 12;
    uint8 internal constant PH_WHIR_LVL_OOD_SAMPLES = 13;
    uint8 internal constant PH_WHIR_LVL_OOD_VAL = 14;
    uint8 internal constant PH_WHIR_QUERIES = 15;
    uint8 internal constant PH_WHIR_MERKLE = 16;
    uint8 internal constant PH_WHIR_FOLD_BATCH = 17;
    uint8 internal constant PH_WHIR_FINAL_SC = 18;
    uint8 internal constant PH_WHIR_TERM_BASIS = 19;
    uint8 internal constant PH_WHIR_TERM_RING = 20;
    uint8 internal constant PH_WHIR_TERM_GLUED = 21;

    uint8 internal constant PH_EXEC_INIT = 30;
    uint8 internal constant PH_EXEC_OOD_SAMPLES = 31;
    uint8 internal constant PH_EXEC_OOD_VAL = 32;
    uint8 internal constant PH_BUS_WEIGHTS = 33;
    uint8 internal constant PH_BUS_GKR_ROOTS = 34;
    uint8 internal constant PH_BUS_GKR_START_LAYER = 35;
    uint8 internal constant PH_BUS_GKR_SC = 36;
    uint8 internal constant PH_BUS_GKR_CHILDREN = 37;
    uint8 internal constant PH_BUS_FRAMEWORK = 38;
    uint8 internal constant PH_BUS_TOTALS = 39;
    uint8 internal constant PH_TABLE_SC = 40;
    uint8 internal constant PH_TABLE_EVALS = 41;
    uint8 internal constant PH_TABLE_CHECK = 42;

    uint8 internal constant PH_KECCAK_SETUP = 43;
    uint8 internal constant PH_KECCAK_PROD = 44;
    uint8 internal constant PH_KECCAK_SAMPLE_S = 45;
    uint8 internal constant PH_KECCAK_SC1 = 46;
    uint8 internal constant PH_KECCAK_SC2 = 47;
    uint8 internal constant PH_KECCAK_T3 = 48;
    uint8 internal constant PH_KECCAK_ATLOCAL = 49;
    uint8 internal constant PH_KECCAK_FINISH_LAYER = 50;
    uint8 internal constant PH_KECCAK_OPEN_START = 51;
    uint8 internal constant PH_KECCAK_OPEN_SC = 52;
    uint8 internal constant PH_KECCAK_OPEN_SLICES = 53;
    uint8 internal constant PH_KECCAK_OPEN_CHECK = 54;
    uint8 internal constant PH_RING_SAMPLES = 55;
    uint8 internal constant PH_RING_COMPUTE = 56;
    uint8 internal constant PH_DONE = 99;

    struct SessionMeta {
        bool active;
        bool verified;
        uint8 phase;
        uint16 subCursor;
        uint16 subCursor2;
        uint32 totalProofLen;
        uint32 nativeLen;
        uint32 codeLen;
        uint32 execLen;
        uint32 codeFrontPos;
        uint32 codeBackPos;
        uint32 execFrontPos;
        uint32 execBackPos;
        bytes32 headerHash;
        bytes32 codeFrontAcc;
        bytes32 codeBackAcc;
        bytes32 execFrontAcc;
        bytes32 execBackAcc;
        bytes32 proofCommitment;
        bytes32 execStmt;
        bytes32 codeStmt;
        bool hasDef;
        uint256 defValue;
        uint256 busValue;
        uint256[23] defPoint;
        uint256[23] busPoint;
    }

    struct WhirSession {
        bool isCode;
        uint8 logN;
        uint16 lanes;
        uint8 logInvRate;
        uint8 nLevels;
        uint8 level;
        uint8 foldDone;
        uint8 mu;
        uint16 batchSize;
        bytes32 curRoot;
        uint256 claim;
        uint256 pendingAcc;
        uint256 pendingAcc2;
        uint256 lam;
        uint256 topOodV;
        uint256[] topOodZ;
        uint256[] scales;
        uint256[] allAlphas;
        uint256[] rAlphas;
        uint256[] rBetas;
        uint256[] highOrFolded;
        uint256[] tail;
        uint256[] curOodZ;
        uint64[] curQueries;
        bytes32[] batchHashes;
        uint8[5] gFoldStart;
        uint8[5] gMu;
        uint256[5] gLam;
        uint256[5] gLam2;
        mapping(uint256 => uint256[]) gOodZ;
        mapping(uint256 => uint64[]) gQueries;
    }

    struct ExecSession {
        uint8 logMemory;
        uint8 logInvRate;
        uint8 stackLog;
        uint16 stackLanes;
        uint8 pushDepth;
        uint8 qkVar;
        uint64 qkIndex;
        uint64[6] tableRows;
        uint8[6] th;
        bytes32 execRoot;
        uint256 execOodV;
        uint256[] execOodZ;
        uint256[] weights;
        uint256 beta;
        uint256 gkrLayer;
        uint256 gkrComb;
        uint256 gkrClaim;
        uint256[3] gkrVals;
        uint256[] gkrPoint;
        uint256[] gkrX;
        uint256 mem0;
        uint256 mem1;
        uint256 memFin;
        uint256 bcFin;
        uint256 bcShare;
        uint256[3] busTotals;
        uint256 xi;
        uint256 tsClaim;
        uint256[] tsChs;
        uint256[] tsPoint;
        uint256[] allEvals;
        uint256[6] tblF0;
        uint256[6] tblF1;
        uint256[6] tblF2;
        uint256 pubCh;
        uint256[7] wCh7;
        uint256 firstSegCh;
        uint256 kecCommitted;
        uint256 kecOutVal;
        uint256 kecInVal;
        uint8 kecLayer;
        uint256 kecClaimVal;
        uint256[16] kecMu;
        uint256[16] kecNewMu;
        uint256[] kecPt;
        uint256[] kecProd;
        uint256[11] kecPrevLocal;
        uint256 kecPrevBeta;
        uint256[11] kecCurLocal;
        uint256[3] kecT3;
        uint256 kecV2;
        uint256 kecAtLocal;
        uint256 kecGamma;
        uint256 kecOpenVal;
        uint256[] kecAt;
        uint256[] kecSlices;
        uint256 kecOpenDot;
        uint256[16] rsCh;
        uint256[64] rsCoeffs;
        uint256 rsTarget;
        uint256[] claimValues;
        uint8[] claimKind;
        uint8[] claimVars;
        uint64[] claimIndices;
    }

    // Stored in fixed slots so DELEGATECALL facets read the caller's backend engines!
    LeanVmWhirStepBase public whirStep;
    LeanVmBusTableStepBase public busStep;
    LeanVmKeccakGkrStepBase public keccakStep;

    mapping(bytes32 => bool) public verifiedSessions;
    mapping(bytes32 => SessionMeta) internal _sessions;
    mapping(bytes32 => LeanVmTypes.SpongeState) internal _sponges;
    mapping(bytes32 => WhirSession) internal _whir;
    mapping(bytes32 => ExecSession) internal _exec;

    function _initWhirState(WhirSession storage w, uint256[] memory sc, uint256 target) internal {
        (bool ok, LeanVmTypes.WhirConfig memory cfg) = LeanVmTypes.deriveWhirConfig(w.logN, w.logInvRate);
        require(ok, "whir cfg");
        w.nLevels = cfg.nLevels;
        w.level = 0;
        w.foldDone = 0;
        w.claim = target;
        delete w.scales;
        for (uint256 i; i < sc.length; ++i) w.scales.push(sc[i]);
        delete w.allAlphas;
        delete w.rAlphas;
        delete w.rBetas;
        delete w.highOrFolded;
        delete w.tail;
    }
}
