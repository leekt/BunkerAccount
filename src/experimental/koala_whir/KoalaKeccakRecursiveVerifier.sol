// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import { KoalaBearExt5 as EF } from "./field/KoalaBearExt5.sol";
import { LeanVmTwoCommitmentExecution as Execution } from
    "./leanvm/LeanVmTwoCommitmentExecution.sol";
import { LeanVmGroupedExecution as Grouped } from "./leanvm/LeanVmGroupedExecution.sol";
import { LeanVmWhir as Whir } from "./leanvm/LeanVmWhir.sol";
import { IKoalaGroupedAirEngine } from "./KoalaGroupedAirEngine.sol";
import { IKoalaWhirEngine } from "./KoalaWhirEngine.sol";

/// @notice EIP-170-compliant (< 24,576 B) recursive verifier for the KoalaBear Keccak-f[1600]
/// batch STARK (`tools/koala-keccak-stark`, exact `ethereum/lean-sphincs` commit `164608f` calls)
/// wrapped in a `KoalaBear + Keccak240 + WHIR` GroupedLogUp proof (`nVars=24, rate=5, Pow28`).
/// @dev Shares the exact same deployed `KoalaWhirMerkleEngine`, `KoalaGroupedAirEngine`, and
///      `KoalaWhirEngine` bytecode as `KoalaXmssBatchVerifier` and `KoalaGroupedTerminal_KeccakPow28T6`.
contract KoalaKeccakRecursiveVerifier {
    uint256 internal constant PUBLIC_MEMORY_OFFSET = 16_384;
    uint256 internal constant REGION_LEN = 32;
    uint256 internal constant MODULUS = 2_130_706_433;
    uint256 internal constant ONE = uint256(1) << 224;

    IKoalaGroupedAirEngine public immutable airEngine;
    IKoalaWhirEngine public immutable whirEngine;

    error InvalidPublicField();

    constructor(address airEngine_, address whirEngine_) {
        require(airEngine_ != address(0), "ZERO_AIR_ENGINE");
        require(whirEngine_ != address(0), "ZERO_WHIR_ENGINE");
        airEngine = IKoalaGroupedAirEngine(airEngine_);
        whirEngine = IKoalaWhirEngine(whirEngine_);
    }

    function verifyRecursiveKeccak16(
        uint256[8] calldata ioCommitment,
        uint256[5] calldata claimedH,
        uint256 fixedBytecodeValue,
        bytes calldata transcript,
        bytes calldata openings
    ) external view returns (bool) {
        EF.validatePacked(fixedBytecodeValue);

        uint256[] memory pubMem = new uint256[](REGION_LEN);
        for (uint256 i; i < 8; ++i) {
            uint256 v = ioCommitment[i];
            if (v >= MODULUS) revert InvalidPublicField();
            pubMem[16 + i] = v;
        }
        for (uint256 i; i < 5; ++i) {
            uint256 v = claimedH[i];
            if (v >= MODULUS) revert InvalidPublicField();
            pubMem[24 + i] = v;
        }

        uint256[8] memory pubIn;
        pubIn[0] = 0; // raw single-block mode
        pubIn[1] = 16; // m = 16 real Keccak-f[1600] permutations from 164608f
        pubIn[2] = REGION_LEN;

        (Execution.Config memory execCfg, Execution.TwoCommitmentConfig memory commitCfg) =
            _pinnedConfig();
        Execution.FixedProgramClaims memory emptyClaims;
        Grouped.VerifyArgs memory args = Grouped.VerifyArgs({
            publicInput: pubIn,
            config: execCfg,
            fixedBytecodeValue: fixedBytecodeValue,
            publicMemory: pubMem,
            publicMemoryOffset: PUBLIC_MEMORY_OFFSET,
            fixedConfig: commitCfg,
            fixedClaims: emptyClaims
        });

        Grouped.verifyWithPublicMemory(airEngine, whirEngine, transcript, openings, args);
        return true;
    }

    function _pinnedConfig()
        private
        pure
        returns (Execution.Config memory config, Execution.TwoCommitmentConfig memory commitCfg)
    {
        config.bytecodeLog = 18;
        config.endingPc = 262_143;
        config.rate = 5;
        config.capacity = [
            uint256(863_053_813),
            311_978_913,
            1_315_612_840,
            106_611_722,
            2_124_311_227,
            124_052_913,
            1_601_401_367,
            525_997_055
        ];
        config.whir.variables = 24;
        config.whir.firstFold = 5;
        config.whir.nextFold = 4;
        config.whir.commitmentOod = 1;
        config.whir.firstPow = 8;
        config.whir.finalRounds = 3;
        config.whir.openingsCodec = 1;
        config.whir.rounds = new Whir.Round[](4);
        config.whir.rounds[0] = Whir.Round(19, 5, 536_870_912, 1_791_270_792, 29, 1, 28, 0);
        config.whir.rounds[1] = Whir.Round(15, 4, 268_435_456, 1_791_270_792, 17, 1, 28, 0);
        config.whir.rounds[2] = Whir.Round(11, 4, 134_217_728, 1_760_025_929, 13, 1, 25, 2);
        config.whir.rounds[3] = Whir.Round(7, 4, 67_108_864, 542_991_299, 10, 1, 28, 6);
        config.whir.finalRound = Whir.Round(3, 4, 33_554_432, 1_213_133_211, 9, 1, 22, 0);

        commitCfg.modeTag = 844_562_433;
        commitCfg.batchingPowBits = 2;
        commitCfg.programDimensions[0] = 1;
        commitCfg.secondaryActualDataLength = 16_777_216;
        commitCfg.executionBytecodePointPrefix = new uint256[](2);
        commitCfg.executionBytecodePointPrefix[0] = ONE;
        commitCfg.executionBytecodePointPrefix[1] = ONE;
        commitCfg.expectedSecondaryRoot = [
            uint256(429_793_671),
            585_218_212,
            824_187_961,
            808_879_723,
            556_915_048,
            656_701_966,
            450_060_846,
            234_987_293
        ];
    }
}
