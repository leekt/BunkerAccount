// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import { ILeanSphincsAggregateVerifier } from
    "kernel-7579-plugins/interfaces/ILeanSphincsAggregateVerifier.sol";
import { KoalaBearExt5 as EF } from "./field/KoalaBearExt5.sol";
import { LeanVmTwoCommitmentExecution as Execution } from
    "./leanvm/LeanVmTwoCommitmentExecution.sol";
import { LeanVmGroupedExecution as Grouped } from "./leanvm/LeanVmGroupedExecution.sol";
import { LeanVmWhir as Whir } from "./leanvm/LeanVmWhir.sol";
import { IKoalaGroupedAirEngine } from "./KoalaGroupedAirEngine.sol";
import { IKoalaWhirEngine } from "./KoalaWhirEngine.sol";

/// @notice EIP-170-compliant (< 24,576 B) KoalaBear + Keccak240 + WHIR GroupedLogUp verifier
/// for multi-message post-quantum `leanXMSS` (LOG_LIFETIME=32, Poseidon16) UserOperation batches.
/// @dev Implements `ILeanSphincsAggregateVerifier` so it drops directly into BOTH:
///      - `EntryPointCompactChunkAgg` + `LeanSphincsClaimAggregator` (Compact Path D)
///      - Stock `EntryPoint` v0.9 + `LeanSphincsAggregator` (Stock Path B)
///      Zero Poseidon hashing is performed on-chain: each 32-byte `digest` is injectively
///      embedded into 9 base-`p` KoalaBear elements (`encodeMessageFe`) and placed alongside
///      the 8-word (32 B) `leanXMSS` public key in `publicMemory`, which `LeanVmGroupedExecution`
///      binds directly into the Keccak240 Fiat-Shamir transcript and WHIR commitment.
contract KoalaXmssBatchVerifier is ILeanSphincsAggregateVerifier {
    uint256 internal constant PUBLIC_MEMORY_OFFSET = 16_384;
    uint256 internal constant CLAIM_STRIDE = 17;
    uint256 internal constant CLAIM_BYTES = 68;
    uint256 internal constant MODULUS = 2_130_706_433;
    uint256 internal constant ONE = uint256(1) << 224;
    uint256 internal constant MAX_BATCH = 256;
    uint256 internal constant PROOF_HEADER_BYTES = 29;

    IKoalaGroupedAirEngine public immutable airEngine;
    IKoalaWhirEngine public immutable whirEngine;

    error InvalidStatement();
    error InvalidProofEncoding();
    error InvalidProfile();
    error InvalidSlot();
    error InvalidPublicKey();

    constructor(address airEngine_, address whirEngine_) {
        require(airEngine_ != address(0), "ZERO_AIR_ENGINE");
        require(whirEngine_ != address(0), "ZERO_WHIR_ENGINE");
        airEngine = IKoalaGroupedAirEngine(airEngine_);
        whirEngine = IKoalaWhirEngine(whirEngine_);
    }

    /// @inheritdoc ILeanSphincsAggregateVerifier
    function verifyAggregate(bytes calldata statement, bytes calldata proof)
        external
        view
        override
        returns (bool)
    {
        uint256 stLen = statement.length;
        if (stLen == 0 || stLen % CLAIM_BYTES != 0) revert InvalidStatement();
        uint256 n = stLen / CLAIM_BYTES;
        if (n > MAX_BATCH) revert InvalidStatement();

        if (proof.length <= PROOF_HEADER_BYTES) revert InvalidProofEncoding();
        uint256 profileId = uint8(proof[0]);
        uint256 slot;
        uint256 fixedBytecodeValue;
        uint256 transcriptLen;
        assembly ("memory-safe") {
            let word := calldataload(add(proof.offset, 1))
            slot := shr(224, word)
            fixedBytecodeValue := shl(96, and(shr(64, word), 0xffffffffffffffffffffffffffffffffffffffff))
            transcriptLen := and(shr(32, word), 0xffffffff)
        }
        if (slot >= (uint256(1) << 30)) revert InvalidSlot();
        if (transcriptLen == 0 || PROOF_HEADER_BYTES + transcriptLen >= proof.length) {
            revert InvalidProofEncoding();
        }
        EF.validatePacked(fixedBytecodeValue);

        uint256 regionLen = _nextPow2(16 + n * CLAIM_STRIDE);
        if (regionLen < 32) regionLen = 32;
        uint256[] memory pubMem = _buildPublicMemory(statement, n, regionLen);

        uint256[8] memory pubIn;
        pubIn[0] = n;
        pubIn[1] = slot;
        pubIn[2] = regionLen;

        (Execution.Config memory execCfg, Execution.TwoCommitmentConfig memory commitCfg) =
            _profileConfigs(profileId);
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

        Grouped.verifyWithPublicMemory(
            airEngine,
            whirEngine,
            proof[PROOF_HEADER_BYTES:PROOF_HEADER_BYTES + transcriptLen],
            proof[PROOF_HEADER_BYTES + transcriptLen:],
            args
        );
        return true;
    }

    function _nextPow2(uint256 v) private pure returns (uint256 p) {
        p = 1;
        while (p < v) {
            p <<= 1;
        }
    }

    /// @dev Builds `publicMemory[0..regionLen]` matching `xmss_userop_batch.py` bit-for-bit:
    ///      - `[0..16] = 0`
    ///      - For each claim `i`: 8 BE-u32 PK elements (`< MODULUS`) + 9 base-`p` limbs of
    ///        little-endian `digest` (`bswap256(digest)` matching `xmss::encode_message`).
    ///      - Trailing `[16 + n*17 .. regionLen] = 0`.
    function _buildPublicMemory(bytes calldata statement, uint256 n, uint256 regionLen)
        private
        pure
        returns (uint256[] memory pubMem)
    {
        pubMem = new uint256[](regionLen);
        bytes4 invalidPkSel = InvalidPublicKey.selector;
        assembly ("memory-safe") {
            let p := 2130706433
            let src := statement.offset
            let dst := add(add(pubMem, 32), 512) // 16 * 32 bytes
            for { let i := 0 } lt(i, n) { i := add(i, 1) } {
                let pkWord := calldataload(src)
                let tail := shr(224, calldataload(add(src, 32)))
                if tail {
                    mstore(0x00, invalidPkSel)
                    revert(0x00, 0x04)
                }

                // Unpack 8 BE-u32 KoalaBear public key limbs and range-check each < MODULUS
                let w0 := shr(224, pkWord)
                let w1 := and(shr(192, pkWord), 0xffffffff)
                let w2 := and(shr(160, pkWord), 0xffffffff)
                let w3 := and(shr(128, pkWord), 0xffffffff)
                let w4 := and(shr(96, pkWord), 0xffffffff)
                let w5 := and(shr(64, pkWord), 0xffffffff)
                let w6 := and(shr(32, pkWord), 0xffffffff)
                let w7 := and(pkWord, 0xffffffff)
                if or(
                    or(or(iszero(lt(w0, p)), iszero(lt(w1, p))), or(iszero(lt(w2, p)), iszero(lt(w3, p)))),
                    or(or(iszero(lt(w4, p)), iszero(lt(w5, p))), or(iszero(lt(w6, p)), iszero(lt(w7, p))))
                ) {
                    mstore(0x00, invalidPkSel)
                    revert(0x00, 0x04)
                }
                mstore(dst, w0)
                mstore(add(dst, 32), w1)
                mstore(add(dst, 64), w2)
                mstore(add(dst, 96), w3)
                mstore(add(dst, 128), w4)
                mstore(add(dst, 160), w5)
                mstore(add(dst, 192), w6)
                mstore(add(dst, 224), w7)

                // bswap256(digest) -> little-endian 256-bit integer matching Rust `xmss::encode_message`
                let x := calldataload(add(src, 36))
                x := or(
                    shl(8, and(x, 0x00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff)),
                    and(shr(8, x), 0x00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff)
                )
                x := or(
                    shl(16, and(x, 0x0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff)),
                    and(shr(16, x), 0x0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff)
                )
                x := or(
                    shl(32, and(x, 0x00000000ffffffff00000000ffffffff00000000ffffffff00000000ffffffff)),
                    and(shr(32, x), 0x00000000ffffffff00000000ffffffff00000000ffffffff00000000ffffffff)
                )
                x := or(
                    shl(64, and(x, 0x0000000000000000ffffffffffffffff0000000000000000ffffffffffffffff)),
                    and(shr(64, x), 0x0000000000000000ffffffffffffffff0000000000000000ffffffffffffffff)
                )
                x := or(shl(128, x), shr(128, x))

                // 9-limb base-p decomposition (injective since p^9 > 2^278 > 2^256)
                mstore(add(dst, 256), mod(x, p))
                x := div(x, p)
                mstore(add(dst, 288), mod(x, p))
                x := div(x, p)
                mstore(add(dst, 320), mod(x, p))
                x := div(x, p)
                mstore(add(dst, 352), mod(x, p))
                x := div(x, p)
                mstore(add(dst, 384), mod(x, p))
                x := div(x, p)
                mstore(add(dst, 416), mod(x, p))
                x := div(x, p)
                mstore(add(dst, 448), mod(x, p))
                x := div(x, p)
                mstore(add(dst, 480), mod(x, p))
                x := div(x, p)
                mstore(add(dst, 512), mod(x, p))

                src := add(src, 68)
                dst := add(dst, 544) // 17 * 32 bytes
            }
        }
    }

    function _profileConfigs(uint256 profileId)
        private
        pure
        returns (Execution.Config memory config, Execution.TwoCommitmentConfig memory commitCfg)
    {
        config.bytecodeLog = 16;
        config.endingPc = 65_535;
        config.whir.firstFold = 5;
        config.whir.nextFold = 4;
        config.whir.commitmentOod = 1;
        config.whir.openingsCodec = 1;

        commitCfg.modeTag = 844_562_433;
        commitCfg.batchingPowBits = 2;
        commitCfg.programDimensions[0] = 1;

        if (profileId == 0) {
            // p22: nVars=22, rate=6, Pow28, 100-bit PQ security (N = 1..64)
            config.rate = 6;
            config.capacity = [
                uint256(1_440_172_834),
                434_517_928,
                1_158_287_393,
                30_352_379,
                1_870_363_174,
                1_929_481_496,
                1_475_759_789,
                978_951_727
            ];
            config.whir.variables = 22;
            config.whir.firstPow = 0;
            config.whir.finalRounds = 5;
            config.whir.rounds = new Whir.Round[](3);
            config.whir.rounds[0] = Whir.Round(17, 5, 268_435_456, 1_760_025_929, 25, 1, 28, 0);
            config.whir.rounds[1] = Whir.Round(13, 4, 134_217_728, 1_760_025_929, 15, 1, 28, 0);
            config.whir.rounds[2] = Whir.Round(9, 4, 67_108_864, 542_991_299, 12, 1, 25, 3);
            config.whir.finalRound = Whir.Round(5, 4, 33_554_432, 1_213_133_211, 10, 1, 23, 0);

            commitCfg.secondaryActualDataLength = 4_194_304;
            commitCfg.executionBytecodePointPrefix = new uint256[](2);
            commitCfg.executionBytecodePointPrefix[0] = ONE;
            commitCfg.executionBytecodePointPrefix[1] = ONE;
            commitCfg.expectedSecondaryRoot = [
                uint256(701_864_563),
                674_312_496,
                929_846_770,
                942_750_632,
                646_032_788,
                352_655_082,
                601_084_497,
                227_214_355
            ];
            return (config, commitCfg);
        }

        if (profileId == 1) {
            // p23: nVars=23, rate=6, Pow28, 100-bit PQ security (N = 65..128)
            config.rate = 6;
            config.capacity = [
                uint256(940_451_974),
                1_941_431_154,
                288_398_031,
                1_995_772_972,
                2_117_306_918,
                733_465_143,
                1_514_606_771,
                631_459_129
            ];
            config.whir.variables = 23;
            config.whir.firstPow = 0;
            config.whir.finalRounds = 6;
            config.whir.rounds = new Whir.Round[](3);
            config.whir.rounds[0] = Whir.Round(18, 5, 536_870_912, 1_791_270_792, 25, 1, 28, 0);
            config.whir.rounds[1] = Whir.Round(14, 4, 268_435_456, 1_791_270_792, 15, 1, 28, 0);
            config.whir.rounds[2] = Whir.Round(10, 4, 134_217_728, 1_760_025_929, 12, 1, 25, 4);
            config.whir.finalRound = Whir.Round(6, 4, 67_108_864, 542_991_299, 10, 1, 23, 0);

            commitCfg.secondaryActualDataLength = 8_388_608;
            commitCfg.executionBytecodePointPrefix = new uint256[](3);
            commitCfg.executionBytecodePointPrefix[1] = ONE;
            commitCfg.executionBytecodePointPrefix[2] = ONE;
            commitCfg.expectedSecondaryRoot = [
                uint256(315_828_355),
                875_962_096,
                218_052_263,
                191_224_399,
                663_369_458,
                928_585_877,
                795_235_898,
                268_652_676
            ];
            return (config, commitCfg);
        }

        if (profileId == 2) {
            // p24: nVars=24, rate=5, Pow28, 100-bit PQ security (N = 129..256)
            config.rate = 5;
            config.capacity = [
                uint256(1_736_522_134),
                531_762_130,
                569_077_408,
                1_913_704_791,
                562_220_538,
                262_033_806,
                1_506_939_469,
                1_691_502_929
            ];
            config.whir.variables = 24;
            config.whir.firstPow = 8;
            config.whir.finalRounds = 3;
            config.whir.rounds = new Whir.Round[](4);
            config.whir.rounds[0] = Whir.Round(19, 5, 536_870_912, 1_791_270_792, 29, 1, 28, 0);
            config.whir.rounds[1] = Whir.Round(15, 4, 268_435_456, 1_791_270_792, 17, 1, 28, 0);
            config.whir.rounds[2] = Whir.Round(11, 4, 134_217_728, 1_760_025_929, 13, 1, 25, 2);
            config.whir.rounds[3] = Whir.Round(7, 4, 67_108_864, 542_991_299, 10, 1, 28, 6);
            config.whir.finalRound = Whir.Round(3, 4, 33_554_432, 1_213_133_211, 9, 1, 22, 0);

            commitCfg.secondaryActualDataLength = 16_777_216;
            commitCfg.executionBytecodePointPrefix = new uint256[](4);
            commitCfg.executionBytecodePointPrefix[2] = ONE;
            commitCfg.executionBytecodePointPrefix[3] = ONE;
            commitCfg.expectedSecondaryRoot = [
                uint256(982_531_810),
                617_747_477,
                329_320_239,
                480_691_540,
                265_797_879,
                431_817_170,
                589_671_670,
                414_603_026
            ];
            return (config, commitCfg);
        }

        revert InvalidProfile();
    }
}
