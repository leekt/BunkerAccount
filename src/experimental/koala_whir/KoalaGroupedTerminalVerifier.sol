// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import { KoalaBearExt5 as EF } from "./field/KoalaBearExt5.sol";
import { LeanVmTwoCommitmentExecution as Execution } from "./leanvm/LeanVmTwoCommitmentExecution.sol";
import { LeanVmGroupedExecution as Grouped } from "./leanvm/LeanVmGroupedExecution.sol";
import { IKoalaGroupedAirEngine } from "./KoalaGroupedAirEngine.sol";
import { IKoalaWhirEngine } from "./KoalaWhirEngine.sol";

/// @notice Modularized (EIP-170 < 24,576 B) terminal grouped LogUp verifier.
/// Concrete subclasses pin the execution profile, fixed-program commitment,
/// program layout, and lifted verifier capacity.
abstract contract KoalaGroupedTerminalVerifier {
    uint256 internal constant PUBLIC_MEMORY_OFFSET = 4096;
    uint256 internal constant PUBLIC_MEMORY_LENGTH = 256;
    uint256 internal constant MODULUS = 2_130_706_433;

    IKoalaGroupedAirEngine public immutable airEngine;
    IKoalaWhirEngine public immutable whirEngine;

    struct Proof {
        bytes transcript;
        bytes openings;
        uint256[8] applicationRoot;
        uint256[] sparkPoint;
        uint256 sparkValue;
        uint256[] liftPoint;
        uint256 liftValue;
        uint256 rootValue;
    }

    struct SingleProgramProof {
        bytes transcript;
        bytes openings;
        uint256[8] publicInput;
        uint256[] publicMemory;
        uint256 publicMemoryOffset;
        uint256 rootValue;
    }

    constructor(address airEngine_, address whirEngine_) {
        require(airEngine_ != address(0), "ZERO_AIR_ENGINE");
        require(whirEngine_ != address(0), "ZERO_WHIR_ENGINE");
        airEngine = IKoalaGroupedAirEngine(airEngine_);
        whirEngine = IKoalaWhirEngine(whirEngine_);
    }

    function rootConfig() internal pure virtual returns (Execution.Config memory);
    function fixedProgramConfig()
        internal
        pure
        virtual
        returns (Execution.TwoCommitmentConfig memory);
    function liftedCapacity() internal pure virtual returns (uint256[8] memory);

    function flattenClaim(uint256[] memory point, uint256 value)
        internal
        pure
        returns (uint256[] memory fields)
    {
        uint256 pLen = point.length;
        uint256 count = (pLen + 1) * 5;
        fields = new uint256[]((count + 7) & ~uint256(7));
        unchecked {
            for (uint256 i; i <= pLen; ++i) {
                uint256 element = i == pLen ? value : point[i];
                EF.validatePacked(element);
                assembly ("memory-safe") {
                    let destination := add(add(fields, 32), mul(i, 160))
                    mstore(destination, shr(224, element))
                    mstore(add(destination, 32), and(shr(192, element), 0xffffffff))
                    mstore(add(destination, 64), and(shr(160, element), 0xffffffff))
                    mstore(add(destination, 96), and(shr(128, element), 0xffffffff))
                    mstore(add(destination, 128), and(shr(96, element), 0xffffffff))
                }
            }
        }
    }

    function publicNodeInfo(Proof calldata proof) internal pure returns (uint256[] memory info) {
        uint256[] memory spark = flattenClaim(proof.sparkPoint, proof.sparkValue);
        uint256[] memory lift = flattenClaim(proof.liftPoint, proof.liftValue);
        info = new uint256[](24 + spark.length + lift.length);
        info[0] = 1_313_817_649;
        info[1] = 2;
        uint256 at = 8;
        uint256 liftLen = lift.length;
        uint256 sparkLen = spark.length;
        assembly ("memory-safe") {
            mcopy(add(add(info, 32), 256), add(lift, 32), shl(5, liftLen))
        }
        at += liftLen;
        uint256[8] memory capacity = liftedCapacity();
        unchecked {
            for (uint256 i; i < 8; ++i) {
                info[at++] = capacity[i];
            }
        }
        assembly ("memory-safe") {
            mcopy(add(add(info, 32), shl(5, at)), add(spark, 32), shl(5, sparkLen))
        }
        at += sparkLen;
        unchecked {
            for (uint256 i; i < 8; ++i) {
                uint256 v = proof.applicationRoot[i];
                require(v < MODULUS, "PUBLIC_INPUT_RANGE");
                info[at++] = v;
            }
        }
        require(at == info.length, "PUBLIC_MEMORY_LAYOUT");
    }

    /// @notice Verify the experimental grouped LogUp terminal proof (2 carried Spartan/Lift claims).
    /// Bit-exact with Ethereum Foundation's `LeanVmGroupedTerminalVerifier.verifyGroupedLogupV1`.
    function verifyGroupedLogupV1(Proof calldata proof) external view returns (bool) {
        Execution.Config memory executionConfig = rootConfig();
        Execution.TwoCommitmentConfig memory commitmentConfig = fixedProgramConfig();
        require(
            proof.sparkPoint.length == commitmentConfig.programDimensions[0]
                && proof.liftPoint.length == commitmentConfig.programDimensions[1],
            "CARRIED_CLAIM_DIM"
        );
        uint256[] memory info = publicNodeInfo(proof);
        require(info.length == PUBLIC_MEMORY_LENGTH, "PUBLIC_MEMORY_PROFILE");
        Grouped.VerifyArgs memory args = Grouped.VerifyArgs({
            publicInput: proof.applicationRoot,
            config: executionConfig,
            fixedBytecodeValue: proof.rootValue,
            publicMemory: info,
            publicMemoryOffset: PUBLIC_MEMORY_OFFSET,
            fixedConfig: commitmentConfig,
            fixedClaims: Execution.FixedProgramClaims({
                sparkPoint: proof.sparkPoint,
                sparkValue: proof.sparkValue,
                liftPoint: proof.liftPoint,
                liftValue: proof.liftValue
            })
        });
        Grouped.verifyWithPublicMemory(airEngine, whirEngine, proof.transcript, proof.openings, args);
        return true;
    }

    /// @notice Verify a direct single-program KoalaBear LeanVM grouped LogUp proof
    /// using this contract's pinned `rootConfig()` and `fixedProgramConfig()`
    /// (zero Spartan/Lift carried claims; `groups[1]` has only the fixed-program bytecode statement).
    function verifySingleProgramGroupedLogup(SingleProgramProof calldata proof)
        external
        view
        returns (bool)
    {
        Execution.Config memory executionConfig = rootConfig();
        Execution.TwoCommitmentConfig memory commitCfg = fixedProgramConfig();
        require(Execution.numSecondaryStatements(commitCfg) == 0, "SINGLE_PROGRAM_ONLY");
        for (uint256 i; i < 8; ++i) {
            require(proof.publicInput[i] < MODULUS, "PUBLIC_INPUT_RANGE");
        }
        Execution.FixedProgramClaims memory emptyClaims;
        Grouped.VerifyArgs memory args = Grouped.VerifyArgs({
            publicInput: proof.publicInput,
            config: executionConfig,
            fixedBytecodeValue: proof.rootValue,
            publicMemory: proof.publicMemory,
            publicMemoryOffset: proof.publicMemoryOffset,
            fixedConfig: commitCfg,
            fixedClaims: emptyClaims
        });
        Grouped.verifyWithPublicMemory(airEngine, whirEngine, proof.transcript, proof.openings, args);
        return true;
    }
}
