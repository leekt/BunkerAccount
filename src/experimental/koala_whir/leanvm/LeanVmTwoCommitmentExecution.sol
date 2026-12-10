// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import { KoalaBearExt5 as EF } from "../field/KoalaBearExt5.sol";
import { LeanVmWhir as Whir } from "./LeanVmWhir.sol";

library LeanVmTwoCommitmentExecution {
    uint256 internal constant ONE = uint256(1) << 224;
    uint256 internal constant TWO_COMMITMENT_MODE_TAG = 0x32570001;
    uint256 internal constant TWO_COMMITMENT_BATCHING_POW_BITS = 2;

    struct Config {
        uint256 bytecodeLog;
        uint256 endingPc;
        uint256 rate;
        uint256[8] capacity;
        Whir.Config whir;
    }

    struct Result {
        uint256[] bytecodePoint;
        uint256 bytecodeValue;
    }

    /// @dev Application-pinned metadata included in the generated C1 Fiat-Shamir capacity.
    /// For single-program proofs (`numSecondaryStatements == 0`), set
    /// `secondaryStatementPointPrefixLengths = [0, 0]` and `secondaryStatementPointPrefixes = []`.
    struct TwoCommitmentConfig {
        uint256 modeTag;
        uint256 batchingPowBits;
        uint256[3] programDimensions;
        uint256 secondaryActualDataLength;
        uint256[2] secondaryStatementPublicMemoryOffsets;
        uint256[2] secondaryStatementPointPrefixLengths;
        uint256[] secondaryStatementPointPrefixes;
        uint256[] executionBytecodePointPrefix;
        uint256[8] expectedSecondaryRoot;
    }

    struct FixedProgramClaims {
        uint256[] sparkPoint;
        uint256 sparkValue;
        uint256[] liftPoint;
        uint256 liftValue;
    }

    function numSecondaryStatements(TwoCommitmentConfig memory twoCommitment)
        internal
        pure
        returns (uint256)
    {
        if (
            twoCommitment.secondaryStatementPointPrefixLengths[0] == 0
                && twoCommitment.secondaryStatementPointPrefixLengths[1] == 0
                && twoCommitment.secondaryStatementPointPrefixes.length == 0
        ) {
            return twoCommitment.programDimensions[0] == 1 ? 1 : 0;
        }
        return 2;
    }

    function validateTwoCommitmentConfig(
        Config memory config,
        TwoCommitmentConfig memory twoCommitment
    ) internal pure {
        uint256 variables = config.whir.variables;
        require(
            twoCommitment.modeTag == TWO_COMMITMENT_MODE_TAG
                && twoCommitment.batchingPowBits == TWO_COMMITMENT_BATCHING_POW_BITS,
            "TWO_COMMITMENT_MODE"
        );
        require(variables != 0 && variables < 256, "TWO_COMMITMENT_LAYOUT");
        uint256 fullLength = uint256(1) << variables;

        if (numSecondaryStatements(twoCommitment) <= 1) {
            // Single-program mode: groups[1] carries only optional pinned zero anchor + fixed-program bytecode.
            require(
                twoCommitment.secondaryActualDataLength != 0
                    && twoCommitment.secondaryActualDataLength <= fullLength,
                "TWO_COMMITMENT_LENGTH"
            );
            require(
                config.bytecodeLog + 4 + twoCommitment.executionBytecodePointPrefix.length
                    == variables,
                "TWO_COMMITMENT_MEMORY"
            );
            for (uint256 i; i < twoCommitment.executionBytecodePointPrefix.length; ++i) {
                uint256 bit = twoCommitment.executionBytecodePointPrefix[i];
                require(bit == 0 || bit == ONE, "TWO_COMMITMENT_MEMORY");
            }
            return;
        }

        uint256[3] memory dimensions = twoCommitment.programDimensions;
        require(
            dimensions[0] + 1 <= variables && dimensions[1] + 1 == dimensions[0]
                && dimensions[2] == dimensions[1],
            "TWO_COMMITMENT_LAYOUT"
        );
        uint256 programLength = (uint256(1) << dimensions[0]) + (uint256(1) << dimensions[1])
            + (uint256(1) << dimensions[2]);
        require(
            twoCommitment.secondaryActualDataLength == programLength && programLength <= fullLength,
            "TWO_COMMITMENT_LENGTH"
        );
        uint256 padding = variables - dimensions[0] - 1;
        uint256 sparkPrefixLength = padding + 1;
        uint256 liftPrefixLength = padding + 2;
        uint256 liftClaimLength = (dimensions[1] + 1) * 5;
        uint256 liftClaimPaddedLength = (liftClaimLength + 7) & ~uint256(7);
        require(
            twoCommitment.secondaryStatementPublicMemoryOffsets[0] == 16 + liftClaimPaddedLength
                && twoCommitment.secondaryStatementPublicMemoryOffsets[1] == 8
                && twoCommitment.secondaryStatementPointPrefixLengths[0] == sparkPrefixLength
                && twoCommitment.secondaryStatementPointPrefixLengths[1] == liftPrefixLength
                && twoCommitment.secondaryStatementPointPrefixes.length
                    == sparkPrefixLength + liftPrefixLength
                && twoCommitment.executionBytecodePointPrefix.length == liftPrefixLength,
            "TWO_COMMITMENT_MEMORY"
        );
        for (uint256 i; i < twoCommitment.secondaryStatementPointPrefixes.length; ++i) {
            uint256 expected = i == sparkPrefixLength + padding ? ONE : 0;
            require(
                twoCommitment.secondaryStatementPointPrefixes[i] == expected,
                "TWO_COMMITMENT_MEMORY"
            );
        }
        for (uint256 i; i < liftPrefixLength; ++i) {
            require(
                twoCommitment.executionBytecodePointPrefix[i] == (i < padding ? 0 : ONE),
                "TWO_COMMITMENT_MEMORY"
            );
        }
    }

    function appendExtension(uint256[] memory encoded, uint256 at, uint256 value)
        private
        pure
        returns (uint256)
    {
        EF.validatePacked(value);
        require(at <= encoded.length && 5 <= encoded.length - at, "FIXED_PROGRAM_OBSERVATION");
        assembly ("memory-safe") {
            let destination := add(add(encoded, 32), shl(5, at))
            mstore(destination, shr(224, value))
            mstore(add(destination, 32), and(shr(192, value), 0xffffffff))
            mstore(add(destination, 64), and(shr(160, value), 0xffffffff))
            mstore(add(destination, 96), and(shr(128, value), 0xffffffff))
            mstore(add(destination, 128), and(shr(96, value), 0xffffffff))
        }
        return at + 5;
    }

    /// @dev Canonical Rust-compatible observation of zero secondary statements
    /// (`two_commitment_statement_observation(&[])` in `crates/lean_prover/src/profile.rs`).
    function emptyStatementObservation() internal pure returns (uint256[] memory encoded) {
        encoded = new uint256[](4);
        encoded[0] = 0x32574f31;
        encoded[1] = 0;
        encoded[2] = 4;
        encoded[3] = 0;
    }

    /// @dev Canonical Rust-compatible observation of one pinned zero anchor statement
    /// (`[SparseStatement::unique_value(variables, 0, EF::ZERO)]`, matching `grouped_execution.rs`).
    function singleZeroStatementObservation(uint256 variables)
        internal
        pure
        returns (uint256[] memory encoded)
    {
        encoded = new uint256[](14);
        encoded[0] = 0x32574f31;
        encoded[1] = 1;
        encoded[2] = 14;
        encoded[4] = variables;
        encoded[6] = 1;
    }

    /// @dev Canonical Rust-compatible observation of the two application-supplied
    /// fixed-program claims. The root-program claim is derived later by LogUp.
    function twoCommitmentStatementObservation(uint256 variables, FixedProgramClaims memory claims)
        internal
        pure
        returns (uint256[] memory encoded)
    {
        require(
            claims.sparkPoint.length + 1 <= variables
                && claims.liftPoint.length + 1 == claims.sparkPoint.length,
            "FIXED_PROGRAM_CLAIM_DIM"
        );
        uint256 padding = variables - claims.sparkPoint.length - 1;
        encoded = new uint256[](24 + 10 * variables);
        encoded[0] = 0x32574f31;
        encoded[1] = 2;
        encoded[2] = encoded.length;
        uint256 at = 4;

        encoded[at++] = variables;
        encoded[at++] = variables;
        encoded[at++] = 1;
        encoded[at++] = 0;
        for (uint256 i; i < padding + 1; ++i) {
            at = appendExtension(encoded, at, 0);
        }
        for (uint256 i; i < claims.sparkPoint.length; ++i) {
            at = appendExtension(encoded, at, claims.sparkPoint[i]);
        }
        encoded[at++] = 0;
        at = appendExtension(encoded, at, claims.sparkValue);

        encoded[at++] = variables;
        encoded[at++] = variables;
        encoded[at++] = 1;
        encoded[at++] = 0;
        for (uint256 i; i < padding; ++i) {
            at = appendExtension(encoded, at, 0);
        }
        at = appendExtension(encoded, at, ONE);
        at = appendExtension(encoded, at, 0);
        for (uint256 i; i < claims.liftPoint.length; ++i) {
            at = appendExtension(encoded, at, claims.liftPoint[i]);
        }
        encoded[at++] = 0;
        at = appendExtension(encoded, at, claims.liftValue);
        require(at == encoded.length, "FIXED_PROGRAM_OBSERVATION");
    }

    function prefixedPoint(
        uint256[] memory prefix,
        uint256 start,
        uint256 length,
        uint256[] memory point
    ) internal pure returns (uint256[] memory out) {
        require(start + length <= prefix.length, "FIXED_PROGRAM_PREFIX");
        out = new uint256[](length + point.length);
        for (uint256 i; i < length; ++i) {
            out[i] = prefix[start + i];
        }
        for (uint256 i; i < point.length; ++i) {
            out[length + i] = point[i];
        }
    }

    function matchPublicMemoryExtension(uint256[] memory publicMemory, uint256 at, uint256 value)
        private
        pure
        returns (uint256)
    {
        require(at <= publicMemory.length && 5 <= publicMemory.length - at, "FIXED_PROGRAM_MEMORY");
        bool ok;
        assembly ("memory-safe") {
            let p := add(add(publicMemory, 32), shl(5, at))
            let m32 := 0xffffffff
            ok := and(
                and(
                    and(eq(mload(p), shr(224, value)), eq(mload(add(p, 32)), and(shr(192, value), m32))),
                    and(
                        eq(mload(add(p, 64)), and(shr(160, value), m32)),
                        eq(mload(add(p, 96)), and(shr(128, value), m32))
                    )
                ),
                eq(mload(add(p, 128)), and(shr(96, value), m32))
            )
        }
        require(ok, "FIXED_PROGRAM_MEMORY");
        unchecked {
            return at + 5;
        }
    }

    function validateFixedProgramPublicMemory(
        uint256[] memory publicMemory,
        TwoCommitmentConfig memory twoCommitment,
        FixedProgramClaims memory claims
    ) internal pure {
        uint256 at = twoCommitment.secondaryStatementPublicMemoryOffsets[0];
        for (uint256 i; i < claims.sparkPoint.length; ++i) {
            at = matchPublicMemoryExtension(publicMemory, at, claims.sparkPoint[i]);
        }
        matchPublicMemoryExtension(publicMemory, at, claims.sparkValue);

        at = twoCommitment.secondaryStatementPublicMemoryOffsets[1];
        for (uint256 i; i < claims.liftPoint.length; ++i) {
            at = matchPublicMemoryExtension(publicMemory, at, claims.liftPoint[i]);
        }
        matchPublicMemoryExtension(publicMemory, at, claims.liftValue);
    }
}
