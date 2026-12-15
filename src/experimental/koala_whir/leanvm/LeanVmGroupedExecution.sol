// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {KoalaBearExt5 as EF} from "../field/KoalaBearExt5.sol";
import {LeanVmTranscript as Transcript} from "./LeanVmTranscript.sol";
import {LeanVmPolynomial as Poly} from "./LeanVmPolynomial.sol";
import {LeanVmPackedPolynomial as PackedPoly} from "./LeanVmPackedPolynomial.sol";
import {LeanVmWhir as Whir} from "./LeanVmWhir.sol";
import {LeanVmGroupedLogUp as Grouped} from "./LeanVmGroupedLogUp.sol";
import {LeanVmTwoCommitmentExecution as Core} from "./LeanVmTwoCommitmentExecution.sol";
import {IKoalaGroupedAirEngine} from "../KoalaGroupedAirEngine.sol";
import {IKoalaWhirEngine} from "../KoalaWhirEngine.sol";

/// @dev Experimental grouped LogUp execution mode. The mode observation binds the
/// inverse group width, three commitments and four-bit batching work before challenges.
library LeanVmGroupedExecution {
    using Transcript for Transcript.State;
    uint256 internal constant ONE = uint256(1) << 224;

    error InvalidGroupedExecution();

    function consecutive(uint256 start, uint256 count) private pure returns (uint256[] memory out) {
        assembly ("memory-safe") {
            out := mload(0x40)
            let byteLen := shl(5, count)
            mstore(out, count)
            let p := add(out, 32)
            let pEnd := add(p, byteLen)
            mstore(0x40, pEnd)
            let v := start
            for {} lt(p, pEnd) {
                p := add(p, 32)
                v := add(v, 1)
            } {
                mstore(p, v)
            }
        }
    }

    function single(uint256 value) private pure returns (uint256[] memory out) {
        out = new uint256[](1);
        out[0] = value;
    }

    function buildStatements(
        Grouped.Layout memory l,
        Grouped.Claims memory claims,
        uint256[] memory beta,
        Core.FixedProgramClaims memory fixedClaims,
        Core.TwoCommitmentConfig memory fixedConfig,
        Whir.Statement memory publicStatement,
        bool hasPublicMemory,
        Whir.Statement memory regionStatement,
        uint256 endingPc,
        uint256 numSecondary
    ) internal pure returns (Whir.Statement[][3] memory groups) {
        uint256 n = l.variables;
        groups[0] = new Whir.Statement[](hasPublicMemory ? 11 : 10);
        groups[1] = new Whir.Statement[](numSecondary + 1);
        groups[2] = new Whir.Statement[](5);
        groups[0][0] = publicStatement;
        uint256 at = 1;
        if (hasPublicMemory) {
            groups[0][at++] = regionStatement;
        }
        unchecked {
            for (uint256 i; i < 5; ++i) {
                uint256 kind = l.order[i];
                uint256 h = l.heights[kind];
                uint256[] memory point = claims.points[kind];
                uint256[] memory values = claims.values[kind];
                if (kind == 0) {
                    uint256[] memory selectors = new uint256[](16);
                    for (uint256 j; j < 8; ++j) {
                        selectors[2 * j] = j;
                        selectors[2 * j + 1] = 8 + j;
                    }
                    groups[0][at++] = Whir.Statement(n, point, selectors, Poly.slice(values, 0, 16), false);
                } else if (kind == 1) {
                    uint256[] memory acc = new uint256[](8);
                    uint256[] memory instructions = new uint256[](8);
                    for (uint256 j; j < 8; ++j) {
                        instructions[j] = values[2 * j];
                        acc[j] = values[2 * j + 1];
                    }
                    groups[0][at++] =
                        Whir.Statement(n, point, consecutive((uint256(2) << l.memoryLog) >> h, 8), acc, false);
                    uint256[] memory fixedPoint = new uint256[](h + 4);
                    for (uint256 j; j < h; ++j) {
                        fixedPoint[j] = point[j];
                    }
                    for (uint256 j; j < 4; ++j) {
                        fixedPoint[h + j] = beta[j];
                    }
                    uint256 prefixLen = fixedConfig.executionBytecodePointPrefix.length;
                    if (l.bytecodeLog + 4 + prefixLen != n) revert InvalidGroupedExecution();
                    uint256 prefixSelector;
                    for (uint256 j; j < prefixLen; ++j) {
                        uint256 bit = fixedConfig.executionBytecodePointPrefix[j];
                        if (bit != 0 && bit != ONE) revert InvalidGroupedExecution();
                        prefixSelector = (prefixSelector << 1) | (bit == ONE ? 1 : 0);
                    }
                    uint256 fixedOffset = prefixSelector << (l.bytecodeLog + 4);
                    groups[1][numSecondary] =
                        Whir.Statement(n, fixedPoint, consecutive(fixedOffset >> (h + 4), 8), instructions, false);
                }
                groups[2][i] = Whir.Statement(
                    n,
                    point,
                    consecutive(l.helperOffsets[kind] >> h, 5 * Grouped.groups(kind)),
                    Poly.slice(values, Grouped.helperStart(kind), 5 * Grouped.groups(kind)),
                    false
                );
            }
            for (uint256 table; table < 3; ++table) {
                uint256 kind = table + 2;
                uint256 h = l.heights[kind];
                uint256 base = l.tableOffsets[table] >> h;
                if (table == 0) {
                    for (uint256 boundary; boundary < 2; ++boundary) {
                        groups[0][at++] = Whir.Statement(
                            n,
                            new uint256[](0),
                            single(l.tableOffsets[0] + (boundary == 0 ? 0 : (uint256(1) << h) - 1)),
                            single(EF.fromBase(boundary == 0 ? 0 : endingPc)),
                            false
                        );
                    }
                }
                uint256 count = Grouped.columns(table);
                uint256 shifted = Grouped.shifts(table);
                if (shifted != 0) {
                    groups[0][at++] = Whir.Statement(
                        n,
                        claims.points[kind],
                        consecutive(base, shifted),
                        Poly.slice(claims.values[kind], count + 5 * Grouped.groups(kind), shifted),
                        true
                    );
                }
                groups[0][at++] = Whir.Statement(
                    n, claims.points[kind], consecutive(base, count), Poly.slice(claims.values[kind], 0, count), false
                );
            }
        }
        if (at != groups[0].length) revert InvalidGroupedExecution();
        if (numSecondary == 1) {
            groups[1][0] = Whir.Statement(n, new uint256[](0), single(0), single(0), false);
        } else if (numSecondary == 2) {
            uint256 sparkPrefixLength = fixedConfig.secondaryStatementPointPrefixLengths[0];
            uint256[] memory spark = Core.prefixedPoint(
                fixedConfig.secondaryStatementPointPrefixes, 0, sparkPrefixLength, fixedClaims.sparkPoint
            );
            groups[1][0] = Whir.dense(n, spark, fixedClaims.sparkValue);
            uint256[] memory lift = Core.prefixedPoint(
                fixedConfig.secondaryStatementPointPrefixes,
                sparkPrefixLength,
                fixedConfig.secondaryStatementPointPrefixLengths[1],
                fixedClaims.liftPoint
            );
            groups[1][1] = Whir.dense(n, lift, fixedClaims.liftValue);
        }
    }

    struct VerifyArgs {
        uint256[8] publicInput;
        Core.Config config;
        uint256 fixedBytecodeValue;
        uint256[] publicMemory;
        uint256 publicMemoryOffset;
        Core.TwoCommitmentConfig fixedConfig;
        Core.FixedProgramClaims fixedClaims;
    }

    function verifyWithPublicMemory(
        IKoalaGroupedAirEngine airEngine,
        IKoalaWhirEngine whirEngine,
        bytes calldata transcript,
        bytes calldata openings,
        VerifyArgs memory args
    ) internal view {
        uint256[8] memory publicInput = args.publicInput;
        Core.Config memory config = args.config;
        uint256 fixedBytecodeValue = args.fixedBytecodeValue;
        uint256[] memory publicMemory = args.publicMemory;
        uint256 publicMemoryOffset = args.publicMemoryOffset;
        Core.TwoCommitmentConfig memory fixedConfig = args.fixedConfig;
        Core.FixedProgramClaims memory fixedClaims = args.fixedClaims;
        uint256 numSecondary = Core.numSecondaryStatements(fixedConfig);
        if (numSecondary != 0 && publicMemory.length == 0) revert InvalidGroupedExecution();
        Core.validateTwoCommitmentConfig(config, fixedConfig);
        if (numSecondary == 2) {
            Core.validateFixedProgramPublicMemory(publicMemory, fixedConfig, fixedClaims);
        }
        EF.validatePacked(fixedBytecodeValue);
        Transcript.State memory state = Transcript.initialize(config.capacity);
        state.observeDigest([uint256(0x474c5531), 1, 8, 3, 5, 11, 4, 0]);
        state.observeDigest(publicInput);

        bool hasPublicMemory = publicMemory.length != 0;
        uint256 regionLog;
        if (hasPublicMemory) {
            regionLog = Poly.log2(publicMemory.length);
            if ((publicMemoryOffset & (publicMemory.length - 1)) != 0) revert InvalidGroupedExecution();
            uint256[8] memory header;
            header[0] = 0x50554d31;
            header[1] = publicMemoryOffset;
            header[2] = publicMemory.length;
            state.observeDigest(header);
            state.observe(publicMemory);
        }

        if (numSecondary == 0) {
            state.observe(Core.emptyStatementObservation());
        } else if (numSecondary == 1) {
            if (
                publicMemory.length < 5 || publicMemory[0] != 0 || publicMemory[1] != 0 || publicMemory[2] != 0
                    || publicMemory[3] != 0 || publicMemory[4] != 0
            ) revert InvalidGroupedExecution();
            state.observe(Core.singleZeroStatementObservation(config.whir.variables));
        } else {
            state.observe(Core.twoCommitmentStatementObservation(config.whir.variables, fixedClaims));
        }

        uint256[] memory dimensions = state.readBase(transcript, 5);
        if (dimensions[0] != config.rate) revert InvalidGroupedExecution();
        Grouped.Layout memory l = Grouped.layout(dimensions, config.bytecodeLog, config.whir.variables);
        if (hasPublicMemory) {
            uint256 memorySize = uint256(1) << l.memoryLog;
            if (publicMemoryOffset > memorySize || publicMemory.length > memorySize - publicMemoryOffset) {
                revert InvalidGroupedExecution();
            }
        }
        Whir.Commitment[3] memory commitments;
        commitments[0] = Whir.parseRoot(state, transcript, l.variables);
        commitments[1] = Whir.parseRoot(state, transcript, l.variables);
        uint256[] memory root = new uint256[](8);
        unchecked {
            for (uint256 i; i < 8; ++i) {
                root[i] = fixedConfig.expectedSecondaryRoot[i];
            }
        }
        if (commitments[1].root != Transcript.digest(root)) revert InvalidGroupedExecution();
        Grouped.Challenges memory challenges;
        challenges.gamma = state.sample();
        state.duplex();
        uint256[] memory beta = state.sampleMany(4);
        challenges.betaEq = Grouped.eqValues(beta);
        commitments[2] = Whir.parseRoot(state, transcript, l.variables);
        state.duplex();
        challenges.equality = state.sampleMany(l.maximum);
        challenges.alpha = state.sample();
        challenges.balance = state.sample();
        (uint256[] memory point, uint256 value) = Poly.sumcheck(state, transcript, 0, l.maximum, 11, 0);
        Grouped.Claims memory claims;
        unchecked {
            for (uint256 i; i < 5; ++i) {
                uint256 kind = l.order[i];
                uint256 h = l.heights[kind];
                claims.values[kind] = state.readExtension(transcript, Grouped.claimCount(kind));
                claims.points[kind] = Poly.reverse(Poly.slice(point, point.length - h, h));
            }
        }
        if (airEngine.evaluateGroupedAir(l, claims, challenges, point) != value) revert InvalidGroupedExecution();
        if (fixedBytecodeValue != claims.values[1][0]) revert InvalidGroupedExecution();
        uint256[] memory publicValues = new uint256[](8);
        unchecked {
            for (uint256 i; i < 8; ++i) {
                publicValues[i] = publicInput[i];
            }
        }
        uint256[] memory publicPoint = state.sampleMany(3);
        Whir.Statement memory publicStatement =
            Whir.dense(l.variables, publicPoint, PackedPoly.evaluateBaseHypercube(publicValues, publicPoint));
        Whir.Statement memory regionStatement;
        if (hasPublicMemory) {
            uint256[] memory regionPoint = state.sampleMany(regionLog);
            regionStatement = Whir.Statement(
                l.variables,
                regionPoint,
                single(publicMemoryOffset >> regionLog),
                single(PackedPoly.evaluateBaseHypercube(publicMemory, regionPoint)),
                false
            );
        }
        Whir.Statement[][3] memory groups = buildStatements(
            l,
            claims,
            beta,
            fixedClaims,
            fixedConfig,
            publicStatement,
            hasPublicMemory,
            regionStatement,
            config.endingPc,
            numSecondary
        );

        // Trim challenger inputBuffer length to inputLen before ABI encoding to whirEngine,
        // and slice transcript from state.offset to avoid copying already-consumed prefix.
        uint256 consumedTranscript = state.offset;
        state.offset = 0;
        bytes memory buf = state.challenger.inputBuffer;
        uint256 usedLen = state.challenger.inputLen;
        assembly ("memory-safe") {
            mstore(buf, usedLen)
        }
        if (
            !whirEngine.verifyThreeCommitments(
                state, transcript[consumedTranscript:], openings, config.whir, 4, commitments, groups
            )
        ) revert InvalidGroupedExecution();
    }
}
