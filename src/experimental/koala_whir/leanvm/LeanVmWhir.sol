// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {KoalaBearExt5 as EF} from "../field/KoalaBearExt5.sol";
import {KoalaBearPackedField as Packed} from "../field/KoalaBearPackedField.sol";
import {LeanVmTranscript as Transcript} from "./LeanVmTranscript.sol";
import {LeanVmPolynomial as Poly} from "./LeanVmPolynomial.sol";
import {LeanVmWhirArithmetic as Arithmetic} from "./LeanVmWhirArithmetic.sol";
import {LeanVmWhirWeight as Weight} from "./LeanVmWhirWeight.sol";
import {LeanVmWhirFolding as Folding} from "./LeanVmWhirFolding.sol";
import {IKoalaWhirMerkleEngine} from "../KoalaWhirMerkleEngine.sol";

/// @dev Configuration is supplied by the application-selected verifier, never by the proof.
library LeanVmWhir {
    using Transcript for Transcript.State;
    uint256 internal constant ONE = uint256(1) << 224;
    uint256 internal constant MODULUS = 2_130_706_433;

    error WhirInvalid();

    struct Round {
        uint256 variables;
        uint256 fold;
        uint256 domainSize;
        uint256 generator;
        uint256 queries;
        uint256 ood;
        uint256 queryPow;
        uint256 foldingPow;
    }

    struct Config {
        uint256 variables;
        uint256 firstFold;
        uint256 nextFold;
        uint256 commitmentOod;
        uint256 firstPow;
        uint256 finalRounds;
        Round[] rounds;
        Round finalRound;
        uint256 openingsCodec;
    }

    struct Statement {
        uint256 variables;
        uint256[] point;
        uint256[] selectors;
        uint256[] values;
        bool isNext;
    }

    struct Commitment {
        uint256 variables;
        bytes32 root;
        Statement[] ood;
    }

    struct Constraints {
        uint256 gamma;
        Statement[] statements;
        uint256[] basePoints;
    }

    struct TwoCommitmentInitial {
        uint256 target;
        uint256 polynomialRandomness;
        uint256 gamma;
        uint256 theta;
        Statement[] oodStatements;
    }

    struct Queries {
        uint256[] points;
        uint256[] values;
    }

    struct Cursor {
        uint256 offset;
        uint256 codec;
    }

    struct SharedCommon {
        bytes32 pointHash;
        uint256 equality;
        uint256 successor;
        uint256 flags;
    }

    struct SharedWeights {
        Weight.Cache selectorCache;
        uint256[8] gammaSquares;
        SharedCommon[] common;
        uint256 commonCount;
    }

    function dense(uint256 variables, uint256[] memory point, uint256 value)
        internal
        pure
        returns (Statement memory statement)
    {
        statement.variables = variables;
        statement.point = point;
        statement.selectors = new uint256[](1);
        statement.values = new uint256[](1);
        statement.values[0] = value;
    }

    function parse(Transcript.State memory state, bytes calldata transcript, uint256 variables, uint256 oodCount)
        internal
        pure
        returns (Commitment memory commitment)
    {
        commitment.variables = variables;
        commitment.root = Transcript.digest(state.readBase(transcript, 8));
        uint256[] memory points = state.sampleMany(oodCount);
        uint256[] memory answers = state.readExtension(transcript, oodCount);
        commitment.ood = new Statement[](oodCount);
        unchecked {
            for (uint256 i; i < oodCount; ++i) {
                commitment.ood[i] = dense(variables, Poly.expand(points[i], variables), answers[i]);
            }
        }
    }

    function parseRoot(Transcript.State memory state, bytes calldata transcript, uint256 variables)
        internal
        pure
        returns (Commitment memory commitment)
    {
        commitment.variables = variables;
        commitment.root = Transcript.digest(state.readBase(transcript, 8));
        commitment.ood = new Statement[](0);
    }

    function combine(
        Transcript.State memory state,
        Statement[] memory statements,
        uint256 target,
        uint256[] memory queryValues
    ) internal pure returns (Constraints memory constraints, uint256 out) {
        state.duplex();
        uint256 gamma = state.sample();
        unchecked {
            uint256 qLen = queryValues.length;
            if (qLen != 0) {
                out = queryValues[qLen - 1];
                for (uint256 i = qLen - 1; i != 0; --i) {
                    out = EF.add(Packed.mul(out, gamma), queryValues[i - 1]);
                }
            }
            for (uint256 i = statements.length; i != 0; --i) {
                Statement memory statement = statements[i - 1];
                if (statement.selectors.length != statement.values.length) revert WhirInvalid();
                for (uint256 j = statement.values.length; j != 0; --j) {
                    out = EF.add(Packed.mul(out, gamma), statement.values[j - 1]);
                }
            }
        }
        if (target != 0) out = EF.add(target, out);
        constraints = Constraints(gamma, statements, new uint256[](0));
    }

    function combineContinuation(
        Transcript.State memory state,
        Statement[] memory statements,
        uint256 target,
        uint256[] memory queryValues
    ) internal pure returns (Constraints memory constraints, uint256 out) {
        (constraints, out) = combine(state, statements, 0, queryValues);
        out = EF.add(target, Packed.mul(constraints.gamma, out));
    }

    function _preparePow16Table(uint256 gen, uint256 height) private pure returns (uint256 tablePtr) {
        uint256 groups = (height + 3) >> 2;
        assembly ("memory-safe") {
            let m := 0x7f000001
            tablePtr := mload(0x40)
            let ptr := tablePtr
            let end := add(tablePtr, shl(9, groups))
            mstore(0x40, end)
            let g := mod(gen, m)
            for {} lt(ptr, end) { ptr := add(ptr, 512) } {
                mstore(ptr, 1)
                let cur := g
                for { let k := 32 } lt(k, 512) { k := add(k, 32) } {
                    mstore(add(ptr, k), cur)
                    cur := mulmod(cur, g, m)
                }
                g := cur
            }
        }
    }

    function _pow16Table(uint256 tablePtr, uint256 exponent) private pure returns (uint256 result) {
        assembly ("memory-safe") {
            let m := 0x7f000001
            let ptr := tablePtr
            result := mload(add(ptr, and(shl(5, exponent), 480)))
            exponent := shr(4, exponent)
            for {} gt(exponent, 0) { exponent := shr(4, exponent) } {
                ptr := add(ptr, 512)
                result := mulmod(result, mload(add(ptr, and(shl(5, exponent), 480))), m)
            }
        }
    }

    function stirBatch(
        IKoalaWhirMerkleEngine merkleEngine,
        Transcript.State memory state,
        bytes calldata transcript,
        bytes calldata openings,
        Cursor memory cursor,
        Round calldata params,
        Commitment memory commitment,
        uint256[] memory foldPoint
    ) private pure returns (Queries memory queries) {
        if (params.fold != foldPoint.length || params.variables + params.fold != commitment.variables) {
            revert WhirInvalid();
        }
        uint256 width = uint256(1) << params.fold;
        uint256 height = Poly.log2(params.domainSize / width);
        state.checkPow(transcript, params.queryPow);
        uint256 qCount = params.queries;
        uint256[] memory indices = new uint256[](qCount);
        unchecked {
            for (uint256 i; i < qCount; ++i) {
                indices[i] = state.sampleIndex(height);
            }
        }
        queries.points = new uint256[](qCount);
        queries.values = new uint256[](qCount);
        uint256 weightsPtr;
        if (params.fold == 4) weightsPtr = Folding.prepare16(foldPoint, false);
        else if (params.fold == 5) weightsPtr = Folding.prepare32(foldPoint, false);

        uint256 baseOffset = cursor.offset;
        uint256 maxBytes = qCount * ((width * 20) + height * 30);
        uint256 sliceEnd = baseOffset + maxBytes;
        if (sliceEnd > openings.length) sliceEnd = openings.length;
        (uint256[] memory relLeafOffsets, uint256 consumed) =
            merkleEngine.openBatch(openings[baseOffset:sliceEnd], 0, width * 5, height, indices, commitment.root);
        cursor.offset = baseOffset + consumed;

        uint256 powTable = _preparePow16Table(params.generator, height);
        unchecked {
            for (uint256 i; i < qCount; ++i) {
                queries.points[i] = _pow16Table(powTable, indices[i]);
                uint256 off = baseOffset + relLeafOffsets[i];
                if (width == 16) {
                    queries.values[i] = Folding.fold16(openings, off, weightsPtr, false);
                } else {
                    queries.values[i] = Folding.fold32(openings, off, weightsPtr, false, foldPoint[0]);
                }
            }
        }
    }

    function validInitialStatements(Statement[] calldata statements, uint256 variables) private pure returns (bool) {
        uint256 n = statements.length;
        if (n == 0) return false;
        unchecked {
            for (uint256 i; i < n; ++i) {
                Statement calldata statement = statements[i];
                uint256 vLen = statement.values.length;
                if (
                    statement.variables != variables || statement.point.length > variables || vLen == 0
                        || statement.selectors.length != vLen
                ) {
                    return false;
                }
                uint256 selectorVariables = variables - statement.point.length;
                if (selectorVariables >= 256) return false;
                uint256 selectorLimit = uint256(1) << selectorVariables;
                for (uint256 j; j < vLen; ++j) {
                    if (statement.selectors[j] >= selectorLimit) return false;
                }
            }
        }
        return true;
    }

    function statementValuesGammaSum(Statement[] calldata statements, uint256 gamma)
        private
        pure
        returns (uint256 sum)
    {
        unchecked {
            for (uint256 i = statements.length; i != 0; --i) {
                uint256[] calldata values = statements[i - 1].values;
                for (uint256 j = values.length; j != 0; --j) {
                    sum = EF.add(Packed.mul(sum, gamma), values[j - 1]);
                }
            }
        }
    }

    function evaluateContinuationWeights(Constraints memory constraints, uint256[] memory allPoint, uint256 offset)
        internal
        pure
        returns (uint256 contribution)
    {
        uint256 vars = allPoint.length - offset;
        unchecked {
            if (constraints.basePoints.length != 0) {
                uint256[] memory cache = Arithmetic.prepareBaseEq(allPoint, offset, vars);
                uint256 g = constraints.gamma;
                for (uint256 j = constraints.basePoints.length; j != 0; --j) {
                    uint256 w = Arithmetic.evaluateBaseEq(cache, vars, constraints.basePoints[j - 1]);
                    contribution = EF.add(Packed.mul(contribution, g), w);
                }
            }
            for (uint256 j = constraints.statements.length; j != 0; --j) {
                Statement memory st = constraints.statements[j - 1];
                if (st.variables != vars) revert WhirInvalid();
                uint256 w = statementCommonMem(st, allPoint);
                contribution = EF.add(Packed.mul(contribution, constraints.gamma), w);
            }
            contribution = Packed.mul(constraints.gamma, contribution);
        }
    }

    function statementCommonMem(Statement memory statement, uint256[] memory point)
        private
        pure
        returns (uint256 common)
    {
        uint256 sLen = statement.point.length;
        uint256 offset = point.length - sLen;
        if (statement.isNext) {
            return Poly.next(statement.point, Poly.slice(point, offset, sLen));
        }
        if (sLen == 0) return ONE;
        uint256[] memory sp = statement.point;
        unchecked {
            common = Packed.eq(sp[0], point[offset]);
            for (uint256 k = 1; k < sLen; ++k) {
                common = Packed.mul(common, Packed.eq(sp[k], point[offset + k]));
            }
        }
    }

    function statementCommonCd(uint256[] calldata claimPoint, uint256[] memory point)
        private
        pure
        returns (uint256 common)
    {
        uint256 sLen = claimPoint.length;
        if (sLen == 0) return ONE;
        uint256 offset = point.length - sLen;
        unchecked {
            common = Packed.eq(claimPoint[0], point[offset]);
            for (uint256 k = 1; k < sLen; ++k) {
                common = Packed.mul(common, Packed.eq(claimPoint[k], point[offset + k]));
            }
        }
    }

    function sharedCommonCd(Statement calldata statement, uint256[] memory point, SharedWeights memory context)
        private
        pure
        returns (uint256 value)
    {
        uint256[] calldata claimPoint = statement.point;
        bytes32 h;
        assembly ("memory-safe") {
            let byteLen := shl(5, claimPoint.length)
            let scratch := mload(0x40)
            calldatacopy(scratch, claimPoint.offset, byteLen)
            h := keccak256(scratch, byteLen)
        }
        uint256 index;
        uint256 count = context.commonCount;
        unchecked {
            while (index < count && context.common[index].pointHash != h) {
                ++index;
            }
            if (index == count) {
                context.common[index].pointHash = h;
                context.commonCount = count + 1;
            }
        }
        SharedCommon memory entry = context.common[index];
        if (statement.isNext) {
            if ((entry.flags & 2) == 0) {
                (entry.successor, entry.equality) =
                    Poly.nextAndEqCalldata(claimPoint, point, point.length - claimPoint.length);
                entry.flags = 3;
            }
            return entry.successor;
        }
        if ((entry.flags & 1) == 0) {
            entry.equality = statementCommonCd(claimPoint, point);
            entry.flags |= 1;
        }
        return entry.equality;
    }

    function interleavedSelectorsCd(uint256[] calldata selectors) private pure returns (bool) {
        if (selectors.length != 16 || (selectors[0] & 15) != 0) return false;
        uint256 first = selectors[0];
        unchecked {
            for (uint256 i; i < 8; ++i) {
                if (selectors[2 * i] != first + i || selectors[2 * i + 1] != first + 8 + i) {
                    return false;
                }
            }
        }
        return true;
    }

    function interleavedWeight(SharedWeights memory context, uint256[] memory point, uint256 first, uint256 depth)
        private
        pure
        returns (uint256 value)
    {
        if (depth < 4) revert WhirInvalid();
        value = Weight.selector(context.selectorCache, point, first >> 4, depth - 4);
        unchecked {
            for (uint256 i; i < 4; ++i) {
                uint256 exponent = i == 0 ? 0 : 4 - i;
                uint256 factor =
                    EF.add(ONE, Packed.mul(point[depth - 4 + i], context.selectorCache.gammaSquaresMinusOne[exponent]));
                value = Packed.mul(value, factor);
            }
        }
    }

    function groupWeightSharedCd(
        Statement[] calldata statements,
        uint256 gamma,
        uint256[] memory point,
        SharedWeights memory context
    ) private pure returns (uint256 contribution) {
        uint256 runningGamma = ONE;
        uint256 sLen = statements.length;
        unchecked {
            for (uint256 i; i < sLen; ++i) {
                Statement calldata statement = statements[i];
                uint256 count = statement.selectors.length;
                if (count != statement.values.length || count >= 256) revert WhirInvalid();
                uint256 depth = point.length - statement.point.length;
                uint256 inner;
                bool consecutive = count >= 4;
                uint256 firstSel = statement.selectors[0];
                for (uint256 j = 1; consecutive && j < count; ++j) {
                    consecutive = statement.selectors[j] == firstSel + j;
                }
                if (consecutive) {
                    inner = Weight.rangeSum(context.selectorCache, point, firstSel, count, depth, context.gammaSquares);
                } else if (interleavedSelectorsCd(statement.selectors)) {
                    inner = interleavedWeight(context, point, firstSel, depth);
                } else {
                    inner = Weight.selector(context.selectorCache, point, statement.selectors[count - 1], depth);
                    for (uint256 j = count - 1; j != 0; --j) {
                        inner = EF.add(
                            Packed.mul(inner, gamma),
                            Weight.selector(context.selectorCache, point, statement.selectors[j - 1], depth)
                        );
                    }
                }
                uint256 term = Packed.mul(inner, sharedCommonCd(statement, point, context));
                if (i == 0) {
                    contribution = term;
                } else {
                    contribution = EF.add(contribution, Packed.mul(runningGamma, term));
                }
                if (i + 1 < sLen) {
                    for (uint256 k; count != 0; ++k) {
                        if ((count & 1) != 0) {
                            runningGamma = i == 0 && runningGamma == ONE
                                ? context.gammaSquares[k]
                                : Packed.mul(runningGamma, context.gammaSquares[k]);
                        }
                        count >>= 1;
                    }
                }
            }
        }
    }

    function evaluateThreeGroupWeights(
        Statement[][3] calldata groups,
        uint256 gamma,
        uint256 theta,
        uint256 thetaPower,
        uint256[] memory point
    ) internal pure returns (uint256 contribution) {
        uint256 depth;
        uint256 count;
        uint256 pLen = point.length;
        unchecked {
            for (uint256 group; group < 3; ++group) {
                Statement[] calldata g = groups[group];
                count += g.length;
                for (uint256 i; i < g.length; ++i) {
                    Statement calldata statement = g[i];
                    if (statement.variables != pLen || statement.point.length > pLen) revert WhirInvalid();
                    if (statement.values.length > 1 && pLen - statement.point.length > depth) {
                        depth = pLen - statement.point.length;
                    }
                }
            }
        }
        SharedWeights memory context;
        context.common = new SharedCommon[](count);
        context.gammaSquares[0] = gamma;
        unchecked {
            for (uint256 k = 1; k < 8; ++k) {
                context.gammaSquares[k] = EF.square(context.gammaSquares[k - 1]);
            }
            context.selectorCache = Weight.initialize(depth > 10 ? 10 : depth, point, context.gammaSquares);
            contribution = Packed.mul(thetaPower, groupWeightSharedCd(groups[0], gamma, point, context));
            thetaPower = Packed.mul(thetaPower, theta);
            contribution =
                EF.add(contribution, Packed.mul(thetaPower, groupWeightSharedCd(groups[1], gamma, point, context)));
            thetaPower = Packed.mul(thetaPower, theta);
            contribution =
                EF.add(contribution, Packed.mul(thetaPower, groupWeightSharedCd(groups[2], gamma, point, context)));
        }
    }

    function initializeThreeCommitments(
        Transcript.State memory state,
        bytes calldata transcript,
        uint256 variables,
        uint256 oodCount,
        uint256 batchingPowBits,
        Statement[][3] calldata groups
    ) internal pure returns (TwoCommitmentInitial memory initial) {
        state.duplex();
        initial.gamma = state.sample();
        uint256[3] memory diagonal;
        unchecked {
            for (uint256 i; i < 3; ++i) {
                diagonal[i] = statementValuesGammaSum(groups[i], initial.gamma);
            }
        }
        uint256[] memory crossValues = state.readExtension(transcript, 6);
        state.checkPow(transcript, batchingPowBits);
        state.duplex();
        initial.polynomialRandomness = state.sample();
        uint256[3] memory scalars =
            [ONE, initial.polynomialRandomness, EF.square(initial.polynomialRandomness)];
        state.duplex();
        uint256[] memory oodPoints = state.sampleMany(oodCount);
        uint256[] memory oodAnswers = state.readExtension(transcript, oodCount);
        initial.oodStatements = new Statement[](oodCount);
        unchecked {
            for (uint256 i; i < oodCount; ++i) {
                initial.oodStatements[i] = dense(variables, Poly.expand(oodPoints[i], variables), oodAnswers[i]);
            }
        }
        state.duplex();
        initial.theta = state.sample();
        uint256 thetaPower = ONE;
        unchecked {
            for (uint256 i; i < oodCount; ++i) {
                initial.target = EF.add(initial.target, Packed.mul(thetaPower, oodAnswers[i]));
                thetaPower = Packed.mul(thetaPower, initial.theta);
            }
            uint256 at;
            for (uint256 i; i < 3; ++i) {
                uint256 combined;
                for (uint256 j; j < 3; ++j) {
                    uint256 value = i == j ? diagonal[i] : crossValues[at++];
                    combined = EF.add(combined, Packed.mul(scalars[j], value));
                }
                initial.target = EF.add(initial.target, Packed.mul(thetaPower, combined));
                thetaPower = Packed.mul(thetaPower, initial.theta);
            }
        }
    }

    function stirThreeCommitments(
        IKoalaWhirMerkleEngine merkleEngine,
        Transcript.State memory state,
        bytes calldata transcript,
        bytes calldata openings,
        Cursor memory cursor,
        Round calldata params,
        Commitment[3] calldata commitments,
        uint256[] memory foldPoint,
        uint256 polynomialRandomness
    ) internal pure returns (Queries memory queries) {
        if (cursor.codec != 1 || params.fold != foldPoint.length) revert WhirInvalid();
        unchecked {
            for (uint256 i; i < 3; ++i) {
                if (params.variables + params.fold != commitments[i].variables) revert WhirInvalid();
            }
        }
        uint256 width = uint256(1) << params.fold;
        uint256 height = Poly.log2(params.domainSize / width);
        state.checkPow(transcript, params.queryPow);
        uint256 qCount = params.queries;
        uint256[] memory indices = new uint256[](qCount);
        unchecked {
            for (uint256 i; i < qCount; ++i) {
                indices[i] = state.sampleIndex(height);
            }
        }
        uint256 weightsPtr;
        if (params.fold == 4) weightsPtr = Folding.prepare16(foldPoint, true);
        else if (params.fold == 5) weightsPtr = Folding.prepare32(foldPoint, true);
        uint256 primaryOffset = cursor.offset;
        uint256 maxThreeBytes = 3 * qCount * ((width << 2) + height * 30);
        uint256 sliceEnd = primaryOffset + maxThreeBytes;
        if (sliceEnd > openings.length) sliceEnd = openings.length;
        uint256[] memory rowNumbers;
        uint256 batchBytes;
        uint256 consumed;
        bytes32[3] memory roots = [commitments[0].root, commitments[1].root, commitments[2].root];
        (rowNumbers, batchBytes, consumed) =
            merkleEngine.openThreeBatches(openings[primaryOffset:sliceEnd], 0, width, height, indices, roots);
        cursor.offset = primaryOffset + consumed;

        uint256 secondaryOffset = primaryOffset + batchBytes;
        uint256 helperOffset = secondaryOffset + batchBytes;
        queries.points = new uint256[](qCount);
        queries.values = new uint256[](qCount);
        uint256 lambdaSquared = EF.square(polynomialRandomness);
        uint256 powTable = _preparePow16Table(params.generator, height);
        uint256 rowBytes = width << 2;
        unchecked {
            for (uint256 i; i < qCount; ++i) {
                uint256 offset = rowNumbers[i] * rowBytes;
                uint256 primary = Folding.foldBase(openings, primaryOffset + offset, weightsPtr, rowBytes);
                uint256 secondary = Folding.foldBase(openings, secondaryOffset + offset, weightsPtr, rowBytes);
                uint256 helper = Folding.foldBase(openings, helperOffset + offset, weightsPtr, rowBytes);
                queries.points[i] = _pow16Table(powTable, indices[i]);
                queries.values[i] = EF.add(
                    EF.add(primary, Packed.mul(polynomialRandomness, secondary)), Packed.mul(lambdaSquared, helper)
                );
            }
        }
    }

    /// @dev Zero-copy calldata entry for 3-commitment WHIR verification.
    function verifyThreeCommitments(
        IKoalaWhirMerkleEngine merkleEngine,
        Transcript.State memory state,
        bytes calldata transcript,
        bytes calldata openings,
        Cursor memory cursor,
        Config calldata config,
        uint256 batchingPowBits,
        Commitment[3] calldata commitments,
        Statement[][3] calldata groups
    ) internal pure {
        if (config.openingsCodec != 1) revert WhirInvalid();
        uint256 numRounds = config.rounds.length;
        if (numRounds == 0 || config.commitmentOod == 0) revert WhirInvalid();
        uint256 vars = config.variables;
        unchecked {
            for (uint256 i; i < 3; ++i) {
                if (commitments[i].variables != vars || commitments[i].ood.length != 0) revert WhirInvalid();
                if (!validInitialStatements(groups[i], vars)) revert WhirInvalid();
            }
        }
        cursor.codec = 1;
        TwoCommitmentInitial memory initial =
            initializeThreeCommitments(state, transcript, vars, config.commitmentOod, batchingPowBits, groups);

        Constraints[] memory constraints = new Constraints[](numRounds);
        uint256[][] memory folding = new uint256[][](numRounds + 2);
        uint256 target = initial.target;
        (folding[0], target) = Poly.sumcheck(state, transcript, target, config.firstFold, 2, config.firstPow);

        Commitment memory commitment;
        uint256 nextFold = config.nextFold;
        for (uint256 i; i < numRounds;) {
            Round calldata params = config.rounds[i];
            Commitment memory nextCommitment = parse(state, transcript, params.variables, params.ood);
            Queries memory queried;
            if (i == 0) {
                queried = stirThreeCommitments(
                    merkleEngine,
                    state,
                    transcript,
                    openings,
                    cursor,
                    params,
                    commitments,
                    folding[0],
                    initial.polynomialRandomness
                );
            } else {
                queried = stirBatch(merkleEngine, state, transcript, openings, cursor, params, commitment, folding[i]);
            }
            (constraints[i], target) = combineContinuation(state, nextCommitment.ood, target, queried.values);
            constraints[i].basePoints = queried.points;
            (folding[i + 1], target) = Poly.sumcheck(state, transcript, target, nextFold, 2, params.foldingPow);
            commitment = nextCommitment;
            unchecked {
                ++i;
            }
        }

        uint256[] memory coefficients = state.readExtension(transcript, uint256(1) << config.finalRounds);
        Queries memory finalQueries = stirBatch(
            merkleEngine, state, transcript, openings, cursor, config.finalRound, commitment, folding[numRounds]
        );
        unchecked {
            for (uint256 i; i < finalQueries.points.length; ++i) {
                uint256 answer = Poly.hornerBase(coefficients, finalQueries.points[i]);
                if (answer != finalQueries.values[i]) revert WhirInvalid();
            }
        }
        (folding[numRounds + 1], target) = Poly.sumcheck(state, transcript, target, config.finalRounds, 2, 0);

        uint256[] memory allPoint = new uint256[](vars);
        uint256 written;
        unchecked {
            for (uint256 i; i < folding.length; ++i) {
                uint256[] memory fi = folding[i];
                for (uint256 j; j < fi.length; ++j) {
                    allPoint[written++] = fi[j];
                }
            }
        }
        if (written != vars) revert WhirInvalid();

        uint256 evaluatedWeights;
        {
            uint256 thetaPower = ONE;
            unchecked {
                for (uint256 i; i < initial.oodStatements.length; ++i) {
                    evaluatedWeights = EF.add(
                        evaluatedWeights, Packed.mul(thetaPower, statementCommonMem(initial.oodStatements[i], allPoint))
                    );
                    thetaPower = Packed.mul(thetaPower, initial.theta);
                }
            }
            evaluatedWeights = EF.add(
                evaluatedWeights,
                merkleEngine.evaluateThreeGroupWeights(groups, initial.gamma, initial.theta, thetaPower, allPoint)
            );
        }
        uint256 skipped = folding[0].length;
        unchecked {
            for (uint256 i; i < numRounds; ++i) {
                evaluatedWeights =
                    EF.add(evaluatedWeights, evaluateContinuationWeights(constraints[i], allPoint, skipped));
                skipped += folding[i + 1].length;
            }
        }
        uint256 finalValue = Poly.coefficients(coefficients, Poly.reverse(folding[numRounds + 1]));
        if (target != EF.mul(evaluatedWeights, finalValue)) revert WhirInvalid();
        state.finish(transcript);
        if (cursor.offset != openings.length) revert WhirInvalid();
    }
}
