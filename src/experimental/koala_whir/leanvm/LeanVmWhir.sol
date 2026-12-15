// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {KoalaBearExt5 as EF} from "../field/KoalaBearExt5.sol";
import {KoalaBearPackedField as Packed} from "../field/KoalaBearPackedField.sol";
import {LeanVmTranscript as Transcript} from "./LeanVmTranscript.sol";
import {LeanVmPolynomial as Poly} from "./LeanVmPolynomial.sol";
import {LeanVmWhirArithmetic as Arithmetic} from "./LeanVmWhirArithmetic.sol";
import {LeanVmWhirWeight as Weight} from "./LeanVmWhirWeight.sol";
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

    struct SharedWeights {
        Weight.Cache selectorCache;
        uint256[8] gammaSquares;
        uint256[] common;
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
            if (queryValues.length != 0) {
                out = Poly.horner(queryValues, gamma);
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

    function _maxMerkleSiblings(uint256 qCount, uint256 height) private pure returns (uint256) {
        unchecked {
            uint256 internalUpper;
            uint256 levelCap = 1;
            for (uint256 k; k < height; ++k) {
                if (levelCap >= qCount) {
                    internalUpper += (height - k) * qCount;
                    break;
                }
                internalUpper += levelCap;
                levelCap <<= 1;
            }
            return internalUpper + 1 - qCount;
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
        uint256[] memory indices;
        assembly ("memory-safe") {
            indices := mload(0x40)
            mstore(indices, qCount)
            mstore(0x40, add(add(indices, 32), shl(5, qCount)))
        }
        unchecked {
            for (uint256 i; i < qCount; ++i) {
                indices[i] = state.sampleIndex(height);
            }
        }
        uint256 baseOffset = cursor.offset;
        uint256 maxBytes = qCount * (width * 20) + _maxMerkleSiblings(qCount, height) * 30;
        uint256 sliceEnd = baseOffset + maxBytes;
        if (sliceEnd > openings.length) sliceEnd = openings.length;
        uint256 consumed;
        (queries.points, queries.values, consumed) = merkleEngine.openAndFoldBatch(
            openings[baseOffset:sliceEnd], params.fold, height, params.generator, indices, commitment.root, foldPoint
        );
        cursor.offset = baseOffset + consumed;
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
                uint256[] calldata sels = statement.selectors;
                uint256 orAcc;
                assembly ("memory-safe") {
                    let p := sels.offset
                    let pEnd := add(p, shl(5, vLen))
                    for {} lt(p, pEnd) { p := add(p, 32) } {
                        orAcc := or(orAcc, calldataload(p))
                    }
                }
                if ((orAcc >> selectorVariables) != 0) return false;
            }
        }
        return true;
    }

    function statementValuesGammaSum(Statement[] calldata statements, uint256 gamma)
        private
        pure
        returns (uint256 sum)
    {
        uint256 sLen = statements.length;
        if (sLen == 0) return 0;
        uint256 ae;
        uint256 ao;
        uint256 a0;
        uint256 be;
        uint256 bo;
        uint256 b0;
        assembly ("memory-safe") {
            let mask := 0xffffffff00000000ffffffff00000000ffffffff
            be := and(shr(96, gamma), mask)
            bo := and(shr(128, gamma), mask)
            b0 := shr(224, gamma)
        }
        bool hasVal;
        unchecked {
            for (uint256 i = sLen; i != 0; --i) {
                uint256[] calldata values = statements[i - 1].values;
                uint256 vLen = values.length;
                if (vLen == 0) continue;
                assembly ("memory-safe") {
                    let M := 0x7f000001
                    let mask := 0xffffffff00000000ffffffff00000000ffffffff
                    let laneMask := 0xffffffffffffffff
                    let m32 := 0xffffffff
                    let bias := 0x3f800000800000000 // shl(35, M)
                    let bias2 := 0x7f000001000000000 // shl(36, M)
                    let base := values.offset
                    let ptr := add(base, shl(5, vLen))

                    if iszero(hasVal) {
                        ptr := sub(ptr, 32)
                        let first := calldataload(ptr)
                        ae := and(shr(96, first), mask)
                        ao := and(shr(128, first), mask)
                        a0 := shr(224, first)
                        hasVal := 1
                    }
                    for {} gt(ptr, base) {} {
                        ptr := sub(ptr, 32)
                        let addend := calldataload(ptr)
                        let even := mul(ae, be)
                        let odd := mul(ao, bo)
                        let cross := add(mul(ae, bo), mul(ao, be))
                        let c0 := add(mul(a0, b0), shr(224, addend))
                        let c1 := add(shr(192, cross), and(shr(192, addend), m32))
                        let c2 := add(add(shr(192, even), shr(128, odd)), and(shr(160, addend), m32))
                        let c3 := add(and(shr(128, cross), laneMask), and(shr(128, addend), m32))
                        let c4 :=
                            add(add(and(shr(128, even), laneMask), and(shr(64, odd), laneMask)), and(shr(96, addend), m32))
                        let c5 := and(shr(64, cross), laneMask)
                        let c6 := add(and(shr(64, even), laneMask), and(odd, laneMask))
                        let c7 := and(cross, laneMask)
                        let c8 := and(even, laneMask)
                        let d58 := sub(add(bias, c5), c8)
                        let r0 := mod(add(c0, d58), M)
                        let r1 := mod(add(c1, c6), M)
                        let r2 := mod(add(add(c2, c7), sub(bias2, d58)), M)
                        let r3 := mod(add(add(c3, sub(bias, c6)), c8), M)
                        let r4 := mod(add(c4, sub(bias, c7)), M)
                        ae := or(or(shl(128, r0), shl(64, r2)), r4)
                        ao := or(shl(64, r1), r3)
                        a0 := r0
                    }
                }
            }
        }
        if (hasVal) {
            assembly ("memory-safe") {
                let m32 := 0xffffffff
                sum := or(
                    or(
                        or(shl(224, a0), shl(192, shr(64, ao))),
                        or(shl(160, and(shr(64, ae), m32)), shl(128, and(ao, m32)))
                    ),
                    shl(96, and(ae, m32))
                )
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
            uint256 bpLen = constraints.basePoints.length;
            uint256 g = constraints.gamma;
            if (bpLen != 0) {
                uint256[] memory cache = Arithmetic.prepareBaseEq(allPoint, offset, vars);
                contribution = Arithmetic.evaluateBaseEqHorner(cache, vars, constraints.basePoints, g);
            }
            for (uint256 j = constraints.statements.length; j != 0; --j) {
                Statement memory st = constraints.statements[j - 1];
                if (st.variables != vars) revert WhirInvalid();
                uint256 w = statementCommonMem(st, allPoint);
                contribution = EF.add(Packed.mul(contribution, g), w);
            }
            contribution = Packed.mul(g, contribution);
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
        return Packed.eqProductMem(point, offset, statement.point, sLen);
    }

    function statementCommonCd(uint256[] calldata claimPoint, uint256[] memory point)
        private
        pure
        returns (uint256 common)
    {
        uint256 sLen = claimPoint.length;
        if (sLen == 0) return ONE;
        return Packed.eqProductCd(claimPoint, point, point.length - sLen);
    }

    function sharedCommonCd(Statement calldata statement, uint256[] memory point, SharedWeights memory context)
        private
        pure
        returns (uint256 value)
    {
        uint256[] calldata claimPoint = statement.point;
        if (claimPoint.length == 0) return ONE;
        uint256[] memory common = context.common;
        uint256 count = context.commonCount;
        uint256 entryPtr;
        uint256 flags;
        assembly ("memory-safe") {
            let byteLen := shl(5, claimPoint.length)
            let scratch := mload(0x40)
            calldatacopy(scratch, claimPoint.offset, byteLen)
            let h := keccak256(scratch, byteLen)

            let base := add(common, 32)
            let end := add(base, shl(7, count))
            let p := base
            for {} lt(p, end) { p := add(p, 128) } {
                if eq(mload(p), h) { break }
            }
            if eq(p, end) {
                mstore(p, h)
                mstore(add(context, 96), add(count, 1))
            }
            entryPtr := p
            flags := mload(add(p, 96))
        }
        if (statement.isNext) {
            if ((flags & 2) == 0) {
                (uint256 succ, uint256 eqVal) =
                    Poly.nextAndEqCalldata(claimPoint, point, point.length - claimPoint.length);
                assembly ("memory-safe") {
                    mstore(add(entryPtr, 32), eqVal)
                    mstore(add(entryPtr, 64), succ)
                    mstore(add(entryPtr, 96), 3)
                }
                return succ;
            }
            assembly ("memory-safe") {
                value := mload(add(entryPtr, 64))
            }
            return value;
        }
        if ((flags & 1) == 0) {
            value = statementCommonCd(claimPoint, point);
            assembly ("memory-safe") {
                mstore(add(entryPtr, 32), value)
                mstore(add(entryPtr, 96), or(flags, 1))
            }
            return value;
        }
        assembly ("memory-safe") {
            value := mload(add(entryPtr, 32))
        }
    }

    function interleavedSelectorsCd(uint256[] calldata selectors) private pure returns (bool ok) {
        if (selectors.length != 16) return false;
        assembly ("memory-safe") {
            let p := selectors.offset
            let first := calldataload(p)
            ok := iszero(and(first, 15))
            if ok {
                for { let i := 0 } lt(i, 8) { i := add(i, 1) } {
                    let s0 := calldataload(p)
                    let s1 := calldataload(add(p, 32))
                    if or(iszero(eq(s0, add(first, i))), iszero(eq(s1, add(add(first, 8), i)))) {
                        ok := 0
                        break
                    }
                    p := add(p, 64)
                }
            }
        }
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
                uint256[] calldata sels = statement.selectors;
                uint256 firstSel;
                bool consecutive = count >= 4;
                assembly ("memory-safe") {
                    let p := sels.offset
                    firstSel := calldataload(p)
                    if consecutive {
                        let pEnd := add(p, shl(5, count))
                        let expected := add(firstSel, 1)
                        for { p := add(p, 32) } lt(p, pEnd) {
                            p := add(p, 32)
                            expected := add(expected, 1)
                        } {
                            if iszero(eq(calldataload(p), expected)) {
                                consecutive := 0
                                break
                            }
                        }
                    }
                }
                if (consecutive) {
                    inner = Weight.rangeSum(context.selectorCache, point, firstSel, count, depth, context.gammaSquares);
                } else if (interleavedSelectorsCd(statement.selectors)) {
                    inner = interleavedWeight(context, point, firstSel, depth);
                } else {
                    uint256 lastSel;
                    assembly ("memory-safe") {
                        lastSel := calldataload(add(sels.offset, shl(5, sub(count, 1))))
                    }
                    inner = Weight.selector(context.selectorCache, point, lastSel, depth);
                    for (uint256 j = count - 1; j != 0; --j) {
                        uint256 selJ;
                        assembly ("memory-safe") {
                            selJ := calldataload(add(sels.offset, shl(5, sub(j, 1))))
                        }
                        inner = EF.add(Packed.mul(inner, gamma), Weight.selector(context.selectorCache, point, selJ, depth));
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
        uint256[] memory commonBuf;
        assembly ("memory-safe") {
            commonBuf := mload(0x40)
            let words := shl(2, count)
            let byteLen := shl(5, words)
            mstore(commonBuf, words)
            calldatacopy(add(commonBuf, 32), calldatasize(), byteLen)
            mstore(0x40, add(add(commonBuf, 32), byteLen))
        }
        context.common = commonBuf;
        context.gammaSquares[0] = gamma;
        unchecked {
            for (uint256 k = 1; k < 8; ++k) {
                context.gammaSquares[k] = EF.square(context.gammaSquares[k - 1]);
            }
            context.selectorCache = Weight.initialize(depth > 8 ? 8 : depth, point, context.gammaSquares);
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
        uint256[] memory indices;
        assembly ("memory-safe") {
            indices := mload(0x40)
            mstore(indices, qCount)
            mstore(0x40, add(add(indices, 32), shl(5, qCount)))
        }
        unchecked {
            for (uint256 i; i < qCount; ++i) {
                indices[i] = state.sampleIndex(height);
            }
        }
        uint256 primaryOffset = cursor.offset;
        uint256 maxThreeBytes = 3 * (qCount * (width << 2) + _maxMerkleSiblings(qCount, height) * 30);
        uint256 sliceEnd = primaryOffset + maxThreeBytes;
        if (sliceEnd > openings.length) sliceEnd = openings.length;
        bytes32[3] memory roots = [commitments[0].root, commitments[1].root, commitments[2].root];
        uint256 consumed;
        (queries.points, queries.values, consumed) = merkleEngine.openAndFoldThreeBatches(
            openings[primaryOffset:sliceEnd],
            params.fold,
            height,
            params.generator,
            indices,
            roots,
            foldPoint,
            polynomialRandomness
        );
        cursor.offset = primaryOffset + consumed;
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
        if (!Poly.verifyHornerBaseBatch(coefficients, finalQueries.points, finalQueries.values)) revert WhirInvalid();
        (folding[numRounds + 1], target) = Poly.sumcheck(state, transcript, target, config.finalRounds, 2, 0);

        uint256[] memory allPoint;
        assembly ("memory-safe") {
            allPoint := mload(0x40)
            mstore(allPoint, vars)
            mstore(0x40, add(add(allPoint, 32), shl(5, vars)))
        }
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
