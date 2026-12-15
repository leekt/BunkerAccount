// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {KoalaBearExt5 as EF} from "../field/KoalaBearExt5.sol";
import {KoalaBearPackedField as Packed} from "../field/KoalaBearPackedField.sol";

/// @dev One cache belongs to one immutable evaluation point. Canonical packed
/// quintic elements have zero low bits, so bit zero records computed zero values.
library LeanVmWhirWeight {
    uint256 internal constant ONE = uint256(1) << 224;
    uint256 internal constant MAX_CACHE_DEPTH = 8;

    error InvalidWeight();

    struct Cache {
        uint256 depth;
        uint256[] nodes;
        uint256[] oneMinusPoint;
        uint256[8] gammaSquaresMinusOne;
        uint256 cachedSuffixDepth;
        uint256 cachedSuffixMaxK;
        uint256[8] cachedSuffixWeights;
    }

    function initialize(uint256 depth, uint256[] memory point, uint256[8] memory gammaSquares)
        internal
        pure
        returns (Cache memory cache)
    {
        if (depth > MAX_CACHE_DEPTH) revert InvalidWeight();
        cache.depth = depth;
        if (depth == 0) {
            cache.nodes = new uint256[](0);
        } else {
            uint256 nodeCount = uint256(1) << (depth + 1);
            uint256[] memory nodes;
            assembly ("memory-safe") {
                nodes := mload(0x40)
                mstore(nodes, nodeCount)
                let byteLen := shl(5, nodeCount)
                calldatacopy(add(nodes, 32), calldatasize(), byteLen)
                mstore(add(nodes, 64), or(shl(224, 1), 1))
                mstore(0x40, add(add(nodes, 32), byteLen))
            }
            cache.nodes = nodes;
        }
        uint256 pLen = point.length;
        uint256[] memory omp;
        assembly ("memory-safe") {
            omp := mload(0x40)
            mstore(omp, pLen)
            let byteLen := shl(5, pLen)
            mstore(0x40, add(add(omp, 32), byteLen))
            let src := add(point, 32)
            let dst := add(omp, 32)
            let end := add(src, byteLen)
            let onePlusP := 0x7f0000027f0000017f0000017f0000017f000001000000000000000000000000
            let bias := 0x00ffffff00ffffff00ffffff00ffffff00ffffff000000000000000000000000
            let highBit := 0x8000000080000000800000008000000080000000000000000000000000000000
            for {} lt(src, end) {
                src := add(src, 32)
                dst := add(dst, 32)
            } {
                let tmp := sub(onePlusP, mload(src))
                let hb := and(add(tmp, bias), highBit)
                mstore(dst, sub(tmp, mul(shr(31, hb), 0x7f000001)))
            }
        }
        unchecked {
            for (uint256 k; k < 8; ++k) {
                cache.gammaSquaresMinusOne[k] = EF.sub(gammaSquares[k], ONE);
            }
        }
        cache.oneMinusPoint = omp;
    }

    /// @dev The binary heap node (1 << depth) + index stores the product of the
    /// selected first depth coordinates. Descendants share these exact factors.
    /// Heap keys stay below the node count by construction, so reads and the
    /// descent writes skip the array bounds checks.
    function selector(Cache memory cache, uint256[] memory point, uint256 index, uint256 count)
        internal
        pure
        returns (uint256 out)
    {
        if (count > point.length || index >= (uint256(1) << count)) revert InvalidWeight();
        uint256 cached = count < cache.depth ? count : cache.depth;
        uint256 depth;
        out = ONE;
        uint256[] memory oneMinusPoint = cache.oneMinusPoint;
        unchecked {
            if (cached != 0) {
                uint256 nodesPtr;
                {
                    uint256[] memory nodes = cache.nodes;
                    assembly ("memory-safe") { nodesPtr := add(nodes, 32) }
                }
                uint256 key = (uint256(1) << cached) + (index >> (count - cached));
                uint256 node;
                assembly ("memory-safe") { node := mload(add(nodesPtr, shl(5, key))) }
                depth = cached;
                while (node == 0) {
                    key >>= 1;
                    --depth;
                    assembly ("memory-safe") { node := mload(add(nodesPtr, shl(5, key))) }
                }
                out = node & ~uint256(1);
                while (depth < cached) {
                    uint256 bit = (index >> (count - depth - 1)) & 1;
                    key = (key << 1) | bit;
                    uint256 factor;
                    assembly ("memory-safe") {
                        let off := add(32, shl(5, depth))
                        switch bit
                        case 0 { factor := mload(add(oneMinusPoint, off)) }
                        default { factor := mload(add(point, off)) }
                    }
                    out = depth == 0 ? factor : Packed.mul(out, factor);
                    uint256 stored = out | 1;
                    assembly ("memory-safe") { mstore(add(nodesPtr, shl(5, key)), stored) }
                    ++depth;
                }
            }
            if (depth < count) {
                assembly ("memory-safe") {
                    let M := 0x7f000001
                    let mask := 0xffffffff00000000ffffffff00000000ffffffff
                    let laneMask := 0xffffffffffffffff
                    let bias := 0x3f800000800000000
                    let bias2 := 0x7f000001000000000
                    let pBase := add(point, 32)
                    let ompBase := add(oneMinusPoint, 32)
                    let shiftBits := sub(sub(count, depth), 1)
                    if iszero(depth) {
                        let bit := and(shr(shiftBits, index), 1)
                        switch bit
                        case 0 { out := mload(ompBase) }
                        default { out := mload(pBase) }
                        depth := 1
                        shiftBits := sub(shiftBits, 1)
                    }
                    if lt(depth, count) {
                        let ae := and(shr(96, out), mask)
                        let ao := and(shr(128, out), mask)
                        let a0 := shr(224, out)
                        let r0
                        let r1
                        let r2
                        let r3
                        let r4
                        for {} lt(depth, count) {
                            depth := add(depth, 1)
                            shiftBits := sub(shiftBits, 1)
                        } {
                            let factor
                            switch and(shr(shiftBits, index), 1)
                            case 0 { factor := mload(add(ompBase, shl(5, depth))) }
                            default { factor := mload(add(pBase, shl(5, depth))) }
                            let be := and(shr(96, factor), mask)
                            let bo := and(shr(128, factor), mask)
                            let even := mul(ae, be)
                            let odd := mul(ao, bo)
                            let cross := add(mul(ae, bo), mul(ao, be))
                            let c0 := mul(a0, shr(224, factor))
                            let c1 := shr(192, cross)
                            let c2 := add(shr(192, even), shr(128, odd))
                            let c3 := and(shr(128, cross), laneMask)
                            let c4 := add(and(shr(128, even), laneMask), and(shr(64, odd), laneMask))
                            let c5 := and(shr(64, cross), laneMask)
                            let c6 := add(and(shr(64, even), laneMask), and(odd, laneMask))
                            let c7 := and(cross, laneMask)
                            let c8 := and(even, laneMask)
                            let d58 := sub(add(bias, c5), c8)
                            r0 := mod(add(c0, d58), M)
                            r1 := mod(add(c1, c6), M)
                            r2 := mod(add(add(c2, c7), sub(bias2, d58)), M)
                            r3 := mod(add(add(c3, sub(bias, c6)), c8), M)
                            r4 := mod(add(c4, sub(bias, c7)), M)
                            ae := or(or(shl(128, r0), shl(64, r2)), r4)
                            ao := or(shl(64, r1), r3)
                            a0 := r0
                        }
                        out := or(or(or(shl(224, r0), shl(192, r1)), or(shl(160, r2), shl(128, r3))), shl(96, r4))
                    }
                }
            }
        }
    }

    /// @dev Sum gamma^i times selector(first+i), using aligned binary intervals.
    /// A full k-bit interval factors into k linear terms; no field division is used.
    function rangeSum(
        Cache memory cache,
        uint256[] memory point,
        uint256 first,
        uint256 count,
        uint256 depth,
        uint256[8] memory gammaSquares
    ) internal pure returns (uint256 sum) {
        if (depth > point.length || depth >= 256 || count >= 256) revert InvalidWeight();
        uint256 limit = uint256(1) << depth;
        if (first > limit || count > limit - first) revert InvalidWeight();
        uint256[8] memory suffixWeights = cache.cachedSuffixWeights;
        unchecked {
            if (cache.cachedSuffixDepth != depth + 1) {
                cache.cachedSuffixDepth = depth + 1;
                cache.cachedSuffixMaxK = 0;
                suffixWeights[0] = ONE;
            }
            uint256 maxK = cache.cachedSuffixMaxK;
            if (count >= 2 && (uint256(1) << maxK) < count) {
                if (maxK == 0) {
                    suffixWeights[1] = EF.add(ONE, Packed.mul(point[depth - 1], cache.gammaSquaresMinusOne[0]));
                    maxK = 1;
                }
                for (uint256 k = maxK + 1; (uint256(1) << k) <= count; ++k) {
                    suffixWeights[k] = Packed.mul(
                        suffixWeights[k - 1],
                        EF.add(ONE, Packed.mul(point[depth - k], cache.gammaSquaresMinusOne[k - 1]))
                    );
                    maxK = k;
                }
                cache.cachedSuffixMaxK = maxK;
            }
            uint256 gammaPower = ONE;
            bool isFirst = true;
            while (count != 0) {
                uint256 k;
                uint256 width = 1;
                while ((width << 1) <= count && (first & ((width << 1) - 1)) == 0) {
                    width <<= 1;
                    ++k;
                }
                uint256 sel = selector(cache, point, first >> k, depth - k);
                uint256 weight = k == 0 ? sel : Packed.mul(sel, suffixWeights[k]);
                count -= width;
                if (isFirst) {
                    sum = weight;
                    isFirst = false;
                    if (count != 0) gammaPower = gammaSquares[k];
                } else {
                    sum = EF.add(sum, Packed.mul(gammaPower, weight));
                    if (count != 0) gammaPower = Packed.mul(gammaPower, gammaSquares[k]);
                }
                first += width;
            }
        }
    }
}
