// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {KoalaBearExt5 as EF} from "../field/KoalaBearExt5.sol";
import {KoalaBearPackedField as Packed} from "../field/KoalaBearPackedField.sol";

/// @dev One cache belongs to one immutable evaluation point. Canonical packed
/// quintic elements have zero low bits, so bit zero records computed zero values.
library LeanVmWhirWeight {
    uint256 internal constant ONE = uint256(1) << 224;
    uint256 internal constant MAX_CACHE_DEPTH = 10;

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
            cache.nodes = new uint256[](uint256(1) << (depth + 1));
            cache.nodes[1] = ONE | 1;
        }
        uint256 pLen = point.length;
        uint256[] memory omp = new uint256[](pLen);
        unchecked {
            for (uint256 i; i < pLen; ++i) {
                omp[i] = EF.sub(ONE, point[i]);
            }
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
                    uint256 factor = bit == 0 ? oneMinusPoint[depth] : point[depth];
                    out = depth == 0 ? factor : Packed.mul(out, factor);
                    uint256 stored = out | 1;
                    assembly ("memory-safe") { mstore(add(nodesPtr, shl(5, key)), stored) }
                    ++depth;
                }
            }
            for (; depth < count; ++depth) {
                uint256 factor = (index >> (count - depth - 1)) & 1 == 0 ? oneMinusPoint[depth] : point[depth];
                out = depth == 0 ? factor : Packed.mul(out, factor);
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
