// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {KoalaBearExt5 as EF} from "../field/KoalaBearExt5.sol";
import {KoalaBearPackedField as Packed} from "../field/KoalaBearPackedField.sol";

/// @dev Callers validate all inputs as canonical packed quintic elements.
library LeanVmPackedPolynomial {
    uint256 internal constant ONE = uint256(1) << 224;
    uint256 internal constant MODULUS = 2_130_706_433;

    function eqPolynomial(uint256[] memory p, uint256[] memory q) internal pure returns (uint256 acc) {
        uint256 n = p.length;
        require(n == q.length, "LEN");
        acc = ONE;
        unchecked {
            for (uint256 i; i < n; ++i) {
                acc = Packed.mul(acc, Packed.eq(p[i], q[i]));
            }
        }
    }

    function eqPolynomialSuffix(uint256[] memory p, uint256 pOffset, uint256[] memory q)
        internal
        pure
        returns (uint256 acc)
    {
        uint256 n = q.length;
        require(pOffset + n <= p.length, "LEN");
        if (n == 0) return ONE;
        unchecked {
            acc = Packed.eq(p[pOffset], q[0]);
            for (uint256 i = 1; i < n; ++i) {
                acc = Packed.mul(acc, Packed.eq(p[pOffset + i], q[i]));
            }
        }
    }

    function eqPolynomialSuffixCd(uint256[] calldata p, uint256 pOffset, uint256[] calldata q)
        internal
        pure
        returns (uint256 acc)
    {
        uint256 n = q.length;
        require(pOffset + n <= p.length, "LEN");
        acc = ONE;
        unchecked {
            for (uint256 i; i < n; ++i) {
                acc = Packed.mul(acc, Packed.eq(p[pOffset + i], q[i]));
            }
        }
    }

    /// @dev Base-field inputs make the first fold a scalar-extension product.
    function evaluateBaseHypercube(uint256[] memory evaluations, uint256[] memory point)
        internal
        pure
        returns (uint256)
    {
        uint256 size = evaluations.length;
        uint256 pLen = point.length;
        require(size != 0 && (size & (size - 1)) == 0, "BAD_EVALS");
        require(size == (uint256(1) << pLen), "DIM");
        if (size == 1) return EF.fromBase(evaluations[0]);
        size >>= 1;
        uint256[] memory work = new uint256[](size);
        uint256 p0 = point[0];
        unchecked {
            for (uint256 j; j < size; ++j) {
                uint256 l = evaluations[j];
                uint256 r = evaluations[j + size];
                if (l >= MODULUS) revert EF.BaseScalarOutOfRange(l);
                if (r >= MODULUS) revert EF.BaseScalarOutOfRange(r);
                if (r == l) {
                    work[j] = l << 224;
                } else {
                    uint256 diff = r >= l ? r - l : r + MODULUS - l;
                    work[j] = EF.add(l << 224, EF.mulBaseUnchecked(p0, diff));
                }
            }
            for (uint256 i = 1; i < pLen; ++i) {
                size >>= 1;
                uint256 pi = point[i];
                for (uint256 j; j < size; ++j) {
                    uint256 wj = work[j];
                    uint256 wr = work[j + size];
                    if (wr != wj) {
                        work[j] = EF.add(wj, Packed.mul(pi, EF.sub(wr, wj)));
                    }
                }
            }
        }
        return work[0];
    }
}
