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
        bool badScalar;
        uint256 badVal;
        assembly ("memory-safe") {
            let M := 0x7f000001
            let m32 := 0xffffffff
            let p0_0 := shr(224, p0)
            let p0_1 := and(shr(192, p0), m32)
            let p0_2 := and(shr(160, p0), m32)
            let p0_3 := and(shr(128, p0), m32)
            let p0_4 := and(shr(96, p0), m32)
            let halfBytes := shl(5, size)
            let ePtr := add(evaluations, 32)
            let eEnd := add(ePtr, halfBytes)
            let wPtr := add(work, 32)
            for {} lt(ePtr, eEnd) {
                ePtr := add(ePtr, 32)
                wPtr := add(wPtr, 32)
            } {
                let l := mload(ePtr)
                let r := mload(add(ePtr, halfBytes))
                if iszero(lt(l, M)) {
                    badScalar := 1
                    badVal := l
                    break
                }
                if iszero(lt(r, M)) {
                    badScalar := 1
                    badVal := r
                    break
                }
                switch eq(r, l)
                case 1 { mstore(wPtr, shl(224, l)) }
                default {
                    let diff := sub(r, l)
                    if lt(r, l) { diff := add(diff, M) }
                    mstore(
                        wPtr,
                        or(
                            or(
                                or(shl(224, addmod(l, mulmod(p0_0, diff, M), M)), shl(192, mulmod(p0_1, diff, M))),
                                or(shl(160, mulmod(p0_2, diff, M)), shl(128, mulmod(p0_3, diff, M)))
                            ),
                            shl(96, mulmod(p0_4, diff, M))
                        )
                    )
                }
            }
        }
        if (badScalar) revert EF.BaseScalarOutOfRange(badVal);
        unchecked {
            assembly ("memory-safe") {
                let M := 0x7f000001
                let mask := 0xffffffff00000000ffffffff00000000ffffffff
                let laneMask := 0xffffffffffffffff
                let m32 := 0xffffffff
                let bias := 0x3f800000800000000
                let bias2 := 0x7f000001000000000
                let wBase := add(work, 32)
                let pPtr := add(point, 64) // &point[1]
                let pEnd := add(add(point, 32), shl(5, pLen))
                let halfBytes := shl(5, size)
                for {} lt(pPtr, pEnd) { pPtr := add(pPtr, 32) } {
                    halfBytes := shr(1, halfBytes)
                    let pi := mload(pPtr)
                    let be := and(shr(96, pi), mask)
                    let bo := and(shr(128, pi), mask)
                    let b0 := shr(224, pi)
                    let dst := wBase
                    let dstEnd := add(wBase, halfBytes)
                    for {} lt(dst, dstEnd) { dst := add(dst, 32) } {
                        let wj := mload(dst)
                        let wr := mload(add(dst, halfBytes))
                        if iszero(eq(wr, wj)) {
                            let tmp := sub(add(wr, 0x7f0000017f0000017f0000017f0000017f000001000000000000000000000000), wj)
                            let hb :=
                                and(
                                    add(tmp, 0x00ffffff00ffffff00ffffff00ffffff00ffffff000000000000000000000000),
                                    0x8000000080000000800000008000000080000000000000000000000000000000
                                )
                            let a := sub(tmp, mul(shr(31, hb), M))
                            let ae := and(shr(96, a), mask)
                            let ao := and(shr(128, a), mask)
                            let even := mul(ae, be)
                            let odd := mul(ao, bo)
                            let cross := add(mul(ae, bo), mul(ao, be))
                            let c0 := add(mul(shr(224, a), b0), shr(224, wj))
                            let c1 := add(shr(192, cross), and(shr(192, wj), m32))
                            let c2 := add(add(shr(192, even), shr(128, odd)), and(shr(160, wj), m32))
                            let c3 := add(and(shr(128, cross), laneMask), and(shr(128, wj), m32))
                            let c4 :=
                                add(
                                    add(and(shr(128, even), laneMask), and(shr(64, odd), laneMask)),
                                    and(shr(96, wj), m32)
                                )
                            let c5 := and(shr(64, cross), laneMask)
                            let c6 := add(and(shr(64, even), laneMask), and(odd, laneMask))
                            let c7 := and(cross, laneMask)
                            let c8 := and(even, laneMask)
                            let d58 := sub(add(bias, c5), c8)
                            mstore(
                                dst,
                                or(
                                    or(
                                        or(shl(224, mod(add(c0, d58), M)), shl(192, mod(add(c1, c6), M))),
                                        or(
                                            shl(160, mod(add(add(c2, c7), sub(bias2, d58)), M)),
                                            shl(128, mod(add(add(c3, sub(bias, c6)), c8), M))
                                        )
                                    ),
                                    shl(96, mod(add(c4, sub(bias, c7)), M))
                                )
                            )
                        }
                    }
                }
            }
        }
        return work[0];
    }
}
