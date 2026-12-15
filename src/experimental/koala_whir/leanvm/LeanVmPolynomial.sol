// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {KoalaBearExt5 as EF} from "../field/KoalaBearExt5.sol";
import {KoalaBearPackedField as Packed} from "../field/KoalaBearPackedField.sol";
import {LeanVmTranscript as Transcript} from "./LeanVmTranscript.sol";

library LeanVmPolynomial {
    using Transcript for Transcript.State;
    uint256 internal constant ONE = uint256(1) << 224;

    error InvalidPoly();

    function slice(uint256[] memory values, uint256 start, uint256 length)
        internal
        pure
        returns (uint256[] memory out)
    {
        if (start + length > values.length) revert InvalidPoly();
        assembly ("memory-safe") {
            out := mload(0x40)
            let byteLen := shl(5, length)
            mstore(out, length)
            mstore(0x40, add(add(out, 32), byteLen))
            mcopy(add(out, 32), add(add(values, 32), shl(5, start)), byteLen)
        }
    }

    function reverse(uint256[] memory values) internal pure returns (uint256[] memory out) {
        uint256 n = values.length;
        assembly ("memory-safe") {
            out := mload(0x40)
            let byteLen := shl(5, n)
            mstore(out, n)
            let dst := add(out, 32)
            let dstEnd := add(dst, byteLen)
            mstore(0x40, dstEnd)
            let src := add(add(values, 32), byteLen)
            for {} lt(dst, dstEnd) { dst := add(dst, 32) } {
                src := sub(src, 32)
                mstore(dst, mload(src))
            }
        }
    }

    /// @dev Fused Yul repeated squaring: keeps `(ae, ao, a0)` in registers across all `count - 1`
    /// squarings and skips the dead trailing squaring on the last coordinate.
    function expand(uint256 value, uint256 count) internal pure returns (uint256[] memory point) {
        if (count == 0) return new uint256[](0);
        assembly ("memory-safe") {
            point := mload(0x40)
            let byteLen := shl(5, count)
            mstore(point, count)
            mstore(0x40, add(add(point, 32), byteLen))
            let M := 0x7f000001
            let mask := 0xffffffff00000000ffffffff00000000ffffffff
            let laneMask := 0xffffffffffffffff
            let bias := 0x3f800000800000000
            let bias2 := 0x7f000001000000000
            let dst := add(point, 32)
            let last := add(dst, shl(5, sub(count, 1)))
            mstore(dst, value)
            if lt(dst, last) {
                let ae := and(shr(96, value), mask)
                let ao := and(shr(128, value), mask)
                let a0 := shr(224, value)
                for {} lt(dst, last) {} {
                    dst := add(dst, 32)
                    let even := mul(ae, ae)
                    let odd := mul(ao, ao)
                    let cross := shl(1, mul(ae, ao))
                    let c0 := mul(a0, a0)
                    let c1 := shr(192, cross)
                    let c2 := add(shr(192, even), shr(128, odd))
                    let c3 := and(shr(128, cross), laneMask)
                    let c4 := add(and(shr(128, even), laneMask), and(shr(64, odd), laneMask))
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
                    mstore(dst, or(or(or(shl(224, r0), shl(192, r1)), or(shl(160, r2), shl(128, r3))), shl(96, r4)))
                    ae := or(or(shl(128, r0), shl(64, r2)), r4)
                    ao := or(shl(64, r1), r3)
                    a0 := r0
                }
            }
        }
    }

    /// @dev Fused Yul Horner evaluation: unpacks multiplier `value` once, keeps accumulator in
    /// even/odd radix-2^64 lanes across all iterations, and fuses `+ coeffs[i-1]` before `mod M`.
    function horner(uint256[] memory coeffs, uint256 value) internal pure returns (uint256 out) {
        uint256 n = coeffs.length;
        if (n == 0) return 0;
        if (n == 1) return coeffs[0];
        assembly ("memory-safe") {
            let M := 0x7f000001
            let mask := 0xffffffff00000000ffffffff00000000ffffffff
            let laneMask := 0xffffffffffffffff
            let m32 := 0xffffffff
            let bias := 0x3f800000800000000 // shl(35, M)
            let bias2 := 0x7f000001000000000 // shl(36, M)

            let be := and(shr(96, value), mask)
            let bo := and(shr(128, value), mask)
            let b0 := shr(224, value)

            let base := add(coeffs, 32)
            let ptr := add(base, shl(5, sub(n, 1)))
            let cur := mload(ptr)
            let ae := and(shr(96, cur), mask)
            let ao := and(shr(128, cur), mask)
            let a0 := shr(224, cur)

            let r0
            let r1
            let r2
            let r3
            let r4
            for {} gt(ptr, base) {} {
                ptr := sub(ptr, 32)
                let addend := mload(ptr)
                let even := mul(ae, be)
                let odd := mul(ao, bo)
                let cross := add(mul(ae, bo), mul(ao, be))
                let c0 := add(mul(a0, b0), shr(224, addend))
                let c1 := add(shr(192, cross), and(shr(192, addend), m32))
                let c2 := add(add(shr(192, even), shr(128, odd)), and(shr(160, addend), m32))
                let c3 := add(and(shr(128, cross), laneMask), and(shr(128, addend), m32))
                let c4 := add(add(and(shr(128, even), laneMask), and(shr(64, odd), laneMask)), and(shr(96, addend), m32))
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

    /// @dev Pre-unpacks `coeffs` into (even, odd) radix-64 pairs once, then verifies
    /// `hornerBase(coeffs, points[i]) == expected[i]` for all `i` in a single Yul loop.
    function verifyHornerBaseBatch(uint256[] memory coeffs, uint256[] memory points, uint256[] memory expected)
        internal
        pure
        returns (bool ok)
    {
        uint256 n = coeffs.length;
        uint256 qLen = points.length;
        if (qLen != expected.length) revert InvalidPoly();
        if (n == 0 || qLen == 0) return true;
        assembly ("memory-safe") {
            let M := 0x7f000001
            let maskE := 0xffffffff00000000ffffffff00000000ffffffff
            let maskO := 0xffffffff00000000ffffffff
            let laneMask := 0xffffffffffffffff
            let m32 := 0xffffffff

            // Pre-unpack coeffs[0..n-1] into scratch [even_i, odd_i] pairs.
            let scratch := mload(0x40)
            let cSrc := add(coeffs, 32)
            let cEnd := add(cSrc, shl(5, n))
            let dst := scratch
            for {} lt(cSrc, cEnd) {
                cSrc := add(cSrc, 32)
                dst := add(dst, 64)
            } {
                let c := mload(cSrc)
                mstore(dst, and(shr(96, c), maskE))
                mstore(add(dst, 32), and(shr(128, c), maskO))
            }

            let lastPair := sub(dst, 64)
            let pPtr := add(points, 32)
            let ePtr := add(expected, 32)
            let pEnd := add(pPtr, shl(5, qLen))
            ok := 1
            for {} lt(pPtr, pEnd) {
                pPtr := add(pPtr, 32)
                ePtr := add(ePtr, 32)
            } {
                let value := mload(pPtr)
                if iszero(lt(value, M)) {
                    ok := 0
                    break
                }
                let ptr := lastPair
                let even := mload(ptr)
                let odd := mload(add(ptr, 32))
                for { let rem := and(sub(n, 1), 3) } gt(rem, 0) { rem := sub(rem, 1) } {
                    ptr := sub(ptr, 64)
                    even := add(mul(even, value), mload(ptr))
                    odd := add(mul(odd, value), mload(add(ptr, 32)))
                    even := or(
                        or(shl(128, mod(shr(128, even), M)), shl(64, mod(and(shr(64, even), laneMask), M))),
                        mod(and(even, laneMask), M)
                    )
                    odd := or(shl(64, mod(shr(64, odd), M)), mod(and(odd, laneMask), M))
                }
                for {} gt(ptr, scratch) {} {
                    ptr := sub(ptr, 64)
                    even := add(mul(even, value), mload(ptr))
                    odd := add(mul(odd, value), mload(add(ptr, 32)))
                    even := or(
                        or(shl(128, mod(shr(128, even), M)), shl(64, mod(and(shr(64, even), laneMask), M))),
                        mod(and(even, laneMask), M)
                    )
                    odd := or(shl(64, mod(shr(64, odd), M)), mod(and(odd, laneMask), M))

                    ptr := sub(ptr, 64)
                    even := add(mul(even, value), mload(ptr))
                    odd := add(mul(odd, value), mload(add(ptr, 32)))
                    even := or(
                        or(shl(128, mod(shr(128, even), M)), shl(64, mod(and(shr(64, even), laneMask), M))),
                        mod(and(even, laneMask), M)
                    )
                    odd := or(shl(64, mod(shr(64, odd), M)), mod(and(odd, laneMask), M))

                    ptr := sub(ptr, 64)
                    even := add(mul(even, value), mload(ptr))
                    odd := add(mul(odd, value), mload(add(ptr, 32)))
                    even := or(
                        or(shl(128, mod(shr(128, even), M)), shl(64, mod(and(shr(64, even), laneMask), M))),
                        mod(and(even, laneMask), M)
                    )
                    odd := or(shl(64, mod(shr(64, odd), M)), mod(and(odd, laneMask), M))

                    ptr := sub(ptr, 64)
                    even := add(mul(even, value), mload(ptr))
                    odd := add(mul(odd, value), mload(add(ptr, 32)))
                    even := or(
                        or(shl(128, mod(shr(128, even), M)), shl(64, mod(and(shr(64, even), laneMask), M))),
                        mod(and(even, laneMask), M)
                    )
                    odd := or(shl(64, mod(shr(64, odd), M)), mod(and(odd, laneMask), M))
                }
                let out := or(
                    or(
                        or(shl(224, shr(128, even)), shl(192, shr(64, odd))),
                        or(shl(160, and(shr(64, even), m32)), shl(128, and(odd, m32)))
                    ),
                    shl(96, and(even, m32))
                )
                if iszero(eq(out, mload(ePtr))) {
                    ok := 0
                    break
                }
            }
        }
    }

    function sumcheck(
        Transcript.State memory state,
        bytes calldata transcript,
        uint256 target,
        uint256 rounds,
        uint256 degree,
        uint256 powBits
    ) internal pure returns (uint256[] memory point, uint256 finalValue) {
        assembly ("memory-safe") {
            point := mload(0x40)
            mstore(point, rounds)
            mstore(0x40, add(add(point, 32), shl(5, rounds)))
        }
        if (degree == 2) {
            unchecked {
                for (uint256 i; i < rounds; ++i) {
                    (uint256 c0, uint256 c1, uint256 c2) = state.readThreeExtensions(transcript);
                    uint256 sum;
                    assembly ("memory-safe") {
                        let M := 0x7f000001
                        let maskE := 0xffffffff00000000ffffffff00000000ffffffff
                        let maskO := 0xffffffff00000000ffffffff
                        let laneMask := 0xffffffffffffffff
                        let sumE :=
                            add(
                                add(shl(1, and(shr(96, c0), maskE)), and(shr(96, c1), maskE)),
                                and(shr(96, c2), maskE)
                            )
                        let sumO :=
                            add(
                                add(shl(1, and(shr(128, c0), maskO)), and(shr(128, c1), maskO)),
                                and(shr(128, c2), maskO)
                            )
                        sum := or(
                            or(
                                or(shl(224, mod(shr(128, sumE), M)), shl(192, mod(shr(64, sumO), M))),
                                or(
                                    shl(160, mod(and(shr(64, sumE), laneMask), M)),
                                    shl(128, mod(and(sumO, laneMask), M))
                                )
                            ),
                            shl(96, mod(and(sumE, laneMask), M))
                        )
                    }
                    if (sum != target) revert InvalidPoly();
                    state.checkPow(transcript, powBits);
                    uint256 r = state.sample();
                    assembly ("memory-safe") {
                        mstore(add(add(point, 32), shl(5, i)), r)
                    }
                    target = EF.add(c0, Packed.mul(r, EF.add(c1, Packed.mul(r, c2))));
                }
            }
            return (point, target);
        }
        uint256[] memory coeffs;
        assembly ("memory-safe") {
            let len := add(degree, 1)
            coeffs := mload(0x40)
            mstore(coeffs, len)
            mstore(0x40, add(add(coeffs, 32), shl(5, len)))
        }
        unchecked {
            for (uint256 i; i < rounds; ++i) {
                uint256 sum = state.readExtensionSumInto(transcript, coeffs);
                if (sum != target) revert InvalidPoly();
                if (powBits != 0) state.checkPow(transcript, powBits);
                uint256 r = state.sample();
                assembly ("memory-safe") {
                    mstore(add(add(point, 32), shl(5, i)), r)
                }
                target = horner(coeffs, r);
            }
        }
        finalValue = target;
    }

    function next(uint256[] memory x, uint256[] memory y) internal pure returns (uint256 out) {
        uint256 n = x.length;
        if (n != y.length) revert InvalidPoly();
        uint256 prefix = ONE;
        uint256 product = ONE;
        unchecked {
            for (uint256 i; i < n; ++i) {
                uint256 xi = x[i];
                uint256 yi = y[i];
                uint256 xy = Packed.mul(xi, yi);
                uint256 xOnly = EF.sub(xi, xy);
                uint256 yOnly = EF.sub(yi, xy);
                out = EF.add(Packed.mul(xOnly, out), Packed.mul(prefix, yOnly));
                prefix = Packed.mul(prefix, EF.sub(ONE, EF.add(xOnly, yOnly)));
                product = Packed.mul(product, xy);
            }
        }
        out = EF.add(out, product);
    }

    /// @dev The successor recurrence also computes the ordinary equality product.
    function nextAndEq(uint256[] memory x, uint256[] memory y, uint256 offset)
        internal
        pure
        returns (uint256 out, uint256 equality)
    {
        uint256 n = x.length;
        if (offset > y.length || n != y.length - offset) revert InvalidPoly();
        equality = ONE;
        uint256 product = ONE;
        unchecked {
            for (uint256 i; i < n; ++i) {
                uint256 xi = x[i];
                uint256 yi = y[offset + i];
                uint256 xy = Packed.mul(xi, yi);
                uint256 xOnly = EF.sub(xi, xy);
                uint256 yOnly = EF.sub(yi, xy);
                out = EF.add(Packed.mul(xOnly, out), Packed.mul(equality, yOnly));
                equality = Packed.mul(equality, EF.sub(ONE, EF.add(xOnly, yOnly)));
                product = Packed.mul(product, xy);
            }
        }
        out = EF.add(out, product);
    }

    /// @dev Zero-copy calldata variant of nextAndEq for WHIR statement weights.
    function nextAndEqCalldata(uint256[] calldata x, uint256[] memory y, uint256 offset)
        internal
        pure
        returns (uint256 out, uint256 equality)
    {
        uint256 n = x.length;
        if (offset > y.length || n != y.length - offset) revert InvalidPoly();
        if (n == 0) return (ONE, ONE);
        unchecked {
            uint256 x0;
            uint256 y0;
            uint256 xBase;
            uint256 yBase;
            assembly ("memory-safe") {
                xBase := x.offset
                yBase := add(add(y, 32), shl(5, offset))
                x0 := calldataload(xBase)
                y0 := mload(yBase)
            }
            uint256 product = Packed.mul(x0, y0);
            uint256 xOnly0 = EF.sub(x0, product);
            out = EF.sub(y0, product);
            equality = EF.sub(ONE, EF.add(xOnly0, out));
            for (uint256 i = 1; i < n; ++i) {
                uint256 xi;
                uint256 yi;
                assembly ("memory-safe") {
                    let off := shl(5, i)
                    xi := calldataload(add(xBase, off))
                    yi := mload(add(yBase, off))
                }
                uint256 xy = Packed.mul(xi, yi);
                uint256 xOnly = EF.sub(xi, xy);
                uint256 yOnly = EF.sub(yi, xy);
                out = EF.add(Packed.mul(xOnly, out), Packed.mul(equality, yOnly));
                equality = Packed.mul(equality, EF.sub(ONE, EF.add(xOnly, yOnly)));
                product = Packed.mul(product, xy);
            }
            out = EF.add(out, product);
        }
    }

    function coefficients(uint256[] memory values, uint256[] memory point) internal pure returns (uint256 out) {
        uint256 size = values.length;
        uint256 pLen = point.length;
        if (size != (uint256(1) << pLen)) revert InvalidPoly();
        assembly ("memory-safe") {
            let M := 0x7f000001
            let mask := 0xffffffff00000000ffffffff00000000ffffffff
            let laneMask := 0xffffffffffffffff
            let m32 := 0xffffffff
            let bias := 0x3f800000800000000
            let bias2 := 0x7f000001000000000
            let vBase := add(values, 32)
            let pPtr := add(point, 32)
            let pEnd := add(pPtr, shl(5, pLen))
            let halfBytes := shl(5, size)
            for {} lt(pPtr, pEnd) { pPtr := add(pPtr, 32) } {
                halfBytes := shr(1, halfBytes)
                let r := mload(pPtr)
                let be := and(shr(96, r), mask)
                let bo := and(shr(128, r), mask)
                let b0 := shr(224, r)
                let dst := vBase
                let dstEnd := add(vBase, halfBytes)
                for {} lt(dst, dstEnd) { dst := add(dst, 32) } {
                    let addend := mload(dst)
                    let a := mload(add(dst, halfBytes))
                    let ae := and(shr(96, a), mask)
                    let ao := and(shr(128, a), mask)
                    let even := mul(ae, be)
                    let odd := mul(ao, bo)
                    let cross := add(mul(ae, bo), mul(ao, be))
                    let c0 := add(mul(shr(224, a), b0), shr(224, addend))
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
            out := mload(vBase)
        }
    }

    function log2(uint256 value) internal pure returns (uint256 out) {
        if (value == 0 || (value & (value - 1)) != 0) revert InvalidPoly();
        assembly ("memory-safe") {
            if gt(value, 0xffffffff) {
                value := shr(32, value)
                out := 32
            }
            if gt(value, 0xffff) {
                value := shr(16, value)
                out := add(out, 16)
            }
            if gt(value, 0xff) {
                value := shr(8, value)
                out := add(out, 8)
            }
            if gt(value, 0xf) {
                value := shr(4, value)
                out := add(out, 4)
            }
            if gt(value, 3) {
                value := shr(2, value)
                out := add(out, 2)
            }
            if gt(value, 1) { out := add(out, 1) }
        }
    }
}
