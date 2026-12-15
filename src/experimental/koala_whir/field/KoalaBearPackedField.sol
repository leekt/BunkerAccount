// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {KoalaBearExt5} from "./KoalaBearExt5.sol";

library KoalaBearPackedField {
    uint256 internal constant ONE = uint256(1) << 224;

    function add(uint256 a, uint256 b) internal pure returns (uint256) {
        return KoalaBearExt5.add(a, b);
    }

    function sub(uint256 a, uint256 b) internal pure returns (uint256) {
        return KoalaBearExt5.sub(a, b);
    }

    function square(uint256 a) internal pure returns (uint256) {
        return KoalaBearExt5.square(a);
    }

    function mul(uint256 a, uint256 b) internal pure returns (uint256) {
        return KoalaBearExt5.mul(a, b);
    }

    function eq(uint256 a, uint256 pointValue) internal pure returns (uint256 out) {
        assembly ("memory-safe") {
            let M := 0x7f000001
            let mask := 0xffffffff00000000ffffffff00000000ffffffff
            let laneMask := 0xffffffffffffffff
            let m32 := 0xffffffff
            let ae := and(shr(96, a), mask)
            let ao := and(shr(128, a), mask)
            let be := and(shr(96, pointValue), mask)
            let bo := and(shr(128, pointValue), mask)
            let even := mul(ae, be)
            let odd := mul(ao, bo)
            let cross := add(mul(ae, bo), mul(ao, be))
            let c0 := mul(shr(224, a), shr(224, pointValue))
            let c1 := shr(192, cross)
            let c2 := add(shr(192, even), shr(128, odd))
            let c3 := and(shr(128, cross), laneMask)
            let c4 := add(and(shr(128, even), laneMask), and(shr(64, odd), laneMask))
            let c5 := and(shr(64, cross), laneMask)
            let c6 := add(and(shr(64, even), laneMask), and(odd, laneMask))
            let c7 := and(cross, laneMask)
            let c8 := and(even, laneMask)
            let bias := 0x3f800000800000000 // shl(35, M)
            let d58 := sub(add(bias, c5), c8)
            let m0 := add(c0, d58)
            let m1 := add(c1, c6)
            let m2 := add(add(c2, c7), sub(0x7f000001000000000, d58))
            let m3 := add(add(c3, sub(bias, c6)), c8)
            let m4 := add(c4, sub(bias, c7))
            let ab := add(a, pointValue)
            let o0 := mod(sub(add(1, shl(1, m0)), shr(224, ab)), M)
            let o1 := mod(sub(add(shl(1, m1), 0x1fc000004), and(shr(192, ab), m32)), M)
            let o2 := mod(sub(shl(1, m2), and(shr(160, ab), m32)), M)
            let o3 := mod(sub(shl(1, m3), and(shr(128, ab), m32)), M)
            let o4 := mod(sub(shl(1, m4), and(shr(96, ab), m32)), M)
            out := or(or(or(shl(224, o0), shl(192, o1)), or(shl(160, o2), shl(128, o3))), shl(96, o4))
        }
    }

    /// @dev Fused `prod_{k=0}^{n-1} eq(a[aOffset + k], b[k])` keeping accumulator in even/odd radix-64 lanes.
    function eqProductMem(uint256[] memory a, uint256 aOffset, uint256[] memory b, uint256 n)
        internal
        pure
        returns (uint256 out)
    {
        if (n == 0) return ONE;
        assembly ("memory-safe") {
            let M := 0x7f000001
            let mask := 0xffffffff00000000ffffffff00000000ffffffff
            let laneMask := 0xffffffffffffffff
            let m32 := 0xffffffff
            let bias := 0x3f800000800000000 // shl(35, M)
            let bias2 := 0x7f000001000000000 // shl(36, M)

            let aPtr := add(add(a, 32), shl(5, aOffset))
            let bPtr := add(b, 32)
            let bEnd := add(bPtr, shl(5, n))

            let r0
            let r1
            let r2
            let r3
            let r4
            let ae
            let ao

            {
                let x := mload(aPtr)
                let y := mload(bPtr)
                let xe := and(shr(96, x), mask)
                let xo := and(shr(128, x), mask)
                let ye := and(shr(96, y), mask)
                let yo := and(shr(128, y), mask)
                let even := mul(xe, ye)
                let odd := mul(xo, yo)
                let cross := add(mul(xe, yo), mul(xo, ye))
                let c0 := mul(shr(224, x), shr(224, y))
                let c1 := shr(192, cross)
                let c2 := add(shr(192, even), shr(128, odd))
                let c3 := and(shr(128, cross), laneMask)
                let c4 := add(and(shr(128, even), laneMask), and(shr(64, odd), laneMask))
                let c5 := and(shr(64, cross), laneMask)
                let c6 := add(and(shr(64, even), laneMask), and(odd, laneMask))
                let c7 := and(cross, laneMask)
                let c8 := and(even, laneMask)
                let d58 := sub(add(bias, c5), c8)
                let ab := add(x, y)
                r0 := mod(sub(add(1, shl(1, add(c0, d58))), shr(224, ab)), M)
                r1 := mod(sub(add(shl(1, add(c1, c6)), 0x1fc000004), and(shr(192, ab), m32)), M)
                r2 := mod(sub(shl(1, add(add(c2, c7), sub(bias2, d58))), and(shr(160, ab), m32)), M)
                r3 := mod(sub(shl(1, add(add(c3, sub(bias, c6)), c8)), and(shr(128, ab), m32)), M)
                r4 := mod(sub(shl(1, add(c4, sub(bias, c7))), and(shr(96, ab), m32)), M)
                ae := or(or(shl(128, r0), shl(64, r2)), r4)
                ao := or(shl(64, r1), r3)
            }
            aPtr := add(aPtr, 32)
            bPtr := add(bPtr, 32)

            for {} lt(bPtr, bEnd) {
                aPtr := add(aPtr, 32)
                bPtr := add(bPtr, 32)
            } {
                let be
                let bo
                let b0
                {
                    let x := mload(aPtr)
                    let y := mload(bPtr)
                    let xe := and(shr(96, x), mask)
                    let xo := and(shr(128, x), mask)
                    let ye := and(shr(96, y), mask)
                    let yo := and(shr(128, y), mask)
                    let even := mul(xe, ye)
                    let odd := mul(xo, yo)
                    let cross := add(mul(xe, yo), mul(xo, ye))
                    let c0 := mul(shr(224, x), shr(224, y))
                    let c1 := shr(192, cross)
                    let c2 := add(shr(192, even), shr(128, odd))
                    let c3 := and(shr(128, cross), laneMask)
                    let c4 := add(and(shr(128, even), laneMask), and(shr(64, odd), laneMask))
                    let c5 := and(shr(64, cross), laneMask)
                    let c6 := add(and(shr(64, even), laneMask), and(odd, laneMask))
                    let c7 := and(cross, laneMask)
                    let c8 := and(even, laneMask)
                    let d58 := sub(add(bias, c5), c8)
                    let ab := add(x, y)
                    b0 := mod(sub(add(1, shl(1, add(c0, d58))), shr(224, ab)), M)
                    let o1 := mod(sub(add(shl(1, add(c1, c6)), 0x1fc000004), and(shr(192, ab), m32)), M)
                    let o2 := mod(sub(shl(1, add(add(c2, c7), sub(bias2, d58))), and(shr(160, ab), m32)), M)
                    let o3 := mod(sub(shl(1, add(add(c3, sub(bias, c6)), c8)), and(shr(128, ab), m32)), M)
                    let o4 := mod(sub(shl(1, add(c4, sub(bias, c7))), and(shr(96, ab), m32)), M)
                    be := or(or(shl(128, b0), shl(64, o2)), o4)
                    bo := or(shl(64, o1), o3)
                }
                let even := mul(ae, be)
                let odd := mul(ao, bo)
                let cross := add(mul(ae, bo), mul(ao, be))
                let c0 := mul(r0, b0)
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
            }
            out := or(or(or(shl(224, r0), shl(192, r1)), or(shl(160, r2), shl(128, r3))), shl(96, r4))
        }
    }

    /// @dev Fused `prod_{k=0}^{claimPoint.length-1} eq(claimPoint[k], point[offset + k])` for calldata claimPoint.
    function eqProductCd(uint256[] calldata claimPoint, uint256[] memory point, uint256 offset)
        internal
        pure
        returns (uint256 out)
    {
        uint256 n = claimPoint.length;
        if (n == 0) return ONE;
        assembly ("memory-safe") {
            let M := 0x7f000001
            let mask := 0xffffffff00000000ffffffff00000000ffffffff
            let laneMask := 0xffffffffffffffff
            let m32 := 0xffffffff
            let bias := 0x3f800000800000000 // shl(35, M)
            let bias2 := 0x7f000001000000000 // shl(36, M)

            let cPtr := claimPoint.offset
            let cEnd := add(cPtr, shl(5, n))
            let pPtr := add(add(point, 32), shl(5, offset))

            let r0
            let r1
            let r2
            let r3
            let r4
            let ae
            let ao

            {
                let x := calldataload(cPtr)
                let y := mload(pPtr)
                let xe := and(shr(96, x), mask)
                let xo := and(shr(128, x), mask)
                let ye := and(shr(96, y), mask)
                let yo := and(shr(128, y), mask)
                let even := mul(xe, ye)
                let odd := mul(xo, yo)
                let cross := add(mul(xe, yo), mul(xo, ye))
                let c0 := mul(shr(224, x), shr(224, y))
                let c1 := shr(192, cross)
                let c2 := add(shr(192, even), shr(128, odd))
                let c3 := and(shr(128, cross), laneMask)
                let c4 := add(and(shr(128, even), laneMask), and(shr(64, odd), laneMask))
                let c5 := and(shr(64, cross), laneMask)
                let c6 := add(and(shr(64, even), laneMask), and(odd, laneMask))
                let c7 := and(cross, laneMask)
                let c8 := and(even, laneMask)
                let d58 := sub(add(bias, c5), c8)
                let ab := add(x, y)
                r0 := mod(sub(add(1, shl(1, add(c0, d58))), shr(224, ab)), M)
                r1 := mod(sub(add(shl(1, add(c1, c6)), 0x1fc000004), and(shr(192, ab), m32)), M)
                r2 := mod(sub(shl(1, add(add(c2, c7), sub(bias2, d58))), and(shr(160, ab), m32)), M)
                r3 := mod(sub(shl(1, add(add(c3, sub(bias, c6)), c8)), and(shr(128, ab), m32)), M)
                r4 := mod(sub(shl(1, add(c4, sub(bias, c7))), and(shr(96, ab), m32)), M)
                ae := or(or(shl(128, r0), shl(64, r2)), r4)
                ao := or(shl(64, r1), r3)
            }
            cPtr := add(cPtr, 32)
            pPtr := add(pPtr, 32)

            for {} lt(cPtr, cEnd) {
                cPtr := add(cPtr, 32)
                pPtr := add(pPtr, 32)
            } {
                let be
                let bo
                let b0
                {
                    let x := calldataload(cPtr)
                    let y := mload(pPtr)
                    let xe := and(shr(96, x), mask)
                    let xo := and(shr(128, x), mask)
                    let ye := and(shr(96, y), mask)
                    let yo := and(shr(128, y), mask)
                    let even := mul(xe, ye)
                    let odd := mul(xo, yo)
                    let cross := add(mul(xe, yo), mul(xo, ye))
                    let c0 := mul(shr(224, x), shr(224, y))
                    let c1 := shr(192, cross)
                    let c2 := add(shr(192, even), shr(128, odd))
                    let c3 := and(shr(128, cross), laneMask)
                    let c4 := add(and(shr(128, even), laneMask), and(shr(64, odd), laneMask))
                    let c5 := and(shr(64, cross), laneMask)
                    let c6 := add(and(shr(64, even), laneMask), and(odd, laneMask))
                    let c7 := and(cross, laneMask)
                    let c8 := and(even, laneMask)
                    let d58 := sub(add(bias, c5), c8)
                    let ab := add(x, y)
                    b0 := mod(sub(add(1, shl(1, add(c0, d58))), shr(224, ab)), M)
                    let o1 := mod(sub(add(shl(1, add(c1, c6)), 0x1fc000004), and(shr(192, ab), m32)), M)
                    let o2 := mod(sub(shl(1, add(add(c2, c7), sub(bias2, d58))), and(shr(160, ab), m32)), M)
                    let o3 := mod(sub(shl(1, add(add(c3, sub(bias, c6)), c8)), and(shr(128, ab), m32)), M)
                    let o4 := mod(sub(shl(1, add(c4, sub(bias, c7))), and(shr(96, ab), m32)), M)
                    be := or(or(shl(128, b0), shl(64, o2)), o4)
                    bo := or(shl(64, o1), o3)
                }
                let even := mul(ae, be)
                let odd := mul(ao, bo)
                let cross := add(mul(ae, bo), mul(ao, be))
                let c0 := mul(r0, b0)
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
            }
            out := or(or(or(shl(224, r0), shl(192, r1)), or(shl(160, r2), shl(128, r3))), shl(96, r4))
        }
    }
}
