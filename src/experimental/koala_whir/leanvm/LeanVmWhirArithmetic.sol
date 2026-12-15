// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {KoalaBearExt5 as EF} from "../field/KoalaBearExt5.sol";
import {KoalaBearPackedField as Packed} from "../field/KoalaBearPackedField.sol";

/// @dev Prepared evaluation of eq([x,x^2,...], point), with x in the base field.
library LeanVmWhirArithmetic {
    uint256 internal constant ONE = uint256(1) << 224;
    uint256 internal constant MODULUS = 2_130_706_433;

    error InvalidEq();

    function prepareBaseEq(uint256[] memory point, uint256 offset, uint256 variables)
        internal
        pure
        returns (uint256[] memory cache)
    {
        if (offset + variables > point.length) revert InvalidEq();
        uint256 pairs = variables >> 1;
        uint256 isOdd = variables & 1;
        uint256 cacheLen = 5 * pairs + (isOdd != 0 ? 3 : 0);
        assembly ("memory-safe") {
            cache := mload(0x40)
            mstore(cache, cacheLen)
            mstore(0x40, add(add(cache, 32), shl(5, cacheLen)))
        }
        unchecked {
            for (uint256 i; i < pairs; ++i) {
                uint256 r = point[offset + (i << 1)];
                uint256 s = point[offset + (i << 1) + 1];
                uint256 rs = Packed.mul(r, s);
                uint256 twiceRs = EF.add(rs, rs);
                uint256 twiceR = EF.add(r, r);
                uint256 twiceS = EF.add(s, s);
                uint256 a = EF.add(EF.sub(EF.sub(ONE, r), s), rs);
                uint256 b = EF.sub(EF.add(twiceR, s), EF.add(ONE, twiceRs));
                uint256 c = EF.sub(EF.add(twiceS, r), EF.add(ONE, twiceRs));
                uint256 d = EF.add(EF.sub(EF.sub(EF.add(twiceRs, twiceRs), twiceR), twiceS), ONE);
                assembly ("memory-safe") {
                    let ptr := add(add(cache, 32), mul(i, 160))
                    let m32 := 0xffffffff
                    mstore(
                        ptr,
                        or(
                            or(shr(224, a), shl(64, and(shr(192, a), m32))),
                            or(shl(128, and(shr(160, a), m32)), shl(192, and(shr(128, a), m32)))
                        )
                    )
                    mstore(
                        add(ptr, 32),
                        or(
                            or(shr(224, b), shl(64, and(shr(192, b), m32))),
                            or(shl(128, and(shr(160, b), m32)), shl(192, and(shr(128, b), m32)))
                        )
                    )
                    mstore(
                        add(ptr, 64),
                        or(
                            or(shr(224, c), shl(64, and(shr(192, c), m32))),
                            or(shl(128, and(shr(160, c), m32)), shl(192, and(shr(128, c), m32)))
                        )
                    )
                    mstore(
                        add(ptr, 96),
                        or(
                            or(shr(224, d), shl(64, and(shr(192, d), m32))),
                            or(shl(128, and(shr(160, d), m32)), shl(192, and(shr(128, d), m32)))
                        )
                    )
                    mstore(
                        add(ptr, 128),
                        or(
                            or(and(shr(96, a), m32), shl(64, and(shr(96, b), m32))),
                            or(shl(128, and(shr(96, c), m32)), shl(192, and(shr(96, d), m32)))
                        )
                    )
                }
            }
            if (isOdd != 0) {
                uint256 r = point[offset + variables - 1];
                uint256 a = EF.sub(ONE, r);
                uint256 b = EF.sub(EF.add(r, r), ONE);
                assembly ("memory-safe") {
                    let ptr := add(add(cache, 32), mul(pairs, 160))
                    let m32 := 0xffffffff
                    mstore(
                        ptr,
                        or(
                            or(shr(224, a), shl(64, and(shr(192, a), m32))),
                            or(shl(128, and(shr(160, a), m32)), shl(192, and(shr(128, a), m32)))
                        )
                    )
                    mstore(
                        add(ptr, 32),
                        or(
                            or(shr(224, b), shl(64, and(shr(192, b), m32))),
                            or(shl(128, and(shr(160, b), m32)), shl(192, and(shr(128, b), m32)))
                        )
                    )
                    mstore(add(ptr, 64), or(and(shr(96, a), m32), shl(64, and(shr(96, b), m32))))
                }
            }
        }
    }

    /// @dev Fused Yul evaluation of eq([x, x^2, ...], point) eliminating per-pair JUMPs,
    /// peeling the first pair, and fusing the odd-tail factor in the same register file.
    function evaluateBaseEq(uint256[] memory cache, uint256 variables, uint256 x) internal pure returns (uint256 out) {
        uint256 pairs = variables >> 1;
        uint256 isOdd = variables & 1;
        if (x >= MODULUS || cache.length != 5 * pairs + (isOdd != 0 ? 3 : 0)) revert InvalidEq();
        assembly ("memory-safe") {
            let M := 0x7f000001
            let laneMask := 0xffffffffffffffff
            let bias := 0x3f800000800000000 // shl(35, M)
            let bias2 := 0x7f000001000000000 // shl(36, M)
            let ptr := add(cache, 32)
            let ptrEnd := add(ptr, mul(pairs, 160))
            let current := x
            let r0
            let r1
            let r2
            let r3
            let r4
            let ae
            let ao

            if pairs {
                // Peeled first pair
                let x2 := mulmod(current, current, M)
                let x3 := mulmod(x2, current, M)
                let next := mulmod(x2, x2, M)
                let low :=
                    add(
                        add(mload(ptr), mul(mload(add(ptr, 32)), current)),
                        add(mul(mload(add(ptr, 64)), x2), mul(mload(add(ptr, 96)), x3))
                    )
                let last :=
                    shr(192, mul(mload(add(ptr, 128)), or(or(x3, shl(64, x2)), or(shl(128, current), shl(192, 1)))))
                r0 := mod(and(low, laneMask), M)
                r1 := mod(and(shr(64, low), laneMask), M)
                r2 := mod(and(shr(128, low), laneMask), M)
                r3 := mod(shr(192, low), M)
                r4 := mod(last, M)
                ae := or(or(shl(128, r0), shl(64, r2)), r4)
                ao := or(shl(64, r1), r3)
                current := next
                ptr := add(ptr, 160)

                for {} lt(ptr, ptrEnd) { ptr := add(ptr, 160) } {
                    x2 := mulmod(current, current, M)
                    x3 := mulmod(x2, current, M)
                    next := mulmod(x2, x2, M)
                    low :=
                        add(
                            add(mload(ptr), mul(mload(add(ptr, 32)), current)),
                            add(mul(mload(add(ptr, 64)), x2), mul(mload(add(ptr, 96)), x3))
                        )
                    last :=
                        shr(
                            192,
                            mul(mload(add(ptr, 128)), or(or(x3, shl(64, x2)), or(shl(128, current), shl(192, 1))))
                        )
                    let o0 := mod(and(low, laneMask), M)
                    let o1 := mod(and(shr(64, low), laneMask), M)
                    let o2 := mod(and(shr(128, low), laneMask), M)
                    let o3 := mod(shr(192, low), M)
                    let o4 := mod(last, M)
                    let be := or(or(shl(128, o0), shl(64, o2)), o4)
                    let bo := or(shl(64, o1), o3)
                    current := next

                    let even := mul(ae, be)
                    let odd := mul(ao, bo)
                    let cross := add(mul(ae, bo), mul(ao, be))
                    let c0 := mul(r0, o0)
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
            }

            if isOdd {
                let low := add(mload(ptrEnd), mul(mload(add(ptrEnd, 32)), current))
                let ab4 := mload(add(ptrEnd, 64))
                let o0 := mod(and(low, laneMask), M)
                let o1 := mod(and(shr(64, low), laneMask), M)
                let o2 := mod(and(shr(128, low), laneMask), M)
                let o3 := mod(shr(192, low), M)
                let o4 := mod(add(and(ab4, laneMask), mul(shr(64, ab4), current)), M)
                switch pairs
                case 0 {
                    r0 := o0
                    r1 := o1
                    r2 := o2
                    r3 := o3
                    r4 := o4
                }
                default {
                    let be := or(or(shl(128, o0), shl(64, o2)), o4)
                    let bo := or(shl(64, o1), o3)
                    let even := mul(ae, be)
                    let odd := mul(ao, bo)
                    let cross := add(mul(ae, bo), mul(ao, be))
                    let c0 := mul(r0, o0)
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
                }
            }

            if or(pairs, isOdd) {
                out := or(or(or(shl(224, r0), shl(192, r1)), or(shl(160, r2), shl(128, r3))), shl(96, r4))
            }
        }
    }

    /// @dev Fused Horner evaluation of `sum_{j=0}^{m-1} g^j * evaluateBaseEq(cache, variables, basePoints[j])`.
    /// Eliminates per-query function hops, intermediate 32-bit packs/unpacks, and `EF.add` calls.
    function evaluateBaseEqHorner(uint256[] memory cache, uint256 variables, uint256[] memory basePoints, uint256 g)
        internal
        pure
        returns (uint256 out)
    {
        uint256 bpLen = basePoints.length;
        if (bpLen == 0) return 0;
        uint256 pairs = variables >> 1;
        uint256 isOdd = variables & 1;
        if (cache.length != 5 * pairs + (isOdd != 0 ? 3 : 0)) revert InvalidEq();
        if (pairs == 0 && isOdd == 0) return 0;

        bool invalidX;
        assembly ("memory-safe") {
            let M := 0x7f000001
            let laneMask := 0xffffffffffffffff
            let mask := 0xffffffff00000000ffffffff00000000ffffffff
            let bias := 0x3f800000800000000 // shl(35, M)
            let bias2 := 0x7f000001000000000 // shl(36, M)

            let sc := mload(0x40)
            mstore(sc, and(shr(96, g), mask))
            mstore(add(sc, 32), and(shr(128, g), mask))
            mstore(add(sc, 64), shr(224, g))

            let cacheStart := add(cache, 32)
            let cacheEnd := add(cacheStart, mul(pairs, 160))
            let bpBase := add(basePoints, 32)
            let bpPtr := add(bpBase, shl(5, bpLen))
            let first := 1

            for {} gt(bpPtr, bpBase) {} {
                bpPtr := sub(bpPtr, 32)
                let current := mload(bpPtr)
                if iszero(lt(current, M)) {
                    invalidX := 1
                    break
                }

                let r0
                let r1
                let r2
                let r3
                let r4
                let ae
                let ao

                if pairs {
                    let ptr := cacheStart
                    let x2 := mulmod(current, current, M)
                    let x3 := mulmod(x2, current, M)
                    let next := mulmod(x2, x2, M)
                    let low :=
                        add(
                            add(mload(ptr), mul(mload(add(ptr, 32)), current)),
                            add(mul(mload(add(ptr, 64)), x2), mul(mload(add(ptr, 96)), x3))
                        )
                    let last :=
                        shr(
                            192,
                            mul(mload(add(ptr, 128)), or(or(x3, shl(64, x2)), or(shl(128, current), shl(192, 1))))
                        )
                    r0 := mod(and(low, laneMask), M)
                    r1 := mod(and(shr(64, low), laneMask), M)
                    r2 := mod(and(shr(128, low), laneMask), M)
                    r3 := mod(shr(192, low), M)
                    r4 := mod(last, M)
                    ae := or(or(shl(128, r0), shl(64, r2)), r4)
                    ao := or(shl(64, r1), r3)
                    current := next
                    ptr := add(ptr, 160)

                    for {} lt(ptr, cacheEnd) { ptr := add(ptr, 160) } {
                        x2 := mulmod(current, current, M)
                        x3 := mulmod(x2, current, M)
                        next := mulmod(x2, x2, M)
                        low :=
                            add(
                                add(mload(ptr), mul(mload(add(ptr, 32)), current)),
                                add(mul(mload(add(ptr, 64)), x2), mul(mload(add(ptr, 96)), x3))
                            )
                        last :=
                            shr(
                                192,
                                mul(mload(add(ptr, 128)), or(or(x3, shl(64, x2)), or(shl(128, current), shl(192, 1))))
                            )
                        let o0 := mod(and(low, laneMask), M)
                        let o1 := mod(and(shr(64, low), laneMask), M)
                        let o2 := mod(and(shr(128, low), laneMask), M)
                        let o3 := mod(shr(192, low), M)
                        let o4 := mod(last, M)
                        let be := or(or(shl(128, o0), shl(64, o2)), o4)
                        let bo := or(shl(64, o1), o3)
                        current := next

                        let even := mul(ae, be)
                        let odd := mul(ao, bo)
                        let cross := add(mul(ae, bo), mul(ao, be))
                        let c0 := mul(r0, o0)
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
                }

                if isOdd {
                    let low := add(mload(cacheEnd), mul(mload(add(cacheEnd, 32)), current))
                    let ab4 := mload(add(cacheEnd, 64))
                    let o0 := mod(and(low, laneMask), M)
                    let o1 := mod(and(shr(64, low), laneMask), M)
                    let o2 := mod(and(shr(128, low), laneMask), M)
                    let o3 := mod(shr(192, low), M)
                    let o4 := mod(add(and(ab4, laneMask), mul(shr(64, ab4), current)), M)
                    switch pairs
                    case 0 {
                        r0 := o0
                        r1 := o1
                        r2 := o2
                        r3 := o3
                        r4 := o4
                    }
                    default {
                        let be := or(or(shl(128, o0), shl(64, o2)), o4)
                        let bo := or(shl(64, o1), o3)
                        let even := mul(ae, be)
                        let odd := mul(ao, bo)
                        let cross := add(mul(ae, bo), mul(ao, be))
                        let c0 := mul(r0, o0)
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
                    }
                }

                // Horner step: h = h * g + (r0..r4)
                switch first
                case 1 {
                    first := 0
                    mstore(add(sc, 96), or(or(shl(128, r0), shl(64, r2)), r4))
                    mstore(add(sc, 128), or(shl(64, r1), r3))
                    mstore(add(sc, 160), r0)
                }
                default {
                    let he := mload(add(sc, 96))
                    let ho := mload(add(sc, 128))
                    let ge := mload(sc)
                    let go := mload(add(sc, 32))
                    let even := mul(he, ge)
                    let odd := mul(ho, go)
                    let cross := add(mul(he, go), mul(ho, ge))
                    let c0 := add(mul(mload(add(sc, 160)), mload(add(sc, 64))), r0)
                    let c1 := add(shr(192, cross), r1)
                    let c2 := add(add(shr(192, even), shr(128, odd)), r2)
                    let c3 := add(and(shr(128, cross), laneMask), r3)
                    let c4 := add(add(and(shr(128, even), laneMask), and(shr(64, odd), laneMask)), r4)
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
                    mstore(add(sc, 96), or(or(shl(128, r0), shl(64, r2)), r4))
                    mstore(add(sc, 128), or(shl(64, r1), r3))
                    mstore(add(sc, 160), r0)
                }
            }

            if iszero(invalidX) {
                let he := mload(add(sc, 96))
                let ho := mload(add(sc, 128))
                let m32 := 0xffffffff
                out := or(
                    or(
                        or(shl(224, mload(add(sc, 160))), shl(192, shr(64, ho))),
                        or(shl(160, and(shr(64, he), m32)), shl(128, and(ho, m32)))
                    ),
                    shl(96, and(he, m32))
                )
            }
        }
        if (invalidX) revert InvalidEq();
    }
}
