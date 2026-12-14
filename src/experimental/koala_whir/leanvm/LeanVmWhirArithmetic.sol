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
        cache = new uint256[](5 * pairs + (isOdd != 0 ? 2 : 0));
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
                cache[5 * pairs] = EF.sub(ONE, r);
                cache[5 * pairs + 1] = EF.sub(EF.add(r, r), ONE);
            }
        }
    }

    /// @dev Fused Yul evaluation of eq([x, x^2, ...], point) eliminating per-pair JUMPs,
    /// peeling the first pair, and using precomputed odd-tail coefficients.
    function evaluateBaseEq(uint256[] memory cache, uint256 variables, uint256 x) internal pure returns (uint256 out) {
        uint256 pairs = variables >> 1;
        uint256 isOdd = variables & 1;
        if (x >= MODULUS || cache.length != 5 * pairs + (isOdd != 0 ? 2 : 0)) revert InvalidEq();
        uint256 current = x;
        if (pairs != 0) {
            assembly ("memory-safe") {
                let M := 0x7f000001
                let laneMask := 0xffffffffffffffff
                let m32 := 0xffffffff
                let bias := 0x7f0000010000000000 // shl(40, M)
                let ptr := add(cache, 32)
                let ptrEnd := add(ptr, mul(pairs, 160))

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
                let r0 := mod(and(low, laneMask), M)
                let r1 := mod(and(shr(64, low), laneMask), M)
                let r2 := mod(and(shr(128, low), laneMask), M)
                let r3 := mod(shr(192, low), M)
                let r4 := mod(last, M)
                let accLow := or(or(r0, shl(64, r1)), or(shl(128, r2), shl(192, r3)))
                let accRev := or(or(r4, shl(64, r3)), or(shl(128, r2), shl(192, r1)))
                let acc4 := r4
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
                    let bLow := or(or(o0, shl(64, o1)), or(shl(128, o2), shl(192, o3)))
                    let bRev := or(or(o4, shl(64, o3)), or(shl(128, o2), shl(192, o1)))
                    current := next

                    let c4 := add(shr(192, mul(accLow, or(shr(64, bLow), shl(192, o4)))), mul(acc4, o0))
                    let pLow := mul(accLow, bLow)
                    let pHigh := mul(accRev, bRev)
                    let c0 := and(pLow, laneMask)
                    let c1 := and(shr(64, pLow), laneMask)
                    let c2 := and(shr(128, pLow), laneMask)
                    let c3 := shr(192, pLow)
                    let c5 := shr(192, pHigh)
                    let c6 := and(shr(128, pHigh), laneMask)
                    let c7 := and(shr(64, pHigh), laneMask)
                    let c8 := and(pHigh, laneMask)
                    r0 := mod(add(add(c0, c5), sub(bias, c8)), M)
                    r1 := mod(add(c1, c6), M)
                    r2 := mod(add(add(add(c2, sub(bias, c5)), c7), c8), M)
                    r3 := mod(add(add(c3, sub(bias, c6)), c8), M)
                    r4 := mod(add(c4, sub(bias, c7)), M)
                    accLow := or(or(r0, shl(64, r1)), or(shl(128, r2), shl(192, r3)))
                    accRev := or(or(r4, shl(64, r3)), or(shl(128, r2), shl(192, r1)))
                    acc4 := r4
                }

                out := or(
                    or(
                        or(shl(224, and(accLow, m32)), shl(192, and(shr(64, accLow), m32))),
                        or(shl(160, and(shr(128, accLow), m32)), shl(128, shr(192, accLow)))
                    ),
                    shl(96, acc4)
                )
            }
        }
        if (isOdd != 0) {
            uint256 term = EF.add(cache[5 * pairs], EF.mulBaseUnchecked(cache[5 * pairs + 1], current));
            out = pairs == 0 ? term : Packed.mul(out, term);
        }
    }
}
