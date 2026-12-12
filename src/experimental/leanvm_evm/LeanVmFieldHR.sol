// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice Ultra-optimized Handrolled EVM (Yul) field arithmetic for leanVM 144b-signatures:
///   K = GF(2)[x] / (x^64 + x^4 + x^3 + x + 1)
///   E = K[y] / (y^2 + x*y + 1), packed into a SINGLE uint256 as `c0 | (c1 << 128)`.
///
/// Key EVM 256-bit SIMD optimizations:
///   - E::add(a, b) = xor(a, b) (3 gas!)
///   - E::mul(a, b): 5-class packed 256-bit dual product computes BOTH p0=clmul(a0,b0) and
///     mid=clmul(a0,b1)^clmul(a1,b0) in ONE 25-MUL pass (max bit sum 26 < 32, zero cross-half carry),
///     plus 4-class 60-bit + 4-bit fixup for p1=clmul(a1,b1) (16 MULs -> 41 MULs total vs 75 in v1!),
///     followed by 256-bit SIMD dual reduction `reduce64Pair`.
///   - E::mulK(a, k): 4-class 256-bit SIMD computes BOTH a0*k and a1*k in ONE 16-MUL pass!
///   - K::mul(a, b): 4-class 60-bit + 4-bit fixup (16 MULs vs 25 in v1!).
///   - E::square(a): 256-bit SIMD dual bit-spread + dual reduction.
library LeanVmFieldHR {
    uint256 internal constant E_ZERO = 0;
    uint256 internal constant E_ONE = 1;
    uint256 internal constant E_GEN = 2;

    uint256 internal constant MASK64 = 0xffffffffffffffff;
    uint256 internal constant MASK128 = 0xffffffffffffffffffffffffffffffff;
    uint256 internal constant MASK64_BOTH = 0x0000000000000000ffffffffffffffff0000000000000000ffffffffffffffff;
    uint256 internal constant ONE_BOTH = 0x0000000000000000000000000000000100000000000000000000000000000001;
    uint256 internal constant SEVEN_BOTH = 0x0000000000000000000000000000000700000000000000000000000000000007;
    uint256 internal constant F_BOTH = 0x0000000000000000000000000000000f0000000000000000000000000000000f;

    // 5-class masks for packed dual 64-bit operands (c0 in [0..63], c1 in [128..191])
    uint256 internal constant MB0 = 0x0000000000000000108421084210842100000000000000001084210842108421;
    uint256 internal constant MB1 = 0x0000000000000000210842108421084200000000000000002108421084210842;
    uint256 internal constant MB2 = 0x0000000000000000421084210842108400000000000000004210842108421084;
    uint256 internal constant MB3 = 0x0000000000000000842108421084210800000000000000008421084210842108;
    uint256 internal constant MB4 = 0x0000000000000000084210842108421000000000000000000842108421084210;

    // 5-class output masks for packed dual 128-bit products
    uint256 internal constant M256_0 = 0x2108421084210842108421084210842121084210842108421084210842108421;
    uint256 internal constant M256_1 = 0x4210842108421084210842108421084242108421084210842108421084210842;
    uint256 internal constant M256_2 = 0x8421084210842108421084210842108484210842108421084210842108421084;
    uint256 internal constant M256_3 = 0x0842108421084210842108421084210808421084210842108421084210842108;
    uint256 internal constant M256_4 = 0x1084210842108421084210842108421010842108421084210842108421084210;

    // 4-class masks for 60-bit x 64-bit carryless product (max bit sum = 15 < 16, zero carry!)
    uint256 internal constant M4_0_60 = 0x0111111111111111;
    uint256 internal constant M4_1_60 = 0x0222222222222222;
    uint256 internal constant M4_2_60 = 0x0444444444444444;
    uint256 internal constant M4_3_60 = 0x0888888888888888;
    uint256 internal constant M4_0_64 = 0x1111111111111111;
    uint256 internal constant M4_1_64 = 0x2222222222222222;
    uint256 internal constant M4_2_64 = 0x4444444444444444;
    uint256 internal constant M4_3_64 = 0x8888888888888888;
    uint256 internal constant M4_0_128 = 0x11111111111111111111111111111111;
    uint256 internal constant M4_1_128 = 0x22222222222222222222222222222222;
    uint256 internal constant M4_2_128 = 0x44444444444444444444444444444444;
    uint256 internal constant M4_3_128 = 0x88888888888888888888888888888888;

    // 4-class dual masks for E::mulK SIMD
    uint256 internal constant M4_0_60_BOTH = 0x0000000000000000011111111111111100000000000000000111111111111111;
    uint256 internal constant M4_1_60_BOTH = 0x0000000000000000022222222222222200000000000000000222222222222222;
    uint256 internal constant M4_2_60_BOTH = 0x0000000000000000044444444444444400000000000000000444444444444444;
    uint256 internal constant M4_3_60_BOTH = 0x0000000000000000088888888888888800000000000000000888888888888888;
    uint256 internal constant M4_0_256 = 0x1111111111111111111111111111111111111111111111111111111111111111;
    uint256 internal constant M4_1_256 = 0x2222222222222222222222222222222222222222222222222222222222222222;
    uint256 internal constant M4_2_256 = 0x4444444444444444444444444444444444444444444444444444444444444444;
    uint256 internal constant M4_3_256 = 0x8888888888888888888888888888888888888888888888888888888888888888;

    function pack(uint64 c0, uint64 c1) internal pure returns (uint256 r) {
        assembly ("memory-safe") {
            r := or(and(c0, 0xffffffffffffffff), shl(128, and(c1, 0xffffffffffffffff)))
        }
    }

    function unpack(uint256 a) internal pure returns (uint64 c0, uint64 c1) {
        assembly ("memory-safe") {
            c0 := and(a, 0xffffffffffffffff)
            c1 := and(shr(128, a), 0xffffffffffffffff)
        }
    }

    function eAdd(uint256 a, uint256 b) internal pure returns (uint256 r) {
        assembly ("memory-safe") {
            r := xor(a, b)
        }
    }

    function kMul(uint64 a, uint64 b) internal pure returns (uint64 r) {
        assembly ("memory-safe") {
            let x0 := and(a, M4_0_60)
            let x1 := and(a, M4_1_60)
            let x2 := and(a, M4_2_60)
            let x3 := and(a, M4_3_60)
            let y := and(b, M4_0_64)
            let z0 := mul(x0, y)
            let z1 := mul(x1, y)
            let z2 := mul(x2, y)
            let z3 := mul(x3, y)
            y := and(b, M4_1_64)
            z1 := xor(z1, mul(x0, y))
            z2 := xor(z2, mul(x1, y))
            z3 := xor(z3, mul(x2, y))
            z0 := xor(z0, mul(x3, y))
            y := and(b, M4_2_64)
            z2 := xor(z2, mul(x0, y))
            z3 := xor(z3, mul(x1, y))
            z0 := xor(z0, mul(x2, y))
            z1 := xor(z1, mul(x3, y))
            y := and(b, M4_3_64)
            z3 := xor(z3, mul(x0, y))
            z0 := xor(z0, mul(x1, y))
            z1 := xor(z1, mul(x2, y))
            z2 := xor(z2, mul(x3, y))
            let p := or(or(and(z0, M4_0_128), and(z1, M4_1_128)), or(and(z2, M4_2_128), and(z3, M4_3_128)))
            let hi4 := shr(60, a)
            if hi4 {
                p := xor(p, mul(and(hi4, 1), shl(60, b)))
                p := xor(p, mul(and(shr(1, hi4), 1), shl(61, b)))
                p := xor(p, mul(and(shr(2, hi4), 1), shl(62, b)))
                p := xor(p, mul(and(shr(3, hi4), 1), shl(63, b)))
            }
            let lo := and(p, MASK64)
            let hi := and(shr(64, p), MASK64)
            let spill := xor(xor(shr(63, hi), shr(61, hi)), shr(60, hi))
            let v := xor(hi, spill)
            r := and(xor(xor(xor(lo, v), xor(shl(1, v), shl(3, v))), shl(4, v)), MASK64)
        }
    }

    function kSquare(uint64 a) internal pure returns (uint64 r) {
        assembly ("memory-safe") {
            let x := a
            x := and(or(x, shl(32, x)), 0x00000000ffffffff00000000ffffffff)
            x := and(or(x, shl(16, x)), 0x0000ffff0000ffff0000ffff0000ffff)
            x := and(or(x, shl(8, x)), 0x00ff00ff00ff00ff00ff00ff00ff00ff)
            x := and(or(x, shl(4, x)), 0x0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f)
            x := and(or(x, shl(2, x)), 0x33333333333333333333333333333333)
            let p := and(or(x, shl(1, x)), 0x55555555555555555555555555555555)
            let lo := and(p, MASK64)
            let hi := shr(64, p)
            let spill := xor(xor(shr(63, hi), shr(61, hi)), shr(60, hi))
            let v := xor(hi, spill)
            r := and(xor(xor(xor(lo, v), xor(shl(1, v), shl(3, v))), shl(4, v)), MASK64)
        }
    }

    function kInv(uint64 a) internal pure returns (uint64) {
        unchecked {
            uint64 t1 = a;
            uint64 t2 = kMul(kSquare(t1), t1);
            uint64 t3 = kMul(kSquare(t2), t1);
            uint64 t6 = kMul(_kSqN(t3, 3), t3);
            uint64 t12 = kMul(_kSqN(t6, 6), t6);
            uint64 t24 = kMul(_kSqN(t12, 12), t12);
            uint64 t48 = kMul(_kSqN(t24, 24), t24);
            uint64 t60 = kMul(_kSqN(t48, 12), t12);
            uint64 t63 = kMul(_kSqN(t60, 3), t3);
            return kSquare(t63);
        }
    }

    function _kSqN(uint64 v, uint256 n) private pure returns (uint64) {
        unchecked {
            for (uint256 i; i < n; ++i) {
                v = kSquare(v);
            }
            return v;
        }
    }

    /// @notice Packed GF(2^128) multiplication: 41 MULs total + 256-bit SIMD reduction (zero stack spills).
    function eMul(uint256 a, uint256 b) internal pure returns (uint256 r) {
        assembly ("memory-safe") {
            if iszero(or(iszero(a), iszero(b))) {
                // Pass 1: 5-class dual product -> p0 (low 128) | mid (high 128) in 25 MULs (<=12 stack slots!)
                let p0_mid
                {
                    let x0 := and(a, MB0)
                    let x1 := and(a, MB1)
                    let x2 := and(a, MB2)
                    let x3 := and(a, MB3)
                    let x4 := and(a, MB4)
                    let y := and(b, MB0)
                    let z0 := mul(x0, y)
                    let z1 := mul(x1, y)
                    let z2 := mul(x2, y)
                    let z3 := mul(x3, y)
                    let z4 := mul(x4, y)
                    y := and(b, MB1)
                    z1 := xor(z1, mul(x0, y))
                    z2 := xor(z2, mul(x1, y))
                    z3 := xor(z3, mul(x2, y))
                    z4 := xor(z4, mul(x3, y))
                    z0 := xor(z0, mul(x4, y))
                    y := and(b, MB2)
                    z2 := xor(z2, mul(x0, y))
                    z3 := xor(z3, mul(x1, y))
                    z4 := xor(z4, mul(x2, y))
                    z0 := xor(z0, mul(x3, y))
                    z1 := xor(z1, mul(x4, y))
                    y := and(b, MB3)
                    z3 := xor(z3, mul(x0, y))
                    z4 := xor(z4, mul(x1, y))
                    z0 := xor(z0, mul(x2, y))
                    z1 := xor(z1, mul(x3, y))
                    z2 := xor(z2, mul(x4, y))
                    y := and(b, MB4)
                    z4 := xor(z4, mul(x0, y))
                    z0 := xor(z0, mul(x1, y))
                    z1 := xor(z1, mul(x2, y))
                    z2 := xor(z2, mul(x3, y))
                    z3 := xor(z3, mul(x4, y))
                    p0_mid := or(
                        or(or(and(z0, M256_0), and(z1, M256_1)), or(and(z2, M256_2), and(z3, M256_3))),
                        and(z4, M256_4)
                    )
                }

                // Pass 2: 4-class p1 = clmul(a1, b1) in 16 MULs (+ 4-bit fixup, <=10 stack slots!)
                let p1 := 0
                {
                    let a1 := shr(128, a)
                    let b1 := shr(128, b)
                    if iszero(or(iszero(a1), iszero(b1))) {
                        let u0 := and(a1, M4_0_60)
                        let u1 := and(a1, M4_1_60)
                        let u2 := and(a1, M4_2_60)
                        let u3 := and(a1, M4_3_60)
                        let v := and(b1, M4_0_64)
                        let w0 := mul(u0, v)
                        let w1 := mul(u1, v)
                        let w2 := mul(u2, v)
                        let w3 := mul(u3, v)
                        v := and(b1, M4_1_64)
                        w1 := xor(w1, mul(u0, v))
                        w2 := xor(w2, mul(u1, v))
                        w3 := xor(w3, mul(u2, v))
                        w0 := xor(w0, mul(u3, v))
                        v := and(b1, M4_2_64)
                        w2 := xor(w2, mul(u0, v))
                        w3 := xor(w3, mul(u1, v))
                        w0 := xor(w0, mul(u2, v))
                        w1 := xor(w1, mul(u3, v))
                        v := and(b1, M4_3_64)
                        w3 := xor(w3, mul(u0, v))
                        w0 := xor(w0, mul(u1, v))
                        w1 := xor(w1, mul(u2, v))
                        w2 := xor(w2, mul(u3, v))
                        p1 := or(or(and(w0, M4_0_128), and(w1, M4_1_128)), or(and(w2, M4_2_128), and(w3, M4_3_128)))
                        let hi4 := shr(60, a1)
                        if hi4 {
                            p1 := xor(p1, mul(and(hi4, 1), shl(60, b1)))
                            p1 := xor(p1, mul(and(shr(1, hi4), 1), shl(61, b1)))
                            p1 := xor(p1, mul(and(shr(2, hi4), 1), shl(62, b1)))
                            p1 := xor(p1, mul(and(shr(3, hi4), 1), shl(63, b1)))
                        }
                    }
                }

                // Combine (p0 ^ p1) | ((mid ^ (p1 << 1)) << 128) and reduce both halves in SIMD!
                let both := xor(p0_mid, or(p1, shl(129, p1)))
                let lo := and(both, MASK64_BOTH)
                let hi := and(shr(64, both), MASK64_BOTH)
                let spill :=
                    xor(xor(and(shr(63, hi), ONE_BOTH), and(shr(61, hi), SEVEN_BOTH)), and(shr(60, hi), F_BOTH))
                let v := xor(hi, spill)
                r := and(xor(xor(xor(lo, v), xor(shl(1, v), shl(3, v))), shl(4, v)), MASK64_BOTH)
            }
        }
    }

    /// @notice Packed E * K multiplication in ONE 16-MUL 256-bit SIMD pass (zero stack spills)!
    function eMulK(uint256 a, uint64 k) internal pure returns (uint256 r) {
        assembly ("memory-safe") {
            if iszero(or(iszero(a), iszero(k))) {
                let both
                {
                    let x0 := and(a, M4_0_60_BOTH)
                    let x1 := and(a, M4_1_60_BOTH)
                    let x2 := and(a, M4_2_60_BOTH)
                    let x3 := and(a, M4_3_60_BOTH)
                    let y := and(k, M4_0_64)
                    let z0 := mul(x0, y)
                    let z1 := mul(x1, y)
                    let z2 := mul(x2, y)
                    let z3 := mul(x3, y)
                    y := and(k, M4_1_64)
                    z1 := xor(z1, mul(x0, y))
                    z2 := xor(z2, mul(x1, y))
                    z3 := xor(z3, mul(x2, y))
                    z0 := xor(z0, mul(x3, y))
                    y := and(k, M4_2_64)
                    z2 := xor(z2, mul(x0, y))
                    z3 := xor(z3, mul(x1, y))
                    z0 := xor(z0, mul(x2, y))
                    z1 := xor(z1, mul(x3, y))
                    y := and(k, M4_3_64)
                    z3 := xor(z3, mul(x0, y))
                    z0 := xor(z0, mul(x1, y))
                    z1 := xor(z1, mul(x2, y))
                    z2 := xor(z2, mul(x3, y))
                    both := or(or(and(z0, M4_0_256), and(z1, M4_1_256)), or(and(z2, M4_2_256), and(z3, M4_3_256)))
                }

                // Top 4 bits of a0 (bits 60..63) and a1 (bits 188..191)
                let h0 := and(shr(60, a), 0xf)
                if h0 {
                    both := xor(both, mul(and(h0, 1), shl(60, k)))
                    both := xor(both, mul(and(shr(1, h0), 1), shl(61, k)))
                    both := xor(both, mul(and(shr(2, h0), 1), shl(62, k)))
                    both := xor(both, mul(and(shr(3, h0), 1), shl(63, k)))
                }
                let h1 := shr(188, a)
                if h1 {
                    both := xor(both, mul(and(h1, 1), shl(188, k)))
                    both := xor(both, mul(and(shr(1, h1), 1), shl(189, k)))
                    both := xor(both, mul(and(shr(2, h1), 1), shl(190, k)))
                    both := xor(both, mul(and(shr(3, h1), 1), shl(191, k)))
                }

                let lo := and(both, MASK64_BOTH)
                let hi := and(shr(64, both), MASK64_BOTH)
                let spill :=
                    xor(xor(and(shr(63, hi), ONE_BOTH), and(shr(61, hi), SEVEN_BOTH)), and(shr(60, hi), F_BOTH))
                let v := xor(hi, spill)
                r := and(xor(xor(xor(lo, v), xor(shl(1, v), shl(3, v))), shl(4, v)), MASK64_BOTH)
            }
        }
    }

    /// @notice Packed GF(2^128) squaring in 256-bit SIMD!
    function eSquare(uint256 a) internal pure returns (uint256 r) {
        assembly ("memory-safe") {
            let x := a
            x := and(or(x, shl(32, x)), 0x00000000ffffffff00000000ffffffff00000000ffffffff00000000ffffffff)
            x := and(or(x, shl(16, x)), 0x0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff)
            x := and(or(x, shl(8, x)), 0x00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff)
            x := and(or(x, shl(4, x)), 0x0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f)
            x := and(or(x, shl(2, x)), 0x3333333333333333333333333333333333333333333333333333333333333333)
            let s := and(or(x, shl(1, x)), 0x5555555555555555555555555555555555555555555555555555555555555555)
            let s1 := shr(128, s)
            let both := xor(and(s, MASK128), or(s1, shl(129, s1)))
            let lo := and(both, MASK64_BOTH)
            let hi := and(shr(64, both), MASK64_BOTH)
            let spill := xor(xor(and(shr(63, hi), ONE_BOTH), and(shr(61, hi), SEVEN_BOTH)), and(shr(60, hi), F_BOTH))
            let v := xor(hi, spill)
            r := and(xor(xor(xor(lo, v), xor(shl(1, v), shl(3, v))), shl(4, v)), MASK64_BOTH)
        }
    }

    function ePow(uint256 base, uint64 exp) internal pure returns (uint256 out) {
        unchecked {
            out = E_ONE;
            uint256 b = base;
            uint64 n = exp;
            while (n != 0) {
                if ((n & 1) != 0) {
                    out = eMul(out, b);
                }
                b = eSquare(b);
                n >>= 1;
            }
        }
    }

    function eInv(uint256 a) internal pure returns (uint256) {
        uint256 m;
        assembly ("memory-safe") {
            let c0 := and(a, MASK64)
            let c1 := shr(128, a)
            // times_x(c1) = (c1 << 1) ^ ((c1 >> 63) * 0x1b)
            let txc := and(xor(shl(1, c1), mul(shr(63, c1), 0x1b)), MASK64)
            m := or(xor(c0, txc), shl(128, c1))
        }
        uint256 norm = eMul(a, m);
        uint64 normInv = kInv(uint64(norm));
        return eMulK(m, normInv);
    }

    function readLe64(bytes memory data, uint256 offset) internal pure returns (uint64 w) {
        assembly ("memory-safe") {
            let v := mload(add(add(data, 0x20), offset))
            // top 8 bytes of v are bytes[offset..offset+8] in big-endian; reverse 8 bytes to little-endian u64
            let b := shr(192, v)
            b := or(shl(32, and(b, 0xffffffff)), shr(32, b))
            b := or(shl(16, and(b, 0x0000ffff0000ffff)), and(shr(16, b), 0x0000ffff0000ffff))
            w := or(shl(8, and(b, 0x00ff00ff00ff00ff)), and(shr(8, b), 0x00ff00ff00ff00ff))
        }
    }

    function readScalar(bytes memory data, uint256 offset) internal pure returns (uint256 e) {
        assembly ("memory-safe") {
            let v := mload(add(add(data, 0x20), offset))
            // First 8 bytes -> c0 (LE), next 8 bytes -> c1 (LE)
            let b0 := shr(192, v)
            b0 := or(shl(32, and(b0, 0xffffffff)), shr(32, b0))
            b0 := or(shl(16, and(b0, 0x0000ffff0000ffff)), and(shr(16, b0), 0x0000ffff0000ffff))
            let c0 := or(shl(8, and(b0, 0x00ff00ff00ff00ff)), and(shr(8, b0), 0x00ff00ff00ff00ff))

            let b1 := and(shr(128, v), 0xffffffffffffffff)
            b1 := or(shl(32, and(b1, 0xffffffff)), shr(32, b1))
            b1 := or(shl(16, and(b1, 0x0000ffff0000ffff)), and(shr(16, b1), 0x0000ffff0000ffff))
            let c1 := or(shl(8, and(b1, 0x00ff00ff00ff00ff)), and(shr(8, b1), 0x00ff00ff00ff00ff))

            e := or(c0, shl(128, c1))
        }
    }

    function toLe64(uint64 x) internal pure returns (uint64 w) {
        assembly ("memory-safe") {
            let b := and(x, 0xffffffffffffffff)
            b := or(shl(32, and(b, 0xffffffff)), shr(32, b))
            b := or(shl(16, and(b, 0x0000ffff0000ffff)), and(shr(16, b), 0x0000ffff0000ffff))
            w := or(shl(8, and(b, 0x00ff00ff00ff00ff)), and(shr(8, b), 0x00ff00ff00ff00ff))
        }
    }

    function digestFromHalves(uint256 lo, uint256 hi) internal pure returns (bytes32 d) {
        uint64 w0 = toLe64(uint64(lo));
        uint64 w1 = toLe64(uint64(lo >> 128));
        uint64 w2 = toLe64(uint64(hi));
        uint64 w3 = toLe64(uint64(hi >> 128));
        assembly ("memory-safe") {
            d := or(or(shl(192, w0), shl(128, w1)), or(shl(64, w2), w3))
        }
    }

    function digestWords(bytes32 d) internal pure returns (uint64 w0, uint64 w1, uint64 w2, uint64 w3) {
        w0 = toLe64(uint64(uint256(d) >> 192));
        w1 = toLe64(uint64(uint256(d) >> 128));
        w2 = toLe64(uint64(uint256(d) >> 64));
        w3 = toLe64(uint64(uint256(d)));
    }
}
