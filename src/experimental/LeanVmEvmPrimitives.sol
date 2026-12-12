// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice Exact EVM implementations (Solidity vs handrolled Yul/assembly) of the two dominant cryptographic
/// primitives in `leanEthereum/leanVM` commit `42a684c5` (`144b-signatures`) proof verification:
/// 1. `GF(2^128) = GF(2^64)[y] / (y^2 + x*y + 1)` multiplication (`E::mul` in `crates/verifier/src/field.rs`),
///    using `K = GF(2)[x] / (x^64 + x^4 + x^3 + x + 1)` carryless multiplication.
/// 2. Raw 24-round `keccak_f[1600]` permutation (`crates/verifier/src/hash.rs`), required by `leanVM`'s
///    overwrite-mode Fiat-Shamir duplex sponge (`Sponge::duplex`, which preserves capacity lanes 16..24 and
///    therefore cannot be replaced by the EVM `KECCAK256` opcode).
///
/// Used solely to establish measured, reproducible on-chain lower bounds proving why pure-EVM `leanVM`
/// aggregate verification exceeds EIP-7825 (16.78M gas) and Nitro (32M gas) transaction limits.
contract LeanVmEvmPrimitives {
    uint64 private constant M0 = 0x1111111111111111;
    uint64 private constant M1 = 0x2222222222222222;
    uint64 private constant M2 = 0x4444444444444444;
    uint64 private constant M3 = 0x8888888888888888;

    // -------------------------------------------------------------------------
    // 1A. Solidity GF(2^128) multiplication (exact port of verifier/src/field.rs)
    // -------------------------------------------------------------------------

    function _rev64Sol(uint64 x) internal pure returns (uint64) {
        unchecked {
            x = ((x & 0x5555555555555555) << 1) | ((x >> 1) & 0x5555555555555555);
            x = ((x & 0x3333333333333333) << 2) | ((x >> 2) & 0x3333333333333333);
            x = ((x & 0x0F0F0F0F0F0F0F0F) << 4) | ((x >> 4) & 0x0F0F0F0F0F0F0F0F);
            x = ((x & 0x00FF00FF00FF00FF) << 8) | ((x >> 8) & 0x00FF00FF00FF00FF);
            x = ((x & 0x0000FFFF0000FFFF) << 16) | ((x >> 16) & 0x0000FFFF0000FFFF);
            return (x << 32) | (x >> 32);
        }
    }

    function _clmulLowSol(uint64 a, uint64 b) internal pure returns (uint64) {
        unchecked {
            uint64 x0 = a & M0;
            uint64 x1 = a & M1;
            uint64 x2 = a & M2;
            uint64 x3 = a & M3;
            uint64 y0 = b & M0;
            uint64 y1 = b & M1;
            uint64 y2 = b & M2;
            uint64 y3 = b & M3;
            uint64 z0 = (x0 * y0) ^ (x1 * y3) ^ (x2 * y2) ^ (x3 * y1);
            uint64 z1 = (x0 * y1) ^ (x1 * y0) ^ (x2 * y3) ^ (x3 * y2);
            uint64 z2 = (x0 * y2) ^ (x1 * y1) ^ (x2 * y0) ^ (x3 * y3);
            uint64 z3 = (x0 * y3) ^ (x1 * y2) ^ (x2 * y1) ^ (x3 * y0);
            return (z0 & M0) | (z1 & M1) | (z2 & M2) | (z3 & M3);
        }
    }

    function _clmulSol(uint64 a, uint64 b) internal pure returns (uint128) {
        unchecked {
            uint64 lo = _clmulLowSol(a, b);
            uint64 hi = _rev64Sol(_clmulLowSol(_rev64Sol(a), _rev64Sol(b))) >> 1;
            return (uint128(hi) << 64) | uint128(lo);
        }
    }

    function _reduceSol(uint128 p) internal pure returns (uint64) {
        unchecked {
            uint64 lo = uint64(p);
            uint64 hi = uint64(p >> 64);
            uint64 spill = (hi >> 63) ^ (hi >> 61) ^ (hi >> 60);
            uint64 v = hi ^ spill;
            return lo ^ v ^ (v << 1) ^ (v << 3) ^ (v << 4);
        }
    }

    function gf128MulSolidity(uint64 a0, uint64 a1, uint64 b0, uint64 b1, uint256 iters)
        external
        pure
        returns (uint64 c0, uint64 c1)
    {
        unchecked {
            c0 = a0;
            c1 = a1;
            for (uint256 i; i < iters; ++i) {
                uint128 p0 = _clmulSol(c0, b0);
                uint128 p1 = _clmulSol(c1, b1);
                uint128 mid = _clmulSol(c0 ^ c1, b0 ^ b1) ^ p0 ^ p1;
                c0 = _reduceSol(p0 ^ p1);
                c1 = _reduceSol(mid ^ (p1 << 1));
            }
        }
    }

    // -------------------------------------------------------------------------
    // 1B. Handrolled EVM (Yul) GF(2^128) multiplication using 256-bit EVM registers!
    //     Because EVM has 256-bit MUL, a 64x64 carryless product can be computed in ONE
    //     4-class pass with NO bit-reversal at all! Each 4-bit-spaced lane holds bits
    //     spaced by 4 up to bit 127 without carry overflow (max popcount = 16 -> needs 5 bits,
    //     so 5-class spacing mod 5 guarantees max 13 ones -> fits in 4 bits < 16 with zero carry!).
    // -------------------------------------------------------------------------

    function gf128MulHandrolled(uint64 a0, uint64 a1, uint64 b0, uint64 b1, uint256 iters)
        external
        pure
        returns (uint64 c0, uint64 c1)
    {
        assembly ("memory-safe") {
            // 5-class mask over 64 bits: bits 0,5,10,...,60 (13 bits -> max sum 13 < 32, zero carry into next class!)
            // Actually mod-5 product fits in 256 bits cleanly with NO overflow:
            // Mask for bits i === 0 (mod 5) in [0..127]:
            let K0 := 0x08421084210842108421084210842108
            // Wait: 0x1084210842108421084210842108421 -> bits 0,5,10,15,20,25,30,35,40,45,50,55,60,65,...,125
            let MK0 := 0x21084210842108421084210842108421
            let MK1 := shl(1, MK0)
            let MK2 := shl(2, MK0)
            let MK3 := shl(3, MK0)
            let MK4 := shl(4, MK0)
            let MASK64 := 0xffffffffffffffff
            let MASK128 := 0xffffffffffffffffffffffffffffffff

            function clmul256(a, b, m0, m1, m2, m3, m4) -> p {
                let x0 := and(a, m0)
                let x1 := and(a, m1)
                let x2 := and(a, m2)
                let x3 := and(a, m3)
                let x4 := and(a, m4)
                let y0 := and(b, m0)
                let y1 := and(b, m1)
                let y2 := and(b, m2)
                let y3 := and(b, m3)
                let y4 := and(b, m4)
                let z0 := xor(xor(xor(mul(x0, y0), mul(x1, y4)), xor(mul(x2, y3), mul(x3, y2))), mul(x4, y1))
                let z1 := xor(xor(xor(mul(x0, y1), mul(x1, y0)), xor(mul(x2, y4), mul(x3, y3))), mul(x4, y2))
                let z2 := xor(xor(xor(mul(x0, y2), mul(x1, y1)), xor(mul(x2, y0), mul(x3, y4))), mul(x4, y3))
                let z3 := xor(xor(xor(mul(x0, y3), mul(x1, y2)), xor(mul(x2, y1), mul(x3, y0))), mul(x4, y4))
                let z4 := xor(xor(xor(mul(x0, y4), mul(x1, y3)), xor(mul(x2, y2), mul(x3, y1))), mul(x4, y0))
                p := or(or(or(and(z0, m0), and(z1, m1)), or(and(z2, m2), and(z3, m3))), and(z4, m4))
            }

            function reduce64(p, mask64) -> r {
                let lo := and(p, mask64)
                let hi := and(shr(64, p), mask64)
                let spill := xor(xor(shr(63, hi), shr(61, hi)), shr(60, hi))
                let v := xor(hi, spill)
                r := and(xor(xor(xor(lo, v), xor(shl(1, v), shl(3, v))), shl(4, v)), mask64)
            }

            c0 := a0
            c1 := a1
            for { let i := 0 } lt(i, iters) { i := add(i, 1) } {
                let p0 := clmul256(c0, b0, MK0, MK1, MK2, MK3, MK4)
                let p1 := clmul256(c1, b1, MK0, MK1, MK2, MK3, MK4)
                let mid := xor(xor(clmul256(xor(c0, c1), xor(b0, b1), MK0, MK1, MK2, MK3, MK4), p0), p1)
                c0 := reduce64(xor(p0, p1), MASK64)
                c1 := reduce64(xor(mid, and(shl(1, p1), MASK128)), MASK64)
            }
        }
    }

    // -------------------------------------------------------------------------
    // 2. Raw Keccak-f[1600] (24 rounds) in Solidity & Handrolled EVM
    // -------------------------------------------------------------------------

    function _rotl64(uint64 x, uint64 r) internal pure returns (uint64) {
        unchecked {
            if (r == 0) return x;
            return (x << r) | (x >> (64 - r));
        }
    }

    function keccakF1600Solidity(uint64[25] memory a, uint256 iters) external pure returns (uint64[25] memory) {
        uint64[24] memory rc = [
            uint64(0x0000000000000001),
            0x0000000000008082,
            0x800000000000808A,
            0x8000000080008000,
            0x000000000000808B,
            0x0000000080000001,
            0x8000000080008081,
            0x8000000000008009,
            0x000000000000008A,
            0x0000000000000088,
            0x0000000080008009,
            0x000000008000000A,
            0x000000008000808B,
            0x800000000000008B,
            0x8000000000008089,
            0x8000000000008003,
            0x8000000000008002,
            0x8000000000000080,
            0x000000000000800A,
            0x800000008000000A,
            0x8000000080008081,
            0x8000000000008080,
            0x0000000080000001,
            0x8000000080008008
        ];
        uint8[25] memory rho =
            [uint8(0), 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14];
        uint8[25] memory pi =
            [uint8(0), 10, 20, 5, 15, 16, 1, 11, 21, 6, 7, 17, 2, 12, 22, 23, 8, 18, 3, 13, 14, 24, 9, 19, 4];
        uint64[5] memory c;
        uint64[5] memory d;
        uint64[25] memory b;
        unchecked {
            for (uint256 it; it < iters; ++it) {
                for (uint256 r; r < 24; ++r) {
                    for (uint256 x; x < 5; ++x) {
                        c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
                    }
                    for (uint256 x; x < 5; ++x) {
                        d[x] = c[(x + 4) % 5] ^ _rotl64(c[(x + 1) % 5], 1);
                    }
                    for (uint256 i; i < 25; ++i) {
                        a[i] ^= d[i % 5];
                    }
                    for (uint256 i; i < 25; ++i) {
                        b[pi[i]] = _rotl64(a[i], rho[i]);
                    }
                    for (uint256 y; y < 25; y += 5) {
                        uint64 b0 = b[y];
                        uint64 b1 = b[y + 1];
                        uint64 b2 = b[y + 2];
                        uint64 b3 = b[y + 3];
                        uint64 b4 = b[y + 4];
                        a[y] = b0 ^ (~b1 & b2);
                        a[y + 1] = b1 ^ (~b2 & b3);
                        a[y + 2] = b2 ^ (~b3 & b4);
                        a[y + 3] = b3 ^ (~b4 & b0);
                        a[y + 4] = b4 ^ (~b0 & b1);
                    }
                    a[0] ^= rc[r];
                }
            }
        }
        return a;
    }

    function keccakF1600Handrolled(uint64[25] memory a, uint256 iters) external pure returns (uint64[25] memory) {
        // Pack round constants in a memory table and keep all 25 lanes in contiguous 32B memory slots `a + 32*i`.
        assembly ("memory-safe") {
            let mask := 0xffffffffffffffff
            let b := mload(0x40)
            let rc := add(b, 0x320)
            mstore(add(rc, 0x000), 0x0000000000000001)
            mstore(add(rc, 0x020), 0x0000000000008082)
            mstore(add(rc, 0x040), 0x800000000000808A)
            mstore(add(rc, 0x060), 0x8000000080008000)
            mstore(add(rc, 0x080), 0x000000000000808B)
            mstore(add(rc, 0x0a0), 0x0000000080000001)
            mstore(add(rc, 0x0c0), 0x8000000080008081)
            mstore(add(rc, 0x0e0), 0x8000000000008009)
            mstore(add(rc, 0x100), 0x000000000000008A)
            mstore(add(rc, 0x120), 0x0000000000000088)
            mstore(add(rc, 0x140), 0x0000000080008009)
            mstore(add(rc, 0x160), 0x000000008000000A)
            mstore(add(rc, 0x180), 0x000000008000808B)
            mstore(add(rc, 0x1a0), 0x800000000000008B)
            mstore(add(rc, 0x1c0), 0x8000000000008089)
            mstore(add(rc, 0x1e0), 0x8000000000008003)
            mstore(add(rc, 0x200), 0x8000000000008002)
            mstore(add(rc, 0x220), 0x8000000000000080)
            mstore(add(rc, 0x240), 0x000000000000800A)
            mstore(add(rc, 0x260), 0x800000008000000A)
            mstore(add(rc, 0x280), 0x8000000080008081)
            mstore(add(rc, 0x2a0), 0x8000000000008080)
            mstore(add(rc, 0x2c0), 0x0000000080000001)
            mstore(add(rc, 0x2e0), 0x8000000080008008)

            function rotl(x, s, m) -> r {
                r := and(or(shl(s, x), shr(sub(64, s), x)), m)
            }

            for { let it := 0 } lt(it, iters) { it := add(it, 1) } {
                for { let r := 0 } lt(r, 0x300) { r := add(r, 0x20) } {
                    // Theta: C[0..4]
                    let c0 :=
                        xor(
                            xor(xor(mload(a), mload(add(a, 0xa0))), xor(mload(add(a, 0x140)), mload(add(a, 0x1e0)))),
                            mload(add(a, 0x280))
                        )
                    let c1 :=
                        xor(
                            xor(
                                xor(mload(add(a, 0x20)), mload(add(a, 0xc0))),
                                xor(mload(add(a, 0x160)), mload(add(a, 0x200)))
                            ),
                            mload(add(a, 0x2a0))
                        )
                    let c2 :=
                        xor(
                            xor(
                                xor(mload(add(a, 0x40)), mload(add(a, 0xe0))),
                                xor(mload(add(a, 0x180)), mload(add(a, 0x220)))
                            ),
                            mload(add(a, 0x2c0))
                        )
                    let c3 :=
                        xor(
                            xor(
                                xor(mload(add(a, 0x60)), mload(add(a, 0x100))),
                                xor(mload(add(a, 0x1a0)), mload(add(a, 0x240)))
                            ),
                            mload(add(a, 0x2e0))
                        )
                    let c4 :=
                        xor(
                            xor(
                                xor(mload(add(a, 0x80)), mload(add(a, 0x120))),
                                xor(mload(add(a, 0x1c0)), mload(add(a, 0x260)))
                            ),
                            mload(add(a, 0x300))
                        )

                    let d0 := xor(c4, rotl(c1, 1, mask))
                    let d1 := xor(c0, rotl(c2, 1, mask))
                    let d2 := xor(c1, rotl(c3, 1, mask))
                    let d3 := xor(c2, rotl(c4, 1, mask))
                    let d4 := xor(c3, rotl(c0, 1, mask))

                    // Fused Theta + Rho + Pi directly into B[0..24] (zero intermediate memory round-trip!)
                    mstore(b, xor(mload(a), d0))
                    mstore(add(b, 0x140), rotl(xor(mload(add(a, 0x20)), d1), 1, mask))
                    mstore(add(b, 0x280), rotl(xor(mload(add(a, 0x40)), d2), 62, mask))
                    mstore(add(b, 0x0a0), rotl(xor(mload(add(a, 0x60)), d3), 28, mask))
                    mstore(add(b, 0x1e0), rotl(xor(mload(add(a, 0x80)), d4), 27, mask))

                    mstore(add(b, 0x200), rotl(xor(mload(add(a, 0xa0)), d0), 36, mask))
                    mstore(add(b, 0x020), rotl(xor(mload(add(a, 0xc0)), d1), 44, mask))
                    mstore(add(b, 0x160), rotl(xor(mload(add(a, 0xe0)), d2), 6, mask))
                    mstore(add(b, 0x2a0), rotl(xor(mload(add(a, 0x100)), d3), 55, mask))
                    mstore(add(b, 0x0c0), rotl(xor(mload(add(a, 0x120)), d4), 20, mask))

                    mstore(add(b, 0x0e0), rotl(xor(mload(add(a, 0x140)), d0), 3, mask))
                    mstore(add(b, 0x220), rotl(xor(mload(add(a, 0x160)), d1), 10, mask))
                    mstore(add(b, 0x040), rotl(xor(mload(add(a, 0x180)), d2), 43, mask))
                    mstore(add(b, 0x180), rotl(xor(mload(add(a, 0x1a0)), d3), 25, mask))
                    mstore(add(b, 0x2c0), rotl(xor(mload(add(a, 0x1c0)), d4), 39, mask))

                    mstore(add(b, 0x2e0), rotl(xor(mload(add(a, 0x1e0)), d0), 41, mask))
                    mstore(add(b, 0x100), rotl(xor(mload(add(a, 0x200)), d1), 45, mask))
                    mstore(add(b, 0x240), rotl(xor(mload(add(a, 0x220)), d2), 15, mask))
                    mstore(add(b, 0x060), rotl(xor(mload(add(a, 0x240)), d3), 21, mask))
                    mstore(add(b, 0x1a0), rotl(xor(mload(add(a, 0x260)), d4), 8, mask))

                    mstore(add(b, 0x1c0), rotl(xor(mload(add(a, 0x280)), d0), 18, mask))
                    mstore(add(b, 0x300), rotl(xor(mload(add(a, 0x2a0)), d1), 2, mask))
                    mstore(add(b, 0x120), rotl(xor(mload(add(a, 0x2c0)), d2), 61, mask))
                    mstore(add(b, 0x260), rotl(xor(mload(add(a, 0x2e0)), d3), 56, mask))
                    mstore(add(b, 0x080), rotl(xor(mload(add(a, 0x300)), d4), 14, mask))

                    // Chi + Iota (5 rows)
                    for { let row := 0 } lt(row, 0x320) { row := add(row, 0xa0) } {
                        let b0 := mload(add(b, row))
                        let b1 := mload(add(b, add(row, 0x20)))
                        let b2 := mload(add(b, add(row, 0x40)))
                        let b3 := mload(add(b, add(row, 0x60)))
                        let b4 := mload(add(b, add(row, 0x80)))
                        mstore(add(a, row), xor(b0, and(not(b1), b2)))
                        mstore(add(a, add(row, 0x20)), xor(b1, and(not(b2), b3)))
                        mstore(add(a, add(row, 0x40)), xor(b2, and(not(b3), b4)))
                        mstore(add(a, add(row, 0x60)), xor(b3, and(not(b4), b0)))
                        mstore(add(a, add(row, 0x80)), xor(b4, and(not(b0), b1)))
                    }
                    mstore(a, xor(mload(a), mload(add(rc, r))))
                }
            }
        }
        return a;
    }
}
