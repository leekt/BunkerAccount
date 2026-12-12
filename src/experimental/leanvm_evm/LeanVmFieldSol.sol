// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice Pure Solidity (zero assembly) field arithmetic and raw keccak_f[1600]
/// matching leanVM 144b-signatures (`crates/verifier/src/field.rs` and `hash.rs`) bit-for-bit.
/// Uses packed `uint256` = `uint256(c0) | (uint256(c1) << 128)` for `E`.
library LeanVmFieldSol {
    uint64 private constant M0 = 0x1111111111111111;
    uint64 private constant M1 = 0x2222222222222222;
    uint64 private constant M2 = 0x4444444444444444;
    uint64 private constant M3 = 0x8888888888888888;

    uint256 internal constant E_ZERO = 0;
    uint256 internal constant E_ONE = 1;
    uint256 internal constant E_GEN = 2;

    function pack(uint64 c0, uint64 c1) internal pure returns (uint256) {
        return uint256(c0) | (uint256(c1) << 128);
    }

    function unpack(uint256 a) internal pure returns (uint64 c0, uint64 c1) {
        c0 = uint64(a);
        c1 = uint64(a >> 128);
    }

    function eAdd(uint256 a, uint256 b) internal pure returns (uint256) {
        return a ^ b;
    }

    function _rev64(uint64 x) private pure returns (uint64) {
        unchecked {
            x = ((x & 0x5555555555555555) << 1) | ((x >> 1) & 0x5555555555555555);
            x = ((x & 0x3333333333333333) << 2) | ((x >> 2) & 0x3333333333333333);
            x = ((x & 0x0F0F0F0F0F0F0F0F) << 4) | ((x >> 4) & 0x0F0F0F0F0F0F0F0F);
            x = ((x & 0x00FF00FF00FF00FF) << 8) | ((x >> 8) & 0x00FF00FF00FF00FF);
            x = ((x & 0x0000FFFF0000FFFF) << 16) | ((x >> 16) & 0x0000FFFF0000FFFF);
            return (x << 32) | (x >> 32);
        }
    }

    function _clmulLow(uint64 a, uint64 b) private pure returns (uint64) {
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

    function _clmul(uint64 a, uint64 b) private pure returns (uint128) {
        unchecked {
            uint64 lo = _clmulLow(a, b);
            uint64 hi = _rev64(_clmulLow(_rev64(a), _rev64(b))) >> 1;
            return (uint128(hi) << 64) | uint128(lo);
        }
    }

    function _spread(uint64 a) private pure returns (uint128) {
        unchecked {
            uint128 x = uint128(a);
            x = (x | (x << 32)) & 0x00000000FFFFFFFF00000000FFFFFFFF;
            x = (x | (x << 16)) & 0x0000FFFF0000FFFF0000FFFF0000FFFF;
            x = (x | (x << 8)) & 0x00FF00FF00FF00FF00FF00FF00FF00FF;
            x = (x | (x << 4)) & 0x0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F;
            x = (x | (x << 2)) & 0x33333333333333333333333333333333;
            return (x | (x << 1)) & 0x55555555555555555555555555555555;
        }
    }

    function _reduce(uint128 p) private pure returns (uint64) {
        unchecked {
            uint64 lo = uint64(p);
            uint64 hi = uint64(p >> 64);
            uint64 spill = (hi >> 63) ^ (hi >> 61) ^ (hi >> 60);
            uint64 v = hi ^ spill;
            return lo ^ v ^ (v << 1) ^ (v << 3) ^ (v << 4);
        }
    }

    function kMul(uint64 a, uint64 b) internal pure returns (uint64) {
        return _reduce(_clmul(a, b));
    }

    function kSquare(uint64 a) internal pure returns (uint64) {
        return _reduce(_spread(a));
    }

    function _kSqN(uint64 v, uint256 n) private pure returns (uint64) {
        unchecked {
            for (uint256 i; i < n; ++i) {
                v = kSquare(v);
            }
            return v;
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

    function eMul(uint256 a, uint256 b) internal pure returns (uint256) {
        unchecked {
            if (a == 0 || b == 0) return 0;
            uint64 a0 = uint64(a);
            uint64 a1 = uint64(a >> 128);
            uint64 b0 = uint64(b);
            uint64 b1 = uint64(b >> 128);
            uint128 p0 = _clmul(a0, b0);
            uint128 p1 = _clmul(a1, b1);
            uint128 mid = _clmul(a0 ^ a1, b0 ^ b1) ^ p0 ^ p1;
            uint64 c0 = _reduce(p0 ^ p1);
            uint64 c1 = _reduce(mid ^ (p1 << 1));
            return uint256(c0) | (uint256(c1) << 128);
        }
    }

    function eMulK(uint256 a, uint64 k) internal pure returns (uint256) {
        unchecked {
            if (a == 0 || k == 0) return 0;
            uint64 c0 = kMul(uint64(a), k);
            uint64 c1 = kMul(uint64(a >> 128), k);
            return uint256(c0) | (uint256(c1) << 128);
        }
    }

    function eSquare(uint256 a) internal pure returns (uint256) {
        unchecked {
            uint128 s0 = _spread(uint64(a));
            uint128 s1 = _spread(uint64(a >> 128));
            uint64 c0 = _reduce(s0 ^ s1);
            uint64 c1 = _reduce(s1 << 1);
            return uint256(c0) | (uint256(c1) << 128);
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
        unchecked {
            uint64 c0 = uint64(a);
            uint64 c1 = uint64(a >> 128);
            uint64 txc = (c1 << 1) ^ ((c1 >> 63) == 1 ? uint64(0x1B) : uint64(0));
            uint256 m = pack(c0 ^ txc, c1);
            uint256 norm = eMul(a, m);
            return eMulK(m, kInv(uint64(norm)));
        }
    }

    function _rotl64(uint64 x, uint64 r) private pure returns (uint64) {
        unchecked {
            if (r == 0) return x;
            return (x << r) | (x >> (64 - r));
        }
    }

    function keccakF1600(uint64[25] memory a) internal pure {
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

    function readLe64(bytes memory data, uint256 offset) internal pure returns (uint64 w) {
        unchecked {
            w = uint64(uint8(data[offset])) | (uint64(uint8(data[offset + 1])) << 8)
                | (uint64(uint8(data[offset + 2])) << 16) | (uint64(uint8(data[offset + 3])) << 24)
                | (uint64(uint8(data[offset + 4])) << 32) | (uint64(uint8(data[offset + 5])) << 40)
                | (uint64(uint8(data[offset + 6])) << 48) | (uint64(uint8(data[offset + 7])) << 56);
        }
    }

    function readScalar(bytes memory data, uint256 offset) internal pure returns (uint256) {
        return pack(readLe64(data, offset), readLe64(data, offset + 8));
    }

    function toLe64(uint64 x) internal pure returns (uint64) {
        unchecked {
            x = (x << 32) | (x >> 32);
            x = ((x & 0x0000FFFF0000FFFF) << 16) | ((x >> 16) & 0x0000FFFF0000FFFF);
            return ((x & 0x00FF00FF00FF00FF) << 8) | ((x >> 8) & 0x00FF00FF00FF00FF);
        }
    }

    function digestFromHalves(uint256 lo, uint256 hi) internal pure returns (bytes32) {
        uint64 w0 = toLe64(uint64(lo));
        uint64 w1 = toLe64(uint64(lo >> 128));
        uint64 w2 = toLe64(uint64(hi));
        uint64 w3 = toLe64(uint64(hi >> 128));
        return bytes32((uint256(w0) << 192) | (uint256(w1) << 128) | (uint256(w2) << 64) | uint256(w3));
    }

    function digestWords(bytes32 d) internal pure returns (uint64 w0, uint64 w1, uint64 w2, uint64 w3) {
        uint256 v = uint256(d);
        w0 = toLe64(uint64(v >> 192));
        w1 = toLe64(uint64(v >> 128));
        w2 = toLe64(uint64(v >> 64));
        w3 = toLe64(uint64(v));
    }
}
