// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {KoalaBearExt5 as EF} from "../field/KoalaBearExt5.sol";
import {KoalaBearPackedField as Packed} from "../field/KoalaBearPackedField.sol";

/// @dev Dimension-four/five EQ weights and row dots over the quintic field.
/// Coordinates and row coefficients must already be canonical. Row bytes are
/// BE-u32 scalars, with five consecutive scalars per extension-field value.
library LeanVmWhirFolding {
    error InvalidFold();

    function prepare16(uint256[] memory point, bool baseLeaf) internal pure returns (uint256 ptr) {
        if (point.length != 4) revert InvalidFold();
        uint256 packedPtr = _computeDim4EqWeights(point[0], point[1], point[2], point[3]);
        return baseLeaf ? _prepareBaseRadix80(packedPtr, 16) : _prepareRowWeights(packedPtr);
    }

    function prepare32(uint256[] memory point, bool baseLeaf) internal pure returns (uint256 ptr) {
        if (point.length != 5) revert InvalidFold();
        uint256 packedPtr = _computeDim4EqWeights(point[1], point[2], point[3], point[4]);
        if (baseLeaf) {
            uint256 p0 = point[0];
            uint256 packed32Ptr;
            assembly ("memory-safe") {
                packed32Ptr := mload(0x40)
                mstore(0x40, add(packed32Ptr, 0x400))
            }
            unchecked {
                for (uint256 i; i < 16; ++i) {
                    uint256 baseW;
                    assembly ("memory-safe") {
                        baseW := mload(add(packedPtr, shl(5, i)))
                    }
                    uint256 rightW = Packed.mul(baseW, p0);
                    uint256 leftW = EF.sub(baseW, rightW);
                    assembly ("memory-safe") {
                        mstore(add(packed32Ptr, shl(5, i)), leftW)
                        mstore(add(packed32Ptr, add(0x200, shl(5, i))), rightW)
                    }
                }
            }
            return _prepareBaseRadix80(packed32Ptr, 32);
        }
        return _prepareRowWeights(packedPtr);
    }

    function foldBase(bytes calldata row, uint256 offset, uint256 ptr, uint256 byteLen)
        internal
        pure
        returns (uint256)
    {
        if (offset > row.length || byteLen > row.length - offset) revert InvalidFold();
        return _dotBaseRadix80(row, offset, ptr, byteLen);
    }

    /// @dev Caller must have already verified `offset + byteLen <= row.length` (e.g. via Merkle leaf bounds).
    function foldBaseUnchecked(bytes calldata row, uint256 offset, uint256 ptr, uint256 byteLen)
        internal
        pure
        returns (uint256)
    {
        return _dotBaseRadix80(row, offset, ptr, byteLen);
    }

    function fold16ExtUnchecked(bytes calldata row, uint256 offset, uint256 ptr) internal pure returns (uint256) {
        return _evaluateFinalRow16(row, offset, ptr);
    }

    function fold32ExtUnchecked(bytes calldata row, uint256 offset, uint256 ptr, uint256 firstPoint)
        internal
        pure
        returns (uint256)
    {
        uint256 left = _evaluateFinalRow16(row, offset, ptr);
        uint256 right = _evaluateFinalRow16(row, offset + 320, ptr);
        return EF.add(left, Packed.mul(firstPoint, EF.sub(right, left)));
    }

    function fold32(bytes calldata row, uint256 offset, uint256 ptr, bool baseLeaf, uint256 firstPoint)
        internal
        pure
        returns (uint256)
    {
        if (baseLeaf) {
            if (offset > row.length || 128 > row.length - offset) revert InvalidFold();
            return _dotBaseRadix80(row, offset, ptr, 128);
        }
        uint256 left = fold16(row, offset, ptr, false);
        uint256 right = fold16(row, offset + 320, ptr, false);
        return EF.add(left, Packed.mul(firstPoint, EF.sub(right, left)));
    }

    function fold16(bytes calldata row, uint256 offset, uint256 ptr, bool baseLeaf)
        internal
        pure
        returns (uint256 out)
    {
        if (offset > row.length || (baseLeaf ? 64 : 320) > row.length - offset) revert InvalidFold();
        if (baseLeaf) {
            return _dotBaseRadix80(row, offset, ptr, 64);
        }
        return _evaluateFinalRow16(row, offset, ptr);
    }

    function _computeDim4EqWeights(uint256 p0, uint256 p1, uint256 p2, uint256 p3)
        internal
        pure
        returns (uint256 weightsPtr)
    {
        uint256 a11 = Packed.mul(p0, p1);
        uint256 a10 = EF.sub(p0, a11);
        uint256 a01 = EF.sub(p1, a11);
        uint256 a00 = EF.sub(EF.sub(EF.ONE, p0), a01);
        uint256 b001 = Packed.mul(a00, p2);
        uint256 b000 = EF.sub(a00, b001);
        uint256 b011 = Packed.mul(a01, p2);
        uint256 b010 = EF.sub(a01, b011);
        uint256 b101 = Packed.mul(a10, p2);
        uint256 b100 = EF.sub(a10, b101);
        uint256 b111 = Packed.mul(a11, p2);
        uint256 b110 = EF.sub(a11, b111);

        assembly ("memory-safe") {
            weightsPtr := mload(0x40)
            mstore(0x40, add(weightsPtr, 0x200))
        }

        _storeDim4EqWeightPair(weightsPtr, 0x000, b000, p3);
        _storeDim4EqWeightPair(weightsPtr, 0x040, b001, p3);
        _storeDim4EqWeightPair(weightsPtr, 0x080, b010, p3);
        _storeDim4EqWeightPair(weightsPtr, 0x0c0, b011, p3);
        _storeDim4EqWeightPair(weightsPtr, 0x100, b100, p3);
        _storeDim4EqWeightPair(weightsPtr, 0x140, b101, p3);
        _storeDim4EqWeightPair(weightsPtr, 0x180, b110, p3);
        _storeDim4EqWeightPair(weightsPtr, 0x1c0, b111, p3);
    }

    function _storeDim4EqWeightPair(uint256 weightsPtr, uint256 offset, uint256 prefix, uint256 p3) private pure {
        uint256 w1 = Packed.mul(prefix, p3);
        uint256 w0 = EF.sub(prefix, w1);
        assembly ("memory-safe") {
            mstore(add(weightsPtr, offset), w0)
            mstore(add(add(weightsPtr, offset), 0x20), w1)
        }
    }

    function _prepareRowWeights(uint256 packedPtr) internal pure returns (uint256 ptr) {
        assembly ("memory-safe") {
            ptr := mload(0x40)
            mstore(0x40, add(ptr, 1536))
            let halfMask := 0xffff000000001fffe000000003fffc000000007fff800000000ffff
            let m32 := 0xffffffff
            let dst := ptr
            let end := add(packedPtr, 512)
            for { let src := packedPtr } lt(src, end) {
                src := add(src, 32)
                dst := add(dst, 96)
            } {
                let a := mload(src)
                let u :=
                    or(
                        shr(224, a),
                        or(
                            shl(51, and(shr(192, a), m32)),
                            or(
                                shl(102, and(shr(160, a), m32)),
                                or(shl(153, and(shr(128, a), m32)), shl(204, and(shr(96, a), m32)))
                            )
                        )
                    )
                let low := and(u, halfMask)
                let high := and(shr(16, u), halfMask)
                mstore(dst, low)
                mstore(add(dst, 32), high)
                mstore(add(dst, 64), add(low, high))
            }
        }
    }

    function _prepareBaseRadix80(uint256 packedPtr, uint256 count) internal pure returns (uint256 ptr) {
        assembly ("memory-safe") {
            ptr := mload(0x40)
            mstore(0x40, add(ptr, shl(6, count)))
            let m32 := 0xffffffff
            let src := packedPtr
            let end := add(packedPtr, shl(5, count))
            let dst := ptr
            for {} lt(src, end) {
                src := add(src, 32)
                dst := add(dst, 64)
            } {
                let w := mload(src)
                mstore(dst, or(or(shr(224, w), shl(80, and(shr(192, w), m32))), shl(160, and(shr(160, w), m32))))
                mstore(add(dst, 32), or(and(shr(128, w), m32), shl(80, and(shr(96, w), m32))))
            }
        }
    }

    function _dotBaseRadix80(bytes calldata row, uint256 offset, uint256 weightsPtr, uint256 byteLen)
        private
        pure
        returns (uint256 out)
    {
        assembly ("memory-safe") {
            let a := 0
            let b := 0
            let m32 := 0xffffffff
            let src := add(row.offset, offset)
            let wPtr := weightsPtr
            let srcEnd := add(src, byteLen)
            for {} lt(src, srcEnd) { src := add(src, 32) } {
                let word := calldataload(src)
                let s := shr(224, word)
                a := add(a, mul(s, mload(wPtr)))
                b := add(b, mul(s, mload(add(wPtr, 32))))
                s := and(shr(192, word), m32)
                a := add(a, mul(s, mload(add(wPtr, 64))))
                b := add(b, mul(s, mload(add(wPtr, 96))))
                s := and(shr(160, word), m32)
                a := add(a, mul(s, mload(add(wPtr, 128))))
                b := add(b, mul(s, mload(add(wPtr, 160))))
                s := and(shr(128, word), m32)
                a := add(a, mul(s, mload(add(wPtr, 192))))
                b := add(b, mul(s, mload(add(wPtr, 224))))
                s := and(shr(96, word), m32)
                a := add(a, mul(s, mload(add(wPtr, 256))))
                b := add(b, mul(s, mload(add(wPtr, 288))))
                s := and(shr(64, word), m32)
                a := add(a, mul(s, mload(add(wPtr, 320))))
                b := add(b, mul(s, mload(add(wPtr, 352))))
                s := and(shr(32, word), m32)
                a := add(a, mul(s, mload(add(wPtr, 384))))
                b := add(b, mul(s, mload(add(wPtr, 416))))
                s := and(word, m32)
                a := add(a, mul(s, mload(add(wPtr, 448))))
                b := add(b, mul(s, mload(add(wPtr, 480))))
                wPtr := add(wPtr, 512)
            }
            let M := 0x7f000001
            let mask80 := 0xffffffffffffffffffff
            out := or(
                or(
                    or(shl(224, mod(and(a, mask80), M)), shl(192, mod(and(shr(80, a), mask80), M))),
                    shl(160, mod(shr(160, a), M))
                ),
                or(shl(128, mod(and(b, mask80), M)), shl(96, mod(shr(80, b), M)))
            )
        }
    }

    function _evaluateFinalRow16(bytes calldata blob, uint256 offset, uint256 weightsPtr)
        private
        pure
        returns (uint256 out)
    {
        assembly ("memory-safe") {
            let src := add(blob.offset, offset)
            let srcEnd := add(src, 320)
            let w := weightsPtr
            let mod51 := 0x800000000000000000000000000000000000003fffffffffffffffffffffffff
            let halfMask := 0xffff000000001fffe000000003fffc000000007fff800000000ffff
            let m32 := 0xffffffff

            // Peeled first element (i = 0) avoids 3 addmods from 0.
            let a := calldataload(src)
            let u :=
                or(
                    shr(224, a),
                    or(
                        shl(51, and(shr(192, a), m32)),
                        or(
                            shl(102, and(shr(160, a), m32)),
                            or(shl(153, and(shr(128, a), m32)), shl(204, and(shr(96, a), m32)))
                        )
                    )
                )
            let low := and(u, halfMask)
            let high := and(shr(16, u), halfMask)
            let c0 := mulmod(low, mload(w), mod51)
            let c1 := mulmod(high, mload(add(w, 32)), mod51)
            let c2 := mulmod(add(low, high), mload(add(w, 64)), mod51)

            // Second element (i = 1) to align remaining 14 elements for 2x unroll.
            a := calldataload(add(src, 20))
            u :=
                or(
                    shr(224, a),
                    or(
                        shl(51, and(shr(192, a), m32)),
                        or(
                            shl(102, and(shr(160, a), m32)),
                            or(shl(153, and(shr(128, a), m32)), shl(204, and(shr(96, a), m32)))
                        )
                    )
                )
            low := and(u, halfMask)
            high := and(shr(16, u), halfMask)
            c0 := addmod(c0, mulmod(low, mload(add(w, 96)), mod51), mod51)
            c1 := addmod(c1, mulmod(high, mload(add(w, 128)), mod51), mod51)
            c2 := addmod(c2, mulmod(add(low, high), mload(add(w, 160)), mod51), mod51)

            src := add(src, 40)
            w := add(w, 192)
            for {} lt(src, srcEnd) {
                src := add(src, 40)
                w := add(w, 192)
            } {
                a := calldataload(src)
                u :=
                    or(
                        shr(224, a),
                        or(
                            shl(51, and(shr(192, a), m32)),
                            or(
                                shl(102, and(shr(160, a), m32)),
                                or(shl(153, and(shr(128, a), m32)), shl(204, and(shr(96, a), m32)))
                            )
                        )
                    )
                low := and(u, halfMask)
                high := and(shr(16, u), halfMask)
                c0 := addmod(c0, mulmod(low, mload(w), mod51), mod51)
                c1 := addmod(c1, mulmod(high, mload(add(w, 32)), mod51), mod51)
                c2 := addmod(c2, mulmod(add(low, high), mload(add(w, 64)), mod51), mod51)

                a := calldataload(add(src, 20))
                u :=
                    or(
                        shr(224, a),
                        or(
                            shl(51, and(shr(192, a), m32)),
                            or(
                                shl(102, and(shr(160, a), m32)),
                                or(shl(153, and(shr(128, a), m32)), shl(204, and(shr(96, a), m32)))
                            )
                        )
                    )
                low := and(u, halfMask)
                high := and(shr(16, u), halfMask)
                c0 := addmod(c0, mulmod(low, mload(add(w, 96)), mod51), mod51)
                c1 := addmod(c1, mulmod(high, mload(add(w, 128)), mod51), mod51)
                c2 := addmod(c2, mulmod(add(low, high), mload(add(w, 160)), mod51), mod51)
            }
            let shiftBias := 0x40000000000008000000000001000000000000200000000000040000000000
            c0 := addmod(c0, shiftBias, mod51)
            c1 := addmod(c1, shiftBias, mod51)
            c2 := addmod(c2, shiftBias, mod51)
            let M := 0x7f000001
            let mask51 := 0x7ffffffffffff
            let reduceBias := 0x7efffc0103fffc0000000000
            let l0 := and(c0, mask51)
            let h0 := and(c1, mask51)
            let r0 :=
                mod(
                    sub(
                        add(add(add(l0, shl(16, and(c2, mask51))), shl(32, h0)), reduceBias),
                        shl(16, add(l0, h0))
                    ),
                    M
                )
            let l1 := and(shr(51, c0), mask51)
            let h1 := and(shr(51, c1), mask51)
            let r1 :=
                mod(
                    sub(
                        add(add(add(l1, shl(16, and(shr(51, c2), mask51))), shl(32, h1)), reduceBias),
                        shl(16, add(l1, h1))
                    ),
                    M
                )
            let l2 := and(shr(102, c0), mask51)
            let h2 := and(shr(102, c1), mask51)
            let r2 :=
                mod(
                    sub(
                        add(add(add(l2, shl(16, and(shr(102, c2), mask51))), shl(32, h2)), reduceBias),
                        shl(16, add(l2, h2))
                    ),
                    M
                )
            let l3 := and(shr(153, c0), mask51)
            let h3 := and(shr(153, c1), mask51)
            let r3 :=
                mod(
                    sub(
                        add(add(add(l3, shl(16, and(shr(153, c2), mask51))), shl(32, h3)), reduceBias),
                        shl(16, add(l3, h3))
                    ),
                    M
                )
            let l4 := and(shr(204, c0), mask51)
            let h4 := and(shr(204, c1), mask51)
            let r4 :=
                mod(
                    sub(
                        add(add(add(l4, shl(16, and(shr(204, c2), mask51))), shl(32, h4)), reduceBias),
                        shl(16, add(l4, h4))
                    ),
                    M
                )
            out := or(shl(224, r0), or(shl(192, r1), or(shl(160, r2), or(shl(128, r3), shl(96, r4)))))
        }
    }
}
