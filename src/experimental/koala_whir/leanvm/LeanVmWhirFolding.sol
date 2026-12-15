// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {KoalaBearExt5 as EF} from "../field/KoalaBearExt5.sol";
import {KoalaBearPackedField as Packed} from "../field/KoalaBearPackedField.sol";

/// @dev Dimension-four/five EQ weights and row dots over the quintic field.
/// Coordinates and row coefficients must already be canonical. Row bytes are
/// BE-u32 scalars, with five consecutive scalars per extension-field value.
library LeanVmWhirFolding {
    error InvalidFold();

    function prepareThreeBase(uint256[] memory point, uint256 lambda) internal pure returns (uint256 ptr) {
        uint256 pLen = point.length;
        uint256 packedPtr;
        uint256 count;
        if (pLen == 4) {
            packedPtr = _computeDim4EqWeights(point[0], point[1], point[2], point[3]);
            count = 16;
        } else if (pLen == 5) {
            uint256 basePtr = _computeDim4EqWeights(point[1], point[2], point[3], point[4]);
            uint256 p0 = point[0];
            assembly ("memory-safe") {
                packedPtr := mload(0x40)
                mstore(0x40, add(packedPtr, 0x400))
            }
            unchecked {
                for (uint256 i; i < 16; ++i) {
                    uint256 baseW;
                    assembly ("memory-safe") {
                        baseW := mload(add(basePtr, shl(5, i)))
                    }
                    uint256 rightW = Packed.mul(baseW, p0);
                    uint256 leftW = EF.sub(baseW, rightW);
                    assembly ("memory-safe") {
                        mstore(add(packedPtr, shl(5, i)), leftW)
                        mstore(add(packedPtr, add(0x200, shl(5, i))), rightW)
                    }
                }
            }
            count = 32;
        } else {
            revert InvalidFold();
        }

        uint256 lambda2 = EF.square(lambda);
        assembly ("memory-safe") {
            let blockBytes := shl(6, count)
            ptr := mload(0x40)
            mstore(0x40, add(ptr, mul(3, blockBytes)))

            let M := 0x7f000001
            let mask := 0xffffffff00000000ffffffff00000000ffffffff
            let laneMask := 0xffffffffffffffff
            let m32 := 0xffffffff
            let bias := 0x3f800000800000000
            let bias2 := 0x7f000001000000000

            let le := and(shr(96, lambda), mask)
            let lo := and(shr(128, lambda), mask)
            let l0 := shr(224, lambda)
            let l2e := and(shr(96, lambda2), mask)
            let l2o := and(shr(128, lambda2), mask)
            let l20 := shr(224, lambda2)

            let src := packedPtr
            let end := add(packedPtr, shl(5, count))
            let dst0 := ptr
            let dst1 := add(ptr, blockBytes)
            let dst2 := add(dst1, blockBytes)

            for {} lt(src, end) {
                src := add(src, 32)
                dst0 := add(dst0, 64)
                dst1 := add(dst1, 64)
                dst2 := add(dst2, 64)
            } {
                let w := mload(src)
                mstore(dst0, or(or(shr(224, w), shl(80, and(shr(192, w), m32))), shl(160, and(shr(160, w), m32))))
                mstore(add(dst0, 32), or(and(shr(128, w), m32), shl(80, and(shr(96, w), m32))))

                let ae := and(shr(96, w), mask)
                let ao := and(shr(128, w), mask)
                let a0 := shr(224, w)

                // w * lambda -> dst1 in radix-80
                {
                    let even := mul(ae, le)
                    let odd := mul(ao, lo)
                    let cross := add(mul(ae, lo), mul(ao, le))
                    let c0 := mul(a0, l0)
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
                    mstore(dst1, or(or(r0, shl(80, r1)), shl(160, r2)))
                    mstore(add(dst1, 32), or(r3, shl(80, r4)))
                }

                // w * lambda^2 -> dst2 in radix-80
                {
                    let even := mul(ae, l2e)
                    let odd := mul(ao, l2o)
                    let cross := add(mul(ae, l2o), mul(ao, l2e))
                    let c0 := mul(a0, l20)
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
                    mstore(dst2, or(or(r0, shl(80, r1)), shl(160, r2)))
                    mstore(add(dst2, 32), or(r3, shl(80, r4)))
                }
            }
        }
    }

    /// @dev Fused dot product: dot(row0, w0) + dot(row1, lambda*w0) + dot(row2, lambda^2*w0)
    /// into a single radix-80 accumulator pair (<= 96*p^2 < 2^69 << 2^80).
    function foldThreeBaseUnchecked(
        bytes calldata row,
        uint256 offset,
        uint256 batchBytes,
        uint256 weightsPtr,
        uint256 byteLen
    ) internal pure returns (uint256 out) {
        assembly ("memory-safe") {
            let a := 0
            let b := 0
            let m32 := 0xffffffff
            let wPtr := weightsPtr
            let base := add(row.offset, offset)
            let baseEnd := add(base, mul(3, batchBytes))
            for {} lt(base, baseEnd) { base := add(base, batchBytes) } {
                let srcEnd := add(base, byteLen)
                for { let src := base } lt(src, srcEnd) { src := add(src, 32) } {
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
            mstore(0x40, add(ptr, 1024))
            let mask := 0xffffffff00000000ffffffff00000000ffffffff
            let dst := ptr
            let end := add(packedPtr, 512)
            for { let src := packedPtr } lt(src, end) {
                src := add(src, 32)
                dst := add(dst, 64)
            } {
                let w := mload(src)
                mstore(dst, and(shr(96, w), mask))
                mstore(add(dst, 32), and(shr(128, w), mask))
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
            let mask := 0xffffffff00000000ffffffff00000000ffffffff
            let m64 := 0x0000000000000000ffffffffffffffff0000000000000000ffffffffffffffff

            // Peeled i = 0 initializes accumulators directly.
            let a := calldataload(src)
            let ae := and(shr(96, a), mask)
            let ao := and(shr(128, a), mask)
            let we := mload(w)
            let wo := mload(add(w, 32))
            let acc0 := mul(shr(224, a), shr(128, we))
            let even := mul(ae, we)
            let odd := mul(ao, wo)
            let cross := add(mul(ae, wo), mul(ao, we))
            let accEvenLo := add(and(even, m64), and(shl(64, odd), 0x0000000000000000ffffffffffffffff00000000000000000000000000000000))
            let accEvenHi := add(and(shr(64, even), m64), and(odd, m64))
            let accCrossLo := and(cross, m64)
            let accCrossHi := and(shr(64, cross), m64)

            // Peeled i = 1 to align remaining 14 elements for 2x unroll.
            a := calldataload(add(src, 20))
            ae := and(shr(96, a), mask)
            ao := and(shr(128, a), mask)
            we := mload(add(w, 64))
            wo := mload(add(w, 96))
            acc0 := add(acc0, mul(shr(224, a), shr(128, we)))
            even := mul(ae, we)
            odd := mul(ao, wo)
            cross := add(mul(ae, wo), mul(ao, we))
            accEvenLo := add(accEvenLo, add(and(even, m64), and(shl(64, odd), 0x0000000000000000ffffffffffffffff00000000000000000000000000000000)))
            accEvenHi := add(accEvenHi, add(and(shr(64, even), m64), and(odd, m64)))
            accCrossLo := add(accCrossLo, and(cross, m64))
            accCrossHi := add(accCrossHi, and(shr(64, cross), m64))

            for {
                src := add(src, 40)
                w := add(w, 128)
            } lt(src, srcEnd) {
                src := add(src, 40)
                w := add(w, 128)
            } {
                a := calldataload(src)
                ae := and(shr(96, a), mask)
                ao := and(shr(128, a), mask)
                we := mload(w)
                wo := mload(add(w, 32))
                acc0 := add(acc0, mul(shr(224, a), shr(128, we)))
                even := mul(ae, we)
                odd := mul(ao, wo)
                cross := add(mul(ae, wo), mul(ao, we))
                accEvenLo := add(accEvenLo, add(and(even, m64), and(shl(64, odd), 0x0000000000000000ffffffffffffffff00000000000000000000000000000000)))
                accEvenHi := add(accEvenHi, add(and(shr(64, even), m64), and(odd, m64)))
                accCrossLo := add(accCrossLo, and(cross, m64))
                accCrossHi := add(accCrossHi, and(shr(64, cross), m64))

                a := calldataload(add(src, 20))
                ae := and(shr(96, a), mask)
                ao := and(shr(128, a), mask)
                we := mload(add(w, 64))
                wo := mload(add(w, 96))
                acc0 := add(acc0, mul(shr(224, a), shr(128, we)))
                even := mul(ae, we)
                odd := mul(ao, wo)
                cross := add(mul(ae, wo), mul(ao, we))
                accEvenLo := add(accEvenLo, add(and(even, m64), and(shl(64, odd), 0x0000000000000000ffffffffffffffff00000000000000000000000000000000)))
                accEvenHi := add(accEvenHi, add(and(shr(64, even), m64), and(odd, m64)))
                accCrossLo := add(accCrossLo, and(cross, m64))
                accCrossHi := add(accCrossHi, and(shr(64, cross), m64))
            }

            let M := 0x7f000001
            let l128 := 0xffffffffffffffffffffffffffffffff
            let bias := 0x7f0000010000000000
            let bias2 := 0xfe0000020000000000
            let c8 := and(accEvenLo, l128)
            let c4 := shr(128, accEvenLo)
            let c6 := and(accEvenHi, l128)
            let c2 := shr(128, accEvenHi)
            let c7 := and(accCrossLo, l128)
            let c3 := shr(128, accCrossLo)
            let c5 := and(accCrossHi, l128)
            let c1 := shr(128, accCrossHi)
            let d58 := sub(add(bias, c5), c8)
            let r0 := mod(add(acc0, d58), M)
            let r1 := mod(add(c1, c6), M)
            let r2 := mod(add(add(c2, c7), sub(bias2, d58)), M)
            let r3 := mod(add(add(c3, sub(bias, c6)), c8), M)
            let r4 := mod(add(c4, sub(bias, c7)), M)
            out := or(or(or(shl(224, r0), shl(192, r1)), or(shl(160, r2), shl(128, r3))), shl(96, r4))
        }
    }
}
