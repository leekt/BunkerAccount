// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @dev Matrix products of canonical packed quintic values and base-field scalars.
/// Callers must validate input coefficients and the zero low 96 padding bits.
/// Sixteen products of a 31-bit coefficient and a u32 scalar sum below 2^67,
/// so 80-bit lanes neither carry nor overflow a 256-bit word. Outputs are canonical.
library LeanVmAirLinear {
    error MatrixConstantsLength();

    /// @dev MDS rows sum to 371, so each coefficient sum is bounded by 371*(p-1) < 2^40
    /// and all five lanes fit in a single 200-bit word (radix-40).
    function mds16(uint256[16] memory input, uint256[16] memory output) internal pure {
        assembly ("memory-safe") {
            let scratch := mload(0x40)
            let m32 := 0xffffffff
            for { let j := 0 } lt(j, 512) { j := add(j, 32) } {
                let value := mload(add(input, j))
                let packed40 :=
                    or(
                        or(shr(224, value), shl(40, and(shr(192, value), m32))),
                        or(
                            shl(80, and(shr(160, value), m32)),
                            or(shl(120, and(shr(128, value), m32)), shl(160, and(shr(96, value), m32)))
                        )
                    )
                mstore(add(scratch, j), packed40)
            }
            // Duplicated circulant first row in little-endian byte order:
            // byte (15 - k) of mdsLo is firstRow[k], so for row i,
            // column j uses firstRow[(j + 16 - i) & 15].
            // Wait: original code extracted byte k = (j + 16 - i) & 15 from:
            //   0x030d1643020f3f650102110b01330101
            // where byte 0 (LSB, shr(0)) = 0x01, byte 1 (shr(8)) = 0x01, ..., byte 15 (shr(120)) = 0x03.
            // Duplicate into 256 bits: (ROW << 128) | ROW.
            // For row i, let rot := shr(shl(3, sub(16, i)), mds2):
            // Wait: at i=0, we want k = j (0..15) at LSB bytes 0..15 -> rot = mds2 (shr 0).
            // At i=1, k = (j + 15) & 15 -> j=0 gives byte 15, j=1 gives byte 0 -> shr(120, mds2)!
            // General: shr(shl(3, and(sub(16, i), 15)), mds2) puts k=(j+16-i)&15 at byte j from LSB!
            let mds2 := 0x030d1643020f3f650102110b01330101030d1643020f3f650102110b01330101
            let p := 0x7f000001
            for { let i := 0 } lt(i, 16) { i := add(i, 1) } {
                let rowWord := shr(shl(3, and(sub(16, i), 15)), mds2)
                let a := 0
                a := add(a, mul(byte(31, rowWord), mload(scratch)))
                a := add(a, mul(byte(30, rowWord), mload(add(scratch, 32))))
                a := add(a, mul(byte(29, rowWord), mload(add(scratch, 64))))
                a := add(a, mul(byte(28, rowWord), mload(add(scratch, 96))))
                a := add(a, mul(byte(27, rowWord), mload(add(scratch, 128))))
                a := add(a, mul(byte(26, rowWord), mload(add(scratch, 160))))
                a := add(a, mul(byte(25, rowWord), mload(add(scratch, 192))))
                a := add(a, mul(byte(24, rowWord), mload(add(scratch, 224))))
                a := add(a, mul(byte(23, rowWord), mload(add(scratch, 256))))
                a := add(a, mul(byte(22, rowWord), mload(add(scratch, 288))))
                a := add(a, mul(byte(21, rowWord), mload(add(scratch, 320))))
                a := add(a, mul(byte(20, rowWord), mload(add(scratch, 352))))
                a := add(a, mul(byte(19, rowWord), mload(add(scratch, 384))))
                a := add(a, mul(byte(18, rowWord), mload(add(scratch, 416))))
                a := add(a, mul(byte(17, rowWord), mload(add(scratch, 448))))
                a := add(a, mul(byte(16, rowWord), mload(add(scratch, 480))))
                mstore(
                    add(output, shl(5, i)),
                    or(
                        or(
                            or(shl(224, mod(shr(216, shl(216, a)), p)), shl(192, mod(shr(216, shl(176, a)), p))),
                            shl(160, mod(shr(216, shl(136, a)), p))
                        ),
                        or(shl(128, mod(shr(216, shl(96, a)), p)), shl(96, mod(shr(160, a), p)))
                    )
                )
            }
        }
    }

    /// @dev General 16x16 base-field matrix product over radix-80 quintic words.
    function matrix16(uint256[16] memory input, bytes memory constants, uint256 offset, uint256[16] memory output)
        internal
        pure
    {
        if (offset > constants.length / 4 || 256 > constants.length / 4 - offset) {
            revert MatrixConstantsLength();
        }
        assembly ("memory-safe") {
            let scratch := mload(0x40)
            let m32 := 0xffffffff
            for { let j := 0 } lt(j, 16) { j := add(j, 1) } {
                let value := mload(add(input, shl(5, j)))
                let dst := add(scratch, shl(6, j))
                mstore(
                    dst,
                    or(or(shr(224, value), shl(80, and(shr(192, value), m32))), shl(160, and(shr(160, value), m32)))
                )
                mstore(add(dst, 32), or(and(shr(128, value), m32), shl(80, and(shr(96, value), m32))))
            }
            let rowPtr := add(add(constants, 32), shl(2, offset))
            let mask80 := 0xffffffffffffffffffff
            let p := 0x7f000001
            for { let i := 0 } lt(i, 16) {
                i := add(i, 1)
                rowPtr := add(rowPtr, 64)
            } {
                let w0 := mload(rowPtr)
                let w1 := mload(add(rowPtr, 32))
                let a := 0
                let b := 0
                for { let pass := 0 } lt(pass, 2) { pass := add(pass, 1) } {
                    let word := w0
                    let sPtr := scratch
                    if pass {
                        word := w1
                        sPtr := add(scratch, 512)
                    }
                    let s := shr(224, word)
                    a := add(a, mul(s, mload(sPtr)))
                    b := add(b, mul(s, mload(add(sPtr, 32))))
                    s := and(shr(192, word), m32)
                    a := add(a, mul(s, mload(add(sPtr, 64))))
                    b := add(b, mul(s, mload(add(sPtr, 96))))
                    s := and(shr(160, word), m32)
                    a := add(a, mul(s, mload(add(sPtr, 128))))
                    b := add(b, mul(s, mload(add(sPtr, 160))))
                    s := and(shr(128, word), m32)
                    a := add(a, mul(s, mload(add(sPtr, 192))))
                    b := add(b, mul(s, mload(add(sPtr, 224))))
                    s := and(shr(96, word), m32)
                    a := add(a, mul(s, mload(add(sPtr, 256))))
                    b := add(b, mul(s, mload(add(sPtr, 288))))
                    s := and(shr(64, word), m32)
                    a := add(a, mul(s, mload(add(sPtr, 320))))
                    b := add(b, mul(s, mload(add(sPtr, 352))))
                    s := and(shr(32, word), m32)
                    a := add(a, mul(s, mload(add(sPtr, 384))))
                    b := add(b, mul(s, mload(add(sPtr, 416))))
                    s := and(word, m32)
                    a := add(a, mul(s, mload(add(sPtr, 448))))
                    b := add(b, mul(s, mload(add(sPtr, 480))))
                }
                mstore(
                    add(output, shl(5, i)),
                    or(
                        or(
                            or(shl(224, mod(and(a, mask80), p)), shl(192, mod(and(shr(80, a), mask80), p))),
                            shl(160, mod(shr(160, a), p))
                        ),
                        or(shl(128, mod(and(b, mask80), p)), shl(96, mod(shr(80, b), p)))
                    )
                )
            }
        }
    }

    /// @dev Unpacks state[1..15] from 32-bit packed quintic into radix-80 pairs (lo, hi) once before 20 sparse rounds.
    function unpackRadix80Tail(uint256[16] memory state, uint256[30] memory r80Tail) internal pure {
        assembly ("memory-safe") {
            let m32 := 0xffffffff
            let src := add(state, 32)
            let dst := r80Tail
            let end := add(state, 512)
            for {} lt(src, end) {
                src := add(src, 32)
                dst := add(dst, 64)
            } {
                let val := mload(src)
                mstore(dst, or(or(shr(224, val), shl(80, and(shr(192, val), m32))), shl(160, and(shr(160, val), m32))))
                mstore(add(dst, 32), or(and(shr(128, val), m32), shl(80, and(shr(96, val), m32))))
            }
        }
    }

    /// @dev Repacks radix-80 pairs (lo, hi) back into 32-bit packed state[1..15] once after 20 sparse rounds.
    function repackRadix80Tail(uint256[30] memory r80Tail, uint256[16] memory state) internal pure {
        assembly ("memory-safe") {
            let m32 := 0xffffffff
            let src := r80Tail
            let dst := add(state, 32)
            let end := add(state, 512)
            for {} lt(dst, end) {
                src := add(src, 64)
                dst := add(dst, 32)
            } {
                let lo := mload(src)
                let hi := mload(add(src, 32))
                mstore(
                    dst,
                    or(
                        or(
                            or(shl(224, and(lo, m32)), shl(192, and(shr(80, lo), m32))),
                            shl(160, shr(160, lo))
                        ),
                        or(shl(128, and(hi, m32)), shl(96, shr(80, hi)))
                    )
                )
            }
        }
    }

    /// @dev Fused partial-round sparse matrix step operating directly on radix-80 state[1..15].
    function sparseStepRadix80(
        uint256[30] memory r80Tail,
        uint256 old0,
        bytes memory constants,
        uint256 rowOffset,
        uint256 vOffset
    ) internal pure returns (uint256 new0) {
        assembly ("memory-safe") {
            let m32 := 0xffffffff
            let p := 0x7f000001
            let cBase := add(constants, 32)
            let rowPtr := add(cBase, shl(2, rowOffset))
            let vPtr := add(cBase, shl(2, vOffset))

            let fLo := or(or(shr(224, old0), shl(80, and(shr(192, old0), m32))), shl(160, and(shr(160, old0), m32)))
            let fHi := or(and(shr(128, old0), m32), shl(80, and(shr(96, old0), m32)))

            // j = 0 term for dot16
            let r0 := shr(224, mload(rowPtr))
            let accA := mul(r0, fLo)
            let accB := mul(r0, fHi)

            let slot := r80Tail
            for { let i := 1 } lt(i, 16) {
                i := add(i, 1)
                slot := add(slot, 64)
            } {
                let vLo := mload(slot)
                let vHi := mload(add(slot, 32))

                let rScalar := shr(224, mload(add(rowPtr, shl(2, i))))
                accA := add(accA, mul(rScalar, vLo))
                accB := add(accB, mul(rScalar, vHi))

                let vScalar := shr(224, mload(add(vPtr, shl(2, sub(i, 1)))))
                let nLo := add(vLo, mul(vScalar, fLo))
                let nHi := add(vHi, mul(vScalar, fHi))
                mstore(
                    slot,
                    or(
                        or(mod(shr(176, shl(176, nLo)), p), shl(80, mod(shr(176, shl(96, nLo)), p))),
                        shl(160, mod(shr(160, nLo), p))
                    )
                )
                mstore(add(slot, 32), or(mod(shr(176, shl(176, nHi)), p), shl(80, mod(shr(80, nHi), p))))
            }
            new0 := or(
                or(
                    or(shl(224, mod(shr(176, shl(176, accA)), p)), shl(192, mod(shr(176, shl(96, accA)), p))),
                    shl(160, mod(shr(160, accA), p))
                ),
                or(shl(128, mod(shr(176, shl(176, accB)), p)), shl(96, mod(shr(80, accB), p)))
            )
        }
    }
}
