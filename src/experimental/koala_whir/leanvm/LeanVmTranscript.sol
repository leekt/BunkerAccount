// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {KeccakChallenger} from "../transcript/KeccakChallenger.sol";
import {KoalaBearExt5} from "../field/KoalaBearExt5.sol";

/// @dev The raw transcript contains LE-u32 scalars in padded eight-scalar blocks.
/// The Keccak transcript observes the actual protocol scalar count before padding.
library LeanVmTranscript {
    using KeccakChallenger for KeccakChallenger.State;
    uint256 internal constant MODULUS = 2_130_706_433;

    error InvalidTranscript();

    struct State {
        KeccakChallenger.State challenger;
        uint256 offset;
    }

    function initialize(uint256[8] memory capacity) internal pure returns (State memory state) {
        state.challenger.observeBytes(bytes("leanvm-keccak240-v1"));
        unchecked {
            for (uint256 i; i < 8; ++i) {
                state.challenger.observeBase(capacity[i]);
            }
        }
    }

    function observe(State memory state, uint256[] memory values) internal pure {
        state.challenger.observeBaseArray(values);
    }

    function observeDigest(State memory state, uint256[8] memory values) internal pure {
        unchecked {
            for (uint256 i; i < 8; ++i) {
                state.challenger.observeBase(values[i]);
            }
        }
    }

    function duplex(State memory state) internal pure {
        // Observe 8 zero u32 scalars (32 zero bytes) in one append.
        uint256 oldLen = state.challenger.inputLen;
        uint256 newLen = oldLen + 32;
        if (state.challenger.inputBuffer.length < newLen) {
            unchecked {
                for (uint256 i; i < 8; ++i) {
                    state.challenger.observeBase(0);
                }
            }
            return;
        }
        bytes memory buf = state.challenger.inputBuffer;
        assembly ("memory-safe") {
            mstore(add(add(buf, 32), oldLen), 0)
        }
        state.challenger.inputLen = newLen;
        state.challenger.outputIndex = 0;
    }

    function sample(State memory state) internal pure returns (uint256 value) {
        return state.challenger.sampleExt5Packed();
    }

    function sampleMany(State memory state, uint256 count) internal pure returns (uint256[] memory values) {
        assembly ("memory-safe") {
            values := mload(0x40)
            mstore(values, count)
            mstore(0x40, add(add(values, 32), shl(5, count)))
        }
        unchecked {
            for (uint256 i; i < count; ++i) {
                uint256 v = state.challenger.sampleExt5Packed();
                assembly ("memory-safe") {
                    mstore(add(add(values, 32), shl(5, i)), v)
                }
            }
        }
    }

    function sampleIndex(State memory state, uint256 bits) internal pure returns (uint256) {
        return state.challenger.sampleBits(bits);
    }

    function readBase(State memory state, bytes calldata transcript, uint256 count)
        internal
        pure
        returns (uint256[] memory values)
    {
        uint256 paddedCount = (count + 7) & ~uint256(7);
        uint256 start = state.offset;
        uint256 end = start + (paddedCount << 2);
        if (end > transcript.length) revert InvalidTranscript();
        bool badRange;
        bool badPad;
        assembly ("memory-safe") {
            values := mload(0x40)
            mstore(values, count)
            mstore(0x40, add(add(values, 32), shl(5, count)))
            let src := add(transcript.offset, start)
            let dst := add(values, 32)
            let M := 0x7f000001
            for { let i := 0 } lt(i, count) { i := add(i, 1) } {
                let raw := shr(224, calldataload(add(src, shl(2, i))))
                let v :=
                    or(
                        or(shl(24, and(raw, 0xff)), shl(8, and(raw, 0xff00))),
                        or(and(shr(8, raw), 0xff00), shr(24, raw))
                    )
                if iszero(lt(v, M)) {
                    badRange := 1
                    break
                }
                mstore(add(dst, shl(5, i)), v)
            }
            if iszero(badRange) {
                let padBytes := shl(2, sub(paddedCount, count))
                if padBytes {
                    badPad := iszero(iszero(shr(sub(256, shl(3, padBytes)), calldataload(add(src, shl(2, count))))))
                }
            }
        }
        if (badRange || badPad) revert InvalidTranscript();
        if (count != 0) state.challenger.observeBytesCalldata(transcript, start, count << 2);
        state.offset = end;
    }

    function readExtension(State memory state, bytes calldata transcript, uint256 count)
        internal
        pure
        returns (uint256[] memory values)
    {
        uint256 fieldCount = count * 5;
        uint256 paddedCount = (fieldCount + 7) & ~uint256(7);
        uint256 start = state.offset;
        uint256 end = start + (paddedCount << 2);
        if (end > transcript.length) revert InvalidTranscript();
        bool badExt;
        bool badPad;
        assembly ("memory-safe") {
            values := mload(0x40)
            mstore(values, count)
            mstore(0x40, add(add(values, 32), shl(5, count)))
            let src := add(transcript.offset, start)
            let dst := add(values, 32)
            let evenBytes := 0x00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff
            let loHalf := 0x0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff
            let extMask := 0xffffffffffffffffffffffffffffffffffffffff000000000000000000000000
            let highBit := 0x8000000080000000800000008000000080000000000000000000000000000000
            let low31 := 0x7fffffff7fffffff7fffffff7fffffff7fffffff000000000000000000000000
            let bias := 0x00ffffff00ffffff00ffffff00ffffff00ffffff000000000000000000000000

            let p := src
            let pEnd := add(src, mul(count, 20))
            let badBits := 0
            for {} lt(p, pEnd) {
                p := add(p, 20)
                dst := add(dst, 32)
            } {
                let raw := calldataload(p)
                let pairs := or(shl(8, and(raw, evenBytes)), and(shr(8, raw), evenBytes))
                let packed := and(or(shl(16, and(pairs, loHalf)), and(shr(16, pairs), loHalf)), extMask)
                badBits := or(badBits, or(packed, add(and(packed, low31), bias)))
                mstore(dst, packed)
            }
            badExt := iszero(iszero(and(badBits, highBit)))
            let padBytes := sub(end, add(start, shl(2, fieldCount)))
            if padBytes {
                badPad := iszero(iszero(shr(sub(256, shl(3, padBytes)), calldataload(pEnd))))
            }
        }
        if (badExt || badPad) revert InvalidTranscript();
        if (count != 0) state.challenger.observeBytesCalldata(transcript, start, fieldCount << 2);
        state.offset = end;
    }

    /// @dev Reads `values.length` packed Ext5 elements into a caller-owned buffer and returns
    /// `2 * values[0] + values[1] + ... + values[n-1]` in a single pass (zero allocation per round).
    function readExtensionSumInto(State memory state, bytes calldata transcript, uint256[] memory values)
        internal
        pure
        returns (uint256 sum)
    {
        uint256 count = values.length;
        uint256 fieldCount = count * 5;
        uint256 paddedCount = (fieldCount + 7) & ~uint256(7);
        uint256 start = state.offset;
        uint256 end = start + (paddedCount << 2);
        if (end > transcript.length) revert InvalidTranscript();
        bool badExt;
        bool badPad;
        assembly ("memory-safe") {
            let src := add(transcript.offset, start)
            let dst := add(values, 32)
            let evenBytes := 0x00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff
            let loHalf := 0x0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff
            let extMask := 0xffffffffffffffffffffffffffffffffffffffff000000000000000000000000
            let highBit := 0x8000000080000000800000008000000080000000000000000000000000000000
            let low31 := 0x7fffffff7fffffff7fffffff7fffffff7fffffff000000000000000000000000
            let bias := 0x00ffffff00ffffff00ffffff00ffffff00ffffff000000000000000000000000
            let maskE := 0xffffffff00000000ffffffff00000000ffffffff
            let maskO := 0xffffffff00000000ffffffff

            let p := src
            let pEnd := add(src, mul(count, 20))
            let badBits := 0
            let sumE := 0
            let sumO := 0
            if lt(p, pEnd) {
                // Peeled c0 contributes 2 * c0 to sumcheck target sum.
                let raw := calldataload(p)
                let pairs := or(shl(8, and(raw, evenBytes)), and(shr(8, raw), evenBytes))
                let packed := and(or(shl(16, and(pairs, loHalf)), and(shr(16, pairs), loHalf)), extMask)
                badBits := or(packed, add(and(packed, low31), bias))
                mstore(dst, packed)
                sumE := shl(1, and(shr(96, packed), maskE))
                sumO := shl(1, and(shr(128, packed), maskO))
                p := add(p, 20)
                dst := add(dst, 32)
            }
            for {} lt(p, pEnd) {
                p := add(p, 20)
                dst := add(dst, 32)
            } {
                let raw := calldataload(p)
                let pairs := or(shl(8, and(raw, evenBytes)), and(shr(8, raw), evenBytes))
                let packed := and(or(shl(16, and(pairs, loHalf)), and(shr(16, pairs), loHalf)), extMask)
                badBits := or(badBits, or(packed, add(and(packed, low31), bias)))
                mstore(dst, packed)
                sumE := add(sumE, and(shr(96, packed), maskE))
                sumO := add(sumO, and(shr(128, packed), maskO))
            }
            badExt := iszero(iszero(and(badBits, highBit)))
            let padBytes := sub(end, add(start, shl(2, fieldCount)))
            if padBytes {
                badPad := iszero(iszero(shr(sub(256, shl(3, padBytes)), calldataload(pEnd))))
            }
            let M := 0x7f000001
            let laneMask := 0xffffffffffffffff
            sum := or(
                or(
                    or(shl(224, mod(shr(128, sumE), M)), shl(192, mod(shr(64, sumO), M))),
                    or(shl(160, mod(and(shr(64, sumE), laneMask), M)), shl(128, mod(and(sumO, laneMask), M)))
                ),
                shl(96, mod(and(sumE, laneMask), M))
            )
        }
        if (badExt || badPad) revert InvalidTranscript();
        if (count != 0) state.challenger.observeBytesCalldata(transcript, start, fieldCount << 2);
        state.offset = end;
    }

    /// @dev Zero-allocation read of 3 packed Ext5 coefficients (used by degree-2 WHIR sumcheck).
    function readThreeExtensions(State memory state, bytes calldata transcript)
        internal
        pure
        returns (uint256 c0, uint256 c1, uint256 c2)
    {
        uint256 start = state.offset;
        // 3 * 5 = 15 fields -> padded to 16 fields = 64 bytes.
        uint256 end = start + 64;
        if (end > transcript.length) revert InvalidTranscript();
        bool bad;
        assembly ("memory-safe") {
            let src := add(transcript.offset, start)
            let evenBytes := 0x00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff
            let loHalf := 0x0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff
            let extMask := 0xffffffffffffffffffffffffffffffffffffffff000000000000000000000000
            let highBit := 0x8000000080000000800000008000000080000000000000000000000000000000
            let low31 := 0x7fffffff7fffffff7fffffff7fffffff7fffffff000000000000000000000000
            let bias := 0x00ffffff00ffffff00ffffff00ffffff00ffffff000000000000000000000000

            let raw := calldataload(src)
            let pairs := or(shl(8, and(raw, evenBytes)), and(shr(8, raw), evenBytes))
            c0 := and(or(shl(16, and(pairs, loHalf)), and(shr(16, pairs), loHalf)), extMask)
            let badBits := or(c0, add(and(c0, low31), bias))

            raw := calldataload(add(src, 20))
            pairs := or(shl(8, and(raw, evenBytes)), and(shr(8, raw), evenBytes))
            c1 := and(or(shl(16, and(pairs, loHalf)), and(shr(16, pairs), loHalf)), extMask)
            badBits := or(badBits, or(c1, add(and(c1, low31), bias)))

            raw := calldataload(add(src, 40))
            pairs := or(shl(8, and(raw, evenBytes)), and(shr(8, raw), evenBytes))
            c2 := and(or(shl(16, and(pairs, loHalf)), and(shr(16, pairs), loHalf)), extMask)
            badBits := or(badBits, or(c2, add(and(c2, low31), bias)))

            bad := or(iszero(iszero(and(badBits, highBit))), iszero(iszero(shr(224, calldataload(add(src, 60))))))
        }
        if (bad) revert InvalidTranscript();
        state.challenger.observeBytesCalldata(transcript, start, 60);
        state.offset = end;
    }

    function readOneExtension(State memory state, bytes calldata transcript) internal pure returns (uint256) {
        return readExtension(state, transcript, 1)[0];
    }

    function checkPow(State memory state, bytes calldata transcript, uint256 bits) internal pure {
        if (bits != 0) {
            uint256 start = state.offset;
            uint256 end = start + 32;
            if (end > transcript.length) revert InvalidTranscript();
            bool bad;
            assembly ("memory-safe") {
                let word := calldataload(add(transcript.offset, start))
                let raw := shr(224, word)
                let v :=
                    or(
                        or(shl(24, and(raw, 0xff)), shl(8, and(raw, 0xff00))),
                        or(and(shr(8, raw), 0xff00), shr(24, raw))
                    )
                bad := or(iszero(lt(v, 0x7f000001)), iszero(iszero(shl(32, word))))
            }
            if (bad) revert InvalidTranscript();
            state.challenger.observeBytesCalldata(transcript, start, 4);
            state.offset = end;
            if (state.challenger.sampleBits(bits) != 0) revert InvalidTranscript();
        }
    }

    function digest(uint256[] memory limbs) internal pure returns (bytes32 result) {
        if (limbs.length != 8) revert InvalidTranscript();
        uint256 packed;
        unchecked {
            for (uint256 i; i < 8; ++i) {
                uint256 v = limbs[i];
                if (v >= (uint256(1) << 30)) revert InvalidTranscript();
                packed = (packed << 30) | v;
            }
        }
        result = bytes32(packed << 16);
    }

    function finish(State memory state, bytes calldata transcript) internal pure {
        if (state.offset != transcript.length) revert InvalidTranscript();
    }
}
