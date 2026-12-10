// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import { KeccakChallenger } from "../transcript/KeccakChallenger.sol";
import { KoalaBearExt5 } from "../field/KoalaBearExt5.sol";

/// @dev The raw transcript contains LE-u32 scalars in padded eight-scalar blocks.
/// The Keccak transcript observes the actual protocol scalar count before padding.
library LeanVmTranscript {
    using KeccakChallenger for KeccakChallenger.State;
    uint256 internal constant MODULUS = 2_130_706_433;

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

    function sampleMany(State memory state, uint256 count)
        internal
        pure
        returns (uint256[] memory values)
    {
        values = new uint256[](count);
        unchecked {
            for (uint256 i; i < count; ++i) {
                values[i] = state.challenger.sampleExt5Packed();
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
        require(end <= transcript.length, "TRANSCRIPT_END");
        values = new uint256[](count);
        bool badRange;
        bool badPad;
        assembly ("memory-safe") {
            let src := add(transcript.offset, start)
            let dst := add(values, 32)
            let M := 0x7f000001
            for { let i := 0 } lt(i, count) { i := add(i, 1) } {
                let raw := shr(224, calldataload(add(src, shl(2, i))))
                let v := or(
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
                for { let i := count } lt(i, paddedCount) { i := add(i, 1) } {
                    if shr(224, calldataload(add(src, shl(2, i)))) {
                        badPad := 1
                        break
                    }
                }
            }
        }
        require(!badRange, "BASE_RANGE");
        require(!badPad, "TRANSCRIPT_PADDING");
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
        require(end <= transcript.length, "TRANSCRIPT_END");
        values = new uint256[](count);
        bool badExt;
        bool badPad;
        uint256 badVal;
        assembly ("memory-safe") {
            let src := add(transcript.offset, start)
            let dst := add(values, 32)
            let evenBytes := 0x00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff
            let loHalf := 0x0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff
            let extMask := 0xffffffffffffffffffffffffffffffffffffffff000000000000000000000000
            let highBit := 0x8000000080000000800000008000000080000000000000000000000000000000
            let low31 := 0x7fffffff7fffffff7fffffff7fffffff7fffffff000000000000000000000000
            let bias := 0x00ffffff00ffffff00ffffff00ffffff00ffffff000000000000000000000000

            let p := src
            for { let i := 0 } lt(i, count) {
                i := add(i, 1)
                p := add(p, 20)
                dst := add(dst, 32)
            } {
                let raw := calldataload(p)
                let pairs := or(shl(8, and(raw, evenBytes)), and(shr(8, raw), evenBytes))
                let packed := and(
                    or(shl(16, and(pairs, loHalf)), and(shr(16, pairs), loHalf)),
                    extMask
                )
                if or(and(packed, highBit), and(add(and(packed, low31), bias), highBit)) {
                    badExt := 1
                    badVal := packed
                    break
                }
                mstore(dst, packed)
            }
            if iszero(badExt) {
                let padPtr := add(src, shl(2, fieldCount))
                let padEnd := add(transcript.offset, end)
                for { } lt(padPtr, padEnd) { padPtr := add(padPtr, 4) } {
                    if shr(224, calldataload(padPtr)) {
                        badPad := 1
                        break
                    }
                }
            }
        }
        if (badExt) revert KoalaBearExt5.PackedExtensionElementOutOfRange(badVal);
        require(!badPad, "TRANSCRIPT_PADDING");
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
        require(end <= transcript.length, "TRANSCRIPT_END");
        bool badExt;
        bool badPad;
        uint256 badVal;
        assembly ("memory-safe") {
            let src := add(transcript.offset, start)
            let evenBytes := 0x00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff
            let oddBytes := 0xff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00
            let loHalf := 0x0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff
            let hiHalf := 0xffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000
            let extMask := 0xffffffffffffffffffffffffffffffffffffffff000000000000000000000000
            let highBit := 0x8000000080000000800000008000000080000000000000000000000000000000
            let low31 := 0x7fffffff7fffffff7fffffff7fffffff7fffffff000000000000000000000000
            let bias := 0x00ffffff00ffffff00ffffff00ffffff00ffffff000000000000000000000000

            let raw := calldataload(src)
            let pairs := or(shl(8, and(raw, evenBytes)), shr(8, and(raw, oddBytes)))
            c0 := and(or(shl(16, and(pairs, loHalf)), shr(16, and(pairs, hiHalf))), extMask)
            if or(and(c0, highBit), and(add(and(c0, low31), bias), highBit)) {
                badExt := 1
                badVal := c0
            }

            if iszero(badExt) {
                raw := calldataload(add(src, 20))
                pairs := or(shl(8, and(raw, evenBytes)), shr(8, and(raw, oddBytes)))
                c1 := and(or(shl(16, and(pairs, loHalf)), shr(16, and(pairs, hiHalf))), extMask)
                if or(and(c1, highBit), and(add(and(c1, low31), bias), highBit)) {
                    badExt := 1
                    badVal := c1
                }
            }

            if iszero(badExt) {
                raw := calldataload(add(src, 40))
                pairs := or(shl(8, and(raw, evenBytes)), shr(8, and(raw, oddBytes)))
                c2 := and(or(shl(16, and(pairs, loHalf)), shr(16, and(pairs, hiHalf))), extMask)
                if or(and(c2, highBit), and(add(and(c2, low31), bias), highBit)) {
                    badExt := 1
                    badVal := c2
                }
            }

            if iszero(badExt) {
                if shr(224, calldataload(add(src, 60))) {
                    badPad := 1
                }
            }
        }
        if (badExt) revert KoalaBearExt5.PackedExtensionElementOutOfRange(badVal);
        require(!badPad, "TRANSCRIPT_PADDING");
        state.challenger.observeBytesCalldata(transcript, start, 60);
        state.offset = end;
    }

    function readOneExtension(State memory state, bytes calldata transcript)
        internal
        pure
        returns (uint256)
    {
        return readExtension(state, transcript, 1)[0];
    }

    function checkPow(State memory state, bytes calldata transcript, uint256 bits) internal pure {
        if (bits != 0) {
            readBase(state, transcript, 1);
            require(state.challenger.sampleBits(bits) == 0, "GRINDING");
        }
    }

    function digest(uint256[] memory limbs) internal pure returns (bytes32 result) {
        require(limbs.length == 8, "DIGEST_LENGTH");
        uint256 packed;
        unchecked {
            for (uint256 i; i < 8; ++i) {
                uint256 v = limbs[i];
                require(v < (uint256(1) << 30), "DIGEST_LIMB");
                packed = (packed << 30) | v;
            }
        }
        result = bytes32(packed << 16);
    }

    function finish(State memory state, bytes calldata transcript) internal pure {
        require(state.offset == transcript.length, "UNUSED_TRANSCRIPT");
    }
}
