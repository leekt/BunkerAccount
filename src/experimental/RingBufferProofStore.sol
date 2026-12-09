// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice Pre-allocated warm-slot SSTORE ring buffer for staging large aggregate proofs on non-EIP-8037 chains
/// (e.g. Arbitrum Nitro v3.12.2 / Osaka) to benchmark against `LVC1` `CREATE` chunk staging (~218 gas/byte).
/// @dev Each 32-byte word stores 31 payload bytes + a 1-byte non-zero sentinel (0x01) in the LSB so slots NEVER
/// transition to/from zero after one-time initialization (strictly 5,000 gas per 31 bytes = 161.3 gas/byte + calldata).
contract RingBufferProofStore {
    mapping(uint256 slotIndex => uint256 word) public buffer;

    /// @notice One-time pre-allocation of `wordCount` non-zero sentinel slots.
    function preallocate(uint256 startSlot, uint256 wordCount) external {
        for (uint256 i; i < wordCount;) {
            buffer[startSlot + i] = 1;
            unchecked {
                ++i;
            }
        }
    }

    /// @notice Writes `payload` (packed 31 bytes per word) into already-non-zero slots starting at `startSlot`.
    function writeChunk(uint256 startSlot, bytes calldata payload) external {
        uint256 len = payload.length;
        uint256 words = (len + 30) / 31;
        uint256 baseOff;
        assembly ("memory-safe") {
            baseOff := payload.offset
        }
        for (uint256 i; i < words;) {
            uint256 word;
            assembly ("memory-safe") {
                // Take top 31 bytes from calldata and set LSB = 0x01 so the stored value is NEVER zero.
                word := or(and(calldataload(add(baseOff, mul(i, 31))), not(0xff)), 0x01)
            }
            buffer[startSlot + i] = word;
            unchecked {
                ++i;
            }
        }
    }
}
