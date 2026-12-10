// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IERC7913SignatureVerifier} from "@openzeppelin/contracts/interfaces/IERC7913.sol";

/// @notice Compact inline/overflow ERC-7913 credential storage (`verifier(20) || non-empty key`)
/// and single-copy low-level `staticcall` signature verification.
library ERC7913Lib {
    /// @dev 3-slot storage layout (used by `AccountBase` ERC-7201 storage):
    /// - Slot +0: `verifier` (low 160 bits) | `keyLen` (high 96 bits)
    /// - Slot +1: `keyInline` (left-aligned key bytes when `1 <= keyLen <= 32`, e.g., 32-byte leanSPHINCS pk)
    /// - Slot +2: `keyLong` (overflow bytes when `keyLen > 32`)
    struct Credential {
        address verifier;
        uint96 keyLen;
        bytes32 keyInline;
        bytes keyLong;
    }

    /// @dev Validates a calldata ERC-7913 credential (`length > 20`, deployed non-zero verifier).
    function tryParseCalldata(bytes calldata credential)
        internal
        view
        returns (bool ok, address verifier, uint256 keyLen)
    {
        uint256 len = credential.length;
        if (len <= 20 || len - 20 > type(uint96).max) return (false, address(0), 0);
        verifier = address(bytes20(credential[:20]));
        if (verifier == address(0) || verifier.code.length == 0) return (false, address(0), 0);
        return (true, verifier, len - 20);
    }

    /// @dev Validates a calldata ERC-7913 credential with bounded `keyLen <= maxKeyLen`.
    function tryParseCalldataBounded(bytes calldata credential, uint256 maxKeyLen)
        internal
        view
        returns (bool ok, address verifier, uint256 keyLen)
    {
        uint256 len = credential.length;
        if (len <= 20 || len - 20 > maxKeyLen) return (false, address(0), 0);
        verifier = address(bytes20(credential[:20]));
        if (verifier == address(0) || verifier.code.length == 0) return (false, address(0), 0);
        return (true, verifier, len - 20);
    }

    /// @dev Validates a memory ERC-7913 credential (`length > 20`, deployed non-zero verifier).
    function tryParseMemory(bytes memory credential) internal view returns (bool ok, address verifier, uint256 keyLen) {
        uint256 len = credential.length;
        if (len <= 20 || len - 20 > type(uint96).max) return (false, address(0), 0);
        assembly ("memory-safe") {
            verifier := shr(96, mload(add(credential, 32)))
        }
        if (verifier == address(0) || verifier.code.length == 0) return (false, address(0), 0);
        return (true, verifier, len - 20);
    }

    /// @dev Extracts left-aligned inline key bytes (`1 <= keyLen <= 32`) from calldata `credential[20:]`.
    function loadInlineKeyCalldata(bytes calldata credential, uint256 keyLen)
        internal
        pure
        returns (bytes32 inlineKey)
    {
        assembly ("memory-safe") {
            inlineKey := and(calldataload(add(credential.offset, 20)), not(shr(shl(3, keyLen), not(0))))
        }
    }

    /// @dev Stores a pre-validated calldata ERC-7913 credential (inline when `keyLen <= 32`, overflow otherwise).
    function storeCalldata(Credential storage c, bytes calldata credential, address verifier, uint256 keyLen) internal {
        c.verifier = verifier;
        // casting to 'uint96' is safe because tryParseCalldata bounds keyLen <= type(uint96).max
        // forge-lint: disable-next-line(unsafe-typecast)
        c.keyLen = uint96(keyLen);
        if (keyLen <= 32) {
            c.keyInline = loadInlineKeyCalldata(credential, keyLen);
            if (c.keyLong.length != 0) delete c.keyLong;
        } else {
            if (c.keyInline != bytes32(0)) c.keyInline = bytes32(0);
            c.keyLong = credential[20:];
        }
    }

    /// @dev Stores a pre-validated memory ERC-7913 credential (inline when `keyLen <= 32`, overflow otherwise).
    function storeMemory(Credential storage c, bytes memory credential, address verifier, uint256 keyLen) internal {
        c.verifier = verifier;
        // casting to 'uint96' is safe because tryParseMemory bounds keyLen <= type(uint96).max
        // forge-lint: disable-next-line(unsafe-typecast)
        c.keyLen = uint96(keyLen);
        if (keyLen <= 32) {
            bytes32 inlineKey;
            assembly ("memory-safe") {
                inlineKey := and(mload(add(credential, 52)), not(shr(shl(3, keyLen), not(0))))
            }
            c.keyInline = inlineKey;
            if (c.keyLong.length != 0) delete c.keyLong;
        } else {
            if (c.keyInline != bytes32(0)) c.keyInline = bytes32(0);
            bytes memory longKey = new bytes(keyLen);
            assembly ("memory-safe") {
                let dst := add(longKey, 32)
                let rem := and(keyLen, 31)
                if rem { mstore(add(dst, sub(keyLen, rem)), 0) }
                mcopy(dst, add(credential, 52), keyLen)
            }
            c.keyLong = longKey;
        }
    }

    /// @dev Clears all fields of `c`.
    function clear(Credential storage c) internal {
        c.verifier = address(0);
        c.keyLen = 0;
        if (c.keyInline != bytes32(0)) c.keyInline = bytes32(0);
        if (c.keyLong.length != 0) delete c.keyLong;
    }

    /// @dev Encodes `c` as standard ERC-7913 `verifier(20) || key`, or empty bytes if unset.
    function encode(Credential storage c) internal view returns (bytes memory) {
        address verifier = c.verifier;
        if (verifier == address(0)) return "";
        return encodeParts(verifier, c.keyLen, c.keyInline, c.keyLong);
    }

    /// @dev Encodes unpacked `(verifier, keyLen, inlineKey, longKey)` as `verifier(20) || key`.
    function encodeParts(address verifier, uint256 keyLen, bytes32 inlineKey, bytes storage longKey)
        internal
        view
        returns (bytes memory out)
    {
        if (verifier == address(0)) return "";
        if (keyLen <= 32) {
            out = new bytes(20 + keyLen);
            assembly ("memory-safe") {
                mstore(add(out, 32), or(shl(96, verifier), shr(160, inlineKey)))
                if gt(keyLen, 12) { mstore(add(out, 64), shl(96, inlineKey)) }
            }
            return out;
        }
        return abi.encodePacked(verifier, longKey);
    }

    /// @dev Single-copy low-level `staticcall` to `IERC7913SignatureVerifier.verify(key, hash, signature)`.
    function verify(Credential storage c, bytes32 hash, bytes calldata signature) internal view returns (bool) {
        uint256 packedHeader;
        assembly ("memory-safe") {
            packedHeader := sload(c.slot)
        }
        // casting to 'uint160' is safe because low 160 bits hold `address verifier`
        // forge-lint: disable-next-line(unsafe-typecast)
        return verifyWithHeader(c, address(uint160(packedHeader)), packedHeader >> 160, hash, signature);
    }

    /// @dev Single-copy `staticcall` using already-loaded `(verifier, keyLen)` from `c`'s packed header.
    function verifyWithHeader(
        Credential storage c,
        address verifier,
        uint256 keyLen,
        bytes32 hash,
        bytes calldata signature
    ) internal view returns (bool) {
        if (keyLen <= 32) {
            bytes32 inlineKey;
            assembly ("memory-safe") {
                inlineKey := sload(add(c.slot, 1))
            }
            return verifyInline(verifier, keyLen, inlineKey, hash, signature);
        }
        return verifyLong(verifier, keyLen, c.keyLong, hash, signature);
    }

    /// @dev Single-copy `staticcall` for inline keys (`1 <= keyLen <= 32`, e.g., 32-byte leanSPHINCS public key).
    function verifyInline(address verifier, uint256 keyLen, bytes32 inlineKey, bytes32 hash, bytes calldata signature)
        internal
        view
        returns (bool valid)
    {
        bytes4 selector = IERC7913SignatureVerifier.verify.selector;
        assembly ("memory-safe") {
            let sigLen := signature.length
            let paddedSigLen := and(add(sigLen, 31), not(31))

            let ptr := mload(0x40)
            mstore(ptr, selector)
            mstore(add(ptr, 0x04), 0x60)
            mstore(add(ptr, 0x24), hash)
            mstore(add(ptr, 0x44), 0xa0)
            mstore(add(ptr, 0x64), keyLen)
            mstore(add(ptr, 0x84), inlineKey)

            mstore(add(ptr, 0xa4), sigLen)
            let sigDst := add(ptr, 0xc4)
            let sigRem := and(sigLen, 31)
            if sigRem { mstore(add(sigDst, sub(sigLen, sigRem)), 0) }
            calldatacopy(sigDst, signature.offset, sigLen)

            mstore(0x00, 0)
            let ok := staticcall(gas(), verifier, ptr, add(0xc4, paddedSigLen), 0x00, 0x20)
            valid := and(and(ok, iszero(lt(returndatasize(), 0x20))), eq(mload(0x00), selector))
        }
    }

    /// @dev Single-copy `staticcall` for overflow keys (`keyLen > 32`).
    function verifyLong(
        address verifier,
        uint256 keyLen,
        bytes storage longKeySlot,
        bytes32 hash,
        bytes calldata signature
    ) internal view returns (bool valid) {
        bytes4 selector = IERC7913SignatureVerifier.verify.selector;
        bytes memory longKey = longKeySlot;
        assembly ("memory-safe") {
            let paddedKeyLen := and(add(keyLen, 31), not(31))
            let sigLen := signature.length
            let paddedSigLen := and(add(sigLen, 31), not(31))

            let ptr := mload(0x40)
            mstore(ptr, selector)
            mstore(add(ptr, 0x04), 0x60)
            mstore(add(ptr, 0x24), hash)
            mstore(add(ptr, 0x44), add(0x80, paddedKeyLen))

            mstore(add(ptr, 0x64), keyLen)
            let keyDst := add(ptr, 0x84)
            let keyRem := and(keyLen, 31)
            if keyRem { mstore(add(keyDst, sub(keyLen, keyRem)), 0) }
            mcopy(keyDst, add(longKey, 32), keyLen)

            let sigLenPos := add(keyDst, paddedKeyLen)
            mstore(sigLenPos, sigLen)
            let sigDst := add(sigLenPos, 0x20)
            let sigRem := and(sigLen, 31)
            if sigRem { mstore(add(sigDst, sub(sigLen, sigRem)), 0) }
            calldatacopy(sigDst, signature.offset, sigLen)

            mstore(0x00, 0)
            let ok := staticcall(gas(), verifier, ptr, add(add(0xa4, paddedKeyLen), paddedSigLen), 0x00, 0x20)
            valid := and(and(ok, iszero(lt(returndatasize(), 0x20))), eq(mload(0x00), selector))
        }
    }
}
