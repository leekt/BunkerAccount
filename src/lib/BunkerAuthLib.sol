// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {BUNKER_ACCOUNT_AUTH_TYPEHASH, BUNKER_VALIDATOR_AUTH_TYPEHASH, EIP712_DOMAIN_TYPEHASH} from "../Constants.sol";

/// @notice Zero-allocation scratch-space EIP-712 hashing for Bunker rotation and terminal migration authorizations.
library BunkerAuthLib {
    /// @dev Computes `keccak256(abi.encode(EIP712_DOMAIN_TYPEHASH, nameHash, versionHash, block.chainid, verifyingContract))`
    /// without bumping the free memory pointer.
    function computeDomainSeparator(bytes32 nameHash, bytes32 versionHash, address verifyingContract)
        internal
        view
        returns (bytes32 sep)
    {
        bytes32 domainTypeHash = EIP712_DOMAIN_TYPEHASH;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, domainTypeHash)
            mstore(add(ptr, 0x20), nameHash)
            mstore(add(ptr, 0x40), versionHash)
            mstore(add(ptr, 0x60), chainid())
            mstore(add(ptr, 0x80), verifyingContract)
            sep := keccak256(ptr, 0xa0)
        }
    }

    /// @dev Computes the EIP-712 digest for standalone `BunkerAccount`:
    /// `keccak256("\x19\x01" || domainSeparator || keccak256(TYPEHASH || userOpHash || keccak256(nextAuth)))`.
    function hashForAccount(bytes32 domainSeparator, bytes32 userOpHash, bytes calldata nextAuth)
        internal
        pure
        returns (bytes32 digest)
    {
        bytes32 typeHash = BUNKER_ACCOUNT_AUTH_TYPEHASH;
        assembly ("memory-safe") {
            let nextLen := nextAuth.length
            let nextHash
            let ptr := mload(0x40)
            switch iszero(gt(nextLen, 0x20))
            case 1 {
                mstore(0x00, calldataload(nextAuth.offset))
                nextHash := keccak256(0x00, nextLen)
            }
            default {
                calldatacopy(ptr, nextAuth.offset, nextLen)
                nextHash := keccak256(ptr, nextLen)
            }

            mstore(ptr, typeHash)
            mstore(add(ptr, 0x20), userOpHash)
            mstore(add(ptr, 0x40), nextHash)
            let structHash := keccak256(ptr, 0x60)

            mstore(0x00, 0x1901)
            mstore(0x20, domainSeparator)
            mstore(0x40, structHash)
            digest := keccak256(0x1e, 0x42)
            // Restore free memory pointer clobbered at 0x40.
            mstore(0x40, ptr)
        }
    }

    /// @dev Computes the EIP-712 digest for shared ERC-7579 Bunker validators (`MigrationValidator`, `KernelNonceLaneValidator`):
    /// `keccak256("\x19\x01" || domainSeparator || keccak256(TYPEHASH || account || userOpHash || keccak256(nextAuth)))`.
    function hashForValidator(bytes32 domainSeparator, address account, bytes32 userOpHash, bytes calldata nextAuth)
        internal
        pure
        returns (bytes32 digest)
    {
        bytes32 typeHash = BUNKER_VALIDATOR_AUTH_TYPEHASH;
        assembly ("memory-safe") {
            let nextLen := nextAuth.length
            let nextHash
            let ptr := mload(0x40)
            switch iszero(gt(nextLen, 0x20))
            case 1 {
                mstore(0x00, calldataload(nextAuth.offset))
                nextHash := keccak256(0x00, nextLen)
            }
            default {
                calldatacopy(ptr, nextAuth.offset, nextLen)
                nextHash := keccak256(ptr, nextLen)
            }

            mstore(ptr, typeHash)
            mstore(add(ptr, 0x20), and(account, 0xffffffffffffffffffffffffffffffffffffffff))
            mstore(add(ptr, 0x40), userOpHash)
            mstore(add(ptr, 0x60), nextHash)
            let structHash := keccak256(ptr, 0x80)

            mstore(0x00, 0x1901)
            mstore(0x20, domainSeparator)
            mstore(0x40, structHash)
            digest := keccak256(0x1e, 0x42)
            // Restore free memory pointer clobbered at 0x40.
            mstore(0x40, ptr)
        }
    }
}
