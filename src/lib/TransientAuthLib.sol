// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ERC4337Utils} from "@openzeppelin/contracts/account/utils/ERC4337Utils.sol";

/// @dev Minimal view interface for EntryPoint v0.9's transient `currentUserOpHash` getter.
interface IEntryPointCurrentOp {
    function getCurrentUserOpHash() external view returns (bytes32);
}

/// @notice EIP-1153 transient authorization helpers binding post-migration credential updates
/// to EntryPoint v0.9's `getCurrentUserOpHash()`.
library TransientAuthLib {
    /// @dev Returns EntryPoint v0.9's currently executing `userOpHash` (non-zero only during `_executeUserOp`).
    function currentUserOpHash() internal view returns (bytes32) {
        return IEntryPointCurrentOp(address(ERC4337Utils.ENTRYPOINT_V09)).getCurrentUserOpHash();
    }

    /// @dev Marks `userOpHash` as ERC-7913-authorized on a single-account contract (`AccountBase`).
    function mark(bytes32 prefix, bytes32 userOpHash) internal {
        bytes32 slot = _slot(prefix, userOpHash);
        assembly ("memory-safe") {
            tstore(slot, 1)
        }
    }

    /// @dev Returns true iff `userOpHash` was marked via `mark(prefix, userOpHash)`.
    function isAuthorized(bytes32 prefix, bytes32 userOpHash) internal view returns (bool authorized) {
        bytes32 slot = _slot(prefix, userOpHash);
        assembly ("memory-safe") {
            authorized := tload(slot)
        }
    }

    /// @dev Marks `(account, userOpHash)` as ERC-7913-authorized on a shared module (`account` innermost for ERC-7562).
    function markForAccount(bytes32 prefix, address account, bytes32 userOpHash) internal {
        bytes32 slot = _accountSlot(prefix, account, userOpHash);
        assembly ("memory-safe") {
            tstore(slot, 1)
        }
    }

    /// @dev Returns true iff `(account, userOpHash)` was marked via `markForAccount`.
    function isAuthorizedForAccount(bytes32 prefix, address account, bytes32 userOpHash)
        internal
        view
        returns (bool authorized)
    {
        bytes32 slot = _accountSlot(prefix, account, userOpHash);
        assembly ("memory-safe") {
            authorized := tload(slot)
        }
    }

    function _slot(bytes32 prefix, bytes32 userOpHash) private pure returns (bytes32 slot) {
        assembly ("memory-safe") {
            mstore(0x00, prefix)
            mstore(0x20, userOpHash)
            slot := keccak256(0x00, 0x40)
        }
    }

    /// @dev ERC-7562 associated transient slot: `keccak256(account || keccak256(prefix || userOpHash))`.
    function _accountSlot(bytes32 prefix, address account, bytes32 userOpHash) private pure returns (bytes32 slot) {
        assembly ("memory-safe") {
            mstore(0x00, prefix)
            mstore(0x20, userOpHash)
            let inner := keccak256(0x00, 0x40)
            mstore(0x00, and(account, 0xffffffffffffffffffffffffffffffffffffffff))
            mstore(0x20, inner)
            slot := keccak256(0x00, 0x40)
        }
    }
}
