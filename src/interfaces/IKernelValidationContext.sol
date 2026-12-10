// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice Minimal opt-in interface exposed by patched Kernel v4 accounts (`KernelWithValidationContext`)
/// allowing the selected root validator to verify that it is executing inside a genuine
/// `EntryPoint -> Kernel.validateUserOp` standard root dispatch for the exact chain-bound `(userOpHash, nonce)`.
interface IKernelValidationContext {
    /// @notice Atomically verifies and consumes the active scoped root validation context.
    /// @dev Returns `true` iff `msg.sender` is the active root validator currently dispatched by
    /// `EntryPoint -> Kernel.validateUserOp` in `VALIDATION_MODE_DEFAULT` (`0x00`) + `VALIDATION_TYPE_ROOT` (`0x00`)
    /// for the exact chain-bound `userOpHash` and full 256-bit `nonce`. Clears the transient context on consumption
    /// so neither nested calls, execution, nor later UserOps can reuse it.
    function consumeRootValidationContext(bytes32 userOpHash, uint256 nonce) external returns (bool);
}
