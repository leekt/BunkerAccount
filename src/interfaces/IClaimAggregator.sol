// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {PackedUserOperation} from "account-abstraction-0.9.0/contracts/interfaces/PackedUserOperation.sol";

/// @notice Compact authenticated claim produced by EntryPoint during account validation (`_validatePrepayment`)
/// so the aggregate verifier does NOT need to receive or re-hash full `PackedUserOperation` structs.
struct AuthenticatedClaim {
    /// @dev Active credential registered by the account (or its root validator) during `validateUserOp`
    /// (e.g. 32-byte leanSPHINCS public key).
    bytes32 credential;
    /// @dev Canonical EntryPoint `userOpHash` already computed once inside `_validatePrepayment`.
    bytes32 userOpHash;
}

/// @notice Opt-in claim-based signature aggregator invoked by patched EntryPoint v0.9 (`handleClaimAggregatedOps`)
/// AFTER account validation (reusing `opInfo.userOpHash` and account-registered credentials) and BEFORE execution.
interface IClaimAggregator {
    /// @notice Verifies a single group proof over the EntryPoint-authenticated `(credential, userOpHash)` claims.
    /// MUST revert if the proof is invalid, empty, or contains duplicate/malformed claims.
    function validateClaims(AuthenticatedClaim[] calldata claims, bytes calldata proof) external view;
}

/// @notice Opt-in EntryPoint v0.9 extension interface for claim-based signature aggregation (Patch A).
interface IEntryPointClaimAggregation {
    struct ClaimAggregatedOps {
        PackedUserOperation[] userOps;
        IClaimAggregator aggregator;
        bytes proof;
    }

    error ClaimNotRegistered(uint256 opIndex);
    error ClaimAlreadyRegistered();
    error ClaimRegistrationInactive();

    /// @notice Registers the active credential for `expectedAccount` during the currently executing
    /// `_callValidateUserOp` frame. Reverts outside validation, for a mismatched account, or on double registration.
    function registerAggregationClaim(address expectedAccount, bytes32 credential) external;

    /// @notice Validates all accounts (reusing `userOpHash` and capturing registered credentials), verifies every
    /// group's aggregate proof via `IClaimAggregator.validateClaims` BEFORE executing any op, then executes all ops.
    function handleClaimAggregatedOps(ClaimAggregatedOps[] calldata groups, address payable beneficiary) external;
}
