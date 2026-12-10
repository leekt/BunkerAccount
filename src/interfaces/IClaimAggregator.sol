// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {PackedUserOperation} from "account-abstraction-0.9.0/contracts/interfaces/PackedUserOperation.sol";

/// @notice Compact authenticated claim produced by EntryPoint during account validation (`_validatePrepayment`)
/// or fast-registry lookup so the aggregate verifier does NOT need to receive or re-hash full `PackedUserOperation`
/// structs. Carries the full 36-byte finalized `ethereum/lean-sphincs` (commit `164608f`) public key (`pkWord0(32) || pkTail(4)`).
struct AuthenticatedClaim {
    /// @dev First 32 bytes of the 36-byte leanSPHINCS public key (`P(18) || root[0..14]`).
    bytes32 pkWord0;
    /// @dev Final 4 bytes of the 36-byte leanSPHINCS public key (`root[14..18]`, left-aligned).
    bytes4 pkTail;
    /// @dev Canonical EntryPoint `userOpHash` (or compact opHash) computed once by EntryPoint.
    bytes32 userOpHash;
}

/// @notice Opt-in claim-based signature aggregator invoked by patched EntryPoint v0.9 (`handleClaimAggregatedOps` /
/// `handleCompactAggregatedOps`) AFTER account validation and BEFORE execution.
interface IClaimAggregator {
    /// @notice Verifies a single group proof over the EntryPoint-authenticated `(pk36, userOpHash)` claims.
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

    /// @notice Registers the active 36-byte credential for `expectedAccount` during the currently executing
    /// `_callValidateUserOp` frame. Reverts outside validation, for a mismatched account, or on double registration.
    function registerAggregationClaim(address expectedAccount, bytes32 pkWord0, bytes4 pkTail) external;

    /// @notice Validates all accounts (reusing `userOpHash` and capturing registered credentials), verifies every
    /// group's aggregate proof via `IClaimAggregator.validateClaims` BEFORE executing any op, then executes all ops.
    function handleClaimAggregatedOps(ClaimAggregatedOps[] calldata groups, address payable beneficiary) external;
}
