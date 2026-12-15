// SPDX-License-Identifier: GPL-3.0
pragma solidity ^0.8.28;

import {EntryPoint} from "account-abstraction-0.9.0/contracts/core/EntryPoint.sol";
import {PackedUserOperation} from "account-abstraction-0.9.0/contracts/interfaces/PackedUserOperation.sol";
import {AuthenticatedClaim, IClaimAggregator, IEntryPointClaimAggregation} from "../interfaces/IClaimAggregator.sol";

/// @notice Experimental EntryPoint v0.9 fork — Patch A (Opt-in Claim Aggregation).
/// @dev Independent of Patch B (nonce freshness) and EIP-8037 accounting changes.
/// Reuses `opInfo.userOpHash` already computed in `_validatePrepayment`, captures each participating account's
/// full 36-byte authenticated credential during `_callValidateUserOp`, and calls `IClaimAggregator.validateClaims`
/// BEFORE executing any op—without forwarding or rehashing full `PackedUserOperation` structs.
/// Stock `handleOps` and `handleAggregatedOps` remain untouched.
contract EntryPointClaimAgg is EntryPoint, IEntryPointClaimAggregation {
    // Bit layout of `_claimState`:
    //   bits 0..159:   validatingSender (non-zero only during active `_callValidateUserOp`)
    //   bit  160:      inClaimAggregation
    //   bit  161:      claimRegistered
    //   bits 162..193: registeredClaimTail (32 bits, right-aligned)
    uint256 private transient _claimState;
    bytes32 private transient _registeredClaimWord0;

    uint256 private constant CLAIM_IN_AGG_BIT = 1 << 160;
    uint256 private constant CLAIM_REG_BIT = 1 << 161;

    /// @inheritdoc IEntryPointClaimAggregation
    function registerAggregationClaim(address expectedAccount, bytes32 pkWord0, bytes4 pkTail) external override {
        uint256 st = _claimState;
        if (expectedAccount == address(0) || expectedAccount != address(uint160(st))) {
            revert ClaimRegistrationInactive();
        }
        if ((st & CLAIM_REG_BIT) != 0) revert ClaimAlreadyRegistered();
        _registeredClaimWord0 = pkWord0;
        _claimState = st | CLAIM_REG_BIT | (uint256(uint32(pkTail)) << 162);
    }

    /// @inheritdoc IEntryPointClaimAggregation
    function handleClaimAggregatedOps(ClaimAggregatedOps[] calldata groups, address payable beneficiary)
        external
        override
        nonReentrant
    {
        unchecked {
            uint256 groupsLen = groups.length;
            uint256 totalOps = 0;
            for (uint256 g = 0; g < groupsLen; ++g) {
                address agg = address(groups[g].aggregator);
                require(agg != address(1), SignatureValidationFailed(agg));
                totalOps += groups[g].userOps.length;
            }

            UserOpInfo[] memory opInfos = new UserOpInfo[](totalOps);
            AuthenticatedClaim[][] memory groupClaims = new AuthenticatedClaim[][](groupsLen);

            // Phase 1: Account & paymaster validation (computes `opInfo.userOpHash` ONCE per op and captures claims).
            _claimState = CLAIM_IN_AGG_BIT;
            uint256 opIndex = 0;
            for (uint256 g = 0; g < groupsLen; ++g) {
                ClaimAggregatedOps calldata grp = groups[g];
                PackedUserOperation[] calldata ops = grp.userOps;
                address agg = address(grp.aggregator);
                uint256 opsLen = ops.length;

                AuthenticatedClaim[] memory claims;
                if (agg != address(0)) {
                    claims = new AuthenticatedClaim[](opsLen);
                }

                for (uint256 i = 0; i < opsLen; ++i) {
                    UserOpInfo memory opInfo = opInfos[opIndex];
                    (uint256 validationData, uint256 pmValidationData) = _validatePrepayment(opIndex, ops[i], opInfo);
                    _validateAccountAndPaymasterValidationData(opIndex, validationData, pmValidationData, agg);

                    if (agg != address(0)) {
                        uint256 st = _claimState;
                        if ((st & CLAIM_REG_BIT) == 0) revert ClaimNotRegistered(opIndex);
                        AuthenticatedClaim memory c = claims[i];
                        c.pkWord0 = _registeredClaimWord0;
                        c.pkTail = bytes4(uint32(st >> 162));
                        c.userOpHash = opInfo.userOpHash;
                    }
                    ++opIndex;
                }
                groupClaims[g] = claims;
            }
            _claimState = 0;

            // Phase 2: Verify every group proof over EntryPoint-authenticated claims STRICTLY BEFORE execution.
            for (uint256 g = 0; g < groupsLen; ++g) {
                IClaimAggregator agg = groups[g].aggregator;
                if (address(agg) != address(0)) {
                    try agg.validateClaims(groupClaims[g], groups[g].proof) {}
                    catch {
                        revert SignatureValidationFailed(address(agg));
                    }
                }
            }

            // Phase 3: Execute all validated operations and compensate beneficiary.
            emit BeforeExecution();

            uint256 collected = 0;
            opIndex = 0;
            for (uint256 g = 0; g < groupsLen; ++g) {
                ClaimAggregatedOps calldata grp = groups[g];
                emit SignatureAggregatorChanged(address(grp.aggregator));
                PackedUserOperation[] calldata ops = grp.userOps;
                uint256 opsLen = ops.length;
                for (uint256 i = 0; i < opsLen; ++i) {
                    collected += _executeUserOp(opIndex, ops[i], opInfos[opIndex]);
                    ++opIndex;
                }
            }

            _compensate(beneficiary, collected);
        }
    }

    function _callValidateUserOp(
        uint256 opIndex,
        PackedUserOperation calldata op,
        UserOpInfo memory opInfo,
        uint256 missingAccountFunds
    ) internal virtual override returns (uint256 validationData) {
        if ((_claimState & CLAIM_IN_AGG_BIT) == 0) {
            return super._callValidateUserOp(opIndex, op, opInfo, missingAccountFunds);
        }
        // Reset claimRegistered + tail, set active validating sender in a single TSTORE.
        _claimState = CLAIM_IN_AGG_BIT | uint256(uint160(opInfo.mUserOp.sender));
        validationData = super._callValidateUserOp(opIndex, op, opInfo, missingAccountFunds);
        // Clear active validating sender while preserving registered claim flag & tail for Phase 1 read.
        _claimState &= ~uint256(type(uint160).max);
    }
}
