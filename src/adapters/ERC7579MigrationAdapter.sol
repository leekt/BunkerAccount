// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Execution} from "@openzeppelin/contracts/interfaces/draft-IERC7579.sol";
import {IERC7821} from "@openzeppelin/contracts/interfaces/draft-IERC7821.sol";
import {IERC7579Account} from "erc7579/interfaces/IERC7579Account.sol";
import {BATCH_MODE, BATCH_OPDATA_MODE, SENTINEL_ADDRESS} from "../Constants.sol";
import {
    MODULE_TYPE_VALIDATOR,
    MODULE_TYPE_EXECUTOR,
    MODULE_TYPE_FALLBACK,
    MODULE_TYPE_HOOK,
    MODULE_TYPE_PREVALIDATION_HOOK_ERC1271,
    MODULE_TYPE_PREVALIDATION_HOOK_ERC4337
} from "erc7579/interfaces/IERC7579Module.sol";

/// @notice Host-specific migration calldata builder for portable ERC-7579 accounts (`MSAAdvanced` and compatible
/// SentinelList ERC-7579 hosts).
/// @dev Kept strictly separate from `MigrationValidator`. Builds an atomic ERC-7579 `BATCH_MODE` UserOp `callData`
/// authorized by the legacy validator that:
/// 1. Installs `MigrationValidator` (Type 1) in either Bunker Mode (fresh ECDSA signer != legacy owner) or
///    directly in ERC-7913 (e.g. leanSPHINCS) mode.
/// 2. Atomically uninstalls every legacy validator, executor, fallback selector, global hook, and pre-validation hook
///    so no independent legacy authority remains active on the account.
///
/// NOTE: `MSAAdvanced` encodes the validator address in the upper 160 bits of `userOp.nonce`
/// (`validator(20B) | nonceKey(4B) | seq(8B)`), leaving no room for a 20-byte `nextSigner` in `nonce`.
/// `MigrationValidator` therefore uses the host's normal nonce and tracks retired Bunker signers in
/// ERC-7562-associated validator storage.
library ERC7579MigrationAdapter {
    address internal constant SENTINEL = SENTINEL_ADDRESS;

    error ReusedLegacySigner();
    error InvalidERC7913Credential();

    struct SentinelModuleTeardown {
        /// @dev Predecessor in the SentinelList at the time `uninstallModule` executes.
        /// Note: installing `MigrationValidator` pushes it to the head (`SENTINEL -> migrationValidator -> oldHead`),
        /// so the previous head validator's `prev` becomes `migrationValidator`.
        address prev;
        address module;
        bytes deInitData;
    }

    struct FallbackTeardown {
        bytes4 selector;
        address handler;
        bytes deInitData;
    }

    struct TeardownPlan {
        SentinelModuleTeardown[] validators;
        SentinelModuleTeardown[] executors;
        FallbackTeardown[] fallbacks;
        address hook;
        bytes hookDeInitData;
        address preValidationHook1271;
        bytes preValidationHook1271DeInitData;
        address preValidationHook4337;
        bytes preValidationHook4337DeInitData;
    }

    /// @notice Builds atomic `Legacy -> Bunker` migration callData for `MSAAdvanced`.
    /// @dev Enforces `freshBunkerSigner != address(0) && freshBunkerSigner != legacyOwner`.
    function buildBunkerMigrationCallData(
        address account,
        address migrationValidator,
        address legacyOwner,
        address freshBunkerSigner,
        TeardownPlan memory teardown
    ) internal pure returns (bytes memory) {
        if (freshBunkerSigner == address(0) || freshBunkerSigner == legacyOwner) {
            revert ReusedLegacySigner();
        }
        return _buildMigrationBatch(account, migrationValidator, abi.encodePacked(freshBunkerSigner), teardown);
    }

    /// @notice Builds atomic `Legacy -> ERC-7913 (e.g. leanSPHINCS)` direct migration callData for `MSAAdvanced`.
    function buildDirectERC7913MigrationCallData(
        address account,
        address migrationValidator,
        bytes memory erc7913Credential,
        TeardownPlan memory teardown
    ) internal pure returns (bytes memory) {
        if (erc7913Credential.length <= 20) revert InvalidERC7913Credential();
        return _buildMigrationBatch(account, migrationValidator, erc7913Credential, teardown);
    }

    /// @notice Returns the canonical `BATCH_OPDATA_MODE` callData carrying `nextSigner` in `opData` for portable
    /// `MigrationValidator` Bunker rotations.
    function encodeBunkerCallData(Execution[] memory calls, address nextSigner) internal pure returns (bytes memory) {
        return abi.encodeCall(IERC7821.execute, (BATCH_OPDATA_MODE, abi.encode(calls, abi.encodePacked(nextSigner))));
    }

    /// @notice Returns the canonical dedicated empty-calls `BATCH_OPDATA_MODE` callData carrying `erc7913Credential`
    /// in `opData` for terminal `Bunker -> ERC-7913` migration.
    function encodeDedicatedMigrationCallData(bytes memory erc7913Credential) internal pure returns (bytes memory) {
        if (erc7913Credential.length <= 20) revert InvalidERC7913Credential();
        return abi.encodeCall(IERC7821.execute, (BATCH_OPDATA_MODE, abi.encode(new Execution[](0), erc7913Credential)));
    }

    /// @notice Encodes a standard `MSAAdvanced` nonce (`validator(20B) | key(4B) | seq(8B)`).
    function encodeValidatorNonce(address validator, uint32 key, uint64 seq) internal pure returns (uint256) {
        return (uint256(uint160(validator)) << 96) | (uint256(key) << 64) | uint256(seq);
    }

    function _buildMigrationBatch(
        address account,
        address migrationValidator,
        bytes memory validatorInitData,
        TeardownPlan memory teardown
    ) private pure returns (bytes memory) {
        uint256 count = 1 + teardown.validators.length + teardown.executors.length + teardown.fallbacks.length
            + (teardown.hook != address(0) ? 1 : 0) + (teardown.preValidationHook1271 != address(0) ? 1 : 0)
            + (teardown.preValidationHook4337 != address(0) ? 1 : 0);

        Execution[] memory calls = new Execution[](count);
        uint256 idx;

        // 1. Install MigrationValidator first so the account is never left with zero validators.
        calls[idx++] = Execution({
            target: account,
            value: 0,
            callData: abi.encodeCall(
                IERC7579Account.installModule, (MODULE_TYPE_VALIDATOR, migrationValidator, validatorInitData)
            )
        });

        // 2. Uninstall all legacy validators.
        for (uint256 i; i < teardown.validators.length; ++i) {
            SentinelModuleTeardown memory v = teardown.validators[i];
            calls[idx++] = Execution({
                target: account,
                value: 0,
                callData: abi.encodeCall(
                    IERC7579Account.uninstallModule, (MODULE_TYPE_VALIDATOR, v.module, abi.encode(v.prev, v.deInitData))
                )
            });
        }

        // 3. Uninstall all legacy executors.
        for (uint256 i; i < teardown.executors.length; ++i) {
            SentinelModuleTeardown memory e = teardown.executors[i];
            calls[idx++] = Execution({
                target: account,
                value: 0,
                callData: abi.encodeCall(
                    IERC7579Account.uninstallModule, (MODULE_TYPE_EXECUTOR, e.module, abi.encode(e.prev, e.deInitData))
                )
            });
        }

        // 4. Uninstall all legacy fallback selectors (`selector(4B) || deInitData`).
        for (uint256 i; i < teardown.fallbacks.length; ++i) {
            FallbackTeardown memory f = teardown.fallbacks[i];
            calls[idx++] = Execution({
                target: account,
                value: 0,
                callData: abi.encodeCall(
                    IERC7579Account.uninstallModule,
                    (MODULE_TYPE_FALLBACK, f.handler, abi.encodePacked(f.selector, f.deInitData))
                )
            });
        }

        // 5. Uninstall global hook and pre-validation hooks if present.
        if (teardown.hook != address(0)) {
            calls[idx++] = Execution({
                target: account,
                value: 0,
                callData: abi.encodeCall(
                    IERC7579Account.uninstallModule, (MODULE_TYPE_HOOK, teardown.hook, teardown.hookDeInitData)
                )
            });
        }
        if (teardown.preValidationHook1271 != address(0)) {
            calls[idx++] = Execution({
                target: account,
                value: 0,
                callData: abi.encodeCall(
                    IERC7579Account.uninstallModule,
                    (
                        MODULE_TYPE_PREVALIDATION_HOOK_ERC1271,
                        teardown.preValidationHook1271,
                        teardown.preValidationHook1271DeInitData
                    )
                )
            });
        }
        if (teardown.preValidationHook4337 != address(0)) {
            calls[idx++] = Execution({
                target: account,
                value: 0,
                callData: abi.encodeCall(
                    IERC7579Account.uninstallModule,
                    (
                        MODULE_TYPE_PREVALIDATION_HOOK_ERC4337,
                        teardown.preValidationHook4337,
                        teardown.preValidationHook4337DeInitData
                    )
                )
            });
        }

        return abi.encodeCall(IERC7821.execute, (BATCH_MODE, abi.encode(calls)));
    }
}
