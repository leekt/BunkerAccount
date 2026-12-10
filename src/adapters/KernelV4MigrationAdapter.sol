// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Execution} from "@openzeppelin/contracts/interfaces/draft-IERC7579.sol";
import {IERC7821} from "@openzeppelin/contracts/interfaces/draft-IERC7821.sol";
import {Kernel} from "kernel/Kernel.sol";
import {Install} from "kernel/types/Structs.sol";
import {UUPSUpgradeable} from "solady/utils/UUPSUpgradeable.sol";
import {MigrationValidator} from "../modules/MigrationValidator.sol";
import {
    BATCH_MODE,
    BATCH_OPDATA_MODE,
    EIP712_DOMAIN_TYPEHASH,
    KERNEL_V4_NAME_HASH,
    KERNEL_V4_VERSION_HASH
} from "../Constants.sol";
import {
    MODULE_TYPE_VALIDATOR,
    MODULE_TYPE_EXECUTOR,
    MODULE_TYPE_FALLBACK,
    MODULE_TYPE_POLICY,
    MODULE_TYPE_SIGNER,
    MODULE_TYPE_SCOPED_EXECUTION_HOOK,
    SCOPED_EXECUTION_HOOK_VALIDATION_SCOPE,
    SCOPED_EXECUTION_HOOK_EXECUTOR_SCOPE,
    SCOPED_EXECUTION_HOOK_SELECTOR_SCOPE,
    PERSONAL_SIGN_TYPEHASH
} from "kernel/types/Constants.sol";

/// @dev Disambiguates Kernel v4's `setRoot(Install[],bool,bytes)` overload for type-safe `abi.encodeCall`.
interface IKernelSetRoot {
    function setRoot(Install[] calldata pkg, bool removeCurrent, bytes calldata uninstallData) external payable;
}

/// @notice Host-specific migration calldata builder for unchanged Kernel v4 (`KernelUUPS` and `KernelImmutableECDSA`).
/// @dev Kept strictly separate from `MigrationValidator`. Builds an atomic ERC-7579 `BATCH_MODE` UserOp `callData`
/// authorized by the legacy root that:
/// 1. Installs `MigrationValidator` as the new root via `Kernel.setRoot(packages, removeCurrent, rootUninstallData)`:
///    - `KernelUUPS`: `removeCurrent = true` (revokes and uninstalls the legacy root validator).
///    - `KernelImmutableECDSA`: `removeCurrent = false` (sets root != 0, permanently disabling the immutable ECDSA fallback).
/// 2. Atomically retires every remaining non-root validator, permission (hook -> policies LIFO -> signer),
///    executor, and fallback selector that could independently exercise legacy authority.
///
/// NOTE: `Kernel7702` is intentionally excluded from strict Bunker / PQ-only classification while EIP-7702 EOA
/// delegation authority remains active (the EOA key can sign fallback / Type-4 re-delegation transactions).
library KernelV4MigrationAdapter {
    error ReusedLegacySigner();
    error InvalidERC7913Credential();
    error ActivePortableBunkerCannotSwitchPolicy();

    struct ValidatorTeardown {
        address validator;
        bytes deInitData;
        address scopedHook;
        bytes hookDeInitData;
    }

    struct PermissionTeardown {
        bytes4 permissionId;
        address signer;
        bytes signerDeInitData;
        /// @dev Policies in install order; adapter uninstalls them in Kernel's required reverse (LIFO) order.
        address[] policies;
        bytes[] policyDeInitData;
        address scopedHook;
        bytes hookDeInitData;
    }

    struct ExecutorTeardown {
        address executor;
        bytes deInitData;
        address scopedHook;
        bytes hookDeInitData;
    }

    struct FallbackTeardown {
        bytes4 selector;
        address target;
        bytes deInitData;
        address scopedHook;
        bytes hookDeInitData;
    }

    struct TeardownPlan {
        ValidatorTeardown[] validators;
        PermissionTeardown[] permissions;
        ExecutorTeardown[] executors;
        FallbackTeardown[] fallbacks;
    }

    /// @notice Builds atomic `Legacy -> Bunker` migration callData for `KernelUUPS` or `KernelImmutableECDSA`.
    /// @dev Enforces `freshBunkerSigner != address(0) && freshBunkerSigner != legacyOwner` so Bunker never starts
    /// with the legacy owner key.
    function buildBunkerMigrationCallData(
        address account,
        address migrationValidator,
        bool isImmutableECDSA,
        bytes memory rootUninstallData,
        address legacyOwner,
        address freshBunkerSigner,
        TeardownPlan memory teardown
    ) internal pure returns (bytes memory) {
        if (freshBunkerSigner == address(0) || freshBunkerSigner == legacyOwner) {
            revert ReusedLegacySigner();
        }
        return _buildMigrationBatch(
            account,
            address(0),
            migrationValidator,
            isImmutableECDSA,
            rootUninstallData,
            abi.encodePacked(freshBunkerSigner),
            teardown
        );
    }

    /// @notice Builds atomic `Legacy -> ERC-7913 (e.g. leanSPHINCS)` direct migration callData for Kernel v4.
    function buildDirectERC7913MigrationCallData(
        address account,
        address migrationValidator,
        bool isImmutableECDSA,
        bytes memory rootUninstallData,
        bytes memory erc7913Credential,
        TeardownPlan memory teardown
    ) internal pure returns (bytes memory) {
        if (erc7913Credential.length <= 20) revert InvalidERC7913Credential();
        return _buildMigrationBatch(
            account, address(0), migrationValidator, isImmutableECDSA, rootUninstallData, erc7913Credential, teardown
        );
    }

    /// @notice Builds atomic same-address UUPS upgrade (optional if `patchedKernelImpl != address(0)`) + root cutover
    /// to `KernelNonceLaneValidator` in Bunker Mode, refusing to switch any account with prior portable Bunker history.
    function buildUpgradeAndNonceLaneBunkerMigrationCallData(
        address account,
        address patchedKernelImpl,
        address kernelNonceLaneValidator,
        address portableMigrationValidator,
        bool isImmutableECDSA,
        bytes memory rootUninstallData,
        address legacyOwner,
        address freshBunkerSigner,
        TeardownPlan memory teardown
    ) internal view returns (bytes memory) {
        if (freshBunkerSigner == address(0) || freshBunkerSigner == legacyOwner) {
            revert ReusedLegacySigner();
        }
        if (
            portableMigrationValidator != address(0)
                && MigrationValidator(portableMigrationValidator).hasEverUsedBunker(account)
        ) {
            revert ActivePortableBunkerCannotSwitchPolicy();
        }
        return _buildMigrationBatch(
            account,
            patchedKernelImpl,
            kernelNonceLaneValidator,
            isImmutableECDSA,
            rootUninstallData,
            abi.encodePacked(freshBunkerSigner),
            teardown
        );
    }

    /// @notice Returns the canonical `BATCH_OPDATA_MODE` callData carrying `nextSigner` in `opData` for portable
    /// `MigrationValidator` Bunker rotations.
    function encodePortableBunkerCallData(Execution[] memory calls, address nextSigner)
        internal
        pure
        returns (bytes memory)
    {
        return abi.encodeCall(IERC7821.execute, (BATCH_OPDATA_MODE, abi.encode(calls, abi.encodePacked(nextSigner))));
    }

    /// @notice Returns the canonical dedicated empty-calls `BATCH_OPDATA_MODE` callData carrying `erc7913Credential`
    /// in `opData` for terminal `Bunker -> ERC-7913` migration.
    function encodeDedicatedMigrationCallData(bytes memory erc7913Credential) internal pure returns (bytes memory) {
        if (erc7913Credential.length <= 20) revert InvalidERC7913Credential();
        return abi.encodeCall(IERC7821.execute, (BATCH_OPDATA_MODE, abi.encode(new Execution[](0), erc7913Credential)));
    }

    /// @notice Encodes a standard Kernel v4 root nonce (`vMode=0x00 | vType=0x00 | vId=0(20B) | nonceKey(2B) | seq(8B)`).
    function encodeRootNonce(uint16 nonceKey, uint64 seq) internal pure returns (uint256) {
        return (uint256(nonceKey) << 64) | uint256(seq);
    }

    /// @notice Computes the exact ERC-7739 `PersonalSign` digest Kernel v4 forwards to `MigrationValidator.isValidSignatureWithSender`.
    /// @dev Wallets approving a hash on-chain via `MigrationValidator.addSignedHash(...)` for a Kernel v4 account
    /// must approve this wrapped digest (or sign this wrapped digest with leanSPHINCS in PQ mode).
    function kernelPersonalSignDigest(address kernelAccount, uint256 chainId, bytes32 rawHash)
        internal
        pure
        returns (bytes32)
    {
        bytes32 domainSeparator = keccak256(
            abi.encode(EIP712_DOMAIN_TYPEHASH, KERNEL_V4_NAME_HASH, KERNEL_V4_VERSION_HASH, chainId, kernelAccount)
        );
        bytes32 structHash = keccak256(abi.encode(PERSONAL_SIGN_TYPEHASH, rawHash));
        return keccak256(abi.encodePacked("\x19\x01", domainSeparator, structHash));
    }

    function _buildMigrationBatch(
        address account,
        address patchedKernelImpl,
        address migrationValidator,
        bool isImmutableECDSA,
        bytes memory rootUninstallData,
        bytes memory validatorInitData,
        TeardownPlan memory teardown
    ) private pure returns (bytes memory) {
        uint256 count = patchedKernelImpl != address(0) ? 2 : 1; // optional upgradeToAndCall + setRoot

        for (uint256 i; i < teardown.validators.length; ++i) {
            count += teardown.validators[i].scopedHook != address(0) ? 2 : 1;
        }
        for (uint256 i; i < teardown.permissions.length; ++i) {
            count += teardown.permissions[i].policies.length + 1
            + (teardown.permissions[i].scopedHook != address(0) ? 1 : 0);
        }
        for (uint256 i; i < teardown.executors.length; ++i) {
            count += teardown.executors[i].scopedHook != address(0) ? 2 : 1;
        }
        for (uint256 i; i < teardown.fallbacks.length; ++i) {
            count += teardown.fallbacks[i].scopedHook != address(0) ? 2 : 1;
        }

        Execution[] memory calls = new Execution[](count);
        uint256 idx;

        // 0. Optional same-address UUPS upgrade to patched Kernel v4 with scoped validation context.
        if (patchedKernelImpl != address(0)) {
            calls[idx++] = Execution({
                target: account,
                value: 0,
                callData: abi.encodeCall(UUPSUpgradeable.upgradeToAndCall, (patchedKernelImpl, ""))
            });
        }

        // 1. Install MigrationValidator and promote to root (retiring old root on KernelUUPS or fallback on KernelImmutableECDSA).
        Install[] memory pkg = new Install[](1);
        pkg[0] = Install({
            moduleType: MODULE_TYPE_VALIDATOR,
            module: migrationValidator,
            moduleData: validatorInitData,
            internalData: ""
        });
        calls[idx++] = Execution({
            target: account,
            value: 0,
            callData: abi.encodeCall(
                IKernelSetRoot.setRoot, (pkg, !isImmutableECDSA, isImmutableECDSA ? bytes("") : rootUninstallData)
            )
        });

        // 2. Uninstall extra non-root validators.
        for (uint256 i; i < teardown.validators.length; ++i) {
            ValidatorTeardown memory v = teardown.validators[i];
            if (v.scopedHook != address(0)) {
                bytes memory hookInternal =
                    abi.encodePacked(SCOPED_EXECUTION_HOOK_VALIDATION_SCOPE, bytes1(0x01), v.validator);
                calls[idx++] = _uninstallCall(
                    account, MODULE_TYPE_SCOPED_EXECUTION_HOOK, v.scopedHook, v.hookDeInitData, hookInternal
                );
            }
            calls[idx++] = _uninstallCall(account, MODULE_TYPE_VALIDATOR, v.validator, v.deInitData, "");
        }

        // 3. Uninstall permissions (optional scoped hook -> policies LIFO -> signer).
        for (uint256 i; i < teardown.permissions.length; ++i) {
            PermissionTeardown memory p = teardown.permissions[i];
            if (p.scopedHook != address(0)) {
                bytes memory hookInternal =
                    abi.encodePacked(SCOPED_EXECUTION_HOOK_VALIDATION_SCOPE, bytes1(0x02), p.permissionId, bytes16(0));
                calls[idx++] = _uninstallCall(
                    account, MODULE_TYPE_SCOPED_EXECUTION_HOOK, p.scopedHook, p.hookDeInitData, hookInternal
                );
            }
            bytes memory permInternal = abi.encodePacked(p.permissionId);
            for (uint256 j = p.policies.length; j > 0; --j) {
                bytes memory pData = j - 1 < p.policyDeInitData.length ? p.policyDeInitData[j - 1] : bytes("");
                calls[idx++] = _uninstallCall(account, MODULE_TYPE_POLICY, p.policies[j - 1], pData, permInternal);
            }
            calls[idx++] = _uninstallCall(account, MODULE_TYPE_SIGNER, p.signer, p.signerDeInitData, permInternal);
        }

        // 4. Uninstall executors.
        for (uint256 i; i < teardown.executors.length; ++i) {
            ExecutorTeardown memory e = teardown.executors[i];
            if (e.scopedHook != address(0)) {
                bytes memory hookInternal = abi.encodePacked(SCOPED_EXECUTION_HOOK_EXECUTOR_SCOPE, e.executor);
                calls[idx++] = _uninstallCall(
                    account, MODULE_TYPE_SCOPED_EXECUTION_HOOK, e.scopedHook, e.hookDeInitData, hookInternal
                );
            }
            calls[idx++] = _uninstallCall(account, MODULE_TYPE_EXECUTOR, e.executor, e.deInitData, "");
        }

        // 5. Uninstall fallback selectors.
        for (uint256 i; i < teardown.fallbacks.length; ++i) {
            FallbackTeardown memory f = teardown.fallbacks[i];
            if (f.scopedHook != address(0)) {
                bytes memory hookInternal = abi.encodePacked(SCOPED_EXECUTION_HOOK_SELECTOR_SCOPE, f.selector);
                calls[idx++] = _uninstallCall(
                    account, MODULE_TYPE_SCOPED_EXECUTION_HOOK, f.scopedHook, f.hookDeInitData, hookInternal
                );
            }
            calls[idx++] =
                _uninstallCall(account, MODULE_TYPE_FALLBACK, f.target, f.deInitData, abi.encodePacked(f.selector));
        }

        return abi.encodeCall(IERC7821.execute, (BATCH_MODE, abi.encode(calls)));
    }

    function _uninstallCall(
        address account,
        uint256 moduleType,
        address module,
        bytes memory moduleDeInitData,
        bytes memory internalData
    ) private pure returns (Execution memory) {
        return Execution({
            target: account,
            value: 0,
            // Kernel v4 casts `initData.offset` directly to `InstallModuleDataFormat calldata` (no outer struct offset).
            callData: abi.encodeCall(
                Kernel.uninstallModule, (moduleType, module, abi.encode(moduleDeInitData, internalData))
            )
        });
    }
}
