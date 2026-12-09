// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Execution} from "@openzeppelin/contracts/interfaces/draft-IERC7579.sol";
import {IERC7821} from "@openzeppelin/contracts/interfaces/draft-IERC7821.sol";
import {Install} from "kernel/types/Structs.sol";
import {MODULE_TYPE_VALIDATOR, ERC1967_IMPLEMENTATION_SLOT} from "kernel/types/Constants.sol";

/// @dev Minimal interface for initializing Kernel v4 (`KernelUUPS`) immediately after an atomic proxy upgrade.
interface IKernelV4Initialize {
    function initialize(Install[] calldata packages) external payable;
}

/// @dev Minimal interface for Kernel v3.3 management calls used in atomic in-place migration or upgrade to v4.
interface IKernelV3 {
    function changeRootValidator(
        bytes21 rootValidator,
        address hook,
        bytes calldata validatorData,
        bytes calldata hookData
    ) external payable;

    function uninstallValidation(bytes21 vId, bytes calldata deinitData, bytes calldata hookDeinitData) external payable;

    function uninstallModule(uint256 moduleType, address module, bytes calldata deInitData) external payable;

    function invalidateNonce(uint32 nonce) external payable;

    function upgradeTo(address newImplementation) external payable;
}

/// @notice Stateless delegatecall migrator for atomically upgrading legacy Kernel v1 (`v1.0.1`) and
/// Kernel v2 (`v2.4`) ERC-1967 proxies to Kernel v4 (`KernelUUPS`) + `MigrationValidator` in a single transaction.
/// @dev Because Kernel v1 and v2 only expose `upgradeTo(address)` (not `upgradeToAndCall`), calling `upgradeTo`
/// alone would leave the upgraded Kernel v4 proxy uninitialized between transactions (front-runnable).
/// Executing `migrateFromV1` / `migrateFromV2` via `delegatecall` atomically:
/// 1. Clears legacy v1/v2 storage slots (and calls best-effort `disable("")` on the v2 default validator).
/// 2. Writes `ERC1967_IMPLEMENTATION_SLOT = kernelV4Impl`.
/// 3. Immediately invokes `KernelUUPS.initialize([MigrationValidator(initData)])` on `address(this)` in the same tx.
contract KernelLegacyUpgradeMigrator {
    /// @dev Kernel v1 (`v1.0.1`) storage slot: `bytes32(uint256(keccak256("zerodev.kernel")) - 1)`.
    bytes32 public constant KERNEL_V1_STORAGE_SLOT = bytes32(uint256(keccak256("zerodev.kernel")) - 1);

    /// @dev Kernel v2 (`v2.4`) `WalletKernelStorage` base slot (`mapping(bytes4 => ExecutionDetail) execution`).
    bytes32 public constant KERNEL_V2_STORAGE_SLOT = 0x439ffe7df606b78489639bc0b827913bd09e1246fa6802968a5b3694c53e0dd8;

    /// @dev Kernel v2 (`v2.4`) slot +1 holding packed `(disabledMode, lastDisabledTime, defaultValidator)`.
    bytes32 public constant KERNEL_V2_STORAGE_SLOT_1 =
        0x439ffe7df606b78489639bc0b827913bd09e1246fa6802968a5b3694c53e0dd9;

    address private immutable _SELF;

    error MustDelegateCall();
    error InvalidTargetImplementation();
    error ReusedLegacySigner();

    constructor() {
        _SELF = address(this);
    }

    /// @notice Atomically migrates a Kernel v1 (`v1.0.1`) proxy at `address(this)` to Kernel v4 + `MigrationValidator`.
    /// @dev Invoked via `KernelV1.executeAndRevert(migrator, 0, calldata, Operation.DelegateCall)`.
    /// If `initData.length == 20` (Bunker Mode), enforces that the fresh Bunker signer differs from the v1 `owner`.
    function migrateFromV1(address kernelV4Impl, address migrationValidator, bytes calldata initData) external {
        if (address(this) == _SELF) revert MustDelegateCall();
        if (kernelV4Impl == address(0) || kernelV4Impl.code.length == 0) revert InvalidTargetImplementation();

        bytes32 v1Slot = KERNEL_V1_STORAGE_SLOT;
        address legacyOwner;
        assembly ("memory-safe") {
            legacyOwner := and(sload(v1Slot), 0xffffffffffffffffffffffffffffffffffffffff)
            sstore(v1Slot, 0)
        }
        if (initData.length == 20 && address(bytes20(initData)) == legacyOwner) {
            revert ReusedLegacySigner();
        }

        _upgradeAndInitV4(kernelV4Impl, migrationValidator, initData);
    }

    /// @notice Atomically migrates a Kernel v2 (`v2.4`) proxy at `address(this)` to Kernel v4 + `MigrationValidator`.
    /// @dev Invoked via `KernelV2.executeDelegateCall(migrator, calldata)`.
    /// Clears `KERNEL_V2_STORAGE_SLOT_1` (`defaultValidator`, `disabledMode`) and any custom `execution[sel]` entries,
    /// calls best-effort `disable("")` on the old validator, upgrades to `kernelV4Impl`, and initializes Kernel v4.
    function migrateFromV2(
        address kernelV4Impl,
        address migrationValidator,
        bytes calldata initData,
        address legacyOwner,
        bytes4[] calldata legacySelectors
    ) external {
        if (address(this) == _SELF) revert MustDelegateCall();
        if (kernelV4Impl == address(0) || kernelV4Impl.code.length == 0) revert InvalidTargetImplementation();
        if (initData.length == 20 && address(bytes20(initData)) == legacyOwner) {
            revert ReusedLegacySigner();
        }

        bytes32 slot0 = KERNEL_V2_STORAGE_SLOT;
        bytes32 slot1 = KERNEL_V2_STORAGE_SLOT_1;
        address oldDefaultValidator;
        assembly ("memory-safe") {
            oldDefaultValidator := shr(80, sload(slot1))
            sstore(slot1, 0)
        }

        // Clear any custom execution selector entries in v2's `mapping(bytes4 => ExecutionDetail) execution` (2 slots/entry)
        for (uint256 i; i < legacySelectors.length; ++i) {
            bytes32 entrySlot = keccak256(abi.encode(legacySelectors[i], slot0));
            assembly ("memory-safe") {
                sstore(entrySlot, 0)
                sstore(add(entrySlot, 1), 0)
            }
        }

        if (oldDefaultValidator != address(0) && oldDefaultValidator.code.length > 0) {
            // Best-effort cleanup of validator-side storage (ignore failure so teardown cannot be bricked).
            // forge-lint: disable-next-line(unchecked-call)
            (bool ok,) = oldDefaultValidator.call(abi.encodeWithSignature("disable(bytes)", bytes("")));
            ok;
        }

        _upgradeAndInitV4(kernelV4Impl, migrationValidator, initData);
    }

    function _upgradeAndInitV4(address kernelV4Impl, address migrationValidator, bytes calldata initData) internal {
        bytes32 implSlot = ERC1967_IMPLEMENTATION_SLOT;
        assembly ("memory-safe") {
            sstore(implSlot, kernelV4Impl)
        }

        Install[] memory pkg = new Install[](1);
        pkg[0] = Install({
            moduleType: MODULE_TYPE_VALIDATOR, module: migrationValidator, moduleData: initData, internalData: ""
        });
        IKernelV4Initialize(address(this)).initialize(pkg);
    }
}

/// @notice Calldata builders for migrating Kernel v1 (`v1.0.1`), Kernel v2 (`v2.4`), and Kernel v3 (`v3.3`)
/// accounts at the same address to `MigrationValidator` (Bunker Mode or direct leanSPHINCS / ERC-7913).
library KernelLegacyUpgradeAdapter {
    bytes32 internal constant BATCH_MODE = 0x0100000000000000000000000000000000000000000000000000000000000000;
    address internal constant V3_HOOK_INSTALLED = address(1);

    error ReusedLegacySigner();
    error InvalidERC7913Credential();

    struct V3Teardown {
        address oldRootValidator;
        bytes oldRootDeInitData;
        address[] extraValidators;
        address[] executors;
        bytes4[] fallbackSelectors;
        address[] fallbackTargets;
    }

    /// @notice Encodes a Kernel v3.3 validator `ValidationId` (`[0x01 | address(validator)]`).
    function v3ValidatorId(address validator) internal pure returns (bytes21) {
        return bytes21(abi.encodePacked(bytes1(0x01), validator));
    }

    /// @notice Builds atomic **in-place Kernel v3.3** migration batch (stays on Kernel v3.3 + EntryPoint v0.7, no upgrade).
    /// @dev Executes:
    /// 1. `invalidateNonce(nextNonce)` — revokes all prior v3.3 validators/permissions/enable-sigs below `nextNonce`.
    /// 2. `changeRootValidator(MigrationValidator, HOOK_INSTALLED, initData, "")` — installs & promotes new root at `nextNonce`.
    /// 3. `uninstallValidation(oldRootVId, ...)` + `uninstallModule` for extra validators, executors, and fallbacks.
    function buildV3InPlaceMigrationCallData(
        address account,
        address migrationValidator,
        uint32 nextNonce,
        address legacyOwner,
        bytes memory initData,
        V3Teardown memory teardown
    ) internal pure returns (bytes memory) {
        if (initData.length == 20) {
            address fresh = address(bytes20(initData));
            if (fresh == address(0) || fresh == legacyOwner) revert ReusedLegacySigner();
        } else if (initData.length <= 20) {
            revert InvalidERC7913Credential();
        }

        uint256 count = 2 // invalidateNonce + changeRootValidator
            + (teardown.oldRootValidator != address(0) ? 1 : 0) + teardown.extraValidators.length
            + teardown.executors.length + teardown.fallbackSelectors.length;

        Execution[] memory calls = new Execution[](count);
        uint256 idx;

        calls[idx++] =
            Execution({target: account, value: 0, callData: abi.encodeCall(IKernelV3.invalidateNonce, (nextNonce))});

        calls[idx++] = Execution({
            target: account,
            value: 0,
            callData: abi.encodeCall(
                IKernelV3.changeRootValidator, (v3ValidatorId(migrationValidator), V3_HOOK_INSTALLED, initData, "")
            )
        });

        if (teardown.oldRootValidator != address(0)) {
            calls[idx++] = Execution({
                target: account,
                value: 0,
                callData: abi.encodeCall(
                    IKernelV3.uninstallValidation,
                    (v3ValidatorId(teardown.oldRootValidator), teardown.oldRootDeInitData, "")
                )
            });
        }

        for (uint256 i; i < teardown.extraValidators.length; ++i) {
            calls[idx++] = Execution({
                target: account,
                value: 0,
                callData: abi.encodeCall(
                    IKernelV3.uninstallValidation, (v3ValidatorId(teardown.extraValidators[i]), "", "")
                )
            });
        }

        for (uint256 i; i < teardown.executors.length; ++i) {
            calls[idx++] = Execution({
                target: account,
                value: 0,
                callData: abi.encodeCall(IKernelV3.uninstallModule, (2, teardown.executors[i], ""))
            });
        }

        for (uint256 i; i < teardown.fallbackSelectors.length; ++i) {
            calls[idx++] = Execution({
                target: account,
                value: 0,
                callData: abi.encodeCall(
                    IKernelV3.uninstallModule,
                    (3, teardown.fallbackTargets[i], abi.encodePacked(teardown.fallbackSelectors[i]))
                )
            });
        }

        return abi.encodeCall(IERC7821.execute, (BATCH_MODE, abi.encode(calls)));
    }

    /// @notice Builds atomic **same-address Kernel v3.3 -> Kernel v4** upgrade batch (EntryPoint v0.7 -> EntryPoint v0.9).
    /// @dev Upgrades `ERC1967_IMPLEMENTATION_SLOT` to `kernelV4Impl` and immediately calls `KernelUUPS.initialize`
    /// in the same `execute(BATCH_MODE, ...)` transaction. Because Kernel v4 uses disjoint `kernel.v4.*` slots,
    /// all legacy v3.3 validators, permissions, executors, and fallbacks are permanently retired in one shot.
    function buildV3UpgradeToV4CallData(
        address account,
        address kernelV4Impl,
        address migrationValidator,
        address legacyOwner,
        bytes memory initData
    ) internal pure returns (bytes memory) {
        if (initData.length == 20) {
            address fresh = address(bytes20(initData));
            if (fresh == address(0) || fresh == legacyOwner) revert ReusedLegacySigner();
        } else if (initData.length <= 20) {
            revert InvalidERC7913Credential();
        }

        Install[] memory pkg = new Install[](1);
        pkg[0] = Install({
            moduleType: MODULE_TYPE_VALIDATOR, module: migrationValidator, moduleData: initData, internalData: ""
        });

        Execution[] memory calls = new Execution[](2);
        calls[0] = Execution({target: account, value: 0, callData: abi.encodeCall(IKernelV3.upgradeTo, (kernelV4Impl))});
        calls[1] =
            Execution({target: account, value: 0, callData: abi.encodeCall(IKernelV4Initialize.initialize, (pkg))});
        return abi.encodeCall(IERC7821.execute, (BATCH_MODE, abi.encode(calls)));
    }
}
