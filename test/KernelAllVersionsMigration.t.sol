// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {EntryPoint as EntryPointV09} from "account-abstraction/core/EntryPoint.sol";
import {IEntryPoint as IEntryPointV09} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation as EPUserOp} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {Execution} from "@openzeppelin/contracts/interfaces/draft-IERC7579.sol";
import {IERC7821} from "@openzeppelin/contracts/interfaces/draft-IERC7821.sol";
import {ERC4337Utils} from "@openzeppelin/contracts/account/utils/ERC4337Utils.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";

import {KernelUUPS} from "kernel/KernelUUPS.sol";
import {ValidationId} from "kernel/types/Types.sol";
import {IValidator} from "kernel/interfaces/IERC7579Modules.sol";
import {validatorToIdentifier} from "kernel/lib/Utils.sol";
import {
    MODULE_TYPE_VALIDATOR,
    MODULE_TYPE_EXECUTOR,
    MODULE_TYPE_FALLBACK,
    VALIDATION_MANAGER_STORAGE_SLOT as V4_VALIDATION_SLOT,
    MODULE_MANAGER_STORAGE_SLOT as V4_MODULE_SLOT,
    EXECUTOR_MANAGER_STORAGE_SLOT as V4_EXECUTOR_SLOT,
    SELECTOR_MANAGER_STORAGE_SLOT as V4_SELECTOR_SLOT
} from "kernel/types/Constants.sol";

import {MigrationValidator} from "../src/modules/MigrationValidator.sol";
import {KernelV4MigrationAdapter} from "../src/adapters/KernelV4MigrationAdapter.sol";
import {KernelLegacyUpgradeMigrator, KernelLegacyUpgradeAdapter} from "../src/adapters/KernelLegacyUpgradeAdapter.sol";
import {LEAN_SPHINCS_SIGNATURE_BYTES} from "../src/Constants.sol";
import {ILeanSphincs} from "kernel-7579-plugins/interfaces/ILeanSphincs.sol";
import {LegacyECDSAValidator, LegacyExecutor, LegacyFallback} from "./helpers/MigrationTestHelpers.sol";
import {KernelV1Deployer} from "./helpers/DeployKernelV1.sol";
import {KernelV2Deployer} from "./helpers/DeployKernelV2.sol";
import {KernelV3Deployer} from "./helpers/DeployKernelV3.sol";

/// @dev EntryPoint v0.6 UserOperation struct + minimal interface.
struct UserOperationV06 {
    address sender;
    uint256 nonce;
    bytes initCode;
    bytes callData;
    uint256 callGasLimit;
    uint256 verificationGasLimit;
    uint256 preVerificationGas;
    uint256 maxFeePerGas;
    uint256 maxPriorityFeePerGas;
    bytes paymasterAndData;
    bytes signature;
}

interface IEntryPointV06Min {
    function handleOps(UserOperationV06[] calldata ops, address payable beneficiary) external;
    function getUserOpHash(UserOperationV06 calldata userOp) external view returns (bytes32);
    function depositTo(address account) external payable;
}

interface IEntryPointV07Min {
    function handleOps(EPUserOp[] calldata ops, address payable beneficiary) external;
    function getUserOpHash(EPUserOp calldata userOp) external view returns (bytes32);
    function depositTo(address account) external payable;
}

interface IKernelV1Min {
    function initialize(address _owner) external;
    function getOwner() external view returns (address);
    function executeAndRevert(address to, uint256 value, bytes calldata data, uint8 operation) external;
}

interface IKernelV2Min {
    function initialize(address _defaultValidator, bytes calldata _data) external payable;
    function getDefaultValidator() external view returns (address);
    function executeDelegateCall(address to, bytes memory data) external payable;
}

interface IKernelV3Min {
    function initialize(
        bytes21 _rootValidator,
        address hook,
        bytes calldata validatorData,
        bytes calldata hookData,
        bytes[] calldata initConfig
    ) external;

    function rootValidator() external view returns (bytes21);
    function currentNonce() external view returns (uint32);
    function validNonceFrom() external view returns (uint32);
    function installModule(uint256 moduleType, address module, bytes calldata initData) external payable;
    function isModuleInstalled(uint256 moduleType, address module, bytes calldata additionalContext)
        external
        view
        returns (bool);
}

/// @notice End-to-end real EntryPoint (v0.6, v0.7, v0.9) same-address migration tests covering ALL Kernel versions:
/// - **Kernel v1 (`v1.0.1`)** on EntryPoint v0.6 -> atomic same-address upgrade to Kernel v4 on EntryPoint v0.9
/// - **Kernel v2 (`v2.4`)** on EntryPoint v0.6 -> atomic same-address upgrade to Kernel v4 on EntryPoint v0.9
/// - **Kernel v3 (`v3.3`)** on EntryPoint v0.7:
///     * Path 3A: in-place migration on Kernel v3.3 (no upgrade, stays on EntryPoint v0.7)
///     * Path 3B: atomic same-address upgrade Kernel v3.3 -> Kernel v4 (EntryPoint v0.7 -> EntryPoint v0.9)
/// - **Kernel v4 (`c960b42`)**: covered in `KernelV4MigrationTest` & `KernelV4NonceLaneMigrationTest`
/// Every version tests BOTH `Legacy -> Bunker -> leanSPHINCS` AND `Legacy -> leanSPHINCS` directly with REAL
/// 5,646-byte Ethereum leanSPHINCS signatures through `ERC7913LeanSphincs(LeanSphincs)`.
contract KernelAllVersionsMigrationTest is Test {
    string private constant OPS_FIXTURE = "test/fixtures/lean_sphincs_kernel_v1_v3_ops.bin";
    uint256 private constant SIG_SIZE = LEAN_SPHINCS_SIGNATURE_BYTES;
    bytes32 private constant BATCH_MODE = 0x0100000000000000000000000000000000000000000000000000000000000000;
    bytes private constant PK1 = hex"afab9b56e6b60e0bd022251a539abb0431a1934cca1352a970f81f21710b59e0f69046a7";

    IEntryPointV06Min ep06;
    IEntryPointV07Min ep07;
    EntryPointV09 ep09;

    MigrationValidator migrationValidator;
    KernelLegacyUpgradeMigrator legacyMigrator;
    ILeanSphincs sphincsVerifier;
    address erc7913Sphincs;

    address kernelV1Impl;
    address kernelV2Impl;
    address kernelV2EcdsaVal;
    address kernelV3Impl;
    KernelUUPS kernelV4Impl;

    LegacyECDSAValidator legacyV3RootVal;
    LegacyECDSAValidator legacyV3ExtraVal;
    LegacyExecutor legacyExecutor;
    LegacyFallback legacyFallback;

    // 8 deterministic accounts (2 per version/path: Bunker->PQ and Direct->PQ)
    address k1Bunker;
    address k1Direct;
    address k2Bunker;
    address k2Direct;
    address k3InPlaceBunker;
    address k3InPlaceDirect;
    address k3UpgradeBunker;
    address k3UpgradeDirect;

    address payable beneficiary = payable(makeAddr("beneficiary"));
    address bundler = makeAddr("bundler");
    address recipient = makeAddr("recipient");

    uint256 legacyKey = 0x1E6AC7;
    uint256 extraKey = 0xE77A01;
    uint256 bunkerKey0 = 0xB00001;
    uint256 bunkerKey1 = 0xB00002;
    uint256 bunkerKey2 = 0xB00003;

    function setUp() public {
        // Deploy REAL EntryPoint v0.6, v0.7, and v0.9
        ep06 = IEntryPointV06Min(KernelV1Deployer.deployEntryPointV06());
        ep07 = IEntryPointV07Min(KernelV3Deployer.deployEntryPointV07());
        deployCodeTo(
            "dependencies/account-abstraction-0.9.0/contracts/core/EntryPoint.sol:EntryPoint",
            address(ERC4337Utils.ENTRYPOINT_V09)
        );
        ep09 = EntryPointV09(payable(address(ERC4337Utils.ENTRYPOINT_V09)));

        migrationValidator = new MigrationValidator();
        legacyMigrator = new KernelLegacyUpgradeMigrator();
        // Deployed from artifacts so this Kernel compilation unit stays on optimizer_runs = 100.
        // Importing LeanSphincs.sol would force 1_000_000 runs and push Kernel over EIP-170.
        sphincsVerifier =
            ILeanSphincs(deployCode("dependencies/lean-sphincs-0.1.0-164608f/evm/src/LeanSphincs.sol:LeanSphincs"));
        erc7913Sphincs = deployCode(
            "dependencies/kernel-7579-plugins-0.1.0-be39208/src/utils/ERC7913LeanSphincsVerifier.sol:ERC7913LeanSphincsVerifier",
            abi.encode(address(sphincsVerifier))
        );

        // Deploy REAL upstream Kernel v1.0.1, v2.4, v3.3, and v4 implementations
        kernelV1Impl = KernelV1Deployer.deployKernelV1Impl(address(ep06));
        kernelV2Impl = KernelV2Deployer.deployKernelV2Impl(address(ep06));
        kernelV2EcdsaVal = KernelV2Deployer.deployKernelV2ECDSAValidator();
        kernelV3Impl = KernelV3Deployer.deployKernelV3Impl(address(ep07));
        kernelV4Impl = new KernelUUPS(ep09);

        legacyV3RootVal = new LegacyECDSAValidator();
        legacyV3ExtraVal = new LegacyECDSAValidator();
        legacyExecutor = new LegacyExecutor();
        legacyFallback = new LegacyFallback();

        k1Bunker = _deployKernelV1();
        k1Direct = _deployKernelV1();
        k2Bunker = _deployKernelV2();
        k2Direct = _deployKernelV2();
        k3InPlaceBunker = _deployKernelV3();
        k3InPlaceDirect = _deployKernelV3();
        k3UpgradeBunker = _deployKernelV3();
        k3UpgradeDirect = _deployKernelV3();

        vm.deal(recipient, 1 wei);
    }

    function _deployKernelV1() internal returns (address acc) {
        acc = address(new ERC1967Proxy(kernelV1Impl, abi.encodeCall(IKernelV1Min.initialize, (vm.addr(legacyKey)))));
        vm.deal(acc, 5 ether);
        ep06.depositTo{value: 1 ether}(acc);
        ep09.depositTo{value: 1 ether}(acc);
    }

    function _deployKernelV2() internal returns (address acc) {
        acc = address(
            new ERC1967Proxy(
                kernelV2Impl,
                abi.encodeCall(IKernelV2Min.initialize, (kernelV2EcdsaVal, abi.encodePacked(vm.addr(legacyKey))))
            )
        );
        vm.deal(acc, 5 ether);
        ep06.depositTo{value: 1 ether}(acc);
        ep09.depositTo{value: 1 ether}(acc);
    }

    function _deployKernelV3() internal returns (address acc) {
        // Initialize proxy first, then install extra validator, executor, and fallback via EntryPoint v0.7
        // (OZ ERC1967Proxy runs initialize() inside its constructor before proxy runtime bytecode exists).
        acc = address(
            new ERC1967Proxy(
                kernelV3Impl,
                abi.encodeCall(
                    IKernelV3Min.initialize,
                    (
                        KernelLegacyUpgradeAdapter.v3ValidatorId(address(legacyV3RootVal)),
                        address(1),
                        abi.encodePacked(vm.addr(legacyKey)),
                        "",
                        new bytes[](0)
                    )
                )
            )
        );
        vm.startPrank(address(ep07));
        IKernelV3Min(acc)
            .installModule(
                MODULE_TYPE_VALIDATOR,
                address(legacyV3ExtraVal),
                abi.encodePacked(
                    address(1), // HOOK_MODULE_INSTALLED
                    abi.encode(
                        abi.encodePacked(vm.addr(extraKey)), bytes(""), abi.encodePacked(IERC7821.execute.selector)
                    )
                )
            );
        IKernelV3Min(acc)
            .installModule(
                MODULE_TYPE_EXECUTOR,
                address(legacyExecutor),
                abi.encodePacked(address(1), abi.encode(bytes(""), bytes("")))
            );
        IKernelV3Min(acc)
            .installModule(
                MODULE_TYPE_FALLBACK,
                address(legacyFallback),
                abi.encodePacked(
                    LegacyFallback.legacyPing.selector,
                    address(1),
                    abi.encode(abi.encodePacked(bytes1(0x00), bytes("")), bytes(""))
                )
            );
        vm.stopPrank();
        vm.deal(acc, 5 ether);
        ep07.depositTo{value: 1 ether}(acc);
        ep09.depositTo{value: 1 ether}(acc);
    }

    function _sig(uint256 index) internal view returns (bytes memory out) {
        bytes memory blob = vm.readFileBinary(OPS_FIXTURE);
        uint256 start = index * SIG_SIZE;
        out = new bytes(SIG_SIZE);
        for (uint256 i; i < SIG_SIZE; ++i) {
            out[i] = blob[start + i];
        }
    }

    function _packGas(uint128 a, uint128 b) internal pure returns (bytes32) {
        return bytes32((uint256(a) << 128) | uint256(b));
    }

    function _signRaw(uint256 key, bytes32 hash) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, hash);
        return abi.encodePacked(r, s, v);
    }

    function _singleCall(address target, uint256 value, bytes memory data)
        internal
        pure
        returns (Execution[] memory calls)
    {
        calls = new Execution[](1);
        calls[0] = Execution(target, value, data);
    }

    function _batchCallData(Execution[] memory calls) internal pure returns (bytes memory) {
        return abi.encodeCall(IERC7821.execute, (BATCH_MODE, abi.encode(calls)));
    }

    function _bunkerRotateCallData(Execution[] memory calls, address nextSigner) internal pure returns (bytes memory) {
        return KernelV4MigrationAdapter.encodePortableBunkerCallData(calls, nextSigner);
    }

    function _pqCred() internal view returns (bytes memory) {
        return abi.encodePacked(erc7913Sphincs, PK1);
    }

    function _buildV06Op(address sender, uint256 nonce, bytes memory callData)
        internal
        pure
        returns (UserOperationV06 memory op)
    {
        op.sender = sender;
        op.nonce = nonce;
        op.callData = callData;
        op.callGasLimit = 600_000;
        op.verificationGasLimit = 500_000;
        op.preVerificationGas = 50_000;
        op.maxFeePerGas = 2 gwei;
        op.maxPriorityFeePerGas = 1 gwei;
    }

    function _buildPackedOp(address sender, uint256 nonce, bytes memory callData)
        internal
        pure
        returns (EPUserOp memory op)
    {
        op.sender = sender;
        op.nonce = nonce;
        op.callData = callData;
        op.accountGasLimits = _packGas(600_000, 500_000);
        op.preVerificationGas = 50_000;
        op.gasFees = _packGas(1 gwei, 2 gwei);
    }

    function _handleV06(UserOperationV06 memory op) internal {
        UserOperationV06[] memory ops = new UserOperationV06[](1);
        ops[0] = op;
        vm.prank(bundler, bundler);
        ep06.handleOps(ops, beneficiary);
    }

    function _handleV07(EPUserOp memory op) internal {
        EPUserOp[] memory ops = new EPUserOp[](1);
        ops[0] = op;
        vm.prank(bundler, bundler);
        ep07.handleOps(ops, beneficiary);
    }

    function _handleV09(EPUserOp memory op) internal {
        EPUserOp[] memory ops = new EPUserOp[](1);
        ops[0] = op;
        vm.prank(bundler, bundler);
        ep09.handleOps(ops, beneficiary);
    }

    function _pqTransferOp(address acc, uint64 seq) internal view returns (EPUserOp memory) {
        return _buildPackedOp(
            acc, KernelV4MigrationAdapter.encodeRootNonce(1, seq), _batchCallData(_singleCall(recipient, 1 wei, ""))
        );
    }

    function _v3Teardown() internal view returns (KernelLegacyUpgradeAdapter.V3Teardown memory td) {
        td.oldRootValidator = address(legacyV3RootVal);
        td.oldRootDeInitData = "";
        td.extraValidators = new address[](1);
        td.extraValidators[0] = address(legacyV3ExtraVal);
        td.executors = new address[](1);
        td.executors[0] = address(legacyExecutor);
        td.fallbackSelectors = new bytes4[](1);
        td.fallbackSelectors[0] = LegacyFallback.legacyPing.selector;
        td.fallbackTargets = new address[](1);
        td.fallbackTargets[0] = address(legacyFallback);
    }

    /// @dev Helper running steady-state Bunker rotations + retired key rejection + dedicated PQ migration + real leanSPHINCS op on EP v0.9.
    function _verifyPostUpgradeBunkerToPQOnV4(address acc, uint256 pqSigIdx, uint64 startSeq) internal {
        address s0 = vm.addr(bunkerKey0);
        address s1 = vm.addr(bunkerKey1);
        address s2 = vm.addr(bunkerKey2);

        // Upgraded to Kernel v4 with MigrationValidator as root
        assertEq(address(uint160(uint256(vm.load(acc, ERC1967Utils.IMPLEMENTATION_SLOT)))), address(kernelV4Impl));
        assertEq(
            ValidationId.unwrap(KernelUUPS(payable(acc)).root()),
            ValidationId.unwrap(validatorToIdentifier(IValidator(address(migrationValidator))))
        );
        assertEq(uint8(migrationValidator.authMode(acc)), uint8(MigrationValidator.AuthMode.Bunker));
        assertEq(migrationValidator.bunkerSigner(acc), s0);

        // Old legacy key rejected on EP v0.9
        EPUserOp memory oldLegacyOp = _buildPackedOp(acc, startSeq, _batchCallData(new Execution[](0)));
        oldLegacyOp.signature = _signRaw(legacyKey, ep09.getUserOpHash(oldLegacyOp));
        vm.expectRevert(abi.encodeWithSelector(IEntryPointV09.FailedOp.selector, 0, "AA24 signature error"));
        _handleV09(oldLegacyOp);

        // Rotate s0 -> s1 on EP v0.9
        EPUserOp memory rot1 =
            _buildPackedOp(acc, startSeq, _bunkerRotateCallData(_singleCall(recipient, 1 wei, ""), s1));
        rot1.signature = _signRaw(bunkerKey0, ep09.getUserOpHash(rot1));
        _handleV09(rot1);
        assertEq(migrationValidator.bunkerSigner(acc), s1);

        // Retired bootstrap s0 rejected
        EPUserOp memory replayS0 = _buildPackedOp(acc, startSeq + 1, _bunkerRotateCallData(new Execution[](0), s0));
        replayS0.signature = _signRaw(bunkerKey1, ep09.getUserOpHash(replayS0));
        vm.expectRevert(abi.encodeWithSelector(IEntryPointV09.FailedOp.selector, 0, "AA24 signature error"));
        _handleV09(replayS0);

        // Rotate s1 -> s2
        EPUserOp memory rot2 =
            _buildPackedOp(acc, startSeq + 1, _bunkerRotateCallData(_singleCall(recipient, 1 wei, ""), s2));
        rot2.signature = _signRaw(bunkerKey1, ep09.getUserOpHash(rot2));
        _handleV09(rot2);
        assertEq(migrationValidator.bunkerSigner(acc), s2);

        // Dedicated terminal migration s2 -> leanSPHINCS (PK1)
        EPUserOp memory migOp =
            _buildPackedOp(acc, startSeq + 2, KernelV4MigrationAdapter.encodeDedicatedMigrationCallData(_pqCred()));
        migOp.signature = _signRaw(bunkerKey2, ep09.getUserOpHash(migOp));
        _handleV09(migOp);
        assertEq(uint8(migrationValidator.authMode(acc)), uint8(MigrationValidator.AuthMode.ERC7913));
        assertEq(migrationValidator.bunkerSigner(acc), address(0));

        // Real 7,740-byte leanSPHINCS UserOp succeeds on EP v0.9 at the EXACT SAME ADDRESS!
        uint256 balBefore = recipient.balance;
        EPUserOp memory pqOp = _pqTransferOp(acc, 0);
        pqOp.signature = _sig(pqSigIdx);
        _handleV09(pqOp);
        assertEq(recipient.balance, balBefore + 1 wei);
    }

    // =========================================================================
    // KERNEL v1 (v1.0.1, EntryPoint v0.6 -> Kernel v4, EntryPoint v0.9)
    // =========================================================================

    function test_kernelV1_legacyToBunkerToLeanSphincs() public {
        address acc = k1Bunker;
        assertEq(IKernelV1Min(acc).getOwner(), vm.addr(legacyKey));

        // Atomic single-op EntryPoint v0.6 cutover: delegatecall migrator clears v1 owner, upgrades to v4, initializes Bunker s0
        bytes memory migrateCall = abi.encodeCall(
            KernelLegacyUpgradeMigrator.migrateFromV1,
            (address(kernelV4Impl), address(migrationValidator), abi.encodePacked(vm.addr(bunkerKey0)))
        );
        UserOperationV06 memory cutover = _buildV06Op(
            acc, 0, abi.encodeCall(IKernelV1Min.executeAndRevert, (address(legacyMigrator), 0, migrateCall, 1))
        );
        cutover.signature = _signRaw(legacyKey, ep06.getUserOpHash(cutover));
        _handleV06(cutover);

        // v1 owner storage slot is wiped to 0, and EntryPoint v0.6 is no longer authorized on the upgraded v4 account!
        assertEq(vm.load(acc, legacyMigrator.KERNEL_V1_STORAGE_SLOT()), bytes32(0));
        UserOperationV06 memory staleV06 = _buildV06Op(acc, 1, "");
        staleV06.signature = _signRaw(legacyKey, ep06.getUserOpHash(staleV06));
        vm.expectRevert();
        _handleV06(staleV06);

        _verifyPostUpgradeBunkerToPQOnV4(acc, 0, 0);
    }

    function test_kernelV1_legacyToLeanSphincsDirectly() public {
        address acc = k1Direct;

        bytes memory migrateCall = abi.encodeCall(
            KernelLegacyUpgradeMigrator.migrateFromV1, (address(kernelV4Impl), address(migrationValidator), _pqCred())
        );
        UserOperationV06 memory cutover = _buildV06Op(
            acc, 0, abi.encodeCall(IKernelV1Min.executeAndRevert, (address(legacyMigrator), 0, migrateCall, 1))
        );
        cutover.signature = _signRaw(legacyKey, ep06.getUserOpHash(cutover));
        _handleV06(cutover);

        assertEq(vm.load(acc, legacyMigrator.KERNEL_V1_STORAGE_SLOT()), bytes32(0));
        assertEq(uint8(migrationValidator.authMode(acc)), uint8(MigrationValidator.AuthMode.ERC7913));

        // Real 7,740-byte leanSPHINCS op succeeds immediately on EP v0.9!
        EPUserOp memory pqOp = _pqTransferOp(acc, 0);
        pqOp.signature = _sig(1);
        _handleV09(pqOp);
        assertEq(recipient.balance, 2 wei);
    }

    // =========================================================================
    // KERNEL v2 (v2.4, EntryPoint v0.6 -> Kernel v4, EntryPoint v0.9)
    // =========================================================================

    function test_kernelV2_legacyToBunkerToLeanSphincs() public {
        address acc = k2Bunker;
        assertEq(IKernelV2Min(acc).getDefaultValidator(), kernelV2EcdsaVal);

        bytes4[] memory emptySelectors = new bytes4[](0);
        bytes memory migrateCall = abi.encodeCall(
            KernelLegacyUpgradeMigrator.migrateFromV2,
            (
                address(kernelV4Impl),
                address(migrationValidator),
                abi.encodePacked(vm.addr(bunkerKey0)),
                vm.addr(legacyKey),
                emptySelectors
            )
        );
        UserOperationV06 memory cutover = _buildV06Op(
            acc, 0, abi.encodeCall(IKernelV2Min.executeDelegateCall, (address(legacyMigrator), migrateCall))
        );
        // Kernel v2.4 sudo/default-validator mode prefix = 0x00000000
        cutover.signature = abi.encodePacked(bytes4(0x00000000), _signRaw(legacyKey, ep06.getUserOpHash(cutover)));
        _handleV06(cutover);

        // v2 defaultValidator slot is wiped and EP v0.6 is rejected
        assertEq(vm.load(acc, legacyMigrator.KERNEL_V2_STORAGE_SLOT_1()), bytes32(0));
        UserOperationV06 memory staleV06 = _buildV06Op(acc, 1, "");
        staleV06.signature = abi.encodePacked(bytes4(0x00000000), _signRaw(legacyKey, ep06.getUserOpHash(staleV06)));
        vm.expectRevert();
        _handleV06(staleV06);

        _verifyPostUpgradeBunkerToPQOnV4(acc, 2, 0);
    }

    function test_kernelV2_legacyToLeanSphincsDirectly() public {
        address acc = k2Direct;

        bytes4[] memory emptySelectors = new bytes4[](0);
        bytes memory migrateCall = abi.encodeCall(
            KernelLegacyUpgradeMigrator.migrateFromV2,
            (address(kernelV4Impl), address(migrationValidator), _pqCred(), vm.addr(legacyKey), emptySelectors)
        );
        UserOperationV06 memory cutover = _buildV06Op(
            acc, 0, abi.encodeCall(IKernelV2Min.executeDelegateCall, (address(legacyMigrator), migrateCall))
        );
        cutover.signature = abi.encodePacked(bytes4(0x00000000), _signRaw(legacyKey, ep06.getUserOpHash(cutover)));
        _handleV06(cutover);

        assertEq(vm.load(acc, legacyMigrator.KERNEL_V2_STORAGE_SLOT_1()), bytes32(0));
        assertEq(uint8(migrationValidator.authMode(acc)), uint8(MigrationValidator.AuthMode.ERC7913));

        EPUserOp memory pqOp = _pqTransferOp(acc, 0);
        pqOp.signature = _sig(3);
        _handleV09(pqOp);
        assertEq(recipient.balance, 2 wei);
    }

    // =========================================================================
    // KERNEL v3.3 PATH 3A: IN-PLACE (NO UPGRADE, STAYS ON ENTRYPOINT v0.7)
    // =========================================================================

    function test_kernelV3_inPlace_legacyToBunkerToLeanSphincs_onEP07() public {
        address acc = k3InPlaceBunker;
        address s0 = vm.addr(bunkerKey0);
        address s1 = vm.addr(bunkerKey1);
        address s2 = vm.addr(bunkerKey2);

        // Pre-check: legacy v3.3 modules installed
        assertTrue(IKernelV3Min(acc).isModuleInstalled(MODULE_TYPE_VALIDATOR, address(legacyV3ExtraVal), ""));
        assertTrue(IKernelV3Min(acc).isModuleInstalled(MODULE_TYPE_EXECUTOR, address(legacyExecutor), ""));
        assertTrue(
            IKernelV3Min(acc)
                .isModuleInstalled(
                    MODULE_TYPE_FALLBACK, address(legacyFallback), abi.encodePacked(LegacyFallback.legacyPing.selector)
                )
        );

        // Atomic in-place v3.3 cutover: invalidateNonce(2) + changeRootValidator + uninstall old root & extra modules
        bytes memory cutoverCd = KernelLegacyUpgradeAdapter.buildV3InPlaceMigrationCallData(
            acc,
            address(migrationValidator),
            IKernelV3Min(acc).currentNonce() + 1,
            vm.addr(legacyKey),
            abi.encodePacked(s0),
            _v3Teardown()
        );
        EPUserOp memory cutover = _buildPackedOp(acc, 0, cutoverCd);
        cutover.signature = _signRaw(legacyKey, ep07.getUserOpHash(cutover));
        _handleV07(cutover);

        // Same address, STILL on Kernel v3.3 impl (no upgrade!), MigrationValidator is root, all legacy modules removed!
        assertEq(address(uint160(uint256(vm.load(acc, ERC1967Utils.IMPLEMENTATION_SLOT)))), kernelV3Impl);
        assertEq(
            IKernelV3Min(acc).rootValidator(), KernelLegacyUpgradeAdapter.v3ValidatorId(address(migrationValidator))
        );
        assertEq(IKernelV3Min(acc).validNonceFrom(), 2);
        assertFalse(IKernelV3Min(acc).isModuleInstalled(MODULE_TYPE_VALIDATOR, address(legacyV3RootVal), ""));
        assertFalse(IKernelV3Min(acc).isModuleInstalled(MODULE_TYPE_VALIDATOR, address(legacyV3ExtraVal), ""));
        assertFalse(IKernelV3Min(acc).isModuleInstalled(MODULE_TYPE_EXECUTOR, address(legacyExecutor), ""));
        assertFalse(
            IKernelV3Min(acc)
                .isModuleInstalled(
                    MODULE_TYPE_FALLBACK, address(legacyFallback), abi.encodePacked(LegacyFallback.legacyPing.selector)
                )
        );

        // Old legacy root key fails on EP v0.7
        EPUserOp memory oldOp = _buildPackedOp(acc, 1, _batchCallData(new Execution[](0)));
        oldOp.signature = _signRaw(legacyKey, ep07.getUserOpHash(oldOp));
        vm.expectRevert();
        _handleV07(oldOp);

        // Bunker rotations s0 -> s1 -> s2 directly on Kernel v3.3 + real EntryPoint v0.7!
        EPUserOp memory rot1 = _buildPackedOp(acc, 1, _bunkerRotateCallData(_singleCall(recipient, 1 wei, ""), s1));
        rot1.signature = _signRaw(bunkerKey0, ep07.getUserOpHash(rot1));
        _handleV07(rot1);
        assertEq(migrationValidator.bunkerSigner(acc), s1);

        // Retired bootstrap s0 rejected on EP v0.7
        EPUserOp memory replayS0 = _buildPackedOp(acc, 2, _bunkerRotateCallData(new Execution[](0), s0));
        replayS0.signature = _signRaw(bunkerKey1, ep07.getUserOpHash(replayS0));
        vm.expectRevert();
        _handleV07(replayS0);

        EPUserOp memory rot2 = _buildPackedOp(acc, 2, _bunkerRotateCallData(_singleCall(recipient, 1 wei, ""), s2));
        rot2.signature = _signRaw(bunkerKey1, ep07.getUserOpHash(rot2));
        _handleV07(rot2);
        assertEq(migrationValidator.bunkerSigner(acc), s2);

        // Dedicated terminal Bunker -> leanSPHINCS on Kernel v3.3 + EP v0.7 (no root swap, no upgrade!)
        EPUserOp memory migOp =
            _buildPackedOp(acc, 3, KernelV4MigrationAdapter.encodeDedicatedMigrationCallData(_pqCred()));
        migOp.signature = _signRaw(bunkerKey2, ep07.getUserOpHash(migOp));
        _handleV07(migOp);
        assertEq(uint8(migrationValidator.authMode(acc)), uint8(MigrationValidator.AuthMode.ERC7913));

        // Real 7,740-byte leanSPHINCS op succeeds directly on Kernel v3.3 + real EntryPoint v0.7!
        EPUserOp memory pqOp = _pqTransferOp(acc, 0);
        pqOp.signature = _sig(4);
        _handleV07(pqOp);
        assertEq(recipient.balance, 4 wei);
    }

    function test_kernelV3_inPlace_legacyToLeanSphincsDirectly_onEP07() public {
        address acc = k3InPlaceDirect;

        bytes memory cutoverCd = KernelLegacyUpgradeAdapter.buildV3InPlaceMigrationCallData(
            acc,
            address(migrationValidator),
            IKernelV3Min(acc).currentNonce() + 1,
            vm.addr(legacyKey),
            _pqCred(),
            _v3Teardown()
        );
        EPUserOp memory cutover = _buildPackedOp(acc, 0, cutoverCd);
        cutover.signature = _signRaw(legacyKey, ep07.getUserOpHash(cutover));
        _handleV07(cutover);

        assertEq(address(uint160(uint256(vm.load(acc, ERC1967Utils.IMPLEMENTATION_SLOT)))), kernelV3Impl);
        assertEq(uint8(migrationValidator.authMode(acc)), uint8(MigrationValidator.AuthMode.ERC7913));

        EPUserOp memory pqOp = _pqTransferOp(acc, 0);
        pqOp.signature = _sig(5);
        _handleV07(pqOp);
        assertEq(recipient.balance, 2 wei);
    }

    // =========================================================================
    // KERNEL v3.3 PATH 3B: SAME-ADDRESS UPGRADE v3.3 -> v4 (EP v0.7 -> EP v0.9)
    // =========================================================================

    function test_kernelV3_upgradeToV4_legacyToBunkerToLeanSphincs_ep07ToEp09() public {
        address acc = k3UpgradeBunker;

        bytes memory cutoverCd = KernelLegacyUpgradeAdapter.buildV3UpgradeToV4CallData(
            acc,
            address(kernelV4Impl),
            address(migrationValidator),
            vm.addr(legacyKey),
            abi.encodePacked(vm.addr(bunkerKey0))
        );
        EPUserOp memory cutover = _buildPackedOp(acc, 0, cutoverCd);
        cutover.signature = _signRaw(legacyKey, ep07.getUserOpHash(cutover));
        _handleV07(cutover);

        // Legacy v3.3 extra validator, executor, and fallback are unreachable on Kernel v4 (disjoint kernel.v4.* slots)!
        assertFalse(KernelUUPS(payable(acc)).isModuleInstalled(MODULE_TYPE_VALIDATOR, address(legacyV3ExtraVal), ""));
        assertFalse(KernelUUPS(payable(acc)).isModuleInstalled(MODULE_TYPE_EXECUTOR, address(legacyExecutor), ""));
        assertFalse(
            KernelUUPS(payable(acc))
                .isModuleInstalled(
                    MODULE_TYPE_FALLBACK, address(legacyFallback), abi.encodePacked(LegacyFallback.legacyPing.selector)
                )
        );
        // Old EP v0.7 can no longer call validateUserOp on upgraded v4 account
        EPUserOp memory staleV07 = _buildPackedOp(acc, 1, _batchCallData(new Execution[](0)));
        staleV07.signature = _signRaw(legacyKey, ep07.getUserOpHash(staleV07));
        vm.expectRevert();
        _handleV07(staleV07);

        _verifyPostUpgradeBunkerToPQOnV4(acc, 6, 0);
    }

    function test_kernelV3_upgradeToV4_legacyToLeanSphincsDirectly_ep07ToEp09() public {
        address acc = k3UpgradeDirect;

        bytes memory cutoverCd = KernelLegacyUpgradeAdapter.buildV3UpgradeToV4CallData(
            acc, address(kernelV4Impl), address(migrationValidator), vm.addr(legacyKey), _pqCred()
        );
        EPUserOp memory cutover = _buildPackedOp(acc, 0, cutoverCd);
        cutover.signature = _signRaw(legacyKey, ep07.getUserOpHash(cutover));
        _handleV07(cutover);

        assertEq(address(uint160(uint256(vm.load(acc, ERC1967Utils.IMPLEMENTATION_SLOT)))), address(kernelV4Impl));
        assertEq(uint8(migrationValidator.authMode(acc)), uint8(MigrationValidator.AuthMode.ERC7913));

        EPUserOp memory pqOp = _pqTransferOp(acc, 0);
        pqOp.signature = _sig(7);
        _handleV09(pqOp);
        assertEq(recipient.balance, 2 wei);
    }

    // =========================================================================
    // CROSS-VERSION STORAGE SLOT DISJOINTNESS & MIGRATOR SAFETY GUARDS
    // =========================================================================

    function test_kernelV1ToV4_storageSlotsDisjointAndMigratorGuards() public {
        // v1 and v2 share the same `keccak256("zerodev.kernel") - 1` base namespace (v1: owner at +0; v2: mapping at +0, defaultValidator at +1).
        assertEq(legacyMigrator.KERNEL_V1_STORAGE_SLOT(), legacyMigrator.KERNEL_V2_STORAGE_SLOT());

        // All distinct legacy namespaces (v1/v2 + v3) and v4 namespaces + Solady Initializable are pairwise disjoint and != ERC1967 impl slot.
        bytes32[11] memory slots = [
            legacyMigrator.KERNEL_V1_STORAGE_SLOT(), // v1/v2 base (`zerodev.kernel`)
            legacyMigrator.KERNEL_V2_STORAGE_SLOT_1(), // v2 +1
            bytes32(0x7c341349a4360fdd5d5bc07e69f325dc6aaea3eb018b3e0ea7e53cc0bb0d6f3b), // v3 selector
            bytes32(0x1bbee3173dbdc223633258c9f337a0fff8115f206d302bea0ed3eac003b68b86), // v3 executor
            bytes32(0x4605d5f70bb605094b2e761eccdc27bed9a362d8612792676bf3fb9b12832ffc), // v3 hook
            bytes32(0x7bcaa2ced2a71450ed5a9a1b4848e8e5206dbc3f06011e595f7f55428cc6f84f), // v3 validation
            V4_VALIDATION_SLOT,
            V4_MODULE_SLOT,
            V4_EXECUTOR_SLOT,
            V4_SELECTOR_SLOT,
            bytes32(0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffbf601132) // Solady Initializable (v4)
        ];

        for (uint256 i; i < slots.length; ++i) {
            assertTrue(slots[i] != ERC1967Utils.IMPLEMENTATION_SLOT);
            for (uint256 j = i + 1; j < slots.length; ++j) {
                assertTrue(slots[i] != slots[j], "Kernel v1-v4 storage slot collision");
            }
        }

        // Direct call (non-delegatecall) to KernelLegacyUpgradeMigrator must revert MustDelegateCall
        vm.expectRevert(KernelLegacyUpgradeMigrator.MustDelegateCall.selector);
        legacyMigrator.migrateFromV1(
            address(kernelV4Impl), address(migrationValidator), abi.encodePacked(vm.addr(bunkerKey0))
        );

        bytes4[] memory emptySel = new bytes4[](0);
        vm.expectRevert(KernelLegacyUpgradeMigrator.MustDelegateCall.selector);
        legacyMigrator.migrateFromV2(
            address(kernelV4Impl),
            address(migrationValidator),
            abi.encodePacked(vm.addr(bunkerKey0)),
            vm.addr(legacyKey),
            emptySel
        );

        // Kernel v1 migrator rejects reusing legacyOwner as fresh Bunker signer
        address acc = k1Bunker;
        bytes memory badV1Mig = abi.encodeCall(
            KernelLegacyUpgradeMigrator.migrateFromV1,
            (address(kernelV4Impl), address(migrationValidator), abi.encodePacked(vm.addr(legacyKey)))
        );
        vm.prank(vm.addr(legacyKey));
        vm.expectRevert(KernelLegacyUpgradeMigrator.ReusedLegacySigner.selector);
        IKernelV1Min(acc).executeAndRevert(address(legacyMigrator), 0, badV1Mig, 1);
    }
}
