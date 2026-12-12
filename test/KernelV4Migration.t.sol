// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test, console2} from "forge-std/Test.sol";
import {EntryPoint} from "account-abstraction/core/EntryPoint.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation as EPUserOp} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {Execution} from "@openzeppelin/contracts/interfaces/draft-IERC7579.sol";
import {IERC7821} from "@openzeppelin/contracts/interfaces/draft-IERC7821.sol";
import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {ERC4337Utils} from "@openzeppelin/contracts/account/utils/ERC4337Utils.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {LibClone} from "solady/utils/LibClone.sol";

import {Kernel} from "kernel/Kernel.sol";
import {KernelUUPS} from "kernel/KernelUUPS.sol";
import {KernelImmutableECDSA} from "kernel/KernelImmutableECDSA.sol";
import {Kernel7702} from "kernel/Kernel7702.sol";
import {Install} from "kernel/types/Structs.sol";
import {ValidationId, PermissionId} from "kernel/types/Types.sol";
import {IValidator} from "kernel/interfaces/IERC7579Modules.sol";
import {validatorToIdentifier} from "kernel/lib/Utils.sol";
import {
    MODULE_TYPE_VALIDATOR,
    MODULE_TYPE_EXECUTOR,
    MODULE_TYPE_FALLBACK,
    MODULE_TYPE_POLICY,
    MODULE_TYPE_SIGNER,
    CALLTYPE_SINGLE
} from "kernel/types/Constants.sol";

import {MigrationValidator} from "../src/modules/MigrationValidator.sol";
import {KernelV4MigrationAdapter} from "../src/adapters/KernelV4MigrationAdapter.sol";
import {LEAN_SPHINCS_SIGNATURE_BYTES} from "../src/Constants.sol";
import {ILeanSphincs} from "kernel-7579-plugins/interfaces/ILeanSphincs.sol";
import {LeanSphincsVerifierHandrolled} from "kernel-7579-plugins/utils/LeanSphincsVerifierHandrolled.sol";
import {
    LegacyECDSAValidator,
    LegacyExecutor,
    LegacyFallback,
    LegacyPolicy,
    LegacySigner,
    RevertingTarget,
    UnsafeKernelNonceOnlyValidator
} from "./helpers/MigrationTestHelpers.sol";

/// @notice Real EntryPoint v0.9 acceptance tests and benchmarks for same-address migration on unchanged Kernel v4
/// (`KernelUUPS` and `KernelImmutableECDSA`) using the shared ERC-7579 Type 1 `MigrationValidator` and real
/// 5,646-byte Ethereum leanSPHINCS signatures through `ERC7913LeanSphincs(LeanSphincs)`.
contract KernelV4MigrationTest is Test {
    string private constant OPS_FIXTURE = "test/fixtures/lean_sphincs_7579_ops.bin";
    uint256 private constant SIG_SIZE = LEAN_SPHINCS_SIGNATURE_BYTES;
    bytes32 private constant BATCH_MODE = 0x0100000000000000000000000000000000000000000000000000000000000000;
    bytes32 private constant BATCH_OPDATA_MODE = 0x0100000000007821000200000000000000000000000000000000000000000000;

    // 36-byte Ethereum leanSPHINCS public keys (`P(18) || root(18)`) matching test/fixtures/lean_sphincs_7579_ops.bin
    bytes private constant PK1 = hex"afab9b56e6b60e0bd022251a539abb0431a1934cca1352a970f81f21710b59e0f69046a7";
    bytes private constant PK2 = hex"028fd1ad4e6b45db9c362a1c9289949ac06dab771c8775d1b7e3f9b069be4d334c9a5842";

    bytes4 private constant PERM_ID = bytes4(0x11223344);

    EntryPoint entryPoint;
    MigrationValidator migrationValidator;
    ILeanSphincs sphincsVerifier;
    address erc7913Sphincs;

    LegacyECDSAValidator legacyRootVal;
    LegacyECDSAValidator legacyExtraVal;
    LegacyExecutor legacyExecutor;
    LegacyFallback legacyFallback;
    LegacyPolicy legacyPolicy;
    LegacySigner legacySigner;

    KernelUUPS kernelUupsImpl;
    KernelImmutableECDSA kernelImmImpl;

    KernelUUPS kernelUupsBunker;
    KernelUUPS kernelUupsDirect;
    KernelImmutableECDSA kernelImmBunker;
    KernelImmutableECDSA kernelImmDirect;

    address payable beneficiary = payable(makeAddr("beneficiary"));
    address bundler = makeAddr("bundler");
    address recipient = makeAddr("recipient");

    uint256 legacyKey = 0x1E6AC7;
    uint256 extraValKey = 0xE77A01;
    uint256 permKey = 0x9E7301;
    uint256 bunkerKey0 = 0xB00001;
    uint256 bunkerKey1 = 0xB00002;
    uint256 bunkerKey2 = 0xB00003;
    uint256 bunkerKey3 = 0xB00004;

    function setUp() public {
        deployCodeTo(
            "dependencies/account-abstraction-0.9.0/contracts/core/EntryPoint.sol:EntryPoint",
            address(ERC4337Utils.ENTRYPOINT_V09)
        );
        entryPoint = EntryPoint(payable(address(ERC4337Utils.ENTRYPOINT_V09)));

        migrationValidator = new MigrationValidator();
        // Deployed from artifacts so this Kernel compilation unit stays on optimizer_runs = 100.
        // Importing LeanSphincs.sol would force 1_000_000 runs and push Kernel over EIP-170.
        sphincsVerifier =
            ILeanSphincs(deployCode("dependencies/lean-sphincs-0.1.0-164608f/evm/src/LeanSphincs.sol:LeanSphincs"));
        erc7913Sphincs = deployCode(
            "dependencies/kernel-7579-plugins-0.1.0-be39208/src/utils/ERC7913LeanSphincsVerifier.sol:ERC7913LeanSphincsVerifier",
            abi.encode(address(sphincsVerifier))
        );

        legacyRootVal = new LegacyECDSAValidator();
        legacyExtraVal = new LegacyECDSAValidator();
        legacyExecutor = new LegacyExecutor();
        legacyFallback = new LegacyFallback();
        legacyPolicy = new LegacyPolicy();
        legacySigner = new LegacySigner();

        kernelUupsImpl = new KernelUUPS(entryPoint);
        kernelImmImpl = new KernelImmutableECDSA(entryPoint);

        // Deploy 4 deterministic Kernel v4 accounts (2 KernelUUPS + 2 KernelImmutableECDSA),
        // each pre-loaded with legacy authorities (extra validator, permission, executor, fallback).
        kernelUupsBunker = _deployKernelUUPSWithLegacyModules();
        kernelUupsDirect = _deployKernelUUPSWithLegacyModules();
        kernelImmBunker = _deployKernelImmWithLegacyModules();
        kernelImmDirect = _deployKernelImmWithLegacyModules();

        vm.deal(recipient, 1 wei);
    }

    function _legacyInitPackages(bool includeRootVal) internal view returns (Install[] memory pkgs) {
        uint256 offset = includeRootVal ? 1 : 0;
        pkgs = new Install[](offset + 5);
        if (includeRootVal) {
            pkgs[0] = Install({
                moduleType: MODULE_TYPE_VALIDATOR,
                module: address(legacyRootVal),
                moduleData: abi.encodePacked(vm.addr(legacyKey)),
                internalData: ""
            });
        }
        // Extra non-root validator authorized for execute(bytes32,bytes)
        pkgs[offset + 0] = Install({
            moduleType: MODULE_TYPE_VALIDATOR,
            module: address(legacyExtraVal),
            moduleData: abi.encodePacked(vm.addr(extraValKey)),
            internalData: abi.encodePacked(IERC7821.execute.selector)
        });
        // Permission (policy + signer) authorized for execute(bytes32,bytes)
        pkgs[offset + 1] = Install({
            moduleType: MODULE_TYPE_POLICY,
            module: address(legacyPolicy),
            moduleData: abi.encodePacked(PERM_ID),
            internalData: abi.encodePacked(PERM_ID)
        });
        pkgs[offset + 2] = Install({
            moduleType: MODULE_TYPE_SIGNER,
            module: address(legacySigner),
            moduleData: abi.encodePacked(PERM_ID, vm.addr(permKey)),
            internalData: abi.encodePacked(PERM_ID, IERC7821.execute.selector)
        });
        // Executor
        pkgs[offset + 3] = Install({
            moduleType: MODULE_TYPE_EXECUTOR, module: address(legacyExecutor), moduleData: "", internalData: ""
        });
        // Fallback selector `legacyPing()`
        pkgs[offset + 4] = Install({
            moduleType: MODULE_TYPE_FALLBACK,
            module: address(legacyFallback),
            moduleData: "",
            internalData: abi.encodePacked(LegacyFallback.legacyPing.selector, CALLTYPE_SINGLE)
        });
    }

    function _fullTeardownPlan() internal view returns (KernelV4MigrationAdapter.TeardownPlan memory plan) {
        plan.validators = new KernelV4MigrationAdapter.ValidatorTeardown[](1);
        plan.validators[0] = KernelV4MigrationAdapter.ValidatorTeardown({
            validator: address(legacyExtraVal), deInitData: "", scopedHook: address(0), hookDeInitData: ""
        });

        plan.permissions = new KernelV4MigrationAdapter.PermissionTeardown[](1);
        address[] memory policies = new address[](1);
        policies[0] = address(legacyPolicy);
        bytes[] memory policyDeInit = new bytes[](1);
        policyDeInit[0] = abi.encodePacked(PERM_ID);
        plan.permissions[0] = KernelV4MigrationAdapter.PermissionTeardown({
            permissionId: PERM_ID,
            signer: address(legacySigner),
            signerDeInitData: abi.encodePacked(PERM_ID),
            policies: policies,
            policyDeInitData: policyDeInit,
            scopedHook: address(0),
            hookDeInitData: ""
        });

        plan.executors = new KernelV4MigrationAdapter.ExecutorTeardown[](1);
        plan.executors[0] = KernelV4MigrationAdapter.ExecutorTeardown({
            executor: address(legacyExecutor), deInitData: "", scopedHook: address(0), hookDeInitData: ""
        });

        plan.fallbacks = new KernelV4MigrationAdapter.FallbackTeardown[](1);
        plan.fallbacks[0] = KernelV4MigrationAdapter.FallbackTeardown({
            selector: LegacyFallback.legacyPing.selector,
            target: address(legacyFallback),
            deInitData: "",
            scopedHook: address(0),
            hookDeInitData: ""
        });
    }

    function _deployKernelUUPSWithLegacyModules() internal returns (KernelUUPS acc) {
        acc = KernelUUPS(
            payable(new ERC1967Proxy(
                    address(kernelUupsImpl), abi.encodeCall(KernelUUPS.initialize, (_legacyInitPackages(true)))
                ))
        );
        vm.deal(address(acc), 5 ether);
        entryPoint.depositTo{value: 1 ether}(address(acc));
    }

    function _deployKernelImmWithLegacyModules() internal returns (KernelImmutableECDSA acc) {
        address clone = LibClone.deployERC1967(address(kernelImmImpl), abi.encodePacked(vm.addr(legacyKey)));
        acc = KernelImmutableECDSA(payable(clone));
        acc.initialize(_legacyInitPackages(false));
        vm.deal(address(acc), 5 ether);
        entryPoint.depositTo{value: 1 ether}(address(acc));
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

    function _batchOpDataCallData(Execution[] memory calls, bytes memory opData) internal pure returns (bytes memory) {
        return abi.encodeCall(IERC7821.execute, (BATCH_OPDATA_MODE, abi.encode(calls, opData)));
    }

    function _bunkerRotateCallData(Execution[] memory calls, address nextSigner) internal pure returns (bytes memory) {
        return KernelV4MigrationAdapter.encodePortableBunkerCallData(calls, nextSigner);
    }

    function _buildOp(address sender, uint256 nonce, bytes memory callData) internal pure returns (EPUserOp memory op) {
        op.sender = sender;
        op.nonce = nonce;
        op.callData = callData;
        op.accountGasLimits = _packGas(600_000, 500_000);
        op.preVerificationGas = 50_000;
        op.gasFees = _packGas(1 gwei, 2 gwei);
    }

    function _handleSingle(EPUserOp memory op) internal returns (uint256 gasUsed) {
        EPUserOp[] memory ops = new EPUserOp[](1);
        ops[0] = op;
        vm.prank(bundler, bundler);
        uint256 g0 = gasleft();
        entryPoint.handleOps(ops, beneficiary);
        gasUsed = g0 - gasleft();
    }

    function _handleTwo(EPUserOp memory op0, EPUserOp memory op1) internal {
        EPUserOp[] memory ops = new EPUserOp[](2);
        ops[0] = op0;
        ops[1] = op1;
        vm.prank(bundler, bundler);
        entryPoint.handleOps(ops, beneficiary);
    }

    function _pqCred(bytes memory pk) internal view returns (bytes memory) {
        return abi.encodePacked(erc7913Sphincs, pk);
    }

    /// @dev Deterministic PQ ops on nonceKey 1 whose hashes are pre-signed in `test/fixtures/lean_sphincs_7579_ops.bin`.
    function _pqOpTransfer(address acc, uint64 seq) internal view returns (EPUserOp memory) {
        return _buildOp(
            acc, KernelV4MigrationAdapter.encodeRootNonce(1, seq), _batchCallData(_singleCall(recipient, 1 wei, ""))
        );
    }

    function _pqOpUpdateToPK2(address acc, uint64 seq) internal view returns (EPUserOp memory) {
        return _buildOp(
            acc,
            KernelV4MigrationAdapter.encodeRootNonce(1, seq),
            _batchCallData(
                _singleCall(
                    address(migrationValidator),
                    0,
                    abi.encodeCall(MigrationValidator.updateERC7913Credential, (_pqCred(PK2)))
                )
            )
        );
    }

    function _assertAllLegacyAuthoritiesRetired(Kernel acc) internal {
        // 1. Extra validator, permission, executor, and fallback are uninstalled
        assertFalse(acc.isModuleInstalled(MODULE_TYPE_VALIDATOR, address(legacyExtraVal), ""));
        assertFalse(acc.isModuleInstalled(MODULE_TYPE_SIGNER, address(legacySigner), abi.encodePacked(PERM_ID)));
        assertFalse(acc.isModuleInstalled(MODULE_TYPE_EXECUTOR, address(legacyExecutor), ""));
        assertFalse(
            acc.isModuleInstalled(
                MODULE_TYPE_FALLBACK, address(legacyFallback), abi.encodePacked(LegacyFallback.legacyPing.selector)
            )
        );

        // 2. Old legacy root key fails AA24
        EPUserOp memory oldRootOp =
            _buildOp(address(acc), entryPoint.getNonce(address(acc), 0), _batchCallData(new Execution[](0)));
        oldRootOp.signature = _signRaw(legacyKey, entryPoint.getUserOpHash(oldRootOp));
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _handleSingle(oldRootOp);

        // 3. Old extra validator fails validation (InvalidVid)
        uint256 extraValNonce = (uint256(0x01) << 240) | (uint256(uint160(address(legacyExtraVal))) << 80);
        EPUserOp memory extraOp = _buildOp(address(acc), extraValNonce, _batchCallData(new Execution[](0)));
        extraOp.signature = _signRaw(extraValKey, entryPoint.getUserOpHash(extraOp));
        vm.expectRevert();
        _handleSingle(extraOp);

        // 4. Old executor can no longer executeFromExecutor
        vm.expectRevert();
        legacyExecutor.executeOnAccount(address(acc), recipient, 1 wei, "");

        // 5. Old fallback selector reverts
        vm.prank(address(entryPoint));
        (bool ok,) = address(acc).call(abi.encodeWithSelector(LegacyFallback.legacyPing.selector));
        assertFalse(ok);
    }

    // 1. KernelUUPS: Legacy -> Bunker (fresh signer + atomic legacy teardown) -> steady-state Bunker rotations ->
    //    dedicated terminal Bunker -> leanSPHINCS (in-place without root swap) -> real 7,740B leanSPHINCS UserOps + PK1->PK2 update.
    function test_kernelUUPS_legacyToBunkerToLeanSphincs() public {
        address accAddr = address(kernelUupsBunker);
        address legacyOwner = vm.addr(legacyKey);
        address s0 = vm.addr(bunkerKey0);
        address s1 = vm.addr(bunkerKey1);
        address s2 = vm.addr(bunkerKey2);

        // Pre-check: legacy fallback & executor work before migration
        vm.prank(address(entryPoint));
        (bool preOk, bytes memory preRet) = accAddr.call(abi.encodeWithSelector(LegacyFallback.legacyPing.selector));
        assertTrue(preOk && abi.decode(preRet, (uint256)) == 0xCAFE);
        assertTrue(kernelUupsBunker.isModuleInstalled(MODULE_TYPE_EXECUTOR, address(legacyExecutor), ""));

        // Step A: Old-root-authorized Legacy -> Bunker cutover (with full atomic legacy teardown)
        bytes memory cutoverCd = KernelV4MigrationAdapter.buildBunkerMigrationCallData(
            accAddr, address(migrationValidator), false, "", legacyOwner, s0, _fullTeardownPlan()
        );
        EPUserOp memory cutoverOp = _buildOp(accAddr, KernelV4MigrationAdapter.encodeRootNonce(0, 0), cutoverCd);
        cutoverOp.signature = _signRaw(legacyKey, entryPoint.getUserOpHash(cutoverOp));
        _handleSingle(cutoverOp);

        // Same address, new root is MigrationValidator, old root uninstalled, Bunker initialized with fresh s0
        assertEq(address(kernelUupsBunker), accAddr);
        assertEq(
            ValidationId.unwrap(kernelUupsBunker.root()),
            ValidationId.unwrap(validatorToIdentifier(IValidator(address(migrationValidator))))
        );
        assertFalse(kernelUupsBunker.isModuleInstalled(MODULE_TYPE_VALIDATOR, address(legacyRootVal), ""));
        assertEq(uint8(migrationValidator.authMode(accAddr)), uint8(MigrationValidator.AuthMode.Bunker));
        assertEq(migrationValidator.bunkerSigner(accAddr), s0);
        assertTrue(migrationValidator.isSignerUsed(accAddr, s0));

        _assertAllLegacyAuthoritiesRetired(kernelUupsBunker);

        // Step B: Bunker rotations s0 -> s1 -> s2 with `nextSigner` in `BATCH_OPDATA_MODE` `opData` and pure 65B sig
        {
            EPUserOp memory rot1 = _buildOp(
                accAddr,
                KernelV4MigrationAdapter.encodeRootNonce(0, 1),
                _bunkerRotateCallData(_singleCall(recipient, 1 wei, ""), s1)
            );
            rot1.signature = _signRaw(bunkerKey0, entryPoint.getUserOpHash(rot1));
            _handleSingle(rot1);
            assertEq(migrationValidator.bunkerSigner(accAddr), s1);
            assertEq(recipient.balance, 2 wei);

            EPUserOp memory rot2 = _buildOp(
                accAddr,
                KernelV4MigrationAdapter.encodeRootNonce(0, 2),
                _bunkerRotateCallData(_singleCall(recipient, 1 wei, ""), s2)
            );
            rot2.signature = _signRaw(bunkerKey1, entryPoint.getUserOpHash(rot2));
            _handleSingle(rot2);
            assertEq(migrationValidator.bunkerSigner(accAddr), s2);
            assertEq(recipient.balance, 3 wei);
        }

        // Step C: Dedicated terminal migration Bunker -> leanSPHINCS (in-place inside MigrationValidator; root stays unchanged!)
        ValidationId rootBefore = kernelUupsBunker.root();
        {
            bytes memory cred = _pqCred(PK1);
            // Coupled migration calldata is rejected!
            EPUserOp memory coupled = _buildOp(
                accAddr,
                KernelV4MigrationAdapter.encodeRootNonce(0, 3),
                _batchOpDataCallData(_singleCall(recipient, 1 wei, ""), cred)
            );
            coupled.signature = _signRaw(bunkerKey2, entryPoint.getUserOpHash(coupled));
            vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
            _handleSingle(coupled);
            assertEq(uint8(migrationValidator.authMode(accAddr)), uint8(MigrationValidator.AuthMode.Bunker));

            // Dedicated empty-calls BATCH_OPDATA_MODE migration succeeds!
            EPUserOp memory migOp = _buildOp(
                accAddr,
                KernelV4MigrationAdapter.encodeRootNonce(0, 3),
                KernelV4MigrationAdapter.encodeDedicatedMigrationCallData(cred)
            );
            migOp.signature = _signRaw(bunkerKey2, entryPoint.getUserOpHash(migOp));
            _handleSingle(migOp);
        }

        // Same address, SAME root validator (no root swap, no UUPS upgrade), Bunker ECDSA cleared!
        assertEq(address(kernelUupsBunker), accAddr);
        assertEq(ValidationId.unwrap(kernelUupsBunker.root()), ValidationId.unwrap(rootBefore));
        assertEq(uint8(migrationValidator.authMode(accAddr)), uint8(MigrationValidator.AuthMode.ERC7913));
        assertEq(migrationValidator.bunkerSigner(accAddr), address(0));
        assertEq(migrationValidator.erc7913Credential(accAddr), _pqCred(PK1));

        // Old Bunker ECDSA key is permanently rejected in PQ mode
        {
            EPUserOp memory oldBunkerOp = _buildOp(
                accAddr,
                KernelV4MigrationAdapter.encodeRootNonce(0, 4),
                _bunkerRotateCallData(new Execution[](0), vm.addr(bunkerKey3))
            );
            oldBunkerOp.signature = _signRaw(bunkerKey2, entryPoint.getUserOpHash(oldBunkerOp));
            vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
            _handleSingle(oldBunkerOp);
        }

        // Step D: Real 7,740-byte leanSPHINCS UserOps execute through Kernel v4 -> MigrationValidator -> ERC7913LeanSphincsVerifier!
        EPUserOp memory pq0 = _pqOpTransfer(accAddr, 0);
        pq0.signature = _sig(0);
        _handleSingle(pq0);
        assertEq(recipient.balance, 4 wei);

        EPUserOp memory pq1 = _pqOpTransfer(accAddr, 1);
        pq1.signature = _sig(1);
        _handleSingle(pq1);
        assertEq(recipient.balance, 5 wei);

        // Rotate leanSPHINCS key PK1 -> PK2 via real leanSPHINCS UserOp
        EPUserOp memory pqUpdate = _pqOpUpdateToPK2(accAddr, 2);
        pqUpdate.signature = _sig(2);
        _handleSingle(pqUpdate);
        assertEq(migrationValidator.erc7913Credential(accAddr), _pqCred(PK2));

        // Next op signed by PK2 succeeds (while PK1 sig fails)
        EPUserOp memory pq3 = _pqOpTransfer(accAddr, 3);
        pq3.signature = _sig(0);
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _handleSingle(pq3);

        pq3.signature = _sig(3);
        _handleSingle(pq3);
        assertEq(recipient.balance, 6 wei);
    }

    // 2. KernelUUPS: Legacy -> leanSPHINCS directly
    function test_kernelUUPS_legacyToLeanSphincsDirectly() public {
        address accAddr = address(kernelUupsDirect);

        bytes memory cutoverCd = KernelV4MigrationAdapter.buildDirectERC7913MigrationCallData(
            accAddr, address(migrationValidator), false, "", _pqCred(PK1), _fullTeardownPlan()
        );
        EPUserOp memory cutoverOp = _buildOp(accAddr, KernelV4MigrationAdapter.encodeRootNonce(0, 0), cutoverCd);
        cutoverOp.signature = _signRaw(legacyKey, entryPoint.getUserOpHash(cutoverOp));
        _handleSingle(cutoverOp);

        assertEq(address(kernelUupsDirect), accAddr);
        assertEq(uint8(migrationValidator.authMode(accAddr)), uint8(MigrationValidator.AuthMode.ERC7913));
        assertEq(migrationValidator.bunkerSigner(accAddr), address(0));
        _assertAllLegacyAuthoritiesRetired(kernelUupsDirect);

        // First real 7,740-byte leanSPHINCS UserOp succeeds at the same address!
        EPUserOp memory pq0 = _pqOpTransfer(accAddr, 0);
        pq0.signature = _sig(5);
        _handleSingle(pq0);
        assertEq(recipient.balance, 2 wei);
    }

    // 3. KernelImmutableECDSA: Legacy -> Bunker -> leanSPHINCS (uses setRoot(packages, false, ""))
    function test_kernelImmutableECDSA_legacyToBunkerToLeanSphincs() public {
        address accAddr = address(kernelImmBunker);
        address legacyOwner = vm.addr(legacyKey);
        address s0 = vm.addr(bunkerKey0);
        address s1 = vm.addr(bunkerKey1);

        // Pre-check: root is initially bytes21(0) (immutable ECDSA fallback active)
        assertEq(ValidationId.unwrap(kernelImmBunker.root()), bytes21(0));

        // Cutover via setRoot(packages, false, "") + atomic teardown of extra legacy modules
        bytes memory cutoverCd = KernelV4MigrationAdapter.buildBunkerMigrationCallData(
            accAddr, address(migrationValidator), true, "", legacyOwner, s0, _fullTeardownPlan()
        );
        EPUserOp memory cutoverOp = _buildOp(accAddr, KernelV4MigrationAdapter.encodeRootNonce(0, 0), cutoverCd);
        cutoverOp.signature = _signRaw(legacyKey, entryPoint.getUserOpHash(cutoverOp));
        _handleSingle(cutoverOp);

        assertEq(address(kernelImmBunker), accAddr);
        assertEq(
            ValidationId.unwrap(kernelImmBunker.root()),
            ValidationId.unwrap(validatorToIdentifier(IValidator(address(migrationValidator))))
        );
        _assertAllLegacyAuthoritiesRetired(kernelImmBunker);

        // Bunker rotation s0 -> s1
        EPUserOp memory rot1 = _buildOp(
            accAddr,
            KernelV4MigrationAdapter.encodeRootNonce(0, 1),
            _bunkerRotateCallData(_singleCall(recipient, 1 wei, ""), s1)
        );
        rot1.signature = _signRaw(bunkerKey0, entryPoint.getUserOpHash(rot1));
        _handleSingle(rot1);
        assertEq(migrationValidator.bunkerSigner(accAddr), s1);

        // Dedicated terminal Bunker -> leanSPHINCS migration
        EPUserOp memory migOp = _buildOp(
            accAddr,
            KernelV4MigrationAdapter.encodeRootNonce(0, 2),
            KernelV4MigrationAdapter.encodeDedicatedMigrationCallData(_pqCred(PK1))
        );
        migOp.signature = _signRaw(bunkerKey1, entryPoint.getUserOpHash(migOp));
        _handleSingle(migOp);
        assertEq(uint8(migrationValidator.authMode(accAddr)), uint8(MigrationValidator.AuthMode.ERC7913));

        // Immutable ECDSA fallback key is permanently dead; real 7,740-byte leanSPHINCS op succeeds!
        EPUserOp memory pq0 = _pqOpTransfer(accAddr, 0);
        pq0.signature = _sig(6);
        _handleSingle(pq0);
        assertEq(recipient.balance, 3 wei);
    }

    // 4. KernelImmutableECDSA: Legacy -> leanSPHINCS directly
    function test_kernelImmutableECDSA_legacyToLeanSphincsDirectly() public {
        address accAddr = address(kernelImmDirect);

        bytes memory cutoverCd = KernelV4MigrationAdapter.buildDirectERC7913MigrationCallData(
            accAddr, address(migrationValidator), true, "", _pqCred(PK1), _fullTeardownPlan()
        );
        EPUserOp memory cutoverOp = _buildOp(accAddr, KernelV4MigrationAdapter.encodeRootNonce(0, 0), cutoverCd);
        cutoverOp.signature = _signRaw(legacyKey, entryPoint.getUserOpHash(cutoverOp));
        _handleSingle(cutoverOp);

        assertEq(address(kernelImmDirect), accAddr);
        assertEq(uint8(migrationValidator.authMode(accAddr)), uint8(MigrationValidator.AuthMode.ERC7913));
        _assertAllLegacyAuthoritiesRetired(kernelImmDirect);

        EPUserOp memory pq0 = _pqOpTransfer(accAddr, 0);
        pq0.signature = _sig(7);
        _handleSingle(pq0);
        assertEq(recipient.balance, 2 wei);
    }

    // 5. Security invariants: retired signers blocked, modified nextAuth rejected, invalid nonces rejected,
    //    reverted app execution keeps rotation, full bundle revert rolls back rotation, bundled Bunker op cannot call updateERC7913Credential.
    function test_kernelUUPS_bunkerInvariantsAndRollbackSemantics() public {
        address accAddr = address(kernelUupsBunker);
        address legacyOwner = vm.addr(legacyKey);
        address s0 = vm.addr(bunkerKey0);
        address s1 = vm.addr(bunkerKey1);
        address s2 = vm.addr(bunkerKey2);

        // Adapter refuses reusing legacyOwner as fresh Bunker signer
        vm.expectRevert(KernelV4MigrationAdapter.ReusedLegacySigner.selector);
        this.callBuildBunkerWithLegacyOwner(accAddr, legacyOwner);

        // Migrate Legacy -> Bunker (s0)
        EPUserOp memory cutover = _buildOp(
            accAddr,
            KernelV4MigrationAdapter.encodeRootNonce(0, 0),
            KernelV4MigrationAdapter.buildBunkerMigrationCallData(
                accAddr, address(migrationValidator), false, "", legacyOwner, s0, _fullTeardownPlan()
            )
        );
        cutover.signature = _signRaw(legacyKey, entryPoint.getUserOpHash(cutover));
        _handleSingle(cutover);

        // Rotate s0 -> s1
        EPUserOp memory rot1 = _buildOp(
            accAddr, KernelV4MigrationAdapter.encodeRootNonce(0, 1), _bunkerRotateCallData(new Execution[](0), s1)
        );
        rot1.signature = _signRaw(bunkerKey0, entryPoint.getUserOpHash(rot1));
        _handleSingle(rot1);

        // Retired bootstrap signer s0 cannot be re-admitted
        EPUserOp memory replayS0 = _buildOp(
            accAddr, KernelV4MigrationAdapter.encodeRootNonce(0, 2), _bunkerRotateCallData(new Execution[](0), s0)
        );
        replayS0.signature = _signRaw(bunkerKey1, entryPoint.getUserOpHash(replayS0));
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _handleSingle(replayS0);
        assertEq(migrationValidator.bunkerSigner(accAddr), s1);

        // Modifying nextAuth in opData (s2 -> s3) invalidates the canonical userOpHash signature
        EPUserOp memory goodRot2 = _buildOp(
            accAddr, KernelV4MigrationAdapter.encodeRootNonce(0, 2), _bunkerRotateCallData(new Execution[](0), s2)
        );
        goodRot2.signature = _signRaw(bunkerKey1, entryPoint.getUserOpHash(goodRot2));
        EPUserOp memory tamperedNextAuth = _buildOp(
            accAddr,
            KernelV4MigrationAdapter.encodeRootNonce(0, 2),
            _bunkerRotateCallData(new Execution[](0), vm.addr(bunkerKey3))
        );
        tamperedNextAuth.signature = goodRot2.signature;
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _handleSingle(tamperedNextAuth);

        // Invalid EntryPoint nonce (wrong seq 99) rejected with AA25
        EPUserOp memory badNonce = _buildOp(
            accAddr, KernelV4MigrationAdapter.encodeRootNonce(0, 99), _bunkerRotateCallData(new Execution[](0), s2)
        );
        badNonce.signature = _signRaw(bunkerKey1, entryPoint.getUserOpHash(badNonce));
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA25 invalid account nonce"));
        _handleSingle(badNonce);
        assertEq(migrationValidator.bunkerSigner(accAddr), s1);

        // Full bundle rollback: op0 valid rotation s1 -> s2, op1 invalid sig -> entire bundle reverts, s1 preserved!
        EPUserOp memory badOp1 = _buildOp(
            accAddr,
            KernelV4MigrationAdapter.encodeRootNonce(0, 3),
            _bunkerRotateCallData(new Execution[](0), vm.addr(bunkerKey3))
        );
        badOp1.signature = _signRaw(bunkerKey0, entryPoint.getUserOpHash(badOp1));
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 1, "AA24 signature error"));
        _handleTwo(goodRot2, badOp1);
        assertEq(migrationValidator.bunkerSigner(accAddr), s1);
        assertFalse(migrationValidator.isSignerUsed(accAddr, s2));

        // Reverted app execution keeps rotation committed!
        RevertingTarget rev = new RevertingTarget();
        EPUserOp memory revExecOp = _buildOp(
            accAddr,
            KernelV4MigrationAdapter.encodeRootNonce(0, 2),
            _bunkerRotateCallData(_singleCall(address(rev), 0, abi.encodeCall(RevertingTarget.boom, ())), s2)
        );
        revExecOp.signature = _signRaw(bunkerKey1, entryPoint.getUserOpHash(revExecOp));
        bytes32 revHash = entryPoint.getUserOpHash(revExecOp);
        vm.expectEmit(true, true, false, true, address(entryPoint));
        emit IEntryPoint.UserOperationRevertReason(
            revHash, accAddr, revExecOp.nonce, abi.encodeWithSelector(RevertingTarget.TargetReverted.selector)
        );
        _handleSingle(revExecOp);
        assertEq(migrationValidator.bunkerSigner(accAddr), s2);
        assertTrue(migrationValidator.isSignerUsed(accAddr, s2));

        // Bundled Bunker op0 calling updateERC7913Credential ahead of migration op1 is blocked by transient auth guard
        EPUserOp memory evilBunkerOp = _buildOp(
            accAddr,
            KernelV4MigrationAdapter.encodeRootNonce(0, 3),
            _bunkerRotateCallData(
                _singleCall(
                    address(migrationValidator),
                    0,
                    abi.encodeCall(MigrationValidator.updateERC7913Credential, (_pqCred(PK2)))
                ),
                vm.addr(bunkerKey3)
            )
        );
        evilBunkerOp.signature = _signRaw(bunkerKey2, entryPoint.getUserOpHash(evilBunkerOp));
        EPUserOp memory legitMigOp = _buildOp(
            accAddr,
            KernelV4MigrationAdapter.encodeRootNonce(0, 4),
            KernelV4MigrationAdapter.encodeDedicatedMigrationCallData(_pqCred(PK1))
        );
        legitMigOp.signature = _signRaw(bunkerKey3, entryPoint.getUserOpHash(legitMigOp));

        bytes32 evilHash = entryPoint.getUserOpHash(evilBunkerOp);
        vm.expectEmit(true, true, false, true, address(entryPoint));
        emit IEntryPoint.UserOperationRevertReason(
            evilHash,
            accAddr,
            evilBunkerOp.nonce,
            abi.encodeWithSelector(MigrationValidator.CredentialUpdateNotAuthorized.selector)
        );
        _handleTwo(evilBunkerOp, legitMigOp);
        assertEq(migrationValidator.erc7913Credential(accAddr), _pqCred(PK1));
    }

    function callBuildBunkerWithLegacyOwner(address acc, address legacyOwner) external view {
        KernelV4MigrationAdapter.TeardownPlan memory emptyPlan;
        KernelV4MigrationAdapter.buildBunkerMigrationCallData(
            acc, address(migrationValidator), false, "", legacyOwner, legacyOwner, emptyPlan
        );
    }

    // 6. Proof refuting Kernel nonce-only Bunker optimization on unchanged Kernel v4:
    //    `Kernel.execute(...)` can call `validator.validateUserOp(forgedOp, forgedHash)` with `msg.sender == kernel`
    //    outside EntryPoint's `_validatePrepayment` nonce check, re-admitting retired signer `s1` without AA25!
    function test_refutesKernelNonceOnlyOptimizationOnUnchangedKernel() public {
        UnsafeKernelNonceOnlyValidator unsafeVal = new UnsafeKernelNonceOnlyValidator();
        address s0 = vm.addr(bunkerKey0);
        address s1 = vm.addr(bunkerKey1);
        address s2 = vm.addr(bunkerKey2);

        Install[] memory initPkgs = new Install[](1);
        initPkgs[0] = Install({
            moduleType: MODULE_TYPE_VALIDATOR,
            module: address(unsafeVal),
            moduleData: abi.encodePacked(s0),
            internalData: ""
        });
        KernelUUPS acc = KernelUUPS(
            payable(new ERC1967Proxy(address(kernelUupsImpl), abi.encodeCall(KernelUUPS.initialize, (initPkgs))))
        );
        vm.deal(address(acc), 2 ether);
        entryPoint.depositTo{value: 1 ether}(address(acc));

        // Normal rotation 1: s0 -> s1 (EntryPoint consumes s1's lane seq 0)
        EPUserOp memory rot1 = _buildOp(address(acc), unsafeVal.encodeLaneNonce(s1), _batchCallData(new Execution[](0)));
        rot1.signature = _signRaw(bunkerKey0, entryPoint.getUserOpHash(rot1));
        _handleSingle(rot1);
        assertEq(unsafeVal.signer(address(acc)), s1);
        assertEq(uint64(entryPoint.getNonce(address(acc), uint192(unsafeVal.encodeLaneNonce(s1) >> 64))), 1);

        // Normal rotation 2: s1 -> s2, EXCEPT during execution `Kernel.execute(...)` calls
        // `unsafeVal.validateUserOp(forgedOp, forgedHash)` directly to re-admit RETIRED signer `s1`!
        bytes32 forgedHash = keccak256("forged-outside-entrypoint-validation");
        EPUserOp memory forgedOp = _buildOp(address(acc), unsafeVal.encodeLaneNonce(s1), "");
        forgedOp.signature = _signRaw(bunkerKey2, forgedHash);

        EPUserOp memory exploitOp = _buildOp(
            address(acc),
            unsafeVal.encodeLaneNonce(s2),
            _batchCallData(
                _singleCall(
                    address(unsafeVal),
                    0,
                    abi.encodeCall(UnsafeKernelNonceOnlyValidator.validateUserOp, (forgedOp, forgedHash))
                )
            )
        );
        exploitOp.signature = _signRaw(bunkerKey1, entryPoint.getUserOpHash(exploitOp));
        _handleSingle(exploitOp);

        // Retired signer `s1` (whose EntryPoint lane seq 0 was ALREADY consumed!) has been RE-ADMITTED!
        // This proves unchanged Kernel v4 cannot enforce signer non-reuse via EntryPoint nonce packing alone.
        assertEq(unsafeVal.signer(address(acc)), s1);
    }

    // 7. TOB-KERNEL-3 boundary: an old-root op already validated in the SAME handleOps bundle as `setRoot`
    //    still executes in that bundle; subsequent bundles permanently reject the old root.
    function test_kernelCutoverBundleBoundary_TOB_KERNEL_3() public {
        address accAddr = address(kernelUupsBunker);
        address legacyOwner = vm.addr(legacyKey);
        address s0 = vm.addr(bunkerKey0);

        EPUserOp memory cutoverOp = _buildOp(
            accAddr,
            KernelV4MigrationAdapter.encodeRootNonce(0, 0),
            KernelV4MigrationAdapter.buildBunkerMigrationCallData(
                accAddr, address(migrationValidator), false, "", legacyOwner, s0, _fullTeardownPlan()
            )
        );
        cutoverOp.signature = _signRaw(legacyKey, entryPoint.getUserOpHash(cutoverOp));

        // Co-bundled old-root op validated in the SAME handleOps call (nonce seq 1)
        EPUserOp memory coBundledOldRootOp = _buildOp(
            accAddr, KernelV4MigrationAdapter.encodeRootNonce(0, 1), _batchCallData(_singleCall(recipient, 1 ether, ""))
        );
        coBundledOldRootOp.signature = _signRaw(legacyKey, entryPoint.getUserOpHash(coBundledOldRootOp));

        // Both ops validate against legacyRootVal before either executes -> co-bundled op executes!
        _handleTwo(cutoverOp, coBundledOldRootOp);
        assertEq(recipient.balance, 1 ether + 1 wei);
        assertEq(migrationValidator.bunkerSigner(accAddr), s0);

        // Next bundle: legacy root is permanently rejected!
        EPUserOp memory postBundleOldRootOp =
            _buildOp(accAddr, KernelV4MigrationAdapter.encodeRootNonce(0, 2), _batchCallData(new Execution[](0)));
        postBundleOldRootOp.signature = _signRaw(legacyKey, entryPoint.getUserOpHash(postBundleOldRootOp));
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _handleSingle(postBundleOldRootOp);
    }

    // 8. ERC-1271 through real Kernel v4 routing (ERC-7739 PersonalSign) in BOTH Bunker and PQ modes.
    function test_kernelUUPS_erc1271AcrossBunkerAndLeanSphincs() public {
        vm.warp(1_000);
        uint48 t0 = uint48(vm.getBlockTimestamp());
        address accAddr = address(kernelUupsBunker);

        // Migrate to Bunker (s0)
        EPUserOp memory cutover = _buildOp(
            accAddr,
            KernelV4MigrationAdapter.encodeRootNonce(0, 0),
            KernelV4MigrationAdapter.buildBunkerMigrationCallData(
                accAddr,
                address(migrationValidator),
                false,
                "",
                vm.addr(legacyKey),
                vm.addr(bunkerKey0),
                _fullTeardownPlan()
            )
        );
        cutover.signature = _signRaw(legacyKey, entryPoint.getUserOpHash(cutover));
        _handleSingle(cutover);

        bytes32 rawSurvive = keccak256("kernel-survive");
        bytes32 rawExpire = keccak256("kernel-expire");
        bytes32 rawRevoke = keccak256("kernel-revoke");
        bytes32 rawPqMsg = keccak256("kernel-1271");

        bytes32 wrapSurvive = KernelV4MigrationAdapter.kernelPersonalSignDigest(accAddr, block.chainid, rawSurvive);
        bytes32 wrapExpire = KernelV4MigrationAdapter.kernelPersonalSignDigest(accAddr, block.chainid, rawExpire);
        bytes32 wrapRevoke = KernelV4MigrationAdapter.kernelPersonalSignDigest(accAddr, block.chainid, rawRevoke);
        bytes32 wrapPqMsg = KernelV4MigrationAdapter.kernelPersonalSignDigest(accAddr, block.chainid, rawPqMsg);

        // Approve 3 wrapped hashes in Bunker Mode (rotating s0 -> s1)
        Execution[] memory approvals = new Execution[](3);
        approvals[0] = Execution(
            address(migrationValidator), 0, abi.encodeCall(MigrationValidator.addSignedHash, (wrapSurvive, t0 + 1_000))
        );
        approvals[1] = Execution(
            address(migrationValidator), 0, abi.encodeCall(MigrationValidator.addSignedHash, (wrapExpire, t0 + 100))
        );
        approvals[2] = Execution(
            address(migrationValidator), 0, abi.encodeCall(MigrationValidator.addSignedHash, (wrapRevoke, t0 + 1_000))
        );
        EPUserOp memory approveOp = _buildOp(
            accAddr,
            KernelV4MigrationAdapter.encodeRootNonce(0, 1),
            _bunkerRotateCallData(approvals, vm.addr(bunkerKey1))
        );
        approveOp.signature = _signRaw(bunkerKey0, entryPoint.getUserOpHash(approveOp));
        _handleSingle(approveOp);

        // Root prefix `0x00` + empty inner sig succeeds for approved hashes, fails for raw ECDSA sigs!
        assertEq(kernelUupsBunker.isValidSignature(rawSurvive, hex"00"), IERC1271.isValidSignature.selector);
        assertEq(kernelUupsBunker.isValidSignature(rawExpire, hex"00"), IERC1271.isValidSignature.selector);
        assertEq(kernelUupsBunker.isValidSignature(rawRevoke, hex"00"), IERC1271.isValidSignature.selector);
        assertEq(
            kernelUupsBunker.isValidSignature(rawPqMsg, abi.encodePacked(hex"00", _signRaw(bunkerKey1, wrapPqMsg))),
            bytes4(0xffffffff)
        );

        // Revoke `rawRevoke` in Bunker Mode (rotating s1 -> s2)
        EPUserOp memory revokeOp = _buildOp(
            accAddr,
            KernelV4MigrationAdapter.encodeRootNonce(0, 2),
            _bunkerRotateCallData(
                _singleCall(
                    address(migrationValidator), 0, abi.encodeCall(MigrationValidator.removeSignedHash, (wrapRevoke))
                ),
                vm.addr(bunkerKey2)
            )
        );
        revokeOp.signature = _signRaw(bunkerKey1, entryPoint.getUserOpHash(revokeOp));
        _handleSingle(revokeOp);
        assertEq(kernelUupsBunker.isValidSignature(rawRevoke, hex"00"), bytes4(0xffffffff));

        // Dedicated terminal migration Bunker -> leanSPHINCS (PK1)
        EPUserOp memory migOp = _buildOp(
            accAddr,
            KernelV4MigrationAdapter.encodeRootNonce(0, 3),
            KernelV4MigrationAdapter.encodeDedicatedMigrationCallData(_pqCred(PK1))
        );
        migOp.signature = _signRaw(bunkerKey2, entryPoint.getUserOpHash(migOp));
        _handleSingle(migOp);

        // Existing unexpired Bunker approvals survive migration; revoked stays invalid
        assertEq(kernelUupsBunker.isValidSignature(rawSurvive, hex"00"), IERC1271.isValidSignature.selector);
        assertEq(kernelUupsBunker.isValidSignature(rawExpire, hex"00"), IERC1271.isValidSignature.selector);
        assertEq(kernelUupsBunker.isValidSignature(rawRevoke, hex"00"), bytes4(0xffffffff));

        // Real 7,740-byte leanSPHINCS signature over ERC-7739 wrapped digest succeeds through real Kernel routing!
        assertEq(
            kernelUupsBunker.isValidSignature(rawPqMsg, abi.encodePacked(hex"00", _sig(4))),
            IERC1271.isValidSignature.selector
        );
        // Old ECDSA signatures (both legacy and retired Bunker) are rejected in PQ mode!
        assertEq(
            kernelUupsBunker.isValidSignature(rawPqMsg, abi.encodePacked(hex"00", _signRaw(legacyKey, wrapPqMsg))),
            bytes4(0xffffffff)
        );
        assertEq(
            kernelUupsBunker.isValidSignature(rawPqMsg, abi.encodePacked(hex"00", _signRaw(bunkerKey2, wrapPqMsg))),
            bytes4(0xffffffff)
        );

        // Expiry still enforced after migration
        vm.warp(t0 + 101);
        assertEq(kernelUupsBunker.isValidSignature(rawExpire, hex"00"), bytes4(0xffffffff));
        assertEq(kernelUupsBunker.isValidSignature(rawSurvive, hex"00"), IERC1271.isValidSignature.selector);
    }

    // 9. Kernel7702 ineligibility verification: even after setting MigrationValidator as root, Kernel7702 retains
    //    raw EOA fallback signature authority (and EIP-7702 Type-4 re-delegation), so it is NOT strict Bunker/PQ-only.
    function test_kernel7702RetainsEOAFallbackAuthority() public {
        uint256 eoaKey = 0x7702AA;
        address eoa = vm.addr(eoaKey);
        Kernel7702 impl7702 = new Kernel7702(entryPoint);
        vm.etch(eoa, address(impl7702).code);
        Kernel7702 acc7702 = Kernel7702(payable(eoa));

        Install[] memory pkgs = new Install[](1);
        pkgs[0] = Install({
            moduleType: MODULE_TYPE_VALIDATOR,
            module: address(migrationValidator),
            moduleData: _pqCred(PK1),
            internalData: ""
        });
        vm.prank(eoa);
        acc7702.initialize(pkgs);

        // Even with MigrationValidator (PQ mode) installed as root, raw EOA ECDSA signature is STILL accepted by ERC-1271!
        bytes32 msgHash = keccak256("eoa-still-live");
        assertEq(acc7702.isValidSignature(msgHash, _signRaw(eoaKey, msgHash)), IERC1271.isValidSignature.selector);
    }

    // 10. Full Kernel v4 benchmarks: packed UserOp size, validateUserOp gas, handleOps gas, fresh storage slots/rotation.
    function test_benchmarks_kernelUUPS_bunkerAndLeanSphincs() public {
        address accAddr = address(kernelUupsBunker);

        // Migrate Legacy -> Bunker (s0)
        EPUserOp memory cutover = _buildOp(
            accAddr,
            KernelV4MigrationAdapter.encodeRootNonce(0, 0),
            KernelV4MigrationAdapter.buildBunkerMigrationCallData(
                accAddr,
                address(migrationValidator),
                false,
                "",
                vm.addr(legacyKey),
                vm.addr(bunkerKey0),
                _fullTeardownPlan()
            )
        );
        cutover.signature = _signRaw(legacyKey, entryPoint.getUserOpHash(cutover));
        _handleSingle(cutover);

        // Warm-up Bunker rotation #1 (s0 -> s1)
        EPUserOp memory rot1 = _buildOp(
            accAddr,
            KernelV4MigrationAdapter.encodeRootNonce(0, 1),
            _bunkerRotateCallData(_singleCall(recipient, 1 wei, ""), vm.addr(bunkerKey1))
        );
        rot1.signature = _signRaw(bunkerKey0, entryPoint.getUserOpHash(rot1));
        _handleSingle(rot1);

        // Steady-state Bunker rotation #2 (s1 -> s2): measure packed size, validateUserOp gas, fresh slots, handleOps gas
        EPUserOp memory rot2 = _buildOp(
            accAddr,
            KernelV4MigrationAdapter.encodeRootNonce(0, 2),
            _bunkerRotateCallData(_singleCall(recipient, 1 wei, ""), vm.addr(bunkerKey2))
        );
        rot2.signature = _signRaw(bunkerKey1, entryPoint.getUserOpHash(rot2));
        uint256 bunkerPackedBytes = abi.encode(rot2).length;

        bytes32 rot2Hash = entryPoint.getUserOpHash(rot2);
        uint256 snap = vm.snapshotState();
        vm.record();
        vm.prank(address(entryPoint));
        uint256 gVal0 = gasleft();
        uint256 valRes = kernelUupsBunker.validateUserOp(rot2, rot2Hash, 0);
        uint256 bunkerValidateGas = gVal0 - gasleft();
        assertEq(valRes, 0);
        (, bytes32[] memory modWrites) = vm.accesses(address(migrationValidator));
        (, bytes32[] memory accWrites) = vm.accesses(accAddr);
        vm.revertToState(snap);

        // Count fresh (0 -> non-zero) slots written in steady-state rotation (excluding EntryPoint nonce seq increment 1->2)
        uint256 freshModSlots;
        for (uint256 i; i < modWrites.length; ++i) {
            if (vm.load(address(migrationValidator), modWrites[i]) == bytes32(0)) {
                ++freshModSlots;
            }
        }
        uint256 bunkerHandleOpsGas = _handleSingle(rot2);

        // Dedicated migration Bunker -> leanSPHINCS (PK1)
        EPUserOp memory migOp = _buildOp(
            accAddr,
            KernelV4MigrationAdapter.encodeRootNonce(0, 3),
            KernelV4MigrationAdapter.encodeDedicatedMigrationCallData(_pqCred(PK1))
        );
        migOp.signature = _signRaw(bunkerKey2, entryPoint.getUserOpHash(migOp));
        uint256 migHandleOpsGas = _handleSingle(migOp);

        // Warm-up leanSPHINCS op #0
        EPUserOp memory pq0 = _pqOpTransfer(accAddr, 0);
        pq0.signature = _sig(0);
        _handleSingle(pq0);

        // Steady-state leanSPHINCS op #1: measure packed size, validateUserOp gas, handleOps gas
        EPUserOp memory pq1 = _pqOpTransfer(accAddr, 1);
        pq1.signature = _sig(1);
        uint256 pqPackedBytes = abi.encode(pq1).length;

        bytes32 pq1Hash = entryPoint.getUserOpHash(pq1);
        snap = vm.snapshotState();
        vm.prank(address(entryPoint));
        uint256 gPq0 = gasleft();
        assertEq(kernelUupsBunker.validateUserOp(pq1, pq1Hash, 0), 0);
        uint256 pqValidateGas = gPq0 - gasleft();
        vm.revertToState(snap);

        // Also measure with LeanSphincsVerifierHandrolled (native ERC-7913) at the exact same address
        uint256 snapHr = vm.snapshotState();
        address handrolled = address(new LeanSphincsVerifierHandrolled());
        vm.etch(erc7913Sphincs, handrolled.code);
        uint256 snapHrVal = vm.snapshotState();
        vm.prank(address(entryPoint));
        uint256 gHr0 = gasleft();
        assertEq(kernelUupsBunker.validateUserOp(pq1, pq1Hash, 0), 0);
        uint256 pqHrValidateGas = gHr0 - gasleft();
        vm.revertToState(snapHrVal);
        uint256 pqHrHandleOpsGas = _handleSingle(pq1);
        vm.revertToState(snapHr);

        uint256 pqHandleOpsGas = _handleSingle(pq1);

        console2.log("=== Kernel v4 (KernelUUPS + MigrationValidator + EntryPoint v0.9) ===");
        console2.log("Bunker rotation packed UserOp bytes:    ", bunkerPackedBytes);
        console2.log("Bunker rotation validateUserOp gas:     ", bunkerValidateGas);
        console2.log("Bunker rotation full handleOps gas:     ", bunkerHandleOpsGas);
        console2.log("Bunker rotation fresh validator slots:  ", freshModSlots);
        console2.log("Bunker rotation account writes:         ", accWrites.length);
        console2.log("Terminal Bunker->PQ handleOps gas:      ", migHandleOpsGas);
        console2.log("leanSPHINCS packed UserOp bytes:        ", pqPackedBytes);
        console2.log("leanSPHINCS validateUserOp gas:         ", pqValidateGas);
        console2.log("leanSPHINCS full handleOps gas:         ", pqHandleOpsGas);
        console2.log("leanSPHINCS (Handrolled) validate gas:  ", pqHrValidateGas);
        console2.log("leanSPHINCS (Handrolled) handleOps gas: ", pqHrHandleOpsGas);
        assertEq(freshModSlots, 1);
    }
}
