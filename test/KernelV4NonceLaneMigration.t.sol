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
import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {LibClone} from "solady/utils/LibClone.sol";
import {UUPSUpgradeable} from "solady/utils/UUPSUpgradeable.sol";

import {Kernel} from "kernel/Kernel.sol";
import {KernelUUPS} from "kernel/KernelUUPS.sol";
import {KernelImmutableECDSA} from "kernel/KernelImmutableECDSA.sol";
import {Install} from "kernel/types/Structs.sol";
import {ValidationId} from "kernel/types/Types.sol";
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

import {KernelUUPSWithValidationContext} from "../src/kernel/KernelUUPSWithValidationContext.sol";
import {KernelImmutableECDSAWithValidationContext} from "../src/kernel/KernelImmutableECDSAWithValidationContext.sol";
import {IKernelValidationContext} from "../src/interfaces/IKernelValidationContext.sol";
import {MigrationValidator} from "../src/modules/MigrationValidator.sol";
import {KernelNonceLaneValidator} from "../src/modules/KernelNonceLaneValidator.sol";
import {KernelV4MigrationAdapter, IKernelSetRoot} from "../src/adapters/KernelV4MigrationAdapter.sol";
import {LEAN_SPHINCS_SIGNATURE_BYTES} from "../src/Constants.sol";
import {ILeanSphincs} from "kernel-7579-plugins/interfaces/ILeanSphincs.sol";
import {
    LegacyECDSAValidator,
    LegacyExecutor,
    LegacyFallback,
    LegacyPolicy,
    LegacySigner,
    RevertingTarget
} from "./helpers/MigrationTestHelpers.sol";

/// @notice Probe validator verifying one-shot consumption and mismatch rejection of `consumeRootValidationContext`.
contract NestedContextProbeValidator {
    bool public wrongHashRejected;
    bool public wrongNonceRejected;
    bool public firstConsumeSucceeded;
    bool public secondNestedConsumeRejected;

    function isModuleType(uint256 moduleTypeId) external pure returns (bool) {
        return moduleTypeId == 1;
    }

    function isInitialized(address) external pure returns (bool) {
        return true;
    }

    function onInstall(bytes calldata) external {}
    function onUninstall(bytes calldata) external {}

    function validateUserOp(EPUserOp calldata userOp, bytes32 userOpHash) external returns (uint256) {
        IKernelValidationContext ctx = IKernelValidationContext(msg.sender);
        // Mismatched hash or nonce must return false WITHOUT consuming the valid context.
        wrongHashRejected = !ctx.consumeRootValidationContext(~userOpHash, userOp.nonce);
        wrongNonceRejected = !ctx.consumeRootValidationContext(userOpHash, userOp.nonce ^ 1);
        // Exact (userOpHash, nonce) succeeds ONCE and atomically clears the transient slot.
        firstConsumeSucceeded = ctx.consumeRootValidationContext(userOpHash, userOp.nonce);
        // Immediate second (nested) consume with identical (userOpHash, nonce) MUST return false!
        secondNestedConsumeRejected = !ctx.consumeRootValidationContext(userOpHash, userOp.nonce);
        return 0;
    }

    function isValidSignatureWithSender(address, bytes32, bytes calldata) external pure returns (bytes4) {
        return 0xffffffff;
    }
}

/// @notice Real EntryPoint v0.9 tests and head-to-head benchmarks for the minimal opt-in Kernel v4
/// scoped validation context (`KernelUUPSWithValidationContext` / `KernelImmutableECDSAWithValidationContext`)
/// + `KernelNonceLaneValidator` vs. the portable `MigrationValidator` baseline.
contract KernelV4NonceLaneMigrationTest is Test {
    string private constant OPS_FIXTURE = "test/fixtures/lean_sphincs_kernel_noncelane_ops.bin";
    uint256 private constant SIG_SIZE = LEAN_SPHINCS_SIGNATURE_BYTES;
    bytes32 private constant BATCH_MODE = 0x0100000000000000000000000000000000000000000000000000000000000000;
    bytes private constant PK1 = hex"afab9b56e6b60e0bd022251a539abb0431a1934cca1352a970f81f21710b59e0f69046a7";
    bytes4 private constant PERM_ID = bytes4(0x11223344);

    EntryPoint entryPoint;
    MigrationValidator portableValidator;
    KernelNonceLaneValidator nonceLaneValidator;
    ILeanSphincs sphincsVerifier;
    address erc7913Sphincs;

    LegacyECDSAValidator legacyRootVal;
    LegacyECDSAValidator legacyExtraVal;
    LegacyExecutor legacyExecutor;
    LegacyFallback legacyFallback;
    LegacyPolicy legacyPolicy;
    LegacySigner legacySigner;

    KernelUUPS unmodifiedUupsImpl;
    KernelImmutableECDSA unmodifiedImmImpl;
    KernelUUPSWithValidationContext patchedUupsImpl;
    KernelImmutableECDSAWithValidationContext patchedImmImpl;

    // Deterministic accounts deployed in setUp()
    KernelUUPS uupsToUpgrade;
    KernelImmutableECDSA immToUpgrade;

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

        portableValidator = new MigrationValidator();
        nonceLaneValidator = new KernelNonceLaneValidator(address(portableValidator));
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

        unmodifiedUupsImpl = new KernelUUPS(entryPoint);
        unmodifiedImmImpl = new KernelImmutableECDSA(entryPoint);
        patchedUupsImpl = new KernelUUPSWithValidationContext(entryPoint);
        patchedImmImpl = new KernelImmutableECDSAWithValidationContext(entryPoint);

        // Start from EXISTING unmodified Kernel v4 accounts with legacy authorities installed
        uupsToUpgrade = _deployUnmodifiedUUPS();
        immToUpgrade = _deployUnmodifiedImm();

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
        pkgs[offset + 0] = Install({
            moduleType: MODULE_TYPE_VALIDATOR,
            module: address(legacyExtraVal),
            moduleData: abi.encodePacked(vm.addr(extraValKey)),
            internalData: abi.encodePacked(IERC7821.execute.selector)
        });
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
        pkgs[offset + 3] = Install({
            moduleType: MODULE_TYPE_EXECUTOR, module: address(legacyExecutor), moduleData: "", internalData: ""
        });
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

    function _deployUnmodifiedUUPS() internal returns (KernelUUPS acc) {
        acc = KernelUUPS(
            payable(new ERC1967Proxy(
                    address(unmodifiedUupsImpl), abi.encodeCall(KernelUUPS.initialize, (_legacyInitPackages(true)))
                ))
        );
        vm.deal(address(acc), 5 ether);
        entryPoint.depositTo{value: 1 ether}(address(acc));
    }

    function _deployUnmodifiedImm() internal returns (KernelImmutableECDSA acc) {
        address clone = LibClone.deployERC1967(address(unmodifiedImmImpl), abi.encodePacked(vm.addr(legacyKey)));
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

    function _portableBunkerCallData(Execution[] memory calls, address nextSigner)
        internal
        pure
        returns (bytes memory)
    {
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

    function _pqOpTransfer(address acc, uint64 seq) internal view returns (EPUserOp memory) {
        return _buildOp(
            acc, KernelV4MigrationAdapter.encodeRootNonce(1, seq), _batchCallData(_singleCall(recipient, 1 wei, ""))
        );
    }

    // 1. Same-address UUPS upgrade (unmodified KernelUUPS -> KernelUUPSWithValidationContext) + root cutover ->
    //    Bunker rotations on EntryPoint nextSigner nonce lane -> retired signers blocked -> dedicated PQ migration -> real leanSPHINCS op.
    function test_sameAddressUpgradeAndCutover_kernelUUPS_bunkerToLeanSphincs() public {
        address accAddr = address(uupsToUpgrade);
        address legacyOwner = vm.addr(legacyKey);
        address s0 = vm.addr(bunkerKey0);
        address s1 = vm.addr(bunkerKey1);
        address s2 = vm.addr(bunkerKey2);

        // Pre-upgrade implementation is unmodified KernelUUPS
        assertEq(
            address(uint160(uint256(vm.load(accAddr, ERC1967Utils.IMPLEMENTATION_SLOT)))), address(unmodifiedUupsImpl)
        );

        // Single atomic old-root-authorized batch: UUPS upgrade + setRoot(KernelNonceLaneValidator) + legacy teardown
        bytes memory cutoverCd = KernelV4MigrationAdapter.buildUpgradeAndNonceLaneBunkerMigrationCallData(
            accAddr,
            address(patchedUupsImpl),
            address(nonceLaneValidator),
            address(portableValidator),
            false,
            "",
            legacyOwner,
            s0,
            _fullTeardownPlan()
        );
        EPUserOp memory cutoverOp = _buildOp(accAddr, KernelV4MigrationAdapter.encodeRootNonce(0, 0), cutoverCd);
        cutoverOp.signature = _signRaw(legacyKey, entryPoint.getUserOpHash(cutoverOp));
        _handleSingle(cutoverOp);

        // Same address, upgraded implementation, storage 100% compatible, old root & extra authorities retired!
        assertEq(address(uupsToUpgrade), accAddr);
        assertEq(
            address(uint160(uint256(vm.load(accAddr, ERC1967Utils.IMPLEMENTATION_SLOT)))), address(patchedUupsImpl)
        );
        assertEq(
            ValidationId.unwrap(uupsToUpgrade.root()),
            ValidationId.unwrap(validatorToIdentifier(IValidator(address(nonceLaneValidator))))
        );
        assertFalse(uupsToUpgrade.isModuleInstalled(MODULE_TYPE_VALIDATOR, address(legacyRootVal), ""));
        assertFalse(uupsToUpgrade.isModuleInstalled(MODULE_TYPE_VALIDATOR, address(legacyExtraVal), ""));
        assertFalse(uupsToUpgrade.isModuleInstalled(MODULE_TYPE_EXECUTOR, address(legacyExecutor), ""));
        assertEq(nonceLaneValidator.bunkerSigner(accAddr), s0);
        assertEq(nonceLaneValidator.bunkerSigner(accAddr, 1), address(0));

        // Old legacy root key is permanently rejected
        EPUserOp memory oldRoot =
            _buildOp(accAddr, KernelV4MigrationAdapter.encodeRootNonce(0, 1), _batchCallData(new Execution[](0)));
        oldRoot.signature = _signRaw(legacyKey, entryPoint.getUserOpHash(oldRoot));
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _handleSingle(oldRoot);

        // Bunker rotation 1: s0 -> s1 (consumes EntryPoint lane seq 0 for signing address s0) + add second rotating signer b0!
        uint256 s0Nonce = nonceLaneValidator.encodeSignerNonce(s0);
        address b0 = makeAddr("kernelSlot1_0");
        uint256 b0Key = 0xE0001;
        b0 = vm.addr(b0Key);
        address b1 = makeAddr("kernelSlot1_1");
        Execution[] memory rot1Calls = new Execution[](2);
        rot1Calls[0] = Execution(recipient, 1 wei, "");
        rot1Calls[1] =
            Execution(address(nonceLaneValidator), 0, abi.encodeCall(KernelNonceLaneValidator.setSigner, (1, b0)));
        EPUserOp memory rot1 = _buildOp(accAddr, s0Nonce, _portableBunkerCallData(rot1Calls, s1));
        rot1.signature = _signRaw(bunkerKey0, entryPoint.getUserOpHash(rot1));
        _handleSingle(rot1);
        assertEq(nonceLaneValidator.bunkerSigner(accAddr), s1);
        assertEq(nonceLaneValidator.bunkerSigner(accAddr, 1), b0);
        assertEq(uint64(entryPoint.getNonce(accAddr, uint192(s0Nonce >> 64))), 1);

        // Independent slot 1 rotation: b0 -> b1 (consumes EntryPoint lane seq 0 for b0; slot 0 stays s1!)
        uint256 b0Nonce = nonceLaneValidator.encodeSignerNonce(b0);
        EPUserOp memory rotSlot1 =
            _buildOp(accAddr, b0Nonce, _portableBunkerCallData(_singleCall(recipient, 1 wei, ""), b1));
        rotSlot1.signature = _signRaw(b0Key, entryPoint.getUserOpHash(rotSlot1));
        _handleSingle(rotSlot1);
        assertEq(nonceLaneValidator.bunkerSigner(accAddr), s1);
        assertEq(nonceLaneValidator.bunkerSigner(accAddr, 1), b1);
        assertEq(uint64(entryPoint.getNonce(accAddr, uint192(b0Nonce >> 64))), 1);

        // Bunker rotation 2: s1 -> s2 (consumes EntryPoint lane seq 0 for s1)
        uint256 s1Nonce = nonceLaneValidator.encodeSignerNonce(s1);
        EPUserOp memory rot2 = _buildOp(accAddr, s1Nonce, _portableBunkerCallData(new Execution[](0), s2));
        rot2.signature = _signRaw(bunkerKey1, entryPoint.getUserOpHash(rot2));
        _handleSingle(rot2);
        assertEq(nonceLaneValidator.bunkerSigner(accAddr), s2);
        assertEq(uint64(entryPoint.getNonce(accAddr, uint192(s1Nonce >> 64))), 1);

        // Re-using spent s0 (even if rotated back into slot 0) fails EntryPoint AA25!
        uint256 s2Nonce = nonceLaneValidator.encodeSignerNonce(s2);
        {
            uint256 snap = vm.snapshotState();
            EPUserOp memory rotToSpent = _buildOp(accAddr, s2Nonce, _portableBunkerCallData(new Execution[](0), s0));
            rotToSpent.signature = _signRaw(bunkerKey2, entryPoint.getUserOpHash(rotToSpent));
            _handleSingle(rotToSpent);
            assertEq(nonceLaneValidator.bunkerSigner(accAddr), s0);

            EPUserOp memory replayS0 =
                _buildOp(accAddr, s0Nonce, _portableBunkerCallData(new Execution[](0), vm.addr(bunkerKey3)));
            replayS0.signature = _signRaw(bunkerKey0, entryPoint.getUserOpHash(replayS0));
            vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA25 invalid account nonce"));
            _handleSingle(replayS0);
            vm.revertToState(snap);
        }

        // Dedicated terminal migration Bunker -> leanSPHINCS (PK1) using s2's own signer nonce (no mode flag!)
        EPUserOp memory migOp =
            _buildOp(accAddr, s2Nonce, KernelV4MigrationAdapter.encodeDedicatedMigrationCallData(_pqCred(PK1)));
        migOp.signature = _signRaw(bunkerKey2, entryPoint.getUserOpHash(migOp));
        _handleSingle(migOp);
        assertEq(uint8(nonceLaneValidator.authMode(accAddr)), uint8(KernelNonceLaneValidator.AuthMode.ERC7913));
        assertEq(nonceLaneValidator.bunkerSigner(accAddr), address(0));
        assertEq(nonceLaneValidator.bunkerSigner(accAddr, 1), address(0));

        // Real 7,740-byte leanSPHINCS UserOp succeeds at the exact same address!
        EPUserOp memory pq0 = _pqOpTransfer(accAddr, 0);
        pq0.signature = _sig(0);
        _handleSingle(pq0);
        assertEq(recipient.balance, 4 wei);
    }

    // 2. Same-address upgrade + cutover on existing unmodified KernelImmutableECDSA (`setRoot(pkg, false, "")`)
    function test_sameAddressUpgradeAndCutover_kernelImmutableECDSA() public {
        address accAddr = address(immToUpgrade);
        address legacyOwner = vm.addr(legacyKey);
        address s0 = vm.addr(bunkerKey0);
        address s1 = vm.addr(bunkerKey1);

        bytes memory cutoverCd = KernelV4MigrationAdapter.buildUpgradeAndNonceLaneBunkerMigrationCallData(
            accAddr,
            address(patchedImmImpl),
            address(nonceLaneValidator),
            address(portableValidator),
            true,
            "",
            legacyOwner,
            s0,
            _fullTeardownPlan()
        );
        EPUserOp memory cutoverOp = _buildOp(accAddr, KernelV4MigrationAdapter.encodeRootNonce(0, 0), cutoverCd);
        cutoverOp.signature = _signRaw(legacyKey, entryPoint.getUserOpHash(cutoverOp));
        _handleSingle(cutoverOp);

        assertEq(address(uint160(uint256(vm.load(accAddr, ERC1967Utils.IMPLEMENTATION_SLOT)))), address(patchedImmImpl));
        assertEq(nonceLaneValidator.bunkerSigner(accAddr), s0);

        // Rotate s0 -> s1
        EPUserOp memory rot1 = _buildOp(
            accAddr,
            nonceLaneValidator.encodeSignerNonce(s0),
            _portableBunkerCallData(_singleCall(recipient, 1 wei, ""), s1)
        );
        rot1.signature = _signRaw(bunkerKey0, entryPoint.getUserOpHash(rot1));
        _handleSingle(rot1);

        // Migrate s1 -> leanSPHINCS (PK1)
        EPUserOp memory migOp = _buildOp(
            accAddr,
            nonceLaneValidator.encodeSignerNonce(s1),
            KernelV4MigrationAdapter.encodeDedicatedMigrationCallData(_pqCred(PK1))
        );
        migOp.signature = _signRaw(bunkerKey1, entryPoint.getUserOpHash(migOp));
        _handleSingle(migOp);

        // Real 7,740-byte leanSPHINCS UserOp succeeds on upgraded KernelImmutableECDSA!
        EPUserOp memory pq0 = _pqOpTransfer(accAddr, 0);
        pq0.signature = _sig(1);
        _handleSingle(pq0);
        assertEq(recipient.balance, 3 wei);
    }

    // 3. Scoped validation context isolation:
    //    - Execution calling validator.validateUserOp (the exact unmodified-Kernel exploit) is BLOCKED!
    //    - Nested consume / mismatched hash / mismatched nonce are BLOCKED!
    //    - Non-root routing (vType=0x01), replayable mode (vMode=0x40), and unmodified Kernel are BLOCKED!
    function test_scopedValidationContextBlocksExecutionNestedAndAlternateDispatches() public {
        address accAddr = address(uupsToUpgrade);
        address s0 = vm.addr(bunkerKey0);
        address s1 = vm.addr(bunkerKey1);
        address s2 = vm.addr(bunkerKey2);

        // Upgrade + cutover to KernelNonceLaneValidator(s0)
        EPUserOp memory cutover = _buildOp(
            accAddr,
            KernelV4MigrationAdapter.encodeRootNonce(0, 0),
            KernelV4MigrationAdapter.buildUpgradeAndNonceLaneBunkerMigrationCallData(
                accAddr,
                address(patchedUupsImpl),
                address(nonceLaneValidator),
                address(portableValidator),
                false,
                "",
                vm.addr(legacyKey),
                s0,
                _fullTeardownPlan()
            )
        );
        cutover.signature = _signRaw(legacyKey, entryPoint.getUserOpHash(cutover));
        _handleSingle(cutover);

        // Rotation 1: s0 -> s1 (consumes s0's EntryPoint lane)
        uint256 s0Nonce = nonceLaneValidator.encodeSignerNonce(s0);
        EPUserOp memory rot1 = _buildOp(accAddr, s0Nonce, _portableBunkerCallData(new Execution[](0), s1));
        rot1.signature = _signRaw(bunkerKey0, entryPoint.getUserOpHash(rot1));
        _handleSingle(rot1);

        // Attempt the EXACT exploit that broke unmodified Kernel:
        // Rotation 2 (s1 -> s2) tries during `Kernel.execute(...)` to call `nonceLaneValidator.validateUserOp`
        // directly outside EntryPoint validation!
        bytes32 forgedHash = keccak256("forged-in-execution");
        EPUserOp memory forgedOp = _buildOp(
            accAddr, nonceLaneValidator.encodeSignerNonce(s2), _portableBunkerCallData(new Execution[](0), s0)
        );
        forgedOp.signature = _signRaw(bunkerKey2, forgedHash);

        EPUserOp memory exploitOp = _buildOp(
            accAddr,
            nonceLaneValidator.encodeSignerNonce(s1),
            _portableBunkerCallData(
                _singleCall(
                    address(nonceLaneValidator), 0, abi.encodeCall(IValidator.validateUserOp, (forgedOp, forgedHash))
                ),
                s2
            )
        );
        exploitOp.signature = _signRaw(bunkerKey1, entryPoint.getUserOpHash(exploitOp));

        bytes32 exploitHash = entryPoint.getUserOpHash(exploitOp);
        vm.expectEmit(true, true, false, true, address(entryPoint));
        emit IEntryPoint.UserOperationRevertReason(
            exploitHash,
            accAddr,
            exploitOp.nonce,
            abi.encodeWithSelector(KernelNonceLaneValidator.ValidationContextInactive.selector)
        );
        _handleSingle(exploitOp);
        // Execution call reverted ValidationContextInactive; rotation s1 -> s2 remained, s0 NOT re-admitted!
        assertEq(nonceLaneValidator.bunkerSigner(accAddr), s2);

        // Replayable vMode (0x40) does NOT set scoped context -> rejected!
        address s3 = vm.addr(bunkerKey3);
        uint256 replayableNonce = (uint256(0x40) << 248) | nonceLaneValidator.encodeSignerNonce(s2);
        EPUserOp memory replayableOp =
            _buildOp(accAddr, replayableNonce, _portableBunkerCallData(new Execution[](0), s3));
        replayableOp.signature = _signRaw(bunkerKey2, entryPoint.getUserOpHash(replayableOp));
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _handleSingle(replayableOp);

        // Non-root validator routing (vType = 0x01) does NOT set scoped context even if `execute` selector is granted!
        EPUserOp memory grantOp = _buildOp(
            accAddr,
            nonceLaneValidator.encodeSignerNonce(s2),
            _portableBunkerCallData(
                _singleCall(
                    accAddr,
                    0,
                    abi.encodeCall(
                        Kernel.grantAccess,
                        (
                            validatorToIdentifier(IValidator(address(nonceLaneValidator))),
                            abi.encodePacked(IERC7821.execute.selector)
                        )
                    )
                ),
                s3
            )
        );
        grantOp.signature = _signRaw(bunkerKey2, entryPoint.getUserOpHash(grantOp));
        _handleSingle(grantOp);
        assertEq(nonceLaneValidator.bunkerSigner(accAddr), s3);

        uint256 nonRootNonce = (uint256(0x01) << 240) | (uint256(uint160(address(nonceLaneValidator))) << 80);
        EPUserOp memory nonRootOp =
            _buildOp(accAddr, nonRootNonce, _portableBunkerCallData(new Execution[](0), makeAddr("s4")));
        nonRootOp.signature = _signRaw(bunkerKey3, entryPoint.getUserOpHash(nonRootOp));
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _handleSingle(nonRootOp);
        assertEq(nonceLaneValidator.bunkerSigner(accAddr), s3);

        // One-shot & nested reuse check via NestedContextProbeValidator
        NestedContextProbeValidator probe = new NestedContextProbeValidator();
        Install[] memory probePkg = new Install[](1);
        probePkg[0] =
            Install({moduleType: MODULE_TYPE_VALIDATOR, module: address(probe), moduleData: "", internalData: ""});
        KernelUUPSWithValidationContext probeAcc = KernelUUPSWithValidationContext(
            payable(new ERC1967Proxy(
                    address(patchedUupsImpl), abi.encodeCall(KernelUUPSWithValidationContext.initialize, (probePkg))
                ))
        );
        vm.deal(address(probeAcc), 2 ether);
        entryPoint.depositTo{value: 1 ether}(address(probeAcc));

        EPUserOp memory probeOp = _buildOp(
            address(probeAcc), KernelV4MigrationAdapter.encodeRootNonce(0, 0), _batchCallData(new Execution[](0))
        );
        _handleSingle(probeOp);
        assertTrue(probe.wrongHashRejected());
        assertTrue(probe.wrongNonceRejected());
        assertTrue(probe.firstConsumeSucceeded());
        assertTrue(probe.secondNestedConsumeRejected());
        // After handleOps completes, transient context is guaranteed cleared
        vm.prank(address(probe));
        assertFalse(probeAcc.consumeRootValidationContext(entryPoint.getUserOpHash(probeOp), probeOp.nonce));

        // Unmodified KernelUUPS CANNOT run KernelNonceLaneValidator (missing consumeRootValidationContext selector)
        KernelUUPS unpatched = _deployUnmodifiedUUPS();
        EPUserOp memory badCutover = _buildOp(
            address(unpatched),
            KernelV4MigrationAdapter.encodeRootNonce(0, 0),
            KernelV4MigrationAdapter.buildBunkerMigrationCallData(
                address(unpatched), address(nonceLaneValidator), false, "", vm.addr(legacyKey), s0, _fullTeardownPlan()
            )
        );
        badCutover.signature = _signRaw(legacyKey, entryPoint.getUserOpHash(badCutover));
        _handleSingle(badCutover);

        EPUserOp memory unpatchedRot = _buildOp(
            address(unpatched),
            nonceLaneValidator.encodeSignerNonce(s0),
            _portableBunkerCallData(new Execution[](0), s1)
        );
        unpatchedRot.signature = _signRaw(bunkerKey0, entryPoint.getUserOpHash(unpatchedRot));
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _handleSingle(unpatchedRot);
    }

    // 4. Forbid switching an already-active portable Bunker account to the nonce-lane policy (which would forget
    //    previously retired signers), and forbid installing an already-spent signer on KernelNonceLaneValidator.
    function test_blocksSwitchingActivePortableBunkerToNonceLaneAndBlocksReinstall() public {
        address accAddr = address(uupsToUpgrade);
        address s0 = vm.addr(bunkerKey0);
        address s1 = vm.addr(bunkerKey1);
        address s2 = vm.addr(bunkerKey2);

        // Migrate Legacy -> Portable MigrationValidator (s0) and rotate s0 -> s1
        EPUserOp memory cutover = _buildOp(
            accAddr,
            KernelV4MigrationAdapter.encodeRootNonce(0, 0),
            KernelV4MigrationAdapter.buildBunkerMigrationCallData(
                accAddr, address(portableValidator), false, "", vm.addr(legacyKey), s0, _fullTeardownPlan()
            )
        );
        cutover.signature = _signRaw(legacyKey, entryPoint.getUserOpHash(cutover));
        _handleSingle(cutover);

        EPUserOp memory rot1 = _buildOp(
            accAddr, KernelV4MigrationAdapter.encodeRootNonce(0, 1), _portableBunkerCallData(new Execution[](0), s1)
        );
        rot1.signature = _signRaw(bunkerKey0, entryPoint.getUserOpHash(rot1));
        _handleSingle(rot1);
        assertTrue(portableValidator.hasEverUsedBunker(accAddr));

        // 1. Adapter builder refuses switching this active portable Bunker account to KernelNonceLaneValidator
        vm.expectRevert(KernelV4MigrationAdapter.ActivePortableBunkerCannotSwitchPolicy.selector);
        this.callBuildUpgradeForActivePortable(accAddr, s2);

        // 2. Even calling setRoot directly on-chain (bypassing adapter) reverts inside KernelNonceLaneValidator.onInstall!
        Install[] memory switchPkg = new Install[](1);
        switchPkg[0] = Install({
            moduleType: MODULE_TYPE_VALIDATOR,
            module: address(nonceLaneValidator),
            moduleData: abi.encodePacked(s2),
            internalData: ""
        });
        Execution[] memory directSwitch = new Execution[](2);
        directSwitch[0] =
            Execution(accAddr, 0, abi.encodeCall(UUPSUpgradeable.upgradeToAndCall, (address(patchedUupsImpl), "")));
        directSwitch[1] = Execution(accAddr, 0, abi.encodeCall(IKernelSetRoot.setRoot, (switchPkg, true, "")));

        EPUserOp memory switchOp = _buildOp(
            accAddr, KernelV4MigrationAdapter.encodeRootNonce(0, 2), _portableBunkerCallData(directSwitch, s2)
        );
        switchOp.signature = _signRaw(bunkerKey1, entryPoint.getUserOpHash(switchOp));
        _handleSingle(switchOp);

        // setRoot reverted (ModuleInstallFailed because KernelNonceLaneValidator.onInstall reverted ActivePortableBunkerCannotSwitchPolicy);
        // root stayed on portableValidator!
        assertEq(
            ValidationId.unwrap(uupsToUpgrade.root()),
            ValidationId.unwrap(validatorToIdentifier(IValidator(address(portableValidator))))
        );
        assertFalse(nonceLaneValidator.isInitialized(accAddr));

        // 3. Reinstalling KernelNonceLaneValidator with an already-spent signer (EntryPoint lane seq == 1) reverts InvalidNewSigner
        address freshAcc = makeAddr("reinstallTestAcc");
        vm.startPrank(freshAcc);
        nonceLaneValidator.onInstall(abi.encodePacked(s0));
        entryPoint.incrementNonce(uint192(nonceLaneValidator.encodeSignerNonce(s0) >> 64));
        nonceLaneValidator.onUninstall("");
        vm.expectRevert(KernelNonceLaneValidator.InvalidNewSigner.selector);
        nonceLaneValidator.onInstall(abi.encodePacked(s0));
        // Fresh unused signer s1 IS allowed because EntryPoint permanently guards s0's lane!
        nonceLaneValidator.onInstall(abi.encodePacked(s1));
        assertEq(nonceLaneValidator.bunkerSigner(freshAcc), s1);
        vm.stopPrank();
    }

    function callBuildUpgradeForActivePortable(address accAddr, address nextSigner) external view {
        KernelV4MigrationAdapter.TeardownPlan memory emptyPlan;
        KernelV4MigrationAdapter.buildUpgradeAndNonceLaneBunkerMigrationCallData(
            accAddr,
            address(patchedUupsImpl),
            address(nonceLaneValidator),
            address(portableValidator),
            false,
            "",
            vm.addr(legacyKey),
            nextSigner,
            emptyPlan
        );
    }

    // 5. Ordinary accounts and module routing remain 100% unchanged on KernelUUPSWithValidationContext
    function test_ordinaryModuleRoutingUnchangedOnPatchedKernel() public {
        KernelUUPSWithValidationContext ordinary = KernelUUPSWithValidationContext(
            payable(new ERC1967Proxy(
                    address(patchedUupsImpl),
                    abi.encodeCall(KernelUUPSWithValidationContext.initialize, (_legacyInitPackages(true)))
                ))
        );
        vm.deal(address(ordinary), 2 ether);
        entryPoint.depositTo{value: 1 ether}(address(ordinary));

        // Legacy root validator still works
        EPUserOp memory rootOp = _buildOp(
            address(ordinary),
            KernelV4MigrationAdapter.encodeRootNonce(0, 0),
            _batchCallData(_singleCall(recipient, 1 wei, ""))
        );
        rootOp.signature = _signRaw(legacyKey, entryPoint.getUserOpHash(rootOp));
        _handleSingle(rootOp);
        assertEq(recipient.balance, 2 wei);

        // Non-root extra validator still works
        uint256 extraNonce = (uint256(0x01) << 240) | (uint256(uint160(address(legacyExtraVal))) << 80);
        EPUserOp memory extraOp =
            _buildOp(address(ordinary), extraNonce, _batchCallData(_singleCall(recipient, 1 wei, "")));
        extraOp.signature = _signRaw(extraValKey, entryPoint.getUserOpHash(extraOp));
        _handleSingle(extraOp);
        assertEq(recipient.balance, 3 wei);

        // Executor and fallback still work
        legacyExecutor.executeOnAccount(address(ordinary), recipient, 1 wei, "");
        assertEq(recipient.balance, 4 wei);

        vm.prank(address(entryPoint));
        (bool ok, bytes memory ret) = address(ordinary).call(abi.encodeWithSelector(LegacyFallback.legacyPing.selector));
        assertTrue(ok && abi.decode(ret, (uint256)) == 0xCAFE);
    }

    // 6. Head-to-head real EntryPoint v0.9 comparison:
    //    Portable (`MigrationValidator`) vs. Kernel-specific (`KernelNonceLaneValidator` + scoped validation context).
    //    Measures validateUserOp gas, full handleOps gas, fresh validator slots, fresh EntryPoint slots, and ERC-7562 audit!
    function test_comparison_portableVsKernelNonceLane_realEntryPoint() public {
        address s0 = vm.addr(bunkerKey0);
        address s1 = vm.addr(bunkerKey1);
        address s2 = vm.addr(bunkerKey2);

        // Deploy two identical patched Kernel v4 accounts: A (portable) vs B (Kernel nonce lane)
        Install[] memory pkgA = new Install[](1);
        pkgA[0] = Install({
            moduleType: MODULE_TYPE_VALIDATOR,
            module: address(portableValidator),
            moduleData: abi.encodePacked(s0),
            internalData: ""
        });
        KernelUUPSWithValidationContext accA = KernelUUPSWithValidationContext(
            payable(new ERC1967Proxy(
                    address(patchedUupsImpl), abi.encodeCall(KernelUUPSWithValidationContext.initialize, (pkgA))
                ))
        );
        vm.deal(address(accA), 2 ether);
        entryPoint.depositTo{value: 1 ether}(address(accA));

        Install[] memory pkgB = new Install[](1);
        pkgB[0] = Install({
            moduleType: MODULE_TYPE_VALIDATOR,
            module: address(nonceLaneValidator),
            moduleData: abi.encodePacked(s0),
            internalData: ""
        });
        KernelUUPSWithValidationContext accB = KernelUUPSWithValidationContext(
            payable(new ERC1967Proxy(
                    address(patchedUupsImpl), abi.encodeCall(KernelUUPSWithValidationContext.initialize, (pkgB))
                ))
        );
        vm.deal(address(accB), 2 ether);
        entryPoint.depositTo{value: 1 ether}(address(accB));

        // Warm-up rotation #1 (s0 -> s1) on both accounts
        {
            bytes memory rot1Cd = _portableBunkerCallData(_singleCall(recipient, 1 wei, ""), s1);
            EPUserOp memory rotA1 = _buildOp(address(accA), KernelV4MigrationAdapter.encodeRootNonce(0, 0), rot1Cd);
            rotA1.signature = _signRaw(bunkerKey0, entryPoint.getUserOpHash(rotA1));
            _handleSingle(rotA1);

            EPUserOp memory rotB1 = _buildOp(address(accB), nonceLaneValidator.encodeSignerNonce(s0), rot1Cd);
            rotB1.signature = _signRaw(bunkerKey0, entryPoint.getUserOpHash(rotB1));
            _handleSingle(rotB1);
        }

        // Steady-state rotation #2 (s1 -> s2) on Account A (Portable MigrationValidator)
        bytes memory rot2Cd = _portableBunkerCallData(_singleCall(recipient, 1 wei, ""), s2);
        EPUserOp memory rotA2 = _buildOp(address(accA), KernelV4MigrationAdapter.encodeRootNonce(0, 1), rot2Cd);
        bytes32 hashA2 = entryPoint.getUserOpHash(rotA2);
        rotA2.signature = _signRaw(bunkerKey1, hashA2);

        uint256 snap = vm.snapshotState();
        vm.record();
        vm.prank(address(entryPoint));
        uint256 gA0 = gasleft();
        assertEq(accA.validateUserOp(rotA2, hashA2, 0), 0);
        uint256 portableValidateGas = gA0 - gasleft();
        (bytes32[] memory portReads, bytes32[] memory portWrites) = vm.accesses(address(portableValidator));
        vm.revertToState(snap);

        // Verify ERC-7562 association on Portable validator
        bytes32 portBase = keccak256(abi.encode(address(accA), uint256(0)));
        bytes32 portUsedS2 = keccak256(abi.encode(address(accA), keccak256(abi.encode(s2, uint256(1)))));
        for (uint256 i; i < portReads.length; ++i) {
            assertTrue(portReads[i] == portBase || portReads[i] == portUsedS2);
        }
        uint256 portableFreshValidatorSlots;
        for (uint256 i; i < portWrites.length; ++i) {
            assertTrue(portWrites[i] == portBase || portWrites[i] == portUsedS2);
            if (vm.load(address(portableValidator), portWrites[i]) == bytes32(0)) ++portableFreshValidatorSlots;
        }
        // EntryPoint nonce slot for (accA, key=0) is ALREADY warm (1 -> 2): 0 fresh EntryPoint slots
        uint256 portableFreshEpSlots = uint64(entryPoint.getNonce(address(accA), 0)) == 0 ? 1 : 0;
        uint256 portableHandleOpsGas = _handleSingle(rotA2);

        // Steady-state rotation #2 (s1 -> s2) on Account B (KernelNonceLaneValidator + scoped context)
        uint256 s1Nonce = nonceLaneValidator.encodeSignerNonce(s1);
        EPUserOp memory rotB2 = _buildOp(address(accB), s1Nonce, rot2Cd);
        bytes32 hashB2 = entryPoint.getUserOpHash(rotB2);
        rotB2.signature = _signRaw(bunkerKey1, hashB2);

        snap = vm.snapshotState();
        vm.record();
        vm.prank(address(entryPoint));
        uint256 gB0 = gasleft();
        assertEq(accB.validateUserOp(rotB2, hashB2, 0), 0);
        uint256 kernelValidateGas = gB0 - gasleft();
        (bytes32[] memory kernReads, bytes32[] memory kernWrites) = vm.accesses(address(nonceLaneValidator));
        vm.revertToState(snap);

        // Verify ERC-7562 association on KernelNonceLaneValidator: ONLY _accounts[accB] + 0..1!
        bytes32 kernBase = keccak256(abi.encode(address(accB), uint256(0)));
        for (uint256 i; i < kernReads.length; ++i) {
            assertLe(
                uint256(kernReads[i]) - uint256(kernBase), 1, "ERC-7562: unassociated read on KernelNonceLaneValidator"
            );
        }
        uint256 kernelFreshValidatorSlots;
        for (uint256 i; i < kernWrites.length; ++i) {
            assertEq(kernWrites[i], kernBase, "ERC-7562: unexpected write slot on KernelNonceLaneValidator");
            if (vm.load(address(nonceLaneValidator), kernWrites[i]) == bytes32(0)) ++kernelFreshValidatorSlots;
        }
        // EntryPoint nonce slot for (accB, s1Lane) is FRESH (0 -> 1): 1 fresh EntryPoint slot!
        uint256 kernelFreshEpSlots = uint64(entryPoint.getNonce(address(accB), uint192(s1Nonce >> 64))) == 0 ? 1 : 0;
        uint256 kernelHandleOpsGas = _handleSingle(rotB2);

        console2.log("=== Head-to-Head Kernel v4 Bunker Rotation (Real EntryPoint v0.9) ===");
        console2.log("Portable (MigrationValidator) validateUserOp gas:          ", portableValidateGas);
        console2.log("Portable (MigrationValidator) full handleOps gas:          ", portableHandleOpsGas);
        console2.log(
            "Portable fresh validator slots / fresh EP slots:           ",
            portableFreshValidatorSlots,
            portableFreshEpSlots
        );
        console2.log("Kernel-specific (NonceLane)   validateUserOp gas:          ", kernelValidateGas);
        console2.log("Kernel-specific (NonceLane)   full handleOps gas:          ", kernelHandleOpsGas);
        console2.log(
            "Kernel-specific fresh validator slots / fresh EP slots:    ", kernelFreshValidatorSlots, kernelFreshEpSlots
        );

        assertEq(portableFreshValidatorSlots, 1);
        assertEq(portableFreshEpSlots, 0);
        assertEq(kernelFreshValidatorSlots, 0);
        assertEq(kernelFreshEpSlots, 1);
    }
}
