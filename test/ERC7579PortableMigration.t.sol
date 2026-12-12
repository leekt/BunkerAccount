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

import {MSAAdvanced} from "erc7579/MSAAdvanced.sol";
import {MSAProxy} from "erc7579/utils/MSAProxy.sol";
import {Bootstrap, BootstrapConfig} from "erc7579/utils/Bootstrap.sol";
import {
    MODULE_TYPE_VALIDATOR,
    MODULE_TYPE_EXECUTOR,
    MODULE_TYPE_FALLBACK,
    MODULE_TYPE_HOOK
} from "erc7579/interfaces/IERC7579Module.sol";
import {CALLTYPE_SINGLE} from "erc7579/lib/ModeLib.sol";

import {MigrationValidator} from "../src/modules/MigrationValidator.sol";
import {ERC7579MigrationAdapter} from "../src/adapters/ERC7579MigrationAdapter.sol";
import {LEAN_SPHINCS_SIGNATURE_BYTES} from "../src/Constants.sol";
import {ILeanSphincs} from "kernel-7579-plugins/interfaces/ILeanSphincs.sol";
import {LeanSphincsVerifierHandrolled} from "kernel-7579-plugins/utils/LeanSphincsVerifierHandrolled.sol";
import {
    LegacyECDSAValidator,
    LegacyExecutor,
    LegacyFallback,
    LegacyGlobalHook,
    RevertingTarget
} from "./helpers/MigrationTestHelpers.sol";

/// @notice 3-line subclass pinning upstream `MSAAdvanced` (`erc7579/erc7579-implementation@99cbd34`) to EntryPoint v0.9
/// without modifying any upstream account logic.
contract MSAAdvancedV09 is MSAAdvanced {
    function entryPoint() public pure override returns (address) {
        return address(ERC4337Utils.ENTRYPOINT_V09);
    }
}

/// @notice Real EntryPoint v0.9 acceptance tests, ERC-7562 storage-association verification, and benchmarks
/// proving portability of `MigrationValidator` on non-Kernel ERC-7579 `MSAAdvanced`.
contract ERC7579PortableMigrationTest is Test {
    string private constant OPS_FIXTURE = "test/fixtures/lean_sphincs_7579_ops.bin";
    uint256 private constant SIG_SIZE = LEAN_SPHINCS_SIGNATURE_BYTES;
    bytes32 private constant BATCH_MODE = 0x0100000000000000000000000000000000000000000000000000000000000000;
    bytes32 private constant BATCH_OPDATA_MODE = 0x0100000000007821000200000000000000000000000000000000000000000000;
    address private constant SENTINEL = address(0x01);

    bytes private constant PK1 = hex"afab9b56e6b60e0bd022251a539abb0431a1934cca1352a970f81f21710b59e0f69046a7";

    EntryPoint entryPoint;
    MigrationValidator migrationValidator;
    ILeanSphincs sphincsVerifier;
    address erc7913Sphincs;

    LegacyECDSAValidator legacyValidator;
    LegacyExecutor legacyExecutor;
    LegacyFallback legacyFallback;
    LegacyGlobalHook legacyHook;

    Bootstrap bootstrap;
    MSAAdvancedV09 msaImpl;
    MSAAdvancedV09 msaBunker;
    MSAAdvancedV09 msaDirect;

    address payable beneficiary = payable(makeAddr("beneficiary"));
    address bundler = makeAddr("bundler");
    address recipient = makeAddr("recipient");

    uint256 legacyKey = 0x1E6AC7;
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
        // Deployed from artifacts so importers of this file (Kernel rotation tests) are not
        // forced onto the 1_000_000-run profile, which pushes KernelUUPS over EIP-170.
        sphincsVerifier =
            ILeanSphincs(deployCode("dependencies/lean-sphincs-0.1.0-164608f/evm/src/LeanSphincs.sol:LeanSphincs"));
        erc7913Sphincs = deployCode(
            "dependencies/kernel-7579-plugins-0.1.0-be39208/src/utils/ERC7913LeanSphincsVerifier.sol:ERC7913LeanSphincsVerifier",
            abi.encode(address(sphincsVerifier))
        );

        legacyValidator = new LegacyECDSAValidator();
        legacyExecutor = new LegacyExecutor();
        legacyFallback = new LegacyFallback();
        legacyHook = new LegacyGlobalHook();

        bootstrap = new Bootstrap();
        msaImpl = new MSAAdvancedV09();

        msaBunker = _deployMSAWithLegacyModules();
        msaDirect = _deployMSAWithLegacyModules();

        vm.deal(recipient, 1 wei);
    }

    function _deployMSAWithLegacyModules() internal returns (MSAAdvancedV09 acc) {
        BootstrapConfig[] memory validators = new BootstrapConfig[](1);
        validators[0] = BootstrapConfig({module: address(legacyValidator), data: abi.encodePacked(vm.addr(legacyKey))});

        BootstrapConfig[] memory executors = new BootstrapConfig[](1);
        executors[0] = BootstrapConfig({module: address(legacyExecutor), data: ""});

        BootstrapConfig memory hookCfg = BootstrapConfig({module: address(legacyHook), data: ""});

        BootstrapConfig[] memory fallbacks = new BootstrapConfig[](1);
        fallbacks[0] = BootstrapConfig({
            module: address(legacyFallback), data: abi.encodePacked(LegacyFallback.legacyPing.selector, CALLTYPE_SINGLE)
        });

        bytes memory initData = bootstrap._getInitMSACalldata(validators, executors, hookCfg, fallbacks);
        acc = MSAAdvancedV09(
            payable(new MSAProxy(address(msaImpl), abi.encodeCall(MSAAdvanced.initializeAccount, (initData))))
        );
        vm.deal(address(acc), 5 ether);
        entryPoint.depositTo{value: 1 ether}(address(acc));
    }

    function _fullTeardownPlan() internal view returns (ERC7579MigrationAdapter.TeardownPlan memory plan) {
        // After installing MigrationValidator at head (SENTINEL -> migrationValidator -> legacyValidator -> SENTINEL),
        // legacyValidator's predecessor in SentinelList is `migrationValidator`.
        plan.validators = new ERC7579MigrationAdapter.SentinelModuleTeardown[](1);
        plan.validators[0] = ERC7579MigrationAdapter.SentinelModuleTeardown({
            prev: address(migrationValidator), module: address(legacyValidator), deInitData: ""
        });

        plan.executors = new ERC7579MigrationAdapter.SentinelModuleTeardown[](1);
        plan.executors[0] = ERC7579MigrationAdapter.SentinelModuleTeardown({
            prev: SENTINEL, module: address(legacyExecutor), deInitData: ""
        });

        plan.fallbacks = new ERC7579MigrationAdapter.FallbackTeardown[](1);
        plan.fallbacks[0] = ERC7579MigrationAdapter.FallbackTeardown({
            selector: LegacyFallback.legacyPing.selector, handler: address(legacyFallback), deInitData: ""
        });

        plan.hook = address(legacyHook);
        plan.hookDeInitData = "";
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
        return ERC7579MigrationAdapter.encodeBunkerCallData(calls, nextSigner);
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
            acc,
            ERC7579MigrationAdapter.encodeValidatorNonce(address(migrationValidator), 1, seq),
            _batchCallData(_singleCall(recipient, 1 wei, ""))
        );
    }

    function _assertAllLegacyAuthoritiesRetired(MSAAdvancedV09 acc) internal {
        assertFalse(acc.isModuleInstalled(MODULE_TYPE_VALIDATOR, address(legacyValidator), ""));
        assertFalse(acc.isModuleInstalled(MODULE_TYPE_EXECUTOR, address(legacyExecutor), ""));
        assertFalse(
            acc.isModuleInstalled(
                MODULE_TYPE_FALLBACK, address(legacyFallback), abi.encode(LegacyFallback.legacyPing.selector)
            )
        );
        assertFalse(acc.isModuleInstalled(MODULE_TYPE_HOOK, address(legacyHook), ""));
        assertEq(acc.getActiveHook(), address(0));

        // Legacy validator UserOp fails AA24
        EPUserOp memory oldOp = _buildOp(
            address(acc),
            ERC7579MigrationAdapter.encodeValidatorNonce(address(legacyValidator), 0, 1),
            _batchCallData(new Execution[](0))
        );
        oldOp.signature = _signRaw(legacyKey, entryPoint.getUserOpHash(oldOp));
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _handleSingle(oldOp);

        // Legacy executor reverts
        vm.expectRevert();
        legacyExecutor.executeOnAccount(address(acc), recipient, 1 wei, "");

        // Legacy fallback reverts
        (bool ok,) = address(acc).call(abi.encodeWithSelector(LegacyFallback.legacyPing.selector));
        assertFalse(ok);
    }

    // 1. MSAAdvanced: Legacy -> Bunker -> leanSPHINCS (real 7,740B signatures, same address, full teardown)
    function test_msaAdvanced_legacyToBunkerToLeanSphincs() public {
        address accAddr = address(msaBunker);
        address legacyOwner = vm.addr(legacyKey);
        address s0 = vm.addr(bunkerKey0);
        address s1 = vm.addr(bunkerKey1);
        address s2 = vm.addr(bunkerKey2);

        // Pre-check: legacy fallback works before cutover
        (bool preOk, bytes memory preRet) = accAddr.call(abi.encodeWithSelector(LegacyFallback.legacyPing.selector));
        assertTrue(preOk && abi.decode(preRet, (uint256)) == 0xCAFE);

        // Step A: Atomic Legacy -> Bunker cutover + legacy teardown
        bytes memory cutoverCd = ERC7579MigrationAdapter.buildBunkerMigrationCallData(
            accAddr, address(migrationValidator), legacyOwner, s0, _fullTeardownPlan()
        );
        EPUserOp memory cutoverOp =
            _buildOp(accAddr, ERC7579MigrationAdapter.encodeValidatorNonce(address(legacyValidator), 0, 0), cutoverCd);
        cutoverOp.signature = _signRaw(legacyKey, entryPoint.getUserOpHash(cutoverOp));
        _handleSingle(cutoverOp);

        assertEq(address(msaBunker), accAddr);
        assertTrue(msaBunker.isModuleInstalled(MODULE_TYPE_VALIDATOR, address(migrationValidator), ""));
        assertEq(uint8(migrationValidator.authMode(accAddr)), uint8(MigrationValidator.AuthMode.Bunker));
        assertEq(migrationValidator.bunkerSigner(accAddr), s0);
        _assertAllLegacyAuthoritiesRetired(msaBunker);

        // Step B: Bunker rotations s0 -> s1 -> s2 using host's normal nonce (`validator | key=0 | seq`)
        {
            EPUserOp memory rot1 = _buildOp(
                accAddr,
                ERC7579MigrationAdapter.encodeValidatorNonce(address(migrationValidator), 0, 0),
                _bunkerRotateCallData(_singleCall(recipient, 1 wei, ""), s1)
            );
            rot1.signature = _signRaw(bunkerKey0, entryPoint.getUserOpHash(rot1));
            _handleSingle(rot1);
            assertEq(migrationValidator.bunkerSigner(accAddr), s1);
            assertEq(recipient.balance, 2 wei);

            EPUserOp memory rot2 = _buildOp(
                accAddr,
                ERC7579MigrationAdapter.encodeValidatorNonce(address(migrationValidator), 0, 1),
                _bunkerRotateCallData(_singleCall(recipient, 1 wei, ""), s2)
            );
            rot2.signature = _signRaw(bunkerKey1, entryPoint.getUserOpHash(rot2));
            _handleSingle(rot2);
            assertEq(migrationValidator.bunkerSigner(accAddr), s2);
            assertEq(recipient.balance, 3 wei);
        }

        // Step C: Dedicated terminal migration Bunker -> leanSPHINCS (PK1) inside the same validator
        {
            bytes memory cred = _pqCred(PK1);
            // Coupled migration callData rejected with InvalidMigrationCallData
            EPUserOp memory coupled = _buildOp(
                accAddr,
                ERC7579MigrationAdapter.encodeValidatorNonce(address(migrationValidator), 0, 2),
                _batchOpDataCallData(_singleCall(recipient, 1 wei, ""), cred)
            );
            coupled.signature = _signRaw(bunkerKey2, entryPoint.getUserOpHash(coupled));
            vm.expectRevert(
                abi.encodeWithSelector(
                    IEntryPoint.FailedOpWithRevert.selector,
                    0,
                    "AA23 reverted",
                    abi.encodeWithSelector(MigrationValidator.InvalidMigrationCallData.selector)
                )
            );
            _handleSingle(coupled);

            // Dedicated empty-calls BATCH_OPDATA_MODE migration succeeds!
            EPUserOp memory migOp = _buildOp(
                accAddr,
                ERC7579MigrationAdapter.encodeValidatorNonce(address(migrationValidator), 0, 2),
                ERC7579MigrationAdapter.encodeDedicatedMigrationCallData(cred)
            );
            migOp.signature = _signRaw(bunkerKey2, entryPoint.getUserOpHash(migOp));
            _handleSingle(migOp);
        }

        assertEq(address(msaBunker), accAddr);
        assertEq(uint8(migrationValidator.authMode(accAddr)), uint8(MigrationValidator.AuthMode.ERC7913));
        assertEq(migrationValidator.bunkerSigner(accAddr), address(0));
        assertEq(migrationValidator.erc7913Credential(accAddr), _pqCred(PK1));

        // Old Bunker ECDSA key rejected
        EPUserOp memory oldBunker = _buildOp(
            accAddr,
            ERC7579MigrationAdapter.encodeValidatorNonce(address(migrationValidator), 0, 3),
            _bunkerRotateCallData(new Execution[](0), vm.addr(bunkerKey3))
        );
        oldBunker.signature = _signRaw(bunkerKey2, entryPoint.getUserOpHash(oldBunker));
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _handleSingle(oldBunker);

        // Step D: Real 7,740-byte leanSPHINCS UserOps succeed on MSAAdvanced!
        EPUserOp memory pq0 = _pqOpTransfer(accAddr, 0);
        pq0.signature = _sig(8);
        _handleSingle(pq0);
        assertEq(recipient.balance, 4 wei);

        EPUserOp memory pq1 = _pqOpTransfer(accAddr, 1);
        pq1.signature = _sig(9);
        _handleSingle(pq1);
        assertEq(recipient.balance, 5 wei);
    }

    // 2. MSAAdvanced: Legacy -> leanSPHINCS directly
    function test_msaAdvanced_legacyToLeanSphincsDirectly() public {
        address accAddr = address(msaDirect);

        bytes memory cutoverCd = ERC7579MigrationAdapter.buildDirectERC7913MigrationCallData(
            accAddr, address(migrationValidator), _pqCred(PK1), _fullTeardownPlan()
        );
        EPUserOp memory cutoverOp =
            _buildOp(accAddr, ERC7579MigrationAdapter.encodeValidatorNonce(address(legacyValidator), 0, 0), cutoverCd);
        cutoverOp.signature = _signRaw(legacyKey, entryPoint.getUserOpHash(cutoverOp));
        _handleSingle(cutoverOp);

        assertEq(address(msaDirect), accAddr);
        assertEq(uint8(migrationValidator.authMode(accAddr)), uint8(MigrationValidator.AuthMode.ERC7913));
        _assertAllLegacyAuthoritiesRetired(msaDirect);

        EPUserOp memory pq0 = _pqOpTransfer(accAddr, 0);
        pq0.signature = _sig(11);
        _handleSingle(pq0);
        assertEq(recipient.balance, 2 wei);
    }

    // 3. Invariants: retired signers persist across uninstall+reinstall lifecycle, modified nextAuth,
    //    reverted app execution vs full bundle rollback.
    function test_msaAdvanced_invariantsAndLifecyclePersistence() public {
        address accAddr = address(msaBunker);
        address s0 = vm.addr(bunkerKey0);
        address s1 = vm.addr(bunkerKey1);
        address s2 = vm.addr(bunkerKey2);

        // Migrate Legacy -> Bunker (s0)
        EPUserOp memory cutover = _buildOp(
            accAddr,
            ERC7579MigrationAdapter.encodeValidatorNonce(address(legacyValidator), 0, 0),
            ERC7579MigrationAdapter.buildBunkerMigrationCallData(
                accAddr, address(migrationValidator), vm.addr(legacyKey), s0, _fullTeardownPlan()
            )
        );
        cutover.signature = _signRaw(legacyKey, entryPoint.getUserOpHash(cutover));
        _handleSingle(cutover);

        // Reverted app execution keeps rotation s0 -> s1 committed
        RevertingTarget rev = new RevertingTarget();
        EPUserOp memory revExec = _buildOp(
            accAddr,
            ERC7579MigrationAdapter.encodeValidatorNonce(address(migrationValidator), 0, 0),
            _bunkerRotateCallData(_singleCall(address(rev), 0, abi.encodeCall(RevertingTarget.boom, ())), s1)
        );
        revExec.signature = _signRaw(bunkerKey0, entryPoint.getUserOpHash(revExec));
        _handleSingle(revExec);
        assertEq(migrationValidator.bunkerSigner(accAddr), s1);

        // Retired bootstrap s0 rejected with InvalidNewSigner
        EPUserOp memory replayS0 = _buildOp(
            accAddr,
            ERC7579MigrationAdapter.encodeValidatorNonce(address(migrationValidator), 0, 1),
            _bunkerRotateCallData(new Execution[](0), s0)
        );
        replayS0.signature = _signRaw(bunkerKey1, entryPoint.getUserOpHash(replayS0));
        vm.expectRevert(
            abi.encodeWithSelector(
                IEntryPoint.FailedOpWithRevert.selector,
                0,
                "AA23 reverted",
                abi.encodeWithSelector(MigrationValidator.InvalidNewSigner.selector)
            )
        );
        _handleSingle(replayS0);

        // Full bundle rollback undoes s1 -> s2 if op1 fails
        EPUserOp memory goodRot = _buildOp(
            accAddr,
            ERC7579MigrationAdapter.encodeValidatorNonce(address(migrationValidator), 0, 1),
            _bunkerRotateCallData(new Execution[](0), s2)
        );
        goodRot.signature = _signRaw(bunkerKey1, entryPoint.getUserOpHash(goodRot));
        EPUserOp memory badOp1 = _buildOp(
            accAddr,
            ERC7579MigrationAdapter.encodeValidatorNonce(address(migrationValidator), 0, 2),
            _bunkerRotateCallData(new Execution[](0), vm.addr(bunkerKey3))
        );
        badOp1.signature = _signRaw(bunkerKey0, entryPoint.getUserOpHash(badOp1));
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 1, "AA24 signature error"));
        _handleTwo(goodRot, badOp1);
        assertEq(migrationValidator.bunkerSigner(accAddr), s1);
        assertFalse(migrationValidator.isSignerUsed(accAddr, s2));

        // Lifecycle persistence: uninstall MigrationValidator and try to reinstall with retired s0 or s1 -> REVERTS!
        Execution[] memory reinstallWithRetired = new Execution[](2);
        reinstallWithRetired[0] = Execution(
            accAddr,
            0,
            abi.encodeCall(
                MSAAdvanced.uninstallModule,
                (MODULE_TYPE_VALIDATOR, address(migrationValidator), abi.encode(SENTINEL, ""))
            )
        );
        reinstallWithRetired[1] = Execution(
            accAddr,
            0,
            abi.encodeCall(
                MSAAdvanced.installModule, (MODULE_TYPE_VALIDATOR, address(migrationValidator), abi.encodePacked(s0))
            )
        );
        EPUserOp memory lifecycleAttempt = _buildOp(
            accAddr,
            ERC7579MigrationAdapter.encodeValidatorNonce(address(migrationValidator), 0, 1),
            _bunkerRotateCallData(reinstallWithRetired, s2)
        );
        lifecycleAttempt.signature = _signRaw(bunkerKey1, entryPoint.getUserOpHash(lifecycleAttempt));
        bytes32 lifecycleHash = entryPoint.getUserOpHash(lifecycleAttempt);
        vm.expectEmit(true, true, false, true, address(entryPoint));
        emit IEntryPoint.UserOperationRevertReason(
            lifecycleHash,
            accAddr,
            lifecycleAttempt.nonce,
            abi.encodeWithSelector(MigrationValidator.InvalidNewSigner.selector)
        );
        _handleSingle(lifecycleAttempt);

        // Even after a genuine uninstall + reinstall with fresh s3, retired s0/s1/s2 remain permanently blocked!
        address s3 = vm.addr(bunkerKey3);
        Execution[] memory cleanReinstall = new Execution[](2);
        cleanReinstall[0] = Execution(
            accAddr,
            0,
            abi.encodeCall(
                MSAAdvanced.uninstallModule,
                (MODULE_TYPE_VALIDATOR, address(migrationValidator), abi.encode(SENTINEL, ""))
            )
        );
        cleanReinstall[1] = Execution(
            accAddr,
            0,
            abi.encodeCall(
                MSAAdvanced.installModule, (MODULE_TYPE_VALIDATOR, address(migrationValidator), abi.encodePacked(s3))
            )
        );
        EPUserOp memory cleanCycle = _buildOp(
            accAddr,
            ERC7579MigrationAdapter.encodeValidatorNonce(address(migrationValidator), 0, 2),
            _bunkerRotateCallData(cleanReinstall, makeAddr("sTmp"))
        );
        cleanCycle.signature = _signRaw(bunkerKey2, entryPoint.getUserOpHash(cleanCycle));
        _handleSingle(cleanCycle);

        assertEq(migrationValidator.bunkerSigner(accAddr), s3);
        assertTrue(migrationValidator.isSignerUsed(accAddr, s0));
        assertTrue(migrationValidator.isSignerUsed(accAddr, s1));
        assertTrue(migrationValidator.isSignerUsed(accAddr, s2));
        assertTrue(migrationValidator.isSignerUsed(accAddr, s3));

        // Add independent second rotating signer (slot 1) via setSigner and rotate slot 1 independently!
        uint256 backupKey0 = 0xE1001;
        address b0 = vm.addr(backupKey0);
        address b1 = makeAddr("msaBackup1");
        address s4 = makeAddr("msaPrimary4");
        EPUserOp memory addSlot1 = _buildOp(
            accAddr,
            ERC7579MigrationAdapter.encodeValidatorNonce(address(migrationValidator), 0, 3),
            _bunkerRotateCallData(
                _singleCall(address(migrationValidator), 0, abi.encodeCall(MigrationValidator.setSigner, (1, b0))), s4
            )
        );
        addSlot1.signature = _signRaw(bunkerKey3, entryPoint.getUserOpHash(addSlot1));
        _handleSingle(addSlot1);
        assertEq(migrationValidator.bunkerSigner(accAddr, 0), s4);
        assertEq(migrationValidator.bunkerSigner(accAddr, 1), b0);

        EPUserOp memory rotSlot1 = _buildOp(
            accAddr,
            ERC7579MigrationAdapter.encodeValidatorNonce(address(migrationValidator), 0, 4),
            _bunkerRotateCallData(new Execution[](0), b1)
        );
        rotSlot1.signature = _signRaw(backupKey0, entryPoint.getUserOpHash(rotSlot1));
        _handleSingle(rotSlot1);
        assertEq(migrationValidator.bunkerSigner(accAddr, 0), s4);
        assertEq(migrationValidator.bunkerSigner(accAddr, 1), b1);
        assertTrue(migrationValidator.isSignerUsed(accAddr, b0));
        assertTrue(migrationValidator.isSignerUsed(accAddr, b1));
    }

    // 4. ERC-1271 through real MSAAdvanced routing in BOTH Bunker and PQ modes.
    function test_msaAdvanced_erc1271AcrossBunkerAndLeanSphincs() public {
        vm.warp(1_000);
        uint48 t0 = uint48(vm.getBlockTimestamp());
        address accAddr = address(msaBunker);

        // Migrate Legacy -> Bunker (s0)
        EPUserOp memory cutover = _buildOp(
            accAddr,
            ERC7579MigrationAdapter.encodeValidatorNonce(address(legacyValidator), 0, 0),
            ERC7579MigrationAdapter.buildBunkerMigrationCallData(
                accAddr, address(migrationValidator), vm.addr(legacyKey), vm.addr(bunkerKey0), _fullTeardownPlan()
            )
        );
        cutover.signature = _signRaw(legacyKey, entryPoint.getUserOpHash(cutover));
        _handleSingle(cutover);

        bytes32 hSurvive = keccak256("msa-survive");
        bytes32 hExpire = keccak256("msa-expire");
        bytes32 hRevoke = keccak256("msa-revoke");
        bytes32 hPqMsg = keccak256("msa-1271");

        Execution[] memory approvals = new Execution[](3);
        approvals[0] = Execution(
            address(migrationValidator), 0, abi.encodeCall(MigrationValidator.addSignedHash, (hSurvive, t0 + 1_000))
        );
        approvals[1] = Execution(
            address(migrationValidator), 0, abi.encodeCall(MigrationValidator.addSignedHash, (hExpire, t0 + 100))
        );
        approvals[2] = Execution(
            address(migrationValidator), 0, abi.encodeCall(MigrationValidator.addSignedHash, (hRevoke, t0 + 1_000))
        );
        EPUserOp memory approveOp = _buildOp(
            accAddr,
            ERC7579MigrationAdapter.encodeValidatorNonce(address(migrationValidator), 0, 0),
            _bunkerRotateCallData(approvals, vm.addr(bunkerKey1))
        );
        approveOp.signature = _signRaw(bunkerKey0, entryPoint.getUserOpHash(approveOp));
        _handleSingle(approveOp);

        bytes memory emptyValidatorSig = abi.encodePacked(address(migrationValidator));
        assertEq(msaBunker.isValidSignature(hSurvive, emptyValidatorSig), IERC1271.isValidSignature.selector);
        assertEq(msaBunker.isValidSignature(hExpire, emptyValidatorSig), IERC1271.isValidSignature.selector);
        assertEq(msaBunker.isValidSignature(hRevoke, emptyValidatorSig), IERC1271.isValidSignature.selector);
        // Raw Bunker ECDSA sig rejected
        assertEq(
            msaBunker.isValidSignature(
                hPqMsg, abi.encodePacked(address(migrationValidator), _signRaw(bunkerKey1, hPqMsg))
            ),
            bytes4(0xffffffff)
        );

        // Revoke `hRevoke` in Bunker Mode
        EPUserOp memory revokeOp = _buildOp(
            accAddr,
            ERC7579MigrationAdapter.encodeValidatorNonce(address(migrationValidator), 0, 1),
            _bunkerRotateCallData(
                _singleCall(
                    address(migrationValidator), 0, abi.encodeCall(MigrationValidator.removeSignedHash, (hRevoke))
                ),
                vm.addr(bunkerKey2)
            )
        );
        revokeOp.signature = _signRaw(bunkerKey1, entryPoint.getUserOpHash(revokeOp));
        _handleSingle(revokeOp);
        assertEq(msaBunker.isValidSignature(hRevoke, emptyValidatorSig), bytes4(0xffffffff));

        // Dedicated terminal migration Bunker -> leanSPHINCS (PK1)
        EPUserOp memory migOp = _buildOp(
            accAddr,
            ERC7579MigrationAdapter.encodeValidatorNonce(address(migrationValidator), 0, 2),
            ERC7579MigrationAdapter.encodeDedicatedMigrationCallData(_pqCred(PK1))
        );
        migOp.signature = _signRaw(bunkerKey2, entryPoint.getUserOpHash(migOp));
        _handleSingle(migOp);

        // Unexpired Bunker approvals survive migration; revoked stays invalid
        assertEq(msaBunker.isValidSignature(hSurvive, emptyValidatorSig), IERC1271.isValidSignature.selector);
        assertEq(msaBunker.isValidSignature(hExpire, emptyValidatorSig), IERC1271.isValidSignature.selector);
        assertEq(msaBunker.isValidSignature(hRevoke, emptyValidatorSig), bytes4(0xffffffff));

        // Real 7,740-byte leanSPHINCS ERC-1271 signature succeeds through MSAAdvanced!
        assertEq(
            msaBunker.isValidSignature(hPqMsg, abi.encodePacked(address(migrationValidator), _sig(10))),
            IERC1271.isValidSignature.selector
        );
        // Old ECDSA signatures rejected in PQ mode
        assertEq(
            msaBunker.isValidSignature(
                hPqMsg, abi.encodePacked(address(migrationValidator), _signRaw(bunkerKey2, hPqMsg))
            ),
            bytes4(0xffffffff)
        );

        // Expiry enforced after migration
        vm.warp(t0 + 101);
        assertEq(msaBunker.isValidSignature(hExpire, emptyValidatorSig), bytes4(0xffffffff));
        assertEq(msaBunker.isValidSignature(hSurvive, emptyValidatorSig), IERC1271.isValidSignature.selector);
    }

    // 5. ERC-7562 Storage Association Verification + Full MSAAdvanced Benchmarks
    function test_erc7562StorageAssociationAndBenchmarks_msaAdvanced() public {
        address accAddr = address(msaBunker);
        address s0 = vm.addr(bunkerKey0);
        address s1 = vm.addr(bunkerKey1);
        address s2 = vm.addr(bunkerKey2);

        // Migrate Legacy -> Bunker (s0)
        EPUserOp memory cutover = _buildOp(
            accAddr,
            ERC7579MigrationAdapter.encodeValidatorNonce(address(legacyValidator), 0, 0),
            ERC7579MigrationAdapter.buildBunkerMigrationCallData(
                accAddr, address(migrationValidator), vm.addr(legacyKey), s0, _fullTeardownPlan()
            )
        );
        cutover.signature = _signRaw(legacyKey, entryPoint.getUserOpHash(cutover));
        _handleSingle(cutover);

        // Warm-up Bunker rotation #1 (s0 -> s1)
        EPUserOp memory rot1 = _buildOp(
            accAddr,
            ERC7579MigrationAdapter.encodeValidatorNonce(address(migrationValidator), 0, 0),
            _bunkerRotateCallData(_singleCall(recipient, 1 wei, ""), s1)
        );
        rot1.signature = _signRaw(bunkerKey0, entryPoint.getUserOpHash(rot1));
        _handleSingle(rot1);

        // Steady-state Bunker rotation #2 (s1 -> s2): verify ERC-7562 associated slots & benchmark!
        EPUserOp memory rot2 = _buildOp(
            accAddr,
            ERC7579MigrationAdapter.encodeValidatorNonce(address(migrationValidator), 0, 1),
            _bunkerRotateCallData(_singleCall(recipient, 1 wei, ""), s2)
        );
        rot2.signature = _signRaw(bunkerKey1, entryPoint.getUserOpHash(rot2));
        uint256 bunkerPackedBytes = abi.encode(rot2).length;

        // Expected ERC-7562 associated slots on MigrationValidator:
        //   _accounts slot = 0 -> keccak256(abi.encode(accAddr, uint256(0))) + 0..2
        //   _usedSigners slot = 1 -> keccak256(abi.encode(accAddr, keccak256(abi.encode(s2, uint256(1)))))
        bytes32 accStateBase = keccak256(abi.encode(accAddr, uint256(0)));
        bytes32 usedS2Slot = keccak256(abi.encode(accAddr, keccak256(abi.encode(s2, uint256(1)))));

        bytes32 rot2Hash = entryPoint.getUserOpHash(rot2);
        uint256 snap = vm.snapshotState();
        vm.record();
        vm.prank(address(entryPoint));
        uint256 gVal0 = gasleft();
        assertEq(msaBunker.validateUserOp(rot2, rot2Hash, 0), 0);
        uint256 bunkerValidateGas = gVal0 - gasleft();
        (bytes32[] memory rotReads, bytes32[] memory rotWrites) = vm.accesses(address(migrationValidator));
        vm.revertToState(snap);

        // Verify EVERY read and write slot in MigrationValidator during Bunker validateUserOp is ERC-7562 associated with accAddr!
        for (uint256 i; i < rotReads.length; ++i) {
            assertTrue(
                rotReads[i] == accStateBase || rotReads[i] == usedS2Slot,
                "ERC-7562 violation: unassociated read slot in Bunker validateUserOp"
            );
        }
        uint256 freshModSlots;
        for (uint256 i; i < rotWrites.length; ++i) {
            assertTrue(
                rotWrites[i] == accStateBase || rotWrites[i] == usedS2Slot,
                "ERC-7562 violation: unassociated write slot in Bunker validateUserOp"
            );
            if (vm.load(address(migrationValidator), rotWrites[i]) == bytes32(0)) {
                ++freshModSlots;
            }
        }
        assertEq(freshModSlots, 1);

        uint256 bunkerHandleOpsGas = _handleSingle(rot2);

        // Dedicated terminal migration Bunker -> leanSPHINCS (PK1)
        EPUserOp memory migOp = _buildOp(
            accAddr,
            ERC7579MigrationAdapter.encodeValidatorNonce(address(migrationValidator), 0, 2),
            ERC7579MigrationAdapter.encodeDedicatedMigrationCallData(_pqCred(PK1))
        );
        migOp.signature = _signRaw(bunkerKey2, entryPoint.getUserOpHash(migOp));
        uint256 migHandleOpsGas = _handleSingle(migOp);

        // Warm-up leanSPHINCS op #0
        EPUserOp memory pq0 = _pqOpTransfer(accAddr, 0);
        pq0.signature = _sig(8);
        _handleSingle(pq0);

        // Steady-state leanSPHINCS op #1: verify ERC-7562 associated slots & benchmark!
        EPUserOp memory pq1 = _pqOpTransfer(accAddr, 1);
        pq1.signature = _sig(9);
        uint256 pqPackedBytes = abi.encode(pq1).length;

        bytes32 pq1Hash = entryPoint.getUserOpHash(pq1);
        snap = vm.snapshotState();
        vm.record();
        vm.prank(address(entryPoint));
        uint256 gPq0 = gasleft();
        assertEq(msaBunker.validateUserOp(pq1, pq1Hash, 0), 0);
        uint256 pqValidateGas = gPq0 - gasleft();
        (bytes32[] memory pqReads, bytes32[] memory pqWrites) = vm.accesses(address(migrationValidator));
        (bytes32[] memory verReads, bytes32[] memory verWrites) = vm.accesses(address(sphincsVerifier));
        (bytes32[] memory adpReads, bytes32[] memory adpWrites) = vm.accesses(erc7913Sphincs);
        vm.revertToState(snap);

        // Verify EVERY read/write slot in MigrationValidator during leanSPHINCS validateUserOp is in accStateBase..accStateBase+2!
        for (uint256 i; i < pqReads.length; ++i) {
            uint256 diff = uint256(pqReads[i]) - uint256(accStateBase);
            assertLe(diff, 2, "ERC-7562 violation: unassociated read slot in PQ validateUserOp");
        }
        assertEq(pqWrites.length, 0, "PQ validateUserOp should perform zero persistent SSTOREs");
        assertEq(verReads.length, 0, "LeanSphincs should perform zero SLOADs");
        assertEq(verWrites.length, 0, "LeanSphincs should perform zero SSTOREs");
        assertEq(adpReads.length, 0, "ERC7913LeanSphincs should perform zero SLOADs");
        assertEq(adpWrites.length, 0, "ERC7913LeanSphincs should perform zero SSTOREs");
        assertLe(pqPackedBytes, 8192, "packed UserOp fits inside canonical ERC-7562 LIM-010 (8,192B)");

        // Also measure with LeanSphincsVerifierHandrolled (native ERC-7913) at the exact same address
        uint256 snapHr = vm.snapshotState();
        address handrolled = address(new LeanSphincsVerifierHandrolled());
        vm.etch(erc7913Sphincs, handrolled.code);
        uint256 snapHrVal = vm.snapshotState();
        vm.prank(address(entryPoint));
        uint256 gHr0 = gasleft();
        assertEq(msaBunker.validateUserOp(pq1, pq1Hash, 0), 0);
        uint256 pqHrValidateGas = gHr0 - gasleft();
        vm.revertToState(snapHrVal);
        uint256 pqHrHandleOpsGas = _handleSingle(pq1);
        vm.revertToState(snapHr);

        uint256 pqHandleOpsGas = _handleSingle(pq1);

        console2.log("=== Portable ERC-7579 (MSAAdvanced + MigrationValidator + EntryPoint v0.9) ===");
        console2.log("Bunker rotation packed UserOp bytes:    ", bunkerPackedBytes);
        console2.log("Bunker rotation validateUserOp gas:     ", bunkerValidateGas);
        console2.log("Bunker rotation full handleOps gas:     ", bunkerHandleOpsGas);
        console2.log("Bunker rotation fresh validator slots:  ", freshModSlots);
        console2.log("Terminal Bunker->PQ handleOps gas:      ", migHandleOpsGas);
        console2.log("leanSPHINCS packed UserOp bytes:        ", pqPackedBytes);
        console2.log("leanSPHINCS validateUserOp gas:         ", pqValidateGas);
        console2.log("leanSPHINCS full handleOps gas:         ", pqHandleOpsGas);
        console2.log("leanSPHINCS (Handrolled) validate gas:  ", pqHrValidateGas);
        console2.log("leanSPHINCS (Handrolled) handleOps gas: ", pqHrHandleOpsGas);
    }
}
