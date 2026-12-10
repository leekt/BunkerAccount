// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test, console2} from "forge-std/Test.sol";
import {AccountBase} from "../src/AccountBase.sol";
import {BunkerAccount} from "../src/BunkerAccount.sol";
import {LeanSphincsAccount} from "../src/LeanSphincsAccount.sol";
import {LEAN_SPHINCS_SIGNATURE_BYTES} from "../src/Constants.sol";
import {ILeanSphincs} from "kernel-7579-plugins/interfaces/ILeanSphincs.sol";
import {LeanSphincs} from "lean-sphincs/LeanSphincs.sol";
import {ERC7913LeanSphincsVerifier} from "kernel-7579-plugins/utils/ERC7913LeanSphincsVerifier.sol";
import {LeanSphincsVerifierHandrolled} from "kernel-7579-plugins/utils/LeanSphincsVerifierHandrolled.sol";
import {EntryPoint} from "account-abstraction-0.9.0/contracts/core/EntryPoint.sol";
import {IEntryPoint} from "account-abstraction-0.9.0/contracts/interfaces/IEntryPoint.sol";
import {PackedUserOperation as EPUserOp} from "account-abstraction-0.9.0/contracts/interfaces/PackedUserOperation.sol";
import {Execution} from "@openzeppelin/contracts/interfaces/draft-IERC7579.sol";
import {ERC4337Utils} from "@openzeppelin/contracts/account/utils/ERC4337Utils.sol";
import {ERC7821} from "@openzeppelin/contracts/account/extensions/draft-ERC7821.sol";
import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";

/// @dev Real EntryPoint v0.9 integration tests with real 5,646-byte Ethereum leanSPHINCS signatures:
/// 1. Standalone `LeanSphincsAccount` (handleOps transfer, key rotation, ERC-1271, AA24 on tampering)
/// 2. `BunkerAccount` migrating to `ERC7913LeanSphincs(LeanSphincs)` and executing via leanSPHINCS
/// 3. Head-to-head EntryPoint v0.9 gas benchmark: Bunker ECDSA vs plain `LeanSphincsAccount` vs migrated `BunkerAccount`
contract LeanSphincsEntryPointTest is Test {
    string private constant OPS_FIXTURE = "test/fixtures/lean_sphincs_entrypoint_ops.bin";
    uint256 private constant SIG_SIZE = LEAN_SPHINCS_SIGNATURE_BYTES;

    bytes32 private constant BATCH_MODE = 0x0100000000000000000000000000000000000000000000000000000000000000;

    // 36-byte Ethereum leanSPHINCS public keys (`P(18) || root(18)`) from deterministic seeds:
    // PK1 = seed(0x11 * 32), PK2 = seed(0x22 * 32)
    bytes private constant PK1 = hex"afab9b56e6b60e0bd022251a539abb0431a1934cca1352a970f81f21710b59e0f69046a7";
    bytes private constant PK2 = hex"028fd1ad4e6b45db9c362a1c9289949ac06dab771c8775d1b7e3f9b069be4d334c9a5842";

    EntryPoint entryPoint;
    LeanSphincs sphincsVerifier;
    ERC7913LeanSphincsVerifier erc7913Verifier;

    LeanSphincsAccount sphincsAcc;
    LeanSphincsAccount sphincsErc1271Acc;
    BunkerAccount bunkerAcc;

    address payable beneficiary = payable(makeAddr("beneficiary"));
    address bundler = makeAddr("bundler");
    address recipient = makeAddr("recipient");

    uint256 ecdsaKey0 = 0xA11CE;
    uint256 ecdsaKey1 = 0xB0B01;
    uint256 ecdsaKey2 = 0xB0B02;

    function setUp() public {
        deployCodeTo(
            "dependencies/account-abstraction-0.9.0/contracts/core/EntryPoint.sol:EntryPoint",
            address(ERC4337Utils.ENTRYPOINT_V09)
        );
        entryPoint = EntryPoint(payable(address(ERC4337Utils.ENTRYPOINT_V09)));

        sphincsVerifier = new LeanSphincs();
        erc7913Verifier = new ERC7913LeanSphincsVerifier(ILeanSphincs(address(sphincsVerifier)));

        LeanSphincsAccount sphincsImpl = new LeanSphincsAccount();
        sphincsAcc = LeanSphincsAccount(
            payable(new ERC1967Proxy(
                    address(sphincsImpl), abi.encodeCall(LeanSphincsAccount.initialize, (PK1, address(sphincsVerifier)))
                ))
        );
        sphincsErc1271Acc = LeanSphincsAccount(
            payable(new ERC1967Proxy(
                    address(sphincsImpl), abi.encodeCall(LeanSphincsAccount.initialize, (PK1, address(sphincsVerifier)))
                ))
        );

        BunkerAccount bunkerImpl = new BunkerAccount();
        bunkerAcc = BunkerAccount(
            payable(new ERC1967Proxy(
                    address(bunkerImpl), abi.encodeCall(BunkerAccount.initialize, (vm.addr(ecdsaKey0), address(0)))
                ))
        );

        vm.deal(address(sphincsAcc), 5 ether);
        vm.deal(address(sphincsErc1271Acc), 5 ether);
        vm.deal(address(bunkerAcc), 5 ether);
        vm.deal(recipient, 1 wei);

        entryPoint.depositTo{value: 1 ether}(address(sphincsAcc));
        entryPoint.depositTo{value: 1 ether}(address(sphincsErc1271Acc));
        entryPoint.depositTo{value: 1 ether}(address(bunkerAcc));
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

    function _singleCall(address target, uint256 value, bytes memory data)
        internal
        pure
        returns (Execution[] memory calls)
    {
        calls = new Execution[](1);
        calls[0] = Execution(target, value, data);
    }

    function _batchCallData(Execution[] memory calls) internal pure returns (bytes memory) {
        return abi.encodeCall(ERC7821.execute, (BATCH_MODE, abi.encode(calls)));
    }

    function _rotateCallData(Execution[] memory calls, address nextSigner) internal view returns (bytes memory) {
        return abi.encodeCall(
            ERC7821.execute, (bunkerAcc.BATCH_OPDATA_MODE(), abi.encode(calls, abi.encodePacked(nextSigner)))
        );
    }

    function _migrationCallData(bytes memory cred) internal view returns (bytes memory) {
        return abi.encodeCall(ERC7821.execute, (bunkerAcc.BATCH_OPDATA_MODE(), abi.encode(new Execution[](0), cred)));
    }

    function _buildOp(address sender, uint256 nonce, bytes memory callData) internal pure returns (EPUserOp memory op) {
        op.sender = sender;
        op.nonce = nonce;
        op.callData = callData;
        op.accountGasLimits = _packGas(600_000, 300_000);
        op.preVerificationGas = 50_000;
        op.gasFees = _packGas(1 gwei, 2 gwei);
    }

    function _signRaw(uint256 signingKey, bytes32 opHash) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(signingKey, opHash);
        return abi.encodePacked(r, s, v);
    }

    function _handleSingle(EPUserOp memory op) internal returns (uint256 gasUsed) {
        EPUserOp[] memory ops = new EPUserOp[](1);
        ops[0] = op;
        vm.prank(bundler, bundler);
        uint256 g0 = gasleft();
        entryPoint.handleOps(ops, beneficiary);
        gasUsed = g0 - gasleft();
    }

    // Deterministic ops whose userOpHashes are signed in test/fixtures/lean_sphincs_entrypoint_ops.bin:
    //   0: sphincsAcc nonce 0 -> transfer 1 wei (PK1)
    //   1: sphincsAcc nonce 1 -> transfer 1 wei (PK1)  [steady-state benchmark]
    //   2: sphincsAcc nonce 2 -> updatePublicKey(PK2) (PK1)
    //   3: sphincsAcc nonce 3 -> transfer 1 wei (PK2)
    //   4: bunkerAcc (post-migration) nonce 0 -> transfer 1 wei (PK1)
    //   5: bunkerAcc (post-migration) nonce 1 -> transfer 1 wei (PK1) [steady-state benchmark]
    //   6: ERC-1271 message digest keccak256("leanSPHINCS-1271") (PK1)
    function _allOps()
        internal
        view
        returns (
            EPUserOp memory op0,
            EPUserOp memory op1,
            EPUserOp memory op2,
            EPUserOp memory op3,
            EPUserOp memory op4,
            EPUserOp memory op5
        )
    {
        bytes memory xfer1Wei = _batchCallData(_singleCall(recipient, 1 wei, ""));
        op0 = _buildOp(address(sphincsAcc), 0, xfer1Wei);
        op1 = _buildOp(address(sphincsAcc), 1, xfer1Wei);
        op2 = _buildOp(
            address(sphincsAcc),
            2,
            _batchCallData(
                _singleCall(address(sphincsAcc), 0, abi.encodeCall(LeanSphincsAccount.updatePublicKey, (PK2)))
            )
        );
        op3 = _buildOp(address(sphincsAcc), 3, xfer1Wei);
        op4 = _buildOp(address(bunkerAcc), 0, xfer1Wei);
        op5 = _buildOp(address(bunkerAcc), 1, xfer1Wei);
    }

    function test_leanSphincsAccount_handleOpsAndKeyRotation() public {
        (EPUserOp memory op0, EPUserOp memory op1, EPUserOp memory op2, EPUserOp memory op3,,) = _allOps();

        // Non-ERC7821 callData rejected during validation with InvalidCallData
        EPUserOp memory directOp =
            _buildOp(address(sphincsAcc), 0, abi.encodeCall(LeanSphincsAccount.updatePublicKey, (PK2)));
        directOp.signature = _sig(0);
        vm.expectRevert(
            abi.encodeWithSelector(
                IEntryPoint.FailedOpWithRevert.selector,
                0,
                "AA23 reverted",
                abi.encodeWithSelector(AccountBase.InvalidCallData.selector)
            )
        );
        _handleSingle(directOp);

        // Tampered signature rejected with AA24
        bytes memory badSig = _sig(0);
        badSig[500] ^= bytes1(0x01);
        op0.signature = badSig;
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _handleSingle(op0);

        // Valid real 5,646-byte Ethereum leanSPHINCS signatures execute transfers
        op0.signature = _sig(0);
        assertLe(abi.encode(op0).length, 8192, "packed UserOp fits inside canonical ERC-7562 LIM-010 (8,192B)");
        _handleSingle(op0);
        assertEq(recipient.balance, 2 wei);

        op1.signature = _sig(1);
        _handleSingle(op1);
        assertEq(recipient.balance, 3 wei);

        // Rotate publicKey PK1 -> PK2 via real EntryPoint handleOps
        op2.signature = _sig(2);
        _handleSingle(op2);
        assertEq(sphincsAcc.publicKey(), PK2);

        // Signature from old key PK1 fails; signature from new key PK2 succeeds
        op3.signature = _sig(0);
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _handleSingle(op3);

        op3.signature = _sig(3);
        _handleSingle(op3);
        assertEq(recipient.balance, 4 wei);

        // ERC-1271 check on PK1 account
        bytes32 msgHash = keccak256("leanSPHINCS-1271");
        assertEq(sphincsErc1271Acc.isValidSignature(msgHash, _sig(6)), IERC1271.isValidSignature.selector);
        assertEq(sphincsErc1271Acc.isValidSignature(~msgHash, _sig(6)), bytes4(0xffffffff));
    }

    function test_bunkerAccount_migrateToRealLeanSphincsAndExecute() public {
        (,,,, EPUserOp memory op4, EPUserOp memory op5) = _allOps();

        // Migrate BunkerAccount from ECDSA key0 -> ERC7913LeanSphincs(LeanSphincs) || PK1 (36B inline key)
        bytes memory cred = abi.encodePacked(address(erc7913Verifier), PK1);
        EPUserOp memory migOp =
            _buildOp(address(bunkerAcc), bunkerAcc.encodeSignerNonce(vm.addr(ecdsaKey0)), _migrationCallData(cred));
        migOp.signature = _signRaw(ecdsaKey0, entryPoint.getUserOpHash(migOp));
        _handleSingle(migOp);

        assertEq(bunkerAcc.signer0(), address(0));
        assertEq(bunkerAcc.signer1(), address(0));
        assertEq(bunkerAcc.postBunkerSigner(), cred);

        // Old ECDSA key fails (EntryPoint seq 0 consumed on key0 -> AA25; fresh nonce key fails ERC-7913 -> AA24)
        EPUserOp memory oldEcdsa = _buildOp(
            address(bunkerAcc),
            bunkerAcc.encodeSignerNonce(vm.addr(ecdsaKey0)),
            _rotateCallData(new Execution[](0), vm.addr(ecdsaKey1))
        );
        oldEcdsa.signature = _signRaw(ecdsaKey0, entryPoint.getUserOpHash(oldEcdsa));
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA25 invalid account nonce"));
        _handleSingle(oldEcdsa);

        EPUserOp memory oldEcdsaFreshNonce = _buildOp(
            address(bunkerAcc), entryPoint.getNonce(address(bunkerAcc), 0), _batchCallData(new Execution[](0))
        );
        oldEcdsaFreshNonce.signature = _signRaw(ecdsaKey0, entryPoint.getUserOpHash(oldEcdsaFreshNonce));
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _handleSingle(oldEcdsaFreshNonce);

        // Real 5,646-byte Ethereum leanSPHINCS UserOps execute through ERC7913LeanSphincs
        op4.signature = _sig(4);
        assertLe(abi.encode(op4).length, 8192, "packed UserOp fits inside canonical ERC-7562 LIM-010 (8,192B)");
        _handleSingle(op4);
        assertEq(recipient.balance, 2 wei);

        op5.signature = _sig(5);
        _handleSingle(op5);
        assertEq(recipient.balance, 3 wei);

        // Post-Bunker ERC-1271 verifies real 5,646-byte leanSPHINCS signature
        bytes32 msgHash = keccak256("leanSPHINCS-1271");
        assertEq(bunkerAcc.isValidSignature(msgHash, _sig(6)), IERC1271.isValidSignature.selector);
        assertEq(bunkerAcc.isValidSignature(~msgHash, _sig(6)), bytes4(0xffffffff));
    }

    function test_gasBenchmark_bunkerVsPlainLeanSphincsVsMigratedBunker() public {
        (EPUserOp memory op0, EPUserOp memory op1,,, EPUserOp memory op4, EPUserOp memory op5) = _allOps();

        // 1. BunkerAccount ECDSA rotation (warm-up #1, measure #2)
        {
            address s0 = vm.addr(ecdsaKey0);
            address s1 = vm.addr(ecdsaKey1);
            EPUserOp memory rot1 = _buildOp(
                address(bunkerAcc),
                bunkerAcc.encodeSignerNonce(s0),
                _rotateCallData(_singleCall(recipient, 1 wei, ""), s1)
            );
            rot1.signature = _signRaw(ecdsaKey0, entryPoint.getUserOpHash(rot1));
            _handleSingle(rot1);

            address s2 = vm.addr(ecdsaKey2);
            EPUserOp memory rot2 = _buildOp(
                address(bunkerAcc),
                bunkerAcc.encodeSignerNonce(s1),
                _rotateCallData(_singleCall(recipient, 1 wei, ""), s2)
            );
            rot2.signature = _signRaw(ecdsaKey1, entryPoint.getUserOpHash(rot2));
            uint256 bunkerEcdsaGas = _handleSingle(rot2);
            console2.log("handleOps gas - BunkerAccount ECDSA rotation:             ", bunkerEcdsaGas);
        }

        // 2. Plain LeanSphincsAccount (direct LeanSphincs: warm-up #0, measure #1)
        op0.signature = _sig(0);
        _handleSingle(op0);
        op1.signature = _sig(1);
        uint256 plainGas = _handleSingle(op1);
        console2.log("handleOps gas - LeanSphincsAccount (direct LeanSphincs):  ", plainGas);
        console2.log("packed UserOp bytes - LeanSphincsAccount:                 ", abi.encode(op1).length);

        // 3. BunkerAccount migrated to ERC7913LeanSphincs(LeanSphincs): migrate, warm-up #4, measure #5
        {
            bytes memory cred = abi.encodePacked(address(erc7913Verifier), PK1);
            EPUserOp memory migOp =
                _buildOp(address(bunkerAcc), bunkerAcc.encodeSignerNonce(vm.addr(ecdsaKey2)), _migrationCallData(cred));
            migOp.signature = _signRaw(ecdsaKey2, entryPoint.getUserOpHash(migOp));
            _handleSingle(migOp);
        }
        op4.signature = _sig(4);
        _handleSingle(op4);
        op5.signature = _sig(5);
        uint256 migratedBunkerGas = _handleSingle(op5);
        console2.log("handleOps gas - BunkerAccount migrated (ERC7913):         ", migratedBunkerGas);
        console2.log("packed UserOp bytes - BunkerAccount migrated (ERC7913):   ", abi.encode(op5).length);
    }

    function test_gasBenchmark_handrolledLeanSphincsStandaloneAndMigrated() public {
        address handrolled = address(new LeanSphincsVerifierHandrolled());
        // Etch handrolled runtime at verifier addresses so fixture UserOp hashes stay identical
        vm.etch(address(sphincsVerifier), handrolled.code);
        vm.etch(address(erc7913Verifier), handrolled.code);

        (EPUserOp memory op0, EPUserOp memory op1,,, EPUserOp memory op4, EPUserOp memory op5) = _allOps();

        // 1. Plain LeanSphincsAccount backed by LeanSphincsVerifierHandrolled
        op0.signature = _sig(0);
        _handleSingle(op0);
        op1.signature = _sig(1);
        uint256 plainHandrolledGas = _handleSingle(op1);
        console2.log("handleOps gas - LeanSphincsAccount (Handrolled):          ", plainHandrolledGas);

        // 2. BunkerAccount migrated to native ERC-7913 LeanSphincsVerifierHandrolled
        {
            bytes memory cred = abi.encodePacked(address(erc7913Verifier), PK1);
            EPUserOp memory migOp =
                _buildOp(address(bunkerAcc), bunkerAcc.encodeSignerNonce(vm.addr(ecdsaKey0)), _migrationCallData(cred));
            migOp.signature = _signRaw(ecdsaKey0, entryPoint.getUserOpHash(migOp));
            _handleSingle(migOp);
        }
        op4.signature = _sig(4);
        _handleSingle(op4);
        op5.signature = _sig(5);
        uint256 migratedHandrolledGas = _handleSingle(op5);
        console2.log("handleOps gas - BunkerAccount migrated (Handrolled 7913): ", migratedHandrolledGas);
    }
}
