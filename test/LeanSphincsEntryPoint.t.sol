// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test, console2} from "forge-std/Test.sol";
import {AccountBase} from "../src/AccountBase.sol";
import {BunkerAccount} from "../src/BunkerAccount.sol";
import {LeanSphincsAccount} from "../src/LeanSphincsAccount.sol";
import {LeanSphincsVerifierEVM} from "kernel-7579-plugins/utils/LeanSphincsVerifierEVM.sol";
import {LeanSphincsVerifierUnrolled} from "kernel-7579-plugins/utils/LeanSphincsVerifierUnrolled.sol";
import {ERC7913LeanSphincsVerifier} from "kernel-7579-plugins/utils/ERC7913LeanSphincsVerifier.sol";
import {EntryPoint} from "account-abstraction-0.9.0/contracts/core/EntryPoint.sol";
import {IEntryPoint} from "account-abstraction-0.9.0/contracts/interfaces/IEntryPoint.sol";
import {PackedUserOperation as EPUserOp} from "account-abstraction-0.9.0/contracts/interfaces/PackedUserOperation.sol";
import {Execution} from "@openzeppelin/contracts/interfaces/draft-IERC7579.sol";
import {ERC4337Utils} from "@openzeppelin/contracts/account/utils/ERC4337Utils.sol";
import {ERC7821} from "@openzeppelin/contracts/account/extensions/draft-ERC7821.sol";
import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";

/// @dev Real EntryPoint v0.9 integration tests with real 7,740-byte leanSPHINCS signatures:
/// 1. Standalone `LeanSphincsAccount` (handleOps transfer, key rotation, ERC-1271, AA24 on tampering)
/// 2. `BunkerAccount` migrating to `ERC7913LeanSphincsVerifier(LeanSphincsVerifierUnrolled)` and executing via leanSPHINCS
/// 3. Head-to-head EntryPoint v0.9 gas benchmark: Bunker ECDSA vs plain `LeanSphincsAccount` vs migrated `BunkerAccount`
contract LeanSphincsEntryPointTest is Test {
    string private constant OPS_FIXTURE = "test/fixtures/lean_sphincs_entrypoint_ops.bin";
    uint256 private constant SIG_SIZE = 7740;

    bytes32 private constant BATCH_MODE = 0x0100000000000000000000000000000000000000000000000000000000000000;

    // Public keys from deterministic test seeds in test/fixtures/lean_sphincs_entrypoint_ops.bin:
    // pk1 = seed(0x11..11, 0x22..22), pk2 = seed(0x33..33, 0x44..44)
    bytes32 private constant PK1 = 0x22222222222222222222222222222222fe60d63c6af3cf61d216257da54c0aa4;
    bytes32 private constant PK2 = 0x444444444444444444444444444444441f8a58f684f0842ad0dc821cbfa60acc;

    EntryPoint entryPoint;
    LeanSphincsVerifierUnrolled unrolled;
    LeanSphincsVerifierEVM evmVerifier;
    ERC7913LeanSphincsVerifier erc7913Verifier;

    LeanSphincsAccount sphincsUnrolledAcc;
    LeanSphincsAccount sphincsEvmAcc;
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

        unrolled = new LeanSphincsVerifierUnrolled();
        evmVerifier = new LeanSphincsVerifierEVM();
        erc7913Verifier = new ERC7913LeanSphincsVerifier(unrolled);

        LeanSphincsAccount sphincsImpl = new LeanSphincsAccount();
        sphincsUnrolledAcc = LeanSphincsAccount(
            payable(new ERC1967Proxy(
                    address(sphincsImpl), abi.encodeCall(LeanSphincsAccount.initialize, (PK1, address(unrolled)))
                ))
        );
        sphincsEvmAcc = LeanSphincsAccount(
            payable(new ERC1967Proxy(
                    address(sphincsImpl), abi.encodeCall(LeanSphincsAccount.initialize, (PK1, address(evmVerifier)))
                ))
        );

        BunkerAccount bunkerImpl = new BunkerAccount();
        bunkerAcc = BunkerAccount(
            payable(new ERC1967Proxy(
                    address(bunkerImpl), abi.encodeCall(BunkerAccount.initialize, (vm.addr(ecdsaKey0), address(0)))
                ))
        );

        vm.deal(address(sphincsUnrolledAcc), 5 ether);
        vm.deal(address(sphincsEvmAcc), 5 ether);
        vm.deal(address(bunkerAcc), 5 ether);
        vm.deal(recipient, 1 wei);

        entryPoint.depositTo{value: 1 ether}(address(sphincsUnrolledAcc));
        entryPoint.depositTo{value: 1 ether}(address(sphincsEvmAcc));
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
    //   0: sphincsUnrolledAcc nonce 0 -> transfer 1 wei (pk1)
    //   1: sphincsUnrolledAcc nonce 1 -> transfer 1 wei (pk1)  [steady-state benchmark]
    //   2: sphincsUnrolledAcc nonce 2 -> updatePublicKey(PK2) (pk1)
    //   3: sphincsUnrolledAcc nonce 3 -> transfer 1 wei (pk2)
    //   4: sphincsEvmAcc      nonce 0 -> transfer 1 wei (pk1)
    //   5: sphincsEvmAcc      nonce 1 -> transfer 1 wei (pk1)  [steady-state benchmark]
    //   6: bunkerAcc (post-migration) nonce 0 -> transfer 1 wei (pk1)
    //   7: bunkerAcc (post-migration) nonce 1 -> transfer 1 wei (pk1) [steady-state benchmark]
    //   8: ERC-1271 message digest keccak256("leanSPHINCS-1271") (pk1)
    function _allOps()
        internal
        view
        returns (
            EPUserOp memory op0,
            EPUserOp memory op1,
            EPUserOp memory op2,
            EPUserOp memory op3,
            EPUserOp memory op4,
            EPUserOp memory op5,
            EPUserOp memory op6,
            EPUserOp memory op7
        )
    {
        bytes memory xfer1Wei = _batchCallData(_singleCall(recipient, 1 wei, ""));
        op0 = _buildOp(address(sphincsUnrolledAcc), 0, xfer1Wei);
        op1 = _buildOp(address(sphincsUnrolledAcc), 1, xfer1Wei);
        op2 = _buildOp(
            address(sphincsUnrolledAcc),
            2,
            _batchCallData(
                _singleCall(address(sphincsUnrolledAcc), 0, abi.encodeCall(LeanSphincsAccount.updatePublicKey, (PK2)))
            )
        );
        op3 = _buildOp(address(sphincsUnrolledAcc), 3, xfer1Wei);
        op4 = _buildOp(address(sphincsEvmAcc), 0, xfer1Wei);
        op5 = _buildOp(address(sphincsEvmAcc), 1, xfer1Wei);
        op6 = _buildOp(address(bunkerAcc), 0, xfer1Wei);
        op7 = _buildOp(address(bunkerAcc), 1, xfer1Wei);
    }

    function test_leanSphincsAccount_handleOpsAndKeyRotation() public {
        (EPUserOp memory op0, EPUserOp memory op1, EPUserOp memory op2, EPUserOp memory op3,,,,) = _allOps();

        // Non-ERC7821 callData rejected during validation with InvalidCallData
        EPUserOp memory directOp =
            _buildOp(address(sphincsUnrolledAcc), 0, abi.encodeCall(LeanSphincsAccount.updatePublicKey, (PK2)));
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

        // Valid real 7,740-byte leanSPHINCS signatures execute transfers
        op0.signature = _sig(0);
        _handleSingle(op0);
        assertEq(recipient.balance, 2 wei);

        op1.signature = _sig(1);
        _handleSingle(op1);
        assertEq(recipient.balance, 3 wei);

        // Rotate publicKey PK1 -> PK2 via real EntryPoint handleOps
        op2.signature = _sig(2);
        _handleSingle(op2);
        assertEq(sphincsUnrolledAcc.publicKey(), PK2);

        // Signature from old key PK1 fails; signature from new key PK2 succeeds
        op3.signature = _sig(0);
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _handleSingle(op3);

        op3.signature = _sig(3);
        _handleSingle(op3);
        assertEq(recipient.balance, 4 wei);

        // ERC-1271 check on PK1 account (sphincsEvmAcc still holds PK1)
        bytes32 msgHash = keccak256("leanSPHINCS-1271");
        assertEq(sphincsEvmAcc.isValidSignature(msgHash, _sig(8)), IERC1271.isValidSignature.selector);
        assertEq(sphincsEvmAcc.isValidSignature(~msgHash, _sig(8)), bytes4(0xffffffff));
    }

    function test_bunkerAccount_migrateToRealLeanSphincsAndExecute() public {
        (,,,,,, EPUserOp memory op6, EPUserOp memory op7) = _allOps();

        // Migrate BunkerAccount from ECDSA key0 -> native ERC-7913 LeanSphincsVerifierUnrolled || PK1
        bytes memory cred = abi.encodePacked(address(unrolled), PK1);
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

        // Real 7,740-byte leanSPHINCS UserOps execute through ERC7913LeanSphincsVerifier
        op6.signature = _sig(6);
        _handleSingle(op6);
        assertEq(recipient.balance, 2 wei);

        op7.signature = _sig(7);
        _handleSingle(op7);
        assertEq(recipient.balance, 3 wei);

        // Post-Bunker ERC-1271 verifies real 7,740-byte leanSPHINCS signature
        bytes32 msgHash = keccak256("leanSPHINCS-1271");
        assertEq(bunkerAcc.isValidSignature(msgHash, _sig(8)), IERC1271.isValidSignature.selector);
        assertEq(bunkerAcc.isValidSignature(~msgHash, _sig(8)), bytes4(0xffffffff));
    }

    function test_gasBenchmark_bunkerVsPlainLeanSphincsVsMigratedBunker() public {
        (
            EPUserOp memory op0,
            EPUserOp memory op1,,,
            EPUserOp memory op4,
            EPUserOp memory op5,
            EPUserOp memory op6,
            EPUserOp memory op7
        ) = _allOps();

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

        // 2. Plain LeanSphincsAccount (unrolled verifier: warm-up #0, measure #1)
        op0.signature = _sig(0);
        _handleSingle(op0);
        op1.signature = _sig(1);
        uint256 plainUnrolledGas = _handleSingle(op1);
        console2.log("handleOps gas - LeanSphincsAccount (unrolled verifier):   ", plainUnrolledGas);

        // 3. Plain LeanSphincsAccount (EVM loop verifier: warm-up #4, measure #5)
        op4.signature = _sig(4);
        _handleSingle(op4);
        op5.signature = _sig(5);
        uint256 plainEvmGas = _handleSingle(op5);
        console2.log("handleOps gas - LeanSphincsAccount (EVM loop verifier):   ", plainEvmGas);

        // 4. BunkerAccount migrated to native ERC-7913 LeanSphincsVerifierUnrolled: migrate, warm-up #6, measure #7
        {
            bytes memory cred = abi.encodePacked(address(unrolled), PK1);
            EPUserOp memory migOp =
                _buildOp(address(bunkerAcc), bunkerAcc.encodeSignerNonce(vm.addr(ecdsaKey2)), _migrationCallData(cred));
            migOp.signature = _signRaw(ecdsaKey2, entryPoint.getUserOpHash(migOp));
            _handleSingle(migOp);
        }
        op6.signature = _sig(6);
        _handleSingle(op6);
        op7.signature = _sig(7);
        uint256 migratedBunkerGas = _handleSingle(op7);
        console2.log("handleOps gas - BunkerAccount migrated (ERC7913 unrolled):", migratedBunkerGas);
    }
}
