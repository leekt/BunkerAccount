// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {AccountBase, ACCOUNT_BASE_STORAGE_SLOT} from "../src/AccountBase.sol";
import {BunkerAccount, BUNKER_ACCOUNT_STORAGE_SLOT} from "../src/BunkerAccount.sol";
import {OnchainSignature, ONCHAIN_SIG_STORAGE_SLOT} from "../src/OnchainSignature.sol";
import {Account as OZAccount} from "@openzeppelin/contracts/account/Account.sol";
import {ERC7821} from "@openzeppelin/contracts/account/extensions/draft-ERC7821.sol";
import {IERC7913SignatureVerifier} from "@openzeppelin/contracts/interfaces/IERC7913.sol";
import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {IERC7821} from "@openzeppelin/contracts/interfaces/draft-IERC7821.sol";
import {IERC721Receiver} from "@openzeppelin/contracts/token/ERC721/IERC721Receiver.sol";
import {IERC1155Receiver} from "@openzeppelin/contracts/token/ERC1155/IERC1155Receiver.sol";
import {IERC165} from "@openzeppelin/contracts/utils/introspection/IERC165.sol";
import {PackedUserOperation} from "@openzeppelin/contracts/interfaces/IERC4337.sol";
import {Execution} from "@openzeppelin/contracts/interfaces/draft-IERC7579.sol";
import {ERC4337Utils} from "@openzeppelin/contracts/account/utils/ERC4337Utils.sol";
import {Initializable} from "@openzeppelin/contracts/proxy/utils/Initializable.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";

contract MockERC7913Verifier is IERC7913SignatureVerifier {
    function verify(bytes calldata key, bytes32 hash, bytes calldata sig) external pure returns (bytes4) {
        if (key.length == 0) return bytes4(0xffffffff);
        return keccak256(abi.encode(key, hash)) == keccak256(sig)
            ? IERC7913SignatureVerifier.verify.selector
            : bytes4(0xffffffff);
    }
}

contract WrongMagicERC7913Verifier is IERC7913SignatureVerifier {
    function verify(bytes calldata, bytes32, bytes calldata) external pure returns (bytes4) {
        return IERC1271.isValidSignature.selector;
    }
}

contract RevertingERC7913Verifier is IERC7913SignatureVerifier {
    error VerifierBoom();

    function verify(bytes calldata, bytes32, bytes calldata) external pure returns (bytes4) {
        revert VerifierBoom();
    }
}

contract MalformedShortReturnVerifier {
    fallback() external {
        bytes4 sel = IERC7913SignatureVerifier.verify.selector;
        assembly ("memory-safe") {
            mstore(0x00, sel)
            return(0x00, 4)
        }
    }
}

contract MalformedDirtyBitsReturnVerifier {
    fallback() external {
        bytes32 dirty = bytes32(IERC7913SignatureVerifier.verify.selector) | bytes32(uint256(1));
        assembly ("memory-safe") {
            mstore(0x00, dirty)
            return(0x00, 32)
        }
    }
}

contract BunkerAccountTest is Test {
    address ep = address(ERC4337Utils.ENTRYPOINT_V09);
    bytes32 constant BATCH_MODE = 0x0100000000000000000000000000000000000000000000000000000000000000;
    bytes32 constant BATCH_OPDATA_MODE = 0x0100000000007821000200000000000000000000000000000000000000000000;
    bytes32 constant LEGACY_OPDATA_MODE = 0x0100000000007821000100000000000000000000000000000000000000000000;

    BunkerAccount account;
    uint256 key0 = 0xA11CE;
    uint256 keyBackup0 = 0xE0001;

    function setUp() public {
        BunkerAccount impl = new BunkerAccount();
        account = BunkerAccount(
            payable(new ERC1967Proxy(
                    address(impl), abi.encodeCall(BunkerAccount.initialize, (vm.addr(key0), vm.addr(keyBackup0)))
                ))
        );
        vm.deal(address(account), 1 ether);
    }

    function _signRaw(uint256 key, bytes32 hash) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, hash);
        return abi.encodePacked(r, s, v);
    }

    function _batchCallData(Execution[] memory calls) internal pure returns (bytes memory) {
        return abi.encodeCall(ERC7821.execute, (BATCH_MODE, abi.encode(calls)));
    }

    function _batchOpDataCallData(Execution[] memory calls, bytes memory opData) internal pure returns (bytes memory) {
        return abi.encodeCall(ERC7821.execute, (BATCH_OPDATA_MODE, abi.encode(calls, opData)));
    }

    function _rotateCallData(Execution[] memory calls, address nextSigner) internal pure returns (bytes memory) {
        return _batchOpDataCallData(calls, abi.encodePacked(nextSigner));
    }

    function _migrationCallData(bytes memory cred) internal pure returns (bytes memory) {
        return _batchOpDataCallData(new Execution[](0), cred);
    }

    function _emptyBatchCallData() internal pure returns (bytes memory) {
        return _batchCallData(new Execution[](0));
    }

    function _signerNonce(address signingAddr, uint64 seq) internal pure returns (uint256) {
        return (uint256(uint160(signingAddr)) << 64) | uint256(seq);
    }

    function _validateOn(BunkerAccount acc, bytes memory callData, uint256 nonce, bytes memory sig, bytes32 opHash)
        internal
        returns (uint256)
    {
        PackedUserOperation memory op;
        op.sender = address(acc);
        op.nonce = nonce;
        op.callData = callData;
        op.signature = sig;
        vm.prank(ep);
        return acc.validateUserOp(op, opHash, 0);
    }

    function _validateOp(bytes memory callData, uint256 nonce, bytes memory sig, bytes32 opHash)
        internal
        returns (uint256)
    {
        return _validateOn(account, callData, nonce, sig, opHash);
    }

    function _execBatch(Execution[] memory calls) internal {
        vm.prank(ep);
        account.execute(BATCH_MODE, abi.encode(calls));
    }

    function _singleCall(address target, uint256 value, bytes memory data)
        internal
        pure
        returns (Execution[] memory calls)
    {
        calls = new Execution[](1);
        calls[0] = Execution(target, value, data);
    }

    function test_storageSlotsAndDedicatedMigrationHash() public pure {
        bytes32 expectedBase =
            keccak256(abi.encode(uint256(keccak256("bunker.storage.AccountBase")) - 1)) & ~bytes32(uint256(0xff));
        bytes32 expectedBunker =
            keccak256(abi.encode(uint256(keccak256("bunker.storage.BunkerAccount")) - 1)) & ~bytes32(uint256(0xff));
        bytes32 expectedOnchain =
            keccak256(abi.encode(uint256(keccak256("bunker.storage.OnchainSig")) - 1)) & ~bytes32(uint256(0xff));
        assertEq(ACCOUNT_BASE_STORAGE_SLOT, expectedBase);
        assertEq(BUNKER_ACCOUNT_STORAGE_SLOT, expectedBunker);
        assertEq(ONCHAIN_SIG_STORAGE_SLOT, expectedOnchain);

        bytes memory emptyBatch = abi.encodeCall(ERC7821.execute, (BATCH_MODE, abi.encode(new Execution[](0))));
        assertEq(emptyBatch.length, 164);
        assertEq(keccak256(emptyBatch), keccak256(abi.encodePacked(emptyBatch)));
    }

    function test_initializeAndImplementationLocked() public {
        assertEq(account.signer0(), vm.addr(key0));
        assertEq(account.signer1(), vm.addr(keyBackup0));
        assertEq(account.signer(0), vm.addr(key0));
        assertEq(account.signer(1), vm.addr(keyBackup0));
        assertEq(account.signer(2), address(0));
        assertTrue(account.isRegisteredSigner(vm.addr(key0)));
        assertTrue(account.isRegisteredSigner(vm.addr(keyBackup0)));
        assertFalse(account.isRegisteredSigner(address(0)));
        assertEq(account.postBunkerSigner().length, 0);
        assertEq(uint8(account.authMode()), uint8(AccountBase.AuthMode.Primary));
        assertEq(account.encodeSignerNonce(vm.addr(1)), _signerNonce(vm.addr(1), 0));

        BunkerAccount impl = new BunkerAccount();
        vm.expectRevert(Initializable.InvalidInitialization.selector);
        impl.initialize(address(this), address(0));

        vm.expectRevert(BunkerAccount.InvalidNewSigner.selector);
        new ERC1967Proxy(address(impl), abi.encodeCall(BunkerAccount.initialize, (address(0), address(0))));

        vm.expectRevert(BunkerAccount.InvalidNewSigner.selector);
        new ERC1967Proxy(address(impl), abi.encodeCall(BunkerAccount.initialize, (vm.addr(key0), vm.addr(key0))));

        // EIP-7702 front-running guard
        address delegatedEoa = makeAddr("delegatedEoa");
        vm.etch(delegatedEoa, address(impl).code);
        BunkerAccount uninit = BunkerAccount(payable(delegatedEoa));
        address attacker = makeAddr("attacker");
        vm.prank(attacker);
        vm.expectRevert(abi.encodeWithSelector(OZAccount.AccountUnauthorized.selector, attacker));
        uninit.initialize(attacker, address(0));

        vm.prank(delegatedEoa);
        uninit.initialize(vm.addr(key0), address(0));
        assertEq(uninit.signer0(), vm.addr(key0));
        assertEq(uninit.signer1(), address(0));
    }

    function test_nftHoldersAndSupportsInterface() public {
        assertTrue(account.supportsInterface(type(IERC165).interfaceId));
        assertTrue(account.supportsInterface(type(IERC721Receiver).interfaceId));
        assertTrue(account.supportsInterface(type(IERC1155Receiver).interfaceId));
        assertTrue(account.supportsInterface(type(IERC1271).interfaceId));
        assertTrue(account.supportsInterface(type(IERC7821).interfaceId));
        assertFalse(account.supportsInterface(0xffffffff));

        assertEq(
            account.onERC721Received(address(this), address(this), 1, ""), IERC721Receiver.onERC721Received.selector
        );
        assertEq(
            account.onERC1155Received(address(this), address(this), 1, 10, ""),
            IERC1155Receiver.onERC1155Received.selector
        );
        uint256[] memory ids = new uint256[](1);
        uint256[] memory amounts = new uint256[](1);
        assertEq(
            account.onERC1155BatchReceived(address(this), address(this), ids, amounts, ""),
            IERC1155Receiver.onERC1155BatchReceived.selector
        );
    }

    function test_supportsExecutionModeBatchAndOpData() public view {
        assertTrue(account.supportsExecutionMode(BATCH_MODE));
        assertTrue(account.supportsExecutionMode(BATCH_OPDATA_MODE));
        assertFalse(account.supportsExecutionMode(LEGACY_OPDATA_MODE));
        assertFalse(account.supportsExecutionMode(bytes32(uint256(BATCH_MODE) | 1)));
        assertFalse(account.supportsExecutionMode(bytes32(0)));
    }

    function test_unitRotateAndRejectsBadSigners() public {
        address s0 = vm.addr(key0);
        address s1 = vm.addr(1);
        address b0 = vm.addr(keyBackup0);
        address b1 = vm.addr(2);
        bytes32 h1 = keccak256("op1");

        // Slot 0 rotates independently: nonce = signer0 (seq 0), nextSigner in opData, pure 65-byte sig over userOpHash
        assertEq(
            _validateOp(_rotateCallData(new Execution[](0), s1), _signerNonce(s0, 0), _signRaw(key0, h1), h1),
            ERC4337Utils.SIG_VALIDATION_SUCCESS
        );
        assertEq(account.signer0(), s1);
        assertEq(account.signer1(), b0);

        // Slot 1 rotates independently: nonce = signer1 (seq 0), leaving slot 0 untouched
        bytes32 hBackup = keccak256("op-backup");
        assertEq(
            _validateOp(
                _rotateCallData(new Execution[](0), b1), _signerNonce(b0, 0), _signRaw(keyBackup0, hBackup), hBackup
            ),
            ERC4337Utils.SIG_VALIDATION_SUCCESS
        );
        assertEq(account.signer0(), s1);
        assertEq(account.signer1(), b1);

        // Zero, active slot 0 (s1), and active slot 1 (b1) are rejected as nextSigner in opData
        bytes32 h2 = keccak256("op2");
        bytes memory sig2 = _signRaw(1, h2);

        vm.expectRevert(BunkerAccount.InvalidNewSigner.selector);
        _validateOp(_rotateCallData(new Execution[](0), address(0)), _signerNonce(s1, 0), sig2, h2);

        vm.expectRevert(BunkerAccount.InvalidNewSigner.selector);
        _validateOp(_rotateCallData(new Execution[](0), s1), _signerNonce(s1, 0), sig2, h2);

        vm.expectRevert(BunkerAccount.InvalidNewSigner.selector);
        _validateOp(_rotateCallData(new Execution[](0), b1), _signerNonce(s1, 0), sig2, h2);

        // Unregistered signing address in nonce returns SIG_VALIDATION_FAILED
        assertEq(
            _validateOp(_rotateCallData(new Execution[](0), vm.addr(99)), _signerNonce(s0, 0), _signRaw(key0, h2), h2),
            ERC4337Utils.SIG_VALIDATION_FAILED
        );
    }

    function test_unitRejectsBadNoncesAndCoupledMigrationCallData() public {
        address s0 = vm.addr(key0);
        address s1 = vm.addr(1);
        bytes32 h = keccak256("nonce-op");
        bytes memory rotSig = _signRaw(key0, h);
        bytes memory rotCd = _rotateCallData(new Execution[](0), s1);

        // Nonzero sequence or dirty high 32 bits in signer nonce rejected
        vm.expectRevert(BunkerAccount.InvalidNonce.selector);
        _validateOp(rotCd, _signerNonce(s0, 1), rotSig, h);

        vm.expectRevert(BunkerAccount.InvalidNonce.selector);
        _validateOp(rotCd, _signerNonce(s0, 0) | (uint256(1) << 224), rotSig, h);

        // Plain BATCH_MODE (no opData) or <20B opData rejected with InvalidNextAuth
        vm.expectRevert(BunkerAccount.InvalidNextAuth.selector);
        _validateOp(_emptyBatchCallData(), _signerNonce(s0, 0), rotSig, h);

        vm.expectRevert(BunkerAccount.InvalidNextAuth.selector);
        _validateOp(_batchOpDataCallData(new Execution[](0), new bytes(19)), _signerNonce(s0, 0), rotSig, h);

        MockERC7913Verifier v = new MockERC7913Verifier();
        bytes memory cred = abi.encodePacked(address(v), hex"aa");

        // Nonzero sequence on terminal migration rejected
        vm.expectRevert(BunkerAccount.InvalidNonce.selector);
        _validateOp(_migrationCallData(cred), _signerNonce(s0, 1), rotSig, h);

        // Terminal migration must be dedicated empty-batch BATCH_OPDATA_MODE (non-empty calls rejected)
        bytes memory coupledCd = _batchOpDataCallData(_singleCall(address(0xBEEF), 1 wei, ""), cred);
        vm.expectRevert(BunkerAccount.InvalidMigrationCallData.selector);
        _validateOp(coupledCd, _signerNonce(s0, 0), rotSig, h);
    }

    function test_rejectsMalformedCallDataAndBadLengthSignature() public {
        address s0 = vm.addr(key0);
        address s1 = vm.addr(1);
        bytes32 h = keccak256("bad-enc");
        bytes memory sig = _signRaw(key0, h);
        uint256 nonce = _signerNonce(s0, 0);
        bytes memory rotCd = _rotateCallData(new Execution[](0), s1);

        vm.expectRevert(AccountBase.InvalidCallData.selector);
        _validateOp("", nonce, sig, h);

        vm.expectRevert(AccountBase.InvalidCallData.selector);
        _validateOp(hex"123456", nonce, sig, h);

        vm.expectRevert(AccountBase.InvalidCallData.selector);
        _validateOp(hex"deadbeef", nonce, sig, h);

        bytes memory addHashCd = abi.encodeCall(account.addSignedHash, (h, uint48(block.timestamp + 10)));
        vm.expectRevert(AccountBase.InvalidCallData.selector);
        _validateOp(addHashCd, nonce, sig, h);

        // Non-65-byte signatures (empty, 64B, or 85B with appended nextAuth suffix!) return SIG_VALIDATION_FAILED
        assertEq(_validateOp(rotCd, nonce, "", h), ERC4337Utils.SIG_VALIDATION_FAILED);
        assertEq(_validateOp(rotCd, nonce, new bytes(64), h), ERC4337Utils.SIG_VALIDATION_FAILED);
        assertEq(_validateOp(rotCd, nonce, abi.encodePacked(sig, s1), h), ERC4337Utils.SIG_VALIDATION_FAILED);
        assertEq(account.signer0(), s0);
    }

    function test_dummyAndTrailingSuffixSignaturesReturnFailed() public {
        address s0 = vm.addr(key0);
        address s1 = vm.addr(1);
        MockERC7913Verifier v = new MockERC7913Verifier();
        bytes32 h = keccak256("dummy-sig");
        uint256 nonce = _signerNonce(s0, 0);
        bytes memory rotCd = _rotateCallData(new Execution[](0), s1);

        // Dummy 65 zero bytes returns SIG_VALIDATION_FAILED (no mutation)
        assertEq(_validateOp(rotCd, nonce, new bytes(65), h), ERC4337Utils.SIG_VALIDATION_FAILED);
        // Appending nextSigner suffix to a valid 65-byte sig is rejected (signature must be strictly 65 bytes)
        assertEq(
            _validateOp(rotCd, nonce, abi.encodePacked(_signRaw(key0, h), s1), h), ERC4337Utils.SIG_VALIDATION_FAILED
        );
        assertEq(account.signer0(), s0);

        // Dummy 65 zero bytes on valid terminal migration callData returns SIG_VALIDATION_FAILED (no mutation)
        bytes memory migCd = _migrationCallData(abi.encodePacked(address(v), hex"c0ffee"));
        assertEq(_validateOp(migCd, nonce, new bytes(65), h), ERC4337Utils.SIG_VALIDATION_FAILED);
        assertEq(account.postBunkerSigner().length, 0);
    }

    function test_rejectsBadPostBunkerVerifierOnMigration() public {
        address s0 = vm.addr(key0);
        bytes32 h = keccak256("bad-val");
        bytes memory sig = _signRaw(key0, h);
        uint256 nonce = _signerNonce(s0, 0);

        vm.expectRevert(AccountBase.InvalidPostBunkerSigner.selector);
        _validateOp(_migrationCallData(abi.encodePacked(address(0), hex"01")), nonce, sig, h);

        vm.expectRevert(AccountBase.InvalidPostBunkerSigner.selector);
        _validateOp(_migrationCallData(abi.encodePacked(address(0xCAFE), hex"01")), nonce, sig, h);
    }

    function test_erc7913VerifierReturnEdgeCases() public {
        bytes32 opHash = keccak256("check-7913");
        bytes memory emptyBatchCd = _emptyBatchCallData();

        {
            BunkerAccount acc = _freshAccount();
            WrongMagicERC7913Verifier v = new WrongMagicERC7913Verifier();
            _migrateAccount(acc, address(v), hex"aa");
            assertEq(_validateOn(acc, emptyBatchCd, 0, hex"1234", opHash), ERC4337Utils.SIG_VALIDATION_FAILED);
            assertEq(acc.isValidSignature(opHash, hex"1234"), bytes4(0xffffffff));
        }

        {
            BunkerAccount acc = _freshAccount();
            RevertingERC7913Verifier v = new RevertingERC7913Verifier();
            _migrateAccount(acc, address(v), hex"aa");
            assertEq(_validateOn(acc, emptyBatchCd, 0, hex"1234", opHash), ERC4337Utils.SIG_VALIDATION_FAILED);
            assertEq(acc.isValidSignature(opHash, hex"1234"), bytes4(0xffffffff));
        }

        {
            BunkerAccount acc = _freshAccount();
            MalformedShortReturnVerifier v = new MalformedShortReturnVerifier();
            _migrateAccount(acc, address(v), hex"aa");
            assertEq(_validateOn(acc, emptyBatchCd, 0, hex"1234", opHash), ERC4337Utils.SIG_VALIDATION_FAILED);
            assertEq(acc.isValidSignature(opHash, hex"1234"), bytes4(0xffffffff));
        }

        {
            BunkerAccount acc = _freshAccount();
            MalformedDirtyBitsReturnVerifier v = new MalformedDirtyBitsReturnVerifier();
            _migrateAccount(acc, address(v), hex"aa");
            assertEq(_validateOn(acc, emptyBatchCd, 0, hex"1234", opHash), ERC4337Utils.SIG_VALIDATION_FAILED);
            assertEq(acc.isValidSignature(opHash, hex"1234"), bytes4(0xffffffff));
        }

        {
            BunkerAccount acc = _freshAccount();
            MockERC7913Verifier v = new MockERC7913Verifier();
            bytes memory key = hex"c0ffee";
            _migrateAccount(acc, address(v), key);

            bytes memory validSig = abi.encode(key, opHash);
            vm.expectRevert(AccountBase.InvalidCallData.selector);
            _validateOn(acc, "", 0, validSig, opHash);
            vm.expectRevert(AccountBase.InvalidCallData.selector);
            _validateOn(acc, abi.encodeCall(acc.removeSignedHash, (opHash)), 0, validSig, opHash);

            assertEq(_validateOn(acc, emptyBatchCd, 0, validSig, opHash), ERC4337Utils.SIG_VALIDATION_SUCCESS);
            assertEq(acc.isValidSignature(opHash, validSig), acc.isValidSignature.selector);
            assertEq(_validateOn(acc, emptyBatchCd, 0, hex"bad0", opHash), ERC4337Utils.SIG_VALIDATION_FAILED);
            assertEq(acc.isValidSignature(opHash, hex"bad0"), bytes4(0xffffffff));
            assertEq(
                _validateOn(acc, emptyBatchCd, 0, _signRaw(key0, opHash), opHash), ERC4337Utils.SIG_VALIDATION_FAILED
            );
            assertEq(acc.isValidSignature(opHash, _signRaw(key0, opHash)), bytes4(0xffffffff));
        }
    }

    function _freshAccount() internal returns (BunkerAccount acc) {
        BunkerAccount impl = new BunkerAccount();
        acc = BunkerAccount(
            payable(new ERC1967Proxy(
                    address(impl), abi.encodeCall(BunkerAccount.initialize, (vm.addr(key0), vm.addr(keyBackup0)))
                ))
        );
    }

    function _migrateAccount(BunkerAccount acc, address verifier, bytes memory key) internal {
        bytes32 h = keccak256(abi.encode("mig", address(acc), verifier, key));
        assertEq(
            _validateOn(
                acc,
                _migrationCallData(abi.encodePacked(verifier, key)),
                _signerNonce(vm.addr(key0), 0),
                _signRaw(key0, h),
                h
            ),
            ERC4337Utils.SIG_VALIDATION_SUCCESS
        );
    }

    function test_executePreservesERC7821AndUUPS() public {
        bytes memory emptyBatch = abi.encode(new Execution[](0));
        vm.expectRevert(abi.encodeWithSelector(OZAccount.AccountUnauthorized.selector, address(this)));
        account.execute(BATCH_MODE, emptyBatch);

        vm.prank(ep);
        vm.expectRevert(ERC7821.UnsupportedExecutionMode.selector);
        account.execute(LEGACY_OPDATA_MODE, "");

        // BATCH_OPDATA_MODE executes calls cleanly while carrying opData
        vm.prank(ep);
        account.execute(BATCH_OPDATA_MODE, abi.encode(_singleCall(address(0xCAFE), 0.1 ether, ""), hex"deadbeef"));
        assertEq(address(0xCAFE).balance, 0.1 ether);

        _execBatch(_singleCall(address(0xBEEF), 0.25 ether, ""));
        assertEq(address(0xBEEF).balance, 0.25 ether);

        // target == address(0) self-call works under plain BATCH_MODE
        bytes32 hashToApprove = keccak256("self-call");
        _execBatch(
            _singleCall(
                address(0), 0, abi.encodeCall(account.addSignedHash, (hashToApprove, uint48(block.timestamp + 100)))
            )
        );
        assertEq(account.isValidSignature(hashToApprove, ""), account.isValidSignature.selector);

        // EntryPoint cannot directly call admin/self-only functions (only validateUserOp and execute)
        MockERC7913Verifier v = new MockERC7913Verifier();
        bytes memory cred = abi.encodePacked(address(v), hex"01");
        vm.expectRevert(abi.encodeWithSelector(OZAccount.AccountUnauthorized.selector, address(this)));
        account.updatePostBunkerSigner(cred);

        vm.prank(ep);
        vm.expectRevert(abi.encodeWithSelector(OZAccount.AccountUnauthorized.selector, ep));
        account.updatePostBunkerSigner(cred);

        vm.prank(ep);
        vm.expectRevert(abi.encodeWithSelector(OZAccount.AccountUnauthorized.selector, ep));
        account.addSignedHash(hashToApprove, uint48(block.timestamp + 100));

        vm.prank(ep);
        vm.expectRevert(abi.encodeWithSelector(OZAccount.AccountUnauthorized.selector, ep));
        account.removeSignedHash(hashToApprove);

        // Self-call updatePostBunkerSigner still rejected in Bunker Mode
        vm.prank(address(account));
        vm.expectRevert(AccountBase.NotMigrated.selector);
        account.updatePostBunkerSigner(cred);

        // UUPS upgrade authorized only via self-call (not direct EntryPoint call)
        address newImpl = address(new BunkerAccount());
        vm.expectRevert(abi.encodeWithSelector(OZAccount.AccountUnauthorized.selector, address(this)));
        account.upgradeToAndCall(newImpl, "");
        vm.prank(ep);
        vm.expectRevert(abi.encodeWithSelector(OZAccount.AccountUnauthorized.selector, ep));
        account.upgradeToAndCall(newImpl, "");

        _execBatch(_singleCall(address(account), 0, abi.encodeCall(account.upgradeToAndCall, (newImpl, ""))));
        assertEq(address(uint160(uint256(vm.load(address(account), ERC1967Utils.IMPLEMENTATION_SLOT)))), newImpl);
    }

    function test_isValidSignature_bunkerHashOnlyExpiryRevocation() public {
        bytes32 h = keccak256("msg");

        vm.warp(0);
        assertEq(account.isValidSignature(h, ""), bytes4(0xffffffff));
        vm.warp(100);
        uint48 t0 = uint48(vm.getBlockTimestamp());

        vm.expectRevert(abi.encodeWithSelector(OZAccount.AccountUnauthorized.selector, address(this)));
        account.addSignedHash(h, t0 + 10);
        vm.expectRevert(abi.encodeWithSelector(OZAccount.AccountUnauthorized.selector, address(this)));
        account.removeSignedHash(h);

        Execution[] memory expiredCall =
            _singleCall(address(account), 0, abi.encodeCall(account.addSignedHash, (h, t0 - 1)));
        vm.expectRevert(OnchainSignature.ExpiredSignature.selector);
        _execBatch(expiredCall);

        assertEq(account.isValidSignature(h, _signRaw(key0, h)), bytes4(0xffffffff));

        _execBatch(_singleCall(address(account), 0, abi.encodeCall(account.addSignedHash, (h, t0 + 10))));
        assertEq(account.isValidSignature(h, ""), account.isValidSignature.selector);
        _execBatch(_singleCall(address(account), 0, abi.encodeCall(account.removeSignedHash, (h))));
        assertEq(account.isValidSignature(h, ""), bytes4(0xffffffff));

        _execBatch(_singleCall(address(account), 0, abi.encodeCall(account.addSignedHash, (h, t0 + 10))));
        vm.warp(t0 + 11);
        assertEq(account.isValidSignature(h, ""), bytes4(0xffffffff));
    }
}
