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
    bytes32 constant BATCH_OPDATA_MODE = 0x0100000000007821000100000000000000000000000000000000000000000000;
    uint256 constant MIGRATION_NONCE = uint256(uint192(1) << 191) << 64;

    BunkerAccount account;
    uint256 key0 = 0xA11CE;
    address emergency0 = makeAddr("emergency0");

    function setUp() public {
        BunkerAccount impl = new BunkerAccount();
        account = BunkerAccount(
            payable(new ERC1967Proxy(
                    address(impl), abi.encodeCall(BunkerAccount.initialize, (vm.addr(key0), emergency0))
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

    function _opDataCallData(Execution[] memory calls, bytes memory opData) internal pure returns (bytes memory) {
        return abi.encodeCall(ERC7821.execute, (BATCH_OPDATA_MODE, abi.encode(calls, opData)));
    }

    function _rotateCallData(Execution[] memory calls, address nextSigner) internal pure returns (bytes memory) {
        return _opDataCallData(calls, abi.encodePacked(nextSigner));
    }

    function _migrateCallData(Execution[] memory calls, address verifier, bytes memory key)
        internal
        pure
        returns (bytes memory)
    {
        return _opDataCallData(calls, abi.encodePacked(verifier, key));
    }

    function _rotateNonce(address nextSigner, uint64 seq) internal pure returns (uint256) {
        return (uint256(uint160(nextSigner)) << 64) | uint256(seq);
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

    function test_storageSlotsMatchERC7201() public pure {
        bytes32 expectedBase =
            keccak256(abi.encode(uint256(keccak256("bunker.storage.AccountBase")) - 1)) & ~bytes32(uint256(0xff));
        bytes32 expectedBunker =
            keccak256(abi.encode(uint256(keccak256("bunker.storage.BunkerAccount")) - 1)) & ~bytes32(uint256(0xff));
        bytes32 expectedOnchain =
            keccak256(abi.encode(uint256(keccak256("bunker.storage.OnchainSig")) - 1)) & ~bytes32(uint256(0xff));
        assertEq(ACCOUNT_BASE_STORAGE_SLOT, expectedBase);
        assertEq(BUNKER_ACCOUNT_STORAGE_SLOT, expectedBunker);
        assertEq(ONCHAIN_SIG_STORAGE_SLOT, expectedOnchain);
    }

    function test_initializeAndImplementationLocked() public {
        assertEq(account.signer(), vm.addr(key0));
        assertEq(account.bootstrapSigner(), vm.addr(key0));
        assertEq(account.emergencySigner(), emergency0);
        assertEq(account.postBunkerSigner().length, 0);
        assertEq(uint8(account.authMode()), uint8(AccountBase.AuthMode.Primary));

        BunkerAccount impl = new BunkerAccount();
        vm.expectRevert(Initializable.InvalidInitialization.selector);
        impl.initialize(address(this), address(0));

        vm.expectRevert(BunkerAccount.InvalidNewSigner.selector);
        new ERC1967Proxy(address(impl), abi.encodeCall(BunkerAccount.initialize, (address(0), address(0))));

        vm.expectRevert(BunkerAccount.InvalidNewSigner.selector);
        new ERC1967Proxy(address(impl), abi.encodeCall(BunkerAccount.initialize, (vm.addr(key0), vm.addr(key0))));

        // EIP-7702 front-running guard: an EOA with delegated code (empty storage, code.length > 0)
        // blocks external callers and allows self-initialization (`msg.sender == address(this)`).
        address delegatedEoa = makeAddr("delegatedEoa");
        vm.etch(delegatedEoa, address(impl).code);
        BunkerAccount uninit = BunkerAccount(payable(delegatedEoa));
        address attacker = makeAddr("attacker");
        vm.prank(attacker);
        vm.expectRevert(abi.encodeWithSelector(OZAccount.AccountUnauthorized.selector, attacker));
        uninit.initialize(attacker, address(0));

        vm.prank(delegatedEoa);
        uninit.initialize(vm.addr(key0), address(0));
        assertEq(uninit.signer(), vm.addr(key0));
        assertEq(uninit.emergencySigner(), address(0));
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

    function test_supportsExecutionMode() public view {
        assertTrue(account.supportsExecutionMode(BATCH_MODE));
        assertTrue(account.supportsExecutionMode(BATCH_OPDATA_MODE));
        assertFalse(account.supportsExecutionMode(bytes32(uint256(BATCH_MODE) | 1)));
        assertFalse(account.supportsExecutionMode(bytes32(uint256(BATCH_OPDATA_MODE) | 1)));
        assertFalse(account.supportsExecutionMode(bytes32(0)));
    }

    function test_unitRotateAndRejectsBadSigners() public {
        Execution[] memory empty = new Execution[](0);
        address s1 = vm.addr(1);
        bytes32 h1 = keccak256("op1");

        assertEq(
            _validateOp(_rotateCallData(empty, s1), _rotateNonce(s1, 0), _signRaw(key0, h1), h1),
            ERC4337Utils.SIG_VALIDATION_SUCCESS
        );
        assertEq(account.signer(), s1);
        assertEq(account.bootstrapSigner(), vm.addr(key0));

        // Zero, current (s1), bootstrap (key0), and emergency signer are rejected as nextSigner
        bytes32 h2 = keccak256("op2");
        bytes memory zeroCd = _rotateCallData(empty, address(0));
        bytes memory currCd = _rotateCallData(empty, s1);
        bytes memory bootCd = _rotateCallData(empty, vm.addr(key0));
        bytes memory emergCd = _rotateCallData(empty, emergency0);
        bytes memory sig1 = _signRaw(1, h2);

        vm.expectRevert(BunkerAccount.InvalidNewSigner.selector);
        _validateOp(zeroCd, _rotateNonce(address(0), 0), sig1, h2);

        vm.expectRevert(BunkerAccount.InvalidNewSigner.selector);
        _validateOp(currCd, _rotateNonce(s1, 0), sig1, h2);

        vm.expectRevert(BunkerAccount.InvalidNewSigner.selector);
        _validateOp(bootCd, _rotateNonce(vm.addr(key0), 0), sig1, h2);

        vm.expectRevert(BunkerAccount.InvalidNewSigner.selector);
        _validateOp(emergCd, _rotateNonce(emergency0, 0), sig1, h2);
    }

    function test_unitRejectsBadNoncesAndEmptyKeyMigration() public {
        Execution[] memory empty = new Execution[](0);
        address s1 = vm.addr(1);
        address s2 = vm.addr(2);
        bytes32 h = keccak256("nonce-op");
        bytes memory sig = _signRaw(key0, h);
        bytes memory rotCd = _rotateCallData(empty, s1);

        vm.expectRevert(BunkerAccount.InvalidNonce.selector);
        _validateOp(rotCd, _rotateNonce(s2, 0), sig, h);

        vm.expectRevert(BunkerAccount.InvalidNonce.selector);
        _validateOp(rotCd, _rotateNonce(s1, 1), sig, h);

        MockERC7913Verifier v = new MockERC7913Verifier();
        bytes memory migCd = _migrateCallData(empty, address(v), hex"aa");
        vm.expectRevert(BunkerAccount.InvalidNonce.selector);
        _validateOp(migCd, _rotateNonce(address(v), 0), sig, h);

        vm.expectRevert(BunkerAccount.InvalidNonce.selector);
        _validateOp(migCd, MIGRATION_NONCE | 1, sig, h);

        // Empty-key (20-byte) credential on MIGRATION_NONCE is parsed as 20-byte rotation -> InvalidNonce
        bytes memory emptyKeyMigCd = _migrateCallData(empty, address(v), "");
        vm.expectRevert(BunkerAccount.InvalidNonce.selector);
        _validateOp(emptyKeyMigCd, MIGRATION_NONCE, sig, h);
    }

    function test_rejectsMalformedAndAmbiguousEncodings() public {
        Execution[] memory empty = new Execution[](0);
        address s1 = vm.addr(1);
        bytes32 h = keccak256("bad-enc");
        bytes memory sig = _signRaw(key0, h);
        uint256 nonce = _rotateNonce(s1, 0);

        {
            vm.expectRevert(AccountBase.InvalidCallData.selector);
            _validateOp("", nonce, sig, h);

            vm.expectRevert(AccountBase.InvalidCallData.selector);
            _validateOp(hex"123456", nonce, sig, h);

            vm.expectRevert(AccountBase.InvalidCallData.selector);
            _validateOp(hex"deadbeef", nonce, sig, h);

            bytes memory addHashCd = abi.encodeCall(account.addSignedHash, (h, uint48(block.timestamp + 10)));
            vm.expectRevert(AccountBase.InvalidCallData.selector);
            _validateOp(addHashCd, nonce, sig, h);

            bytes memory plainBatchCd = abi.encodeCall(ERC7821.execute, (BATCH_MODE, abi.encode(empty)));
            vm.expectRevert(BunkerAccount.InvalidNextAuth.selector);
            _validateOp(plainBatchCd, nonce, sig, h);
        }

        {
            bytes memory trailingOuter = abi.encodePacked(_rotateCallData(empty, s1), bytes32(0));
            vm.expectRevert(BunkerAccount.InvalidNextAuth.selector);
            _validateOp(trailingOuter, nonce, sig, h);

            bytes memory badOffset =
                abi.encodePacked(ERC7821.execute.selector, BATCH_OPDATA_MODE, uint256(0x60), uint256(0), uint256(0));
            vm.expectRevert(BunkerAccount.InvalidNextAuth.selector);
            _validateOp(badOffset, nonce, sig, h);

            bytes memory paddedCallData = abi.encodePacked(
                ERC7821.execute.selector,
                BATCH_OPDATA_MODE,
                uint256(0x40),
                uint256(1),
                bytes1(0xaa),
                bytes31(uint248(1))
            );
            vm.expectRevert(BunkerAccount.InvalidNextAuth.selector);
            _validateOp(paddedCallData, nonce, sig, h);
        }

        {
            // Non-canonical inner executionData: trailing bytes, dirty opData padding, dirty target bits, bad inner callData offset
            bytes memory execData = abi.encode(empty, abi.encodePacked(s1));
            bytes memory trailingExecData = abi.encodePacked(execData, bytes32(0));
            bytes memory trailingExecCd = abi.encodeCall(ERC7821.execute, (BATCH_OPDATA_MODE, trailingExecData));
            vm.expectRevert(BunkerAccount.InvalidExecutionData.selector);
            _validateOp(trailingExecCd, nonce, sig, h);

            vm.prank(ep);
            vm.expectRevert(BunkerAccount.InvalidExecutionData.selector);
            account.execute(BATCH_OPDATA_MODE, trailingExecData);

            // Dirty padding on opData (20 bytes + non-zero trailing byte)
            bytes memory dirtyOpPad = abi.encode(empty, abi.encodePacked(s1));
            dirtyOpPad[dirtyOpPad.length - 1] = 0x01;
            vm.expectRevert(BunkerAccount.InvalidExecutionData.selector);
            _validateOp(abi.encodeCall(ERC7821.execute, (BATCH_OPDATA_MODE, dirtyOpPad)), nonce, sig, h);

            // Dirty upper 96 bits on Execution.target
            bytes memory dirtyTarget = abi.encode(_singleCall(address(0xBEEF), 0, hex"1234"), abi.encodePacked(s1));
            // layout: [0x00]=0x40, [0x20]=opOff, [0x40]=count(1), [0x60]=elemOff(0x20), [0x80]=target
            dirtyTarget[0x80] = 0x01;
            vm.expectRevert(BunkerAccount.InvalidExecutionData.selector);
            _validateOp(abi.encodeCall(ERC7821.execute, (BATCH_OPDATA_MODE, dirtyTarget)), nonce, sig, h);

            // Dirty padding on Execution.callData
            bytes memory dirtyCdPad = abi.encode(_singleCall(address(0xBEEF), 0, hex"1234"), abi.encodePacked(s1));
            // [0x80]=target, [0xa0]=value, [0xc0]=0x60, [0xe0]=cdLen(2), [0x100..0x11f]=0x1234 || 00..00
            dirtyCdPad[0x11f] = 0x01;
            vm.expectRevert(BunkerAccount.InvalidExecutionData.selector);
            _validateOp(abi.encodeCall(ERC7821.execute, (BATCH_OPDATA_MODE, dirtyCdPad)), nonce, sig, h);
        }

        {
            bytes[] memory shortOpData = new bytes[](3);
            shortOpData[0] = "";
            shortOpData[1] = hex"1234";
            shortOpData[2] = new bytes(19);

            for (uint256 i; i < shortOpData.length; ++i) {
                bytes memory badExec = abi.encode(empty, shortOpData[i]);
                bytes memory cd = abi.encodeCall(ERC7821.execute, (BATCH_OPDATA_MODE, badExec));
                vm.expectRevert(BunkerAccount.InvalidNextAuth.selector);
                _validateOp(cd, nonce, sig, h);
            }
        }
    }

    function test_dummyAndMalformedSignaturesReturnFailed() public {
        Execution[] memory empty = new Execution[](0);
        address s1 = vm.addr(1);
        MockERC7913Verifier v = new MockERC7913Verifier();
        bytes32 h = keccak256("dummy-sig");

        bytes memory rotCd = _rotateCallData(empty, s1);
        uint256 rotNonce = _rotateNonce(s1, 0);
        assertEq(_validateOp(rotCd, rotNonce, "", h), ERC4337Utils.SIG_VALIDATION_FAILED);
        assertEq(_validateOp(rotCd, rotNonce, hex"deadbeef", h), ERC4337Utils.SIG_VALIDATION_FAILED);
        assertEq(_validateOp(rotCd, rotNonce, new bytes(65), h), ERC4337Utils.SIG_VALIDATION_FAILED);
        assertEq(account.signer(), vm.addr(key0));

        bytes memory migCd = _migrateCallData(empty, address(v), hex"c0ffee");
        assertEq(_validateOp(migCd, MIGRATION_NONCE, new bytes(65), h), ERC4337Utils.SIG_VALIDATION_FAILED);
        assertEq(account.postBunkerSigner().length, 0);
    }

    function test_rejectsBadPostBunkerVerifierOnMigration() public {
        Execution[] memory empty = new Execution[](0);
        bytes32 h = keccak256("bad-val");
        bytes memory sig = _signRaw(key0, h);
        bytes memory zeroCd = _migrateCallData(empty, address(0), hex"01");
        bytes memory eoaCd = _migrateCallData(empty, address(0xCAFE), hex"01");

        vm.expectRevert(AccountBase.InvalidPostBunkerSigner.selector);
        _validateOp(zeroCd, MIGRATION_NONCE, sig, h);

        vm.expectRevert(AccountBase.InvalidPostBunkerSigner.selector);
        _validateOp(eoaCd, MIGRATION_NONCE, sig, h);
    }

    function test_erc7913VerifierReturnEdgeCases() public {
        bytes32 opHash = keccak256("check-7913");
        bytes memory emptyBatchCd = _batchCallData(new Execution[](0));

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

            // Post-Bunker validation also enforces ERC-7821 execute selector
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
                    address(impl), abi.encodeCall(BunkerAccount.initialize, (vm.addr(key0), emergency0))
                ))
        );
    }

    function _migrateAccount(BunkerAccount acc, address verifier, bytes memory key) internal {
        bytes32 h = keccak256(abi.encode("mig", address(acc), verifier, key));
        assertEq(
            _validateOn(
                acc, _migrateCallData(new Execution[](0), verifier, key), MIGRATION_NONCE, _signRaw(key0, h), h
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
        account.execute(bytes32(uint256(1)), "");

        _execBatch(_singleCall(address(0xBEEF), 0.25 ether, ""));
        assertEq(address(0xBEEF).balance, 0.25 ether);

        // BATCH_OPDATA_MODE with empty opData and target == address(0) self-call works
        bytes32 hashToApprove = keccak256("self-call");
        Execution[] memory calls = _singleCall(
            address(0), 0, abi.encodeCall(account.addSignedHash, (hashToApprove, uint48(block.timestamp + 100)))
        );
        vm.prank(ep);
        account.execute(BATCH_OPDATA_MODE, abi.encode(calls, ""));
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
