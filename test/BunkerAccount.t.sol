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
    bytes32 constant REMOVED_OPDATA_MODE = 0x0100000000007821000100000000000000000000000000000000000000000000;
    bytes32 constant BUNKER_AUTH_TYPEHASH = keccak256("BunkerAuthorization(bytes32 userOpHash,bytes nextAuth)");
    uint256 constant MIGRATION_NONCE = uint256(uint192(1) << 191) << 64;

    BunkerAccount account;
    uint256 key0 = 0xA11CE;

    function setUp() public {
        BunkerAccount impl = new BunkerAccount();
        account = BunkerAccount(
            payable(new ERC1967Proxy(address(impl), abi.encodeCall(BunkerAccount.initialize, (vm.addr(key0)))))
        );
        vm.deal(address(account), 1 ether);
    }

    function _domainSeparator(BunkerAccount acc) internal view returns (bytes32) {
        (, string memory name, string memory version, uint256 chainId, address verifying,,) = acc.eip712Domain();
        return keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256(bytes(name)),
                keccak256(bytes(version)),
                chainId,
                verifying
            )
        );
    }

    function _signRaw(uint256 key, bytes32 hash) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, hash);
        return abi.encodePacked(r, s, v);
    }

    function _bunkerSig(BunkerAccount acc, uint256 key, bytes32 opHash, bytes memory nextAuth)
        internal
        view
        returns (bytes memory)
    {
        bytes32 structHash = keccak256(abi.encode(BUNKER_AUTH_TYPEHASH, opHash, keccak256(nextAuth)));
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", _domainSeparator(acc), structHash));
        return abi.encodePacked(_signRaw(key, digest), nextAuth);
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

    function _validateOp(uint256 nonce, bytes memory sig, bytes32 opHash) internal returns (uint256) {
        return _validateOn(account, "", nonce, sig, opHash);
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
        assertEq(account.postBunkerSigner().length, 0);
        assertEq(uint8(account.authMode()), uint8(AccountBase.AuthMode.Primary));

        BunkerAccount impl = new BunkerAccount();
        vm.expectRevert(Initializable.InvalidInitialization.selector);
        impl.initialize(address(this));

        vm.expectRevert(BunkerAccount.InvalidNewSigner.selector);
        new ERC1967Proxy(address(impl), abi.encodeCall(BunkerAccount.initialize, (address(0))));
    }

    function test_onlyStandardERC7821BatchModeSupported() public {
        assertTrue(account.supportsExecutionMode(BATCH_MODE));
        assertFalse(account.supportsExecutionMode(REMOVED_OPDATA_MODE));
        assertFalse(account.supportsExecutionMode(bytes32(0)));

        // Calling execute with removed opData mode reverts UnsupportedExecutionMode
        vm.prank(ep);
        vm.expectRevert(ERC7821.UnsupportedExecutionMode.selector);
        account.execute(REMOVED_OPDATA_MODE, abi.encode(new Execution[](0), abi.encodePacked(vm.addr(1))));
    }

    function test_unitRotateAndRejectsBadSigners() public {
        address s1 = vm.addr(1);
        bytes32 h1 = keccak256("op1");

        // Bare userOpHash ECDSA signature (without EIP-712 BunkerAuthorization wrapper) must fail
        assertEq(
            _validateOp(_rotateNonce(s1, 0), abi.encodePacked(_signRaw(key0, h1), s1), h1),
            ERC4337Utils.SIG_VALIDATION_FAILED
        );
        assertEq(account.signer(), vm.addr(key0));

        // Valid EIP-712 BunkerAuthorization succeeds
        assertEq(
            _validateOp(_rotateNonce(s1, 0), _bunkerSig(account, key0, h1, abi.encodePacked(s1)), h1),
            ERC4337Utils.SIG_VALIDATION_SUCCESS
        );
        assertEq(account.signer(), s1);
        assertEq(account.bootstrapSigner(), vm.addr(key0));

        // Zero, current (s1), and bootstrap (key0) are rejected as nextSigner
        bytes32 h2 = keccak256("op2");
        bytes memory zeroSig = _bunkerSig(account, 1, h2, abi.encodePacked(address(0)));
        bytes memory currSig = _bunkerSig(account, 1, h2, abi.encodePacked(s1));
        bytes memory bootSig = _bunkerSig(account, 1, h2, abi.encodePacked(vm.addr(key0)));

        vm.expectRevert(BunkerAccount.InvalidNewSigner.selector);
        _validateOp(_rotateNonce(address(0), 0), zeroSig, h2);

        vm.expectRevert(BunkerAccount.InvalidNewSigner.selector);
        _validateOp(_rotateNonce(s1, 0), currSig, h2);

        vm.expectRevert(BunkerAccount.InvalidNewSigner.selector);
        _validateOp(_rotateNonce(vm.addr(key0), 0), bootSig, h2);
    }

    function test_unitRejectsBadNoncesAndEmptyKeyMigration() public {
        address s1 = vm.addr(1);
        address s2 = vm.addr(2);
        bytes32 h = keccak256("nonce-op");
        bytes memory rotSig = _bunkerSig(account, key0, h, abi.encodePacked(s1));

        // Mismatched nonce key & nonzero sequence for rotation
        vm.expectRevert(BunkerAccount.InvalidNonce.selector);
        _validateOp(_rotateNonce(s2, 0), rotSig, h);

        vm.expectRevert(BunkerAccount.InvalidNonce.selector);
        _validateOp(_rotateNonce(s1, 1), rotSig, h);

        // Migration using rotation nonce key or nonzero seq rejected
        MockERC7913Verifier v = new MockERC7913Verifier();
        bytes memory migSig = _bunkerSig(account, key0, h, abi.encodePacked(address(v), hex"aa"));
        vm.expectRevert(BunkerAccount.InvalidNonce.selector);
        _validateOp(_rotateNonce(address(v), 0), migSig, h);

        vm.expectRevert(BunkerAccount.InvalidNonce.selector);
        _validateOp(MIGRATION_NONCE | 1, migSig, h);

        // Empty-key (20-byte) credential on MIGRATION_NONCE is parsed as 20-byte rotation -> InvalidNonce
        bytes memory emptyKeySig = _bunkerSig(account, key0, h, abi.encodePacked(address(v)));
        vm.expectRevert(BunkerAccount.InvalidNonce.selector);
        _validateOp(MIGRATION_NONCE, emptyKeySig, h);
    }

    function test_rejectsShortNextAuthAndTamperedSuffix() public {
        address s1 = vm.addr(1);
        bytes32 h = keccak256("next-auth-edge");
        uint256 nonce = _rotateNonce(s1, 0);

        // Signed nextAuth < 20 bytes reverts InvalidNextAuth
        bytes[] memory shorts = new bytes[](3);
        shorts[0] = "";
        shorts[1] = hex"1234";
        shorts[2] = new bytes(19);
        for (uint256 i; i < shorts.length; ++i) {
            bytes memory sig = _bunkerSig(account, key0, h, shorts[i]);
            vm.expectRevert(BunkerAccount.InvalidNextAuth.selector);
            _validateOp(nonce, sig, h);
        }

        // Swapping nextAuth invalidates the EIP-712 signature
        bytes memory validRot = _bunkerSig(account, key0, h, abi.encodePacked(s1));
        bytes memory ecdsaOnly = _slice65(validRot);
        assertEq(_validateOp(_rotateNonce(vm.addr(2), 0), abi.encodePacked(ecdsaOnly, vm.addr(2)), h), 1);
        assertEq(_validateOp(MIGRATION_NONCE, abi.encodePacked(ecdsaOnly, address(0x1234), hex"aa"), h), 1);
        assertEq(_validateOp(nonce, ecdsaOnly, h), 1);
    }

    function test_dummyAndMalformedSignaturesReturnFailed() public {
        address s1 = vm.addr(1);
        bytes32 h = keccak256("dummy-sig");
        uint256 rotNonce = _rotateNonce(s1, 0);

        // Short / 65-byte / 85-byte dummy signatures return SIG_VALIDATION_FAILED without reverting
        assertEq(_validateOp(rotNonce, "", h), ERC4337Utils.SIG_VALIDATION_FAILED);
        assertEq(_validateOp(rotNonce, hex"deadbeef", h), ERC4337Utils.SIG_VALIDATION_FAILED);
        assertEq(_validateOp(rotNonce, new bytes(65), h), ERC4337Utils.SIG_VALIDATION_FAILED);
        assertEq(
            _validateOp(rotNonce, abi.encodePacked(new bytes(65), address(0)), h), ERC4337Utils.SIG_VALIDATION_FAILED
        );
        assertEq(
            _validateOp(MIGRATION_NONCE, abi.encodePacked(new bytes(65), address(0), hex"aa"), h),
            ERC4337Utils.SIG_VALIDATION_FAILED
        );
        assertEq(account.signer(), vm.addr(key0));
        assertEq(account.postBunkerSigner().length, 0);
    }

    function test_rejectsBadPostBunkerVerifierOnMigration() public {
        bytes32 h = keccak256("bad-val");
        bytes memory zeroSig = _bunkerSig(account, key0, h, abi.encodePacked(address(0), hex"01"));
        bytes memory eoaSig = _bunkerSig(account, key0, h, abi.encodePacked(address(0xCAFE), hex"01"));

        vm.expectRevert(AccountBase.InvalidPostBunkerSigner.selector);
        _validateOp(MIGRATION_NONCE, zeroSig, h);

        vm.expectRevert(AccountBase.InvalidPostBunkerSigner.selector);
        _validateOp(MIGRATION_NONCE, eoaSig, h);
    }

    function test_erc7913VerifierReturnEdgeCases() public {
        bytes32 opHash = keccak256("check-7913");

        // 1. Wrong magic value rejected
        {
            BunkerAccount acc = _freshAccount();
            WrongMagicERC7913Verifier v = new WrongMagicERC7913Verifier();
            _migrateAccount(acc, address(v), hex"aa");
            assertEq(_validateOn(acc, "", 0, hex"1234", opHash), ERC4337Utils.SIG_VALIDATION_FAILED);
            assertEq(acc.isValidSignature(opHash, hex"1234"), bytes4(0xffffffff));
        }

        // 2. Reverting verifier rejected cleanly
        {
            BunkerAccount acc = _freshAccount();
            RevertingERC7913Verifier v = new RevertingERC7913Verifier();
            _migrateAccount(acc, address(v), hex"aa");
            assertEq(_validateOn(acc, "", 0, hex"1234", opHash), ERC4337Utils.SIG_VALIDATION_FAILED);
            assertEq(acc.isValidSignature(opHash, hex"1234"), bytes4(0xffffffff));
        }

        // 3. Malformed short return (< 32 bytes) rejected
        {
            BunkerAccount acc = _freshAccount();
            MalformedShortReturnVerifier v = new MalformedShortReturnVerifier();
            _migrateAccount(acc, address(v), hex"aa");
            assertEq(_validateOn(acc, "", 0, hex"1234", opHash), ERC4337Utils.SIG_VALIDATION_FAILED);
            assertEq(acc.isValidSignature(opHash, hex"1234"), bytes4(0xffffffff));
        }

        // 4. Malformed 32-byte return with dirty trailing bits rejected
        {
            BunkerAccount acc = _freshAccount();
            MalformedDirtyBitsReturnVerifier v = new MalformedDirtyBitsReturnVerifier();
            _migrateAccount(acc, address(v), hex"aa");
            assertEq(_validateOn(acc, "", 0, hex"1234", opHash), ERC4337Utils.SIG_VALIDATION_FAILED);
            assertEq(acc.isValidSignature(opHash, hex"1234"), bytes4(0xffffffff));
        }

        // 5. Correct magic value accepted over bare userOpHash; no Bunker suffix parsing; old ECDSA rejected
        {
            BunkerAccount acc = _freshAccount();
            MockERC7913Verifier v = new MockERC7913Verifier();
            bytes memory key = hex"c0ffee";
            _migrateAccount(acc, address(v), key);
            assertEq(_validateOn(acc, "", 0, abi.encode(key, opHash), opHash), ERC4337Utils.SIG_VALIDATION_SUCCESS);
            assertEq(acc.isValidSignature(opHash, abi.encode(key, opHash)), acc.isValidSignature.selector);
            assertEq(_validateOn(acc, "", 0, hex"bad0", opHash), ERC4337Utils.SIG_VALIDATION_FAILED);
            assertEq(acc.isValidSignature(opHash, hex"bad0"), bytes4(0xffffffff));
            // Old ECDSA signature (both raw and Bunker-formatted) rejected
            assertEq(_validateOn(acc, "", 0, _signRaw(key0, opHash), opHash), ERC4337Utils.SIG_VALIDATION_FAILED);
            assertEq(
                _validateOn(acc, "", 0, _bunkerSig(acc, key0, opHash, abi.encodePacked(vm.addr(1))), opHash),
                ERC4337Utils.SIG_VALIDATION_FAILED
            );
            assertEq(acc.isValidSignature(opHash, _signRaw(key0, opHash)), bytes4(0xffffffff));
        }
    }

    function _freshAccount() internal returns (BunkerAccount acc) {
        BunkerAccount impl = new BunkerAccount();
        acc = BunkerAccount(
            payable(new ERC1967Proxy(address(impl), abi.encodeCall(BunkerAccount.initialize, (vm.addr(key0)))))
        );
    }

    function _migrateAccount(BunkerAccount acc, address verifier, bytes memory key) internal {
        bytes32 h = keccak256(abi.encode("mig", address(acc), verifier, key));
        assertEq(
            _validateOn(acc, "", MIGRATION_NONCE, _bunkerSig(acc, key0, h, abi.encodePacked(verifier, key)), h),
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

        // target == address(0) self-call via standard ERC-7821 BATCH_MODE works
        bytes32 hashToApprove = keccak256("self-call");
        _execBatch(
            _singleCall(
                address(0), 0, abi.encodeCall(account.addSignedHash, (hashToApprove, uint48(block.timestamp + 100)))
            )
        );
        assertEq(account.isValidSignature(hashToApprove, ""), account.isValidSignature.selector);

        // updatePostBunkerSigner rejected in Bunker Mode & for unauthorized callers
        MockERC7913Verifier v = new MockERC7913Verifier();
        bytes memory cred = abi.encodePacked(address(v), hex"01");
        vm.expectRevert(abi.encodeWithSelector(OZAccount.AccountUnauthorized.selector, address(this)));
        account.updatePostBunkerSigner(cred);

        vm.prank(ep);
        vm.expectRevert(AccountBase.NotMigrated.selector);
        account.updatePostBunkerSigner(cred);

        // UUPS upgrade authorized only via EntryPoint or self
        address newImpl = address(new BunkerAccount());
        vm.expectRevert(abi.encodeWithSelector(OZAccount.AccountUnauthorized.selector, address(this)));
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

        // In Bunker Mode, off-chain ECDSA signatures from current signer are rejected by ERC-1271
        assertEq(account.isValidSignature(h, _signRaw(key0, h)), bytes4(0xffffffff));

        _execBatch(_singleCall(address(account), 0, abi.encodeCall(account.addSignedHash, (h, t0 + 10))));
        assertEq(account.isValidSignature(h, ""), account.isValidSignature.selector);
        _execBatch(_singleCall(address(account), 0, abi.encodeCall(account.removeSignedHash, (h))));
        assertEq(account.isValidSignature(h, ""), bytes4(0xffffffff));

        _execBatch(_singleCall(address(account), 0, abi.encodeCall(account.addSignedHash, (h, t0 + 10))));
        vm.warp(t0 + 11);
        assertEq(account.isValidSignature(h, ""), bytes4(0xffffffff));
    }

    function _slice65(bytes memory sig) internal pure returns (bytes memory out) {
        out = new bytes(65);
        for (uint256 i; i < 65; ++i) {
            out[i] = sig[i];
        }
    }
}
