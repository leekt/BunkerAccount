// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {AccountBase} from "../src/AccountBase.sol";
import {LeanSphincsAccount} from "../src/LeanSphincsAccount.sol";
import {
    LEAN_SPHINCS_ACCOUNT_STORAGE_SLOT,
    LEAN_SPHINCS_PUBLIC_KEY_BYTES,
    LEAN_SPHINCS_SIGNATURE_BYTES
} from "../src/Constants.sol";
import {ILeanSphincs} from "kernel-7579-plugins/interfaces/ILeanSphincs.sol";
import {LeanSphincs} from "kernel-7579-plugins/utils/LeanSphincs.sol";
import {ERC7913LeanSphincsVerifier} from "kernel-7579-plugins/utils/ERC7913LeanSphincsVerifier.sol";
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

contract RevertingSphincsVerifier is ILeanSphincs {
    error Boom();

    function verify(bytes32, bytes32, bytes32, bytes32, bytes calldata) external pure returns (bool) {
        revert Boom();
    }
}

contract LeanSphincsAccountTest is Test {
    string private constant KAT = "test/fixtures/lean_sphincs_known_answer.hex";
    string private constant END_TO_END = "test/fixtures/lean_sphincs_end_to_end.hex";
    bytes32 private constant KAT_MESSAGE = 0x030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dc;
    bytes32 private constant DIGEST_1 = 0xb3bcea8a353c5c315afc44c79de9082a23f7064c529a28dd8ce79d25d98e7b4b;
    bytes32 private constant DIGEST_2 = 0x80168bcaf135e7bc5598f3155c7f462d631237f6db08cbdcd3ad0f7d8afe0d05;

    address ep = address(ERC4337Utils.ENTRYPOINT_V09);
    bytes32 constant BATCH_MODE = 0x0100000000000000000000000000000000000000000000000000000000000000;

    LeanSphincs verifier;
    LeanSphincs verifier2;
    ERC7913LeanSphincsVerifier erc7913Verifier;

    function setUp() public {
        verifier = new LeanSphincs();
        verifier2 = new LeanSphincs();
        erc7913Verifier = new ERC7913LeanSphincsVerifier(ILeanSphincs(address(verifier)));
    }

    function _kat() private returns (bytes memory pk, bytes memory signature) {
        pk = vm.parseBytes(string.concat("0x", vm.readLine(KAT)));
        signature = vm.parseBytes(string.concat("0x", vm.readLine(KAT)));
        vm.closeFile(KAT);
    }

    function _endToEnd() private returns (bytes memory pk, bytes memory first, bytes memory second) {
        pk = vm.parseBytes(string.concat("0x", vm.readLine(END_TO_END)));
        first = vm.parseBytes(string.concat("0x", vm.readLine(END_TO_END)));
        second = vm.parseBytes(string.concat("0x", vm.readLine(END_TO_END)));
        vm.closeFile(END_TO_END);
    }

    function _dummyPk() internal pure returns (bytes memory pk) {
        pk = new bytes(LEAN_SPHINCS_PUBLIC_KEY_BYTES);
        pk[0] = 0x11;
        pk[17] = 0x22;
        pk[18] = 0x33;
        pk[35] = 0x44;
    }

    function _deployAccount(bytes memory pk, address v) internal returns (LeanSphincsAccount acc) {
        LeanSphincsAccount impl = new LeanSphincsAccount();
        acc = LeanSphincsAccount(
            payable(new ERC1967Proxy(address(impl), abi.encodeCall(LeanSphincsAccount.initialize, (pk, v))))
        );
        vm.deal(address(acc), 1 ether);
    }

    function _validateWithCallData(LeanSphincsAccount acc, bytes memory callData, bytes memory sig, bytes32 opHash)
        internal
        returns (uint256)
    {
        PackedUserOperation memory op;
        op.sender = address(acc);
        op.callData = callData;
        op.signature = sig;
        vm.prank(ep);
        return acc.validateUserOp(op, opHash, 0);
    }

    function _validate(LeanSphincsAccount acc, bytes memory sig, bytes32 opHash) internal returns (uint256) {
        return _validateWithCallData(
            acc, abi.encodeCall(ERC7821.execute, (BATCH_MODE, abi.encode(new Execution[](0)))), sig, opHash
        );
    }

    function _execSingle(LeanSphincsAccount acc, address target, uint256 value, bytes memory data) internal {
        Execution[] memory calls = new Execution[](1);
        calls[0] = Execution(target, value, data);
        vm.prank(ep);
        acc.execute(BATCH_MODE, abi.encode(calls));
    }

    function test_storageSlotMatchesERC7201() public pure {
        bytes32 expected = keccak256(abi.encode(uint256(keccak256("bunker.storage.LeanSphincsAccount")) - 1))
            & ~bytes32(uint256(0xff));
        assertEq(LEAN_SPHINCS_ACCOUNT_STORAGE_SLOT, expected);
    }

    function test_verifierAndAdapterOnKnownAnswerAndEndToEndVectors() public {
        (bytes memory katPk, bytes memory katSig) = _kat();
        assertEq(katPk.length, LEAN_SPHINCS_PUBLIC_KEY_BYTES);
        assertEq(katSig.length, LEAN_SPHINCS_SIGNATURE_BYTES);
        assertEq(erc7913Verifier.verify(katPk, KAT_MESSAGE, katSig), IERC7913SignatureVerifier.verify.selector);
        assertEq(erc7913Verifier.verify(katPk, ~KAT_MESSAGE, katSig), bytes4(0xffffffff));
        assertEq(erc7913Verifier.verify(hex"1234", KAT_MESSAGE, katSig), bytes4(0xffffffff));
        assertEq(erc7913Verifier.verify(katPk, KAT_MESSAGE, hex"1234"), bytes4(0xffffffff));

        // Bit flip invalidates signature
        katSig[100] ^= bytes1(0x01);
        assertEq(erc7913Verifier.verify(katPk, KAT_MESSAGE, katSig), bytes4(0xffffffff));

        (bytes memory pk, bytes memory first, bytes memory second) = _endToEnd();
        assertEq(erc7913Verifier.verify(pk, DIGEST_1, first), IERC7913SignatureVerifier.verify.selector);
        assertEq(erc7913Verifier.verify(pk, DIGEST_2, second), IERC7913SignatureVerifier.verify.selector);
        assertEq(erc7913Verifier.verify(pk, DIGEST_2, first), bytes4(0xffffffff));
        assertEq(erc7913Verifier.verify(pk, DIGEST_1, second), bytes4(0xffffffff));
    }

    function test_initializeAndImplementationLocked() public {
        bytes memory dummyPk = _dummyPk();
        LeanSphincsAccount impl = new LeanSphincsAccount();
        vm.expectRevert(Initializable.InvalidInitialization.selector);
        impl.initialize(dummyPk, address(verifier));

        // Rejects wrong lengths (0, 32, 35, 37) and all-zero 36-byte key
        vm.expectRevert(LeanSphincsAccount.InvalidPublicKey.selector);
        new ERC1967Proxy(address(impl), abi.encodeCall(LeanSphincsAccount.initialize, ("", address(verifier))));
        vm.expectRevert(LeanSphincsAccount.InvalidPublicKey.selector);
        new ERC1967Proxy(
            address(impl), abi.encodeCall(LeanSphincsAccount.initialize, (new bytes(32), address(verifier)))
        );
        vm.expectRevert(LeanSphincsAccount.InvalidPublicKey.selector);
        new ERC1967Proxy(
            address(impl), abi.encodeCall(LeanSphincsAccount.initialize, (new bytes(36), address(verifier)))
        );
        vm.expectRevert(LeanSphincsAccount.InvalidPublicKey.selector);
        new ERC1967Proxy(
            address(impl), abi.encodeCall(LeanSphincsAccount.initialize, (new bytes(37), address(verifier)))
        );

        vm.expectRevert(LeanSphincsAccount.InvalidVerifier.selector);
        new ERC1967Proxy(address(impl), abi.encodeCall(LeanSphincsAccount.initialize, (dummyPk, address(0))));

        vm.expectRevert(LeanSphincsAccount.InvalidVerifier.selector);
        new ERC1967Proxy(address(impl), abi.encodeCall(LeanSphincsAccount.initialize, (dummyPk, address(0xCAFE))));

        // EIP-7702 front-running guard: an EOA with delegated code blocks external callers and allows self-init
        address delegatedEoa = makeAddr("delegatedEoa");
        vm.etch(delegatedEoa, address(impl).code);
        LeanSphincsAccount uninit = LeanSphincsAccount(payable(delegatedEoa));
        address attacker = makeAddr("attacker");
        vm.prank(attacker);
        vm.expectRevert(abi.encodeWithSelector(OZAccount.AccountUnauthorized.selector, attacker));
        uninit.initialize(dummyPk, address(verifier));

        vm.prank(delegatedEoa);
        uninit.initialize(dummyPk, address(verifier));
        assertEq(uninit.publicKey(), dummyPk);
    }

    function test_validateUserOpAndERC1271() public {
        (bytes memory pk, bytes memory first, bytes memory second) = _endToEnd();
        LeanSphincsAccount acc = _deployAccount(pk, address(verifier));

        assertEq(acc.publicKey(), pk);
        assertEq(acc.verifier(), address(verifier));

        // Verify publicKeyParts() matches left-aligned P(18B) and root(18B)
        (bytes32 pWord, bytes32 rootWord) = acc.publicKeyParts();
        bytes memory reconstructed = abi.encodePacked(bytes18(pWord), bytes18(rootWord));
        assertEq(reconstructed, pk);
        assertEq(uint112(uint256(pWord)), 0);
        assertEq(uint112(uint256(rootWord)), 0);

        // Non-ERC7821 execute callData reverts InvalidCallData
        vm.expectRevert(AccountBase.InvalidCallData.selector);
        _validateWithCallData(acc, "", first, DIGEST_1);
        vm.expectRevert(AccountBase.InvalidCallData.selector);
        _validateWithCallData(acc, abi.encodeCall(acc.updatePublicKey, (pk)), first, DIGEST_1);

        // validateUserOp accepts valid 5,646-byte signatures and rejects bad/dummy sigs
        assertEq(_validate(acc, first, DIGEST_1), ERC4337Utils.SIG_VALIDATION_SUCCESS);
        assertEq(_validate(acc, second, DIGEST_2), ERC4337Utils.SIG_VALIDATION_SUCCESS);
        assertEq(_validate(acc, first, DIGEST_2), ERC4337Utils.SIG_VALIDATION_FAILED);
        assertEq(_validate(acc, "", DIGEST_1), ERC4337Utils.SIG_VALIDATION_FAILED);
        assertEq(_validate(acc, new bytes(65), DIGEST_1), ERC4337Utils.SIG_VALIDATION_FAILED);

        // ERC-1271 verifies off-chain leanSPHINCS signatures directly
        assertEq(acc.isValidSignature(DIGEST_1, first), IERC1271.isValidSignature.selector);
        assertEq(acc.isValidSignature(DIGEST_2, second), IERC1271.isValidSignature.selector);
        assertEq(acc.isValidSignature(DIGEST_1, second), bytes4(0xffffffff));
        assertEq(acc.isValidSignature(DIGEST_1, ""), bytes4(0xffffffff));
    }

    function test_revertingVerifierReturnsFailed() public {
        RevertingSphincsVerifier rv = new RevertingSphincsVerifier();
        LeanSphincsAccount acc = _deployAccount(_dummyPk(), address(rv));
        bytes memory fakeSig = new bytes(LEAN_SPHINCS_SIGNATURE_BYTES);
        assertEq(_validate(acc, fakeSig, DIGEST_1), ERC4337Utils.SIG_VALIDATION_FAILED);
        assertEq(acc.isValidSignature(DIGEST_1, fakeSig), bytes4(0xffffffff));
    }

    function test_updateKeyVerifierExecuteAndUpgrade() public {
        (bytes memory pk1, bytes memory first,) = _endToEnd();
        (bytes memory pk2, bytes memory katSig) = _kat();
        LeanSphincsAccount acc = _deployAccount(pk1, address(verifier));

        // Unauthorized calls (including direct EntryPoint calls) revert
        vm.expectRevert(abi.encodeWithSelector(OZAccount.AccountUnauthorized.selector, address(this)));
        acc.updatePublicKey(pk2);
        vm.prank(ep);
        vm.expectRevert(abi.encodeWithSelector(OZAccount.AccountUnauthorized.selector, ep));
        acc.updatePublicKey(pk2);
        vm.expectRevert(abi.encodeWithSelector(OZAccount.AccountUnauthorized.selector, address(this)));
        acc.updateVerifier(address(verifier2));
        vm.prank(ep);
        vm.expectRevert(abi.encodeWithSelector(OZAccount.AccountUnauthorized.selector, ep));
        acc.updateVerifier(address(verifier2));
        vm.expectRevert(abi.encodeWithSelector(OZAccount.AccountUnauthorized.selector, address(this)));
        acc.execute(BATCH_MODE, abi.encode(new Execution[](0)));

        // Invalid updates revert (via self-call)
        vm.prank(address(acc));
        vm.expectRevert(LeanSphincsAccount.InvalidPublicKey.selector);
        acc.updatePublicKey(new bytes(36));
        vm.prank(address(acc));
        vm.expectRevert(LeanSphincsAccount.InvalidPublicKey.selector);
        acc.updatePublicKey(new bytes(32));
        vm.prank(address(acc));
        vm.expectRevert(LeanSphincsAccount.InvalidVerifier.selector);
        acc.updateVerifier(address(0));
        vm.prank(address(acc));
        vm.expectRevert(LeanSphincsAccount.InvalidVerifier.selector);
        acc.updateVerifier(address(0xCAFE));

        // Execute ETH transfer, rotate publicKey, rotate verifier
        _execSingle(acc, address(0xBEEF), 0.25 ether, "");
        assertEq(address(0xBEEF).balance, 0.25 ether);

        _execSingle(acc, address(acc), 0, abi.encodeCall(acc.updatePublicKey, (pk2)));
        assertEq(acc.publicKey(), pk2);
        assertEq(_validate(acc, first, DIGEST_1), ERC4337Utils.SIG_VALIDATION_FAILED);
        assertEq(_validate(acc, katSig, KAT_MESSAGE), ERC4337Utils.SIG_VALIDATION_SUCCESS);

        _execSingle(acc, address(acc), 0, abi.encodeCall(acc.updateVerifier, (address(verifier2))));
        assertEq(acc.verifier(), address(verifier2));
        assertEq(_validate(acc, katSig, KAT_MESSAGE), ERC4337Utils.SIG_VALIDATION_SUCCESS);

        // UUPS upgrade (self-only; direct EntryPoint call rejected)
        address newImpl = address(new LeanSphincsAccount());
        vm.expectRevert(abi.encodeWithSelector(OZAccount.AccountUnauthorized.selector, address(this)));
        acc.upgradeToAndCall(newImpl, "");
        vm.prank(ep);
        vm.expectRevert(abi.encodeWithSelector(OZAccount.AccountUnauthorized.selector, ep));
        acc.upgradeToAndCall(newImpl, "");
        _execSingle(acc, address(acc), 0, abi.encodeCall(acc.upgradeToAndCall, (newImpl, "")));
        assertEq(address(uint160(uint256(vm.load(address(acc), ERC1967Utils.IMPLEMENTATION_SLOT)))), newImpl);
    }

    function test_dualMode_migrateToERC7913AndOnchainHashes() public {
        (bytes memory pk1, bytes memory first,) = _endToEnd();
        (bytes memory pk2, bytes memory katSig) = _kat();
        LeanSphincsAccount acc = _deployAccount(pk1, address(verifier));

        assertEq(uint8(acc.authMode()), uint8(AccountBase.AuthMode.Primary));
        assertEq(acc.postBunkerSigner().length, 0);

        // On-chain approved hash works in Primary mode and survives migration to ERC7913 mode
        bytes32 approvedHash = keccak256("approved-before-migration");
        _execSingle(
            acc, address(acc), 0, abi.encodeCall(acc.addSignedHash, (approvedHash, uint48(block.timestamp + 100)))
        );
        assertEq(acc.isValidSignature(approvedHash, ""), IERC1271.isValidSignature.selector);

        // Rejects unauthorized / direct EntryPoint / empty-key / EOA migration
        bytes memory cred2 = abi.encodePacked(address(erc7913Verifier), pk2);
        vm.expectRevert(abi.encodeWithSelector(OZAccount.AccountUnauthorized.selector, address(this)));
        acc.migrateToERC7913(cred2);
        vm.prank(ep);
        vm.expectRevert(abi.encodeWithSelector(OZAccount.AccountUnauthorized.selector, ep));
        acc.migrateToERC7913(cred2);

        vm.prank(address(acc));
        vm.expectRevert(AccountBase.InvalidPostBunkerSigner.selector);
        acc.migrateToERC7913(abi.encodePacked(address(erc7913Verifier)));

        // Migrate LeanSphincsAccount from Primary -> ERC7913 mode (36-byte inline key!)
        _execSingle(acc, address(acc), 0, abi.encodeCall(acc.migrateToERC7913, (cred2)));
        assertEq(uint8(acc.authMode()), uint8(AccountBase.AuthMode.ERC7913));
        assertEq(acc.publicKey().length, 0);
        assertEq(acc.verifier(), address(0));
        assertEq(acc.postBunkerSigner(), cred2);

        // Primary-mode setters & re-migration now revert AlreadyMigrated
        vm.prank(address(acc));
        vm.expectRevert(AccountBase.AlreadyMigrated.selector);
        acc.updatePublicKey(pk1);
        vm.prank(address(acc));
        vm.expectRevert(AccountBase.AlreadyMigrated.selector);
        acc.updateVerifier(address(verifier2));
        vm.prank(address(acc));
        vm.expectRevert(AccountBase.AlreadyMigrated.selector);
        acc.migrateToERC7913(cred2);

        // Old primary key rejected; ERC-7913 credential validates both validateUserOp and ERC-1271; approved hash survives
        vm.expectRevert(AccountBase.InvalidCallData.selector);
        _validateWithCallData(acc, "", katSig, KAT_MESSAGE);
        assertEq(_validate(acc, first, DIGEST_1), ERC4337Utils.SIG_VALIDATION_FAILED);
        assertEq(_validate(acc, katSig, KAT_MESSAGE), ERC4337Utils.SIG_VALIDATION_SUCCESS);
        assertEq(acc.isValidSignature(KAT_MESSAGE, katSig), IERC1271.isValidSignature.selector);
        assertEq(acc.isValidSignature(approvedHash, ""), IERC1271.isValidSignature.selector);
    }
}
