// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {BunkerAccount, BUNKER_ACCOUNT_STORAGE_SLOT} from "../src/BunkerAccount.sol";
import {OnchainSignature, ONCHAIN_SIG_STORAGE_SLOT} from "../src/OnchainSignature.sol";
import {Account as OZAccount} from "@openzeppelin/contracts/account/Account.sol";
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
        return keccak256(abi.encode(key, hash)) == keccak256(sig)
            ? IERC7913SignatureVerifier.verify.selector
            : bytes4(0xffffffff);
    }
}

contract MockERC1271Signer is IERC1271 {
    function isValidSignature(bytes32 hash, bytes calldata sig) external pure returns (bytes4) {
        return keccak256(abi.encode(hash)) == keccak256(sig) ? IERC1271.isValidSignature.selector : bytes4(0xffffffff);
    }
}

contract RevertingTarget {
    error Boom();

    function fail() external pure {
        revert Boom();
    }
}

/// @dev Minimal two-phase EntryPoint harness (validate -> execute, catching execution reverts)
contract MiniEntryPoint {
    function handleOp(PackedUserOperation calldata op, bytes32 opHash, uint256 missingFunds)
        external
        returns (uint256 validationData, bool execSuccess)
    {
        validationData = BunkerAccount(payable(op.sender)).validateUserOp(op, opHash, missingFunds);
        if (validationData != ERC4337Utils.SIG_VALIDATION_SUCCESS) return (validationData, false);
        (execSuccess,) = op.sender.call(op.callData);
    }

    receive() external payable {}
}

contract BunkerAccountTest is Test {
    address ep = address(ERC4337Utils.ENTRYPOINT_V09);
    bytes32 constant BATCH_MODE = bytes32(bytes1(0x01));
    uint8 constant MODE_ROTATE_SIGNER = 0x00;
    uint8 constant MODE_UPDATE_VALIDATOR = 0x01;

    BunkerAccount account;
    uint256 key0 = 0xA11CE;

    function setUp() public {
        BunkerAccount impl = new BunkerAccount();
        account = BunkerAccount(
            payable(new ERC1967Proxy(address(impl), abi.encodeCall(BunkerAccount.initialize, (vm.addr(key0)))))
        );
        vm.deal(address(account), 1 ether);
    }

    function _domainSeparator() internal view returns (bytes32) {
        (, string memory name, string memory version, uint256 chainId, address verifying,,) = account.eip712Domain();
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

    function _sign(uint256 key, bytes32 structHash) internal view returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) =
            vm.sign(key, keccak256(abi.encodePacked("\x19\x01", _domainSeparator(), structHash)));
        return abi.encodePacked(r, s, v);
    }

    function _rotateSig(uint256 key, bytes32 opHash, address newSigner) internal view returns (bytes memory) {
        bytes32 sh =
            keccak256(abi.encode(keccak256("BunkerMode(bytes32 userOpHash,address newSigner)"), opHash, newSigner));
        return abi.encodePacked(_sign(key, sh), MODE_ROTATE_SIGNER, newSigner);
    }

    function _migrateSig(uint256 key, bytes32 opHash, bytes memory newValidator) internal view returns (bytes memory) {
        bytes32 sh = keccak256(
            abi.encode(
                keccak256("UpdateValidator(bytes32 userOpHash,bytes validator)"), opHash, keccak256(newValidator)
            )
        );
        return abi.encodePacked(_sign(key, sh), MODE_UPDATE_VALIDATOR, newValidator);
    }

    function _validate(bytes memory sig, bytes32 opHash) internal returns (uint256) {
        PackedUserOperation memory op;
        op.signature = sig;
        vm.prank(ep);
        return account.validateUserOp(op, opHash, 0);
    }

    function _call(address target, uint256 value, bytes memory data) internal {
        Execution[] memory calls = new Execution[](1);
        calls[0] = Execution(target, value, data);
        vm.prank(ep);
        account.execute(BATCH_MODE, abi.encode(calls));
    }

    function test_storageSlotsMatchERC7201() public pure {
        bytes32 expectedBunker =
            keccak256(abi.encode(uint256(keccak256("bunker.storage.BunkerAccount")) - 1)) & ~bytes32(uint256(0xff));
        bytes32 expectedOnchain =
            keccak256(abi.encode(uint256(keccak256("bunker.storage.OnchainSig")) - 1)) & ~bytes32(uint256(0xff));
        assertEq(BUNKER_ACCOUNT_STORAGE_SLOT, expectedBunker);
        assertEq(ONCHAIN_SIG_STORAGE_SLOT, expectedOnchain);
    }

    function test_rotateSigner() public {
        address s1 = vm.addr(1);
        assertEq(_validate(_rotateSig(key0, bytes32(uint256(7)), s1), bytes32(uint256(7))), 0);
        assertEq(account.signer(), s1);
        // old key is dead
        assertEq(_validate(_rotateSig(key0, bytes32(uint256(8)), vm.addr(2)), bytes32(uint256(8))), 1);
        // sig is bound to newSigner: swapping it fails
        bytes memory sig = _rotateSig(1, bytes32(uint256(8)), vm.addr(2));
        assertEq(_validate(abi.encodePacked(_slice65(sig), MODE_ROTATE_SIGNER, vm.addr(3)), bytes32(uint256(8))), 1);
        assertEq(_validate(sig, bytes32(uint256(8))), 0);
        assertEq(account.signer(), vm.addr(2));
    }

    function test_rejectsBadNewSigner() public {
        bytes memory sameSigner = _rotateSig(key0, bytes32(0), vm.addr(key0));
        bytes memory zeroSigner = _rotateSig(key0, bytes32(0), address(0));
        vm.expectRevert(BunkerAccount.InvalidNewSigner.selector);
        _validate(sameSigner, bytes32(0));
        vm.expectRevert(BunkerAccount.InvalidNewSigner.selector);
        _validate(zeroSigner, bytes32(0));
    }

    function test_malformedAndDummySignaturesReturnFailed() public {
        bytes32 opHash = bytes32(uint256(42));
        // short / standard 65-byte dummy signatures return SIG_VALIDATION_FAILED instead of panicking or reverting
        assertEq(_validate("", opHash), ERC4337Utils.SIG_VALIDATION_FAILED);
        assertEq(_validate(hex"deadbeef", opHash), ERC4337Utils.SIG_VALIDATION_FAILED);
        assertEq(_validate(new bytes(65), opHash), ERC4337Utils.SIG_VALIDATION_FAILED);

        // 86-byte dummy sig with zero or current signer returns SIG_VALIDATION_FAILED (safe for gas estimation)
        bytes memory dummy65 = new bytes(65);
        assertEq(
            _validate(abi.encodePacked(dummy65, MODE_ROTATE_SIGNER, address(0)), opHash),
            ERC4337Utils.SIG_VALIDATION_FAILED
        );
        assertEq(
            _validate(abi.encodePacked(dummy65, MODE_ROTATE_SIGNER, vm.addr(key0)), opHash),
            ERC4337Utils.SIG_VALIDATION_FAILED
        );

        // wrong extData length for rotate mode
        assertEq(
            _validate(abi.encodePacked(dummy65, MODE_ROTATE_SIGNER, hex"1234"), opHash),
            ERC4337Utils.SIG_VALIDATION_FAILED
        );
        assertEq(
            _validate(abi.encodePacked(dummy65, MODE_ROTATE_SIGNER, vm.addr(1), hex"ff"), opHash),
            ERC4337Utils.SIG_VALIDATION_FAILED
        );

        // short extData for migrate mode & dummy sig migrating to address(0)
        assertEq(
            _validate(abi.encodePacked(dummy65, MODE_UPDATE_VALIDATOR, hex"1234"), opHash),
            ERC4337Utils.SIG_VALIDATION_FAILED
        );
        assertEq(
            _validate(abi.encodePacked(dummy65, MODE_UPDATE_VALIDATOR, address(0)), opHash),
            ERC4337Utils.SIG_VALIDATION_FAILED
        );

        // unknown mode
        assertEq(
            _validate(abi.encodePacked(dummy65, uint8(0x02), vm.addr(1)), opHash), ERC4337Utils.SIG_VALIDATION_FAILED
        );
    }

    function test_migrateERC7913Verifier() public {
        MockERC7913Verifier v = new MockERC7913Verifier();
        bytes memory key = hex"c0ffee";
        bytes memory val = abi.encodePacked(address(v), key);
        bytes32 opHash = bytes32(uint256(9));

        assertEq(_validate(_migrateSig(key0, opHash, val), opHash), 0);
        assertEq(account.validator(), val);
        assertEq(account.signer(), address(0));

        // cannot re-initialize after migration
        vm.expectRevert(Initializable.InvalidInitialization.selector);
        account.initialize(address(this));

        // delegated through ERC-7913 verifier
        assertEq(_validate(abi.encode(key, opHash), opHash), 0);
        assertEq(_validate(hex"00", opHash), 1);
    }

    function test_migrateERC7913AddressSigner() public {
        // 20-byte ERC-7913 signer delegates via ERC-1271 (or ECDSA for EOA)
        MockERC1271Signer s = new MockERC1271Signer();
        bytes memory val = abi.encodePacked(address(s));
        bytes32 opHash = bytes32(uint256(10));

        assertEq(_validate(_migrateSig(key0, opHash, val), opHash), 0);
        assertEq(account.validator(), val);
        assertEq(account.signer(), address(0));
        assertEq(_validate(abi.encode(opHash), opHash), 0);
        assertEq(_validate(hex"dead", opHash), 1);
    }

    function test_rejectsBadValidatorMigration() public {
        bytes32 opHash = bytes32(uint256(11));
        bytes memory zeroVal = _migrateSig(key0, opHash, abi.encodePacked(address(0), hex"01"));
        bytes memory zeroAddr = _migrateSig(key0, opHash, abi.encodePacked(address(0)));
        bytes memory eoaVerifier = _migrateSig(key0, opHash, abi.encodePacked(address(0xCAFE), hex"01"));

        vm.expectRevert(BunkerAccount.InvalidValidator.selector);
        _validate(zeroVal, opHash);
        vm.expectRevert(BunkerAccount.InvalidValidator.selector);
        _validate(zeroAddr, opHash);
        vm.expectRevert(BunkerAccount.InvalidValidator.selector);
        _validate(eoaVerifier, opHash);

        // signer remains intact
        assertEq(account.signer(), vm.addr(key0));
        assertEq(account.validator().length, 0);
    }

    function test_updateValidatorPostMigration() public {
        MockERC7913Verifier v1 = new MockERC7913Verifier();
        MockERC7913Verifier v2 = new MockERC7913Verifier();
        bytes memory val1 = abi.encodePacked(address(v1), hex"aa");
        bytes memory val2 = abi.encodePacked(address(v2), hex"bb");
        bytes32 opHash = bytes32(uint256(12));

        assertEq(_validate(_migrateSig(key0, opHash, val1), opHash), 0);

        // unauthorized caller rejected
        vm.expectRevert(abi.encodeWithSelector(OZAccount.AccountUnauthorized.selector, address(this)));
        account.updateValidator(val2);

        // invalid validators rejected
        vm.expectRevert(BunkerAccount.InvalidValidator.selector);
        _call(address(account), 0, abi.encodeCall(account.updateValidator, (hex"1234")));
        vm.expectRevert(BunkerAccount.InvalidValidator.selector);
        _call(address(account), 0, abi.encodeCall(account.updateValidator, (abi.encodePacked(address(0), hex"bb"))));
        vm.expectRevert(BunkerAccount.InvalidValidator.selector);
        _call(
            address(account), 0, abi.encodeCall(account.updateValidator, (abi.encodePacked(address(0xCAFE), hex"bb")))
        );

        // rotate ERC-7913 validator & key without UUPS upgrade
        _call(address(account), 0, abi.encodeCall(account.updateValidator, (val2)));
        assertEq(account.validator(), val2);
        assertEq(_validate(abi.encode(bytes(hex"aa"), opHash), opHash), 1);
        assertEq(_validate(abi.encode(bytes(hex"bb"), opHash), opHash), 0);
    }

    function test_updateValidatorFromBunkerModeClearsSigner() public {
        MockERC7913Verifier v = new MockERC7913Verifier();
        bytes memory val = abi.encodePacked(address(v), hex"1234");
        _call(address(account), 0, abi.encodeCall(account.updateValidator, (val)));
        assertEq(account.signer(), address(0));
        assertEq(account.validator(), val);
    }

    function test_isValidSignature_onchainAndPostMigration() public {
        bytes32 h = keccak256("msg");

        // timestamp == 0 edge case must not treat unset entries as valid
        vm.warp(0);
        assertEq(account.isValidSignature(h, ""), bytes4(0xffffffff));
        vm.warp(100);
        uint48 t0 = uint48(vm.getBlockTimestamp());

        // unauthorized calls revert
        vm.expectRevert(abi.encodeWithSelector(OZAccount.AccountUnauthorized.selector, address(this)));
        account.addSignedHash(h, t0 + 10);
        vm.expectRevert(abi.encodeWithSelector(OZAccount.AccountUnauthorized.selector, address(this)));
        account.removeSignedHash(h);

        // expired validUntil reverts
        vm.expectRevert(OnchainSignature.ExpiredSignature.selector);
        _call(address(account), 0, abi.encodeCall(account.addSignedHash, (h, t0 - 1)));

        // in bunker mode, non-empty signatures still fail for unapproved hashes
        assertEq(account.isValidSignature(h, hex"1234"), bytes4(0xffffffff));

        // approve, verify, remove, re-approve and expire
        _call(address(account), 0, abi.encodeCall(account.addSignedHash, (h, t0 + 10)));
        assertEq(account.isValidSignature(h, ""), account.isValidSignature.selector);
        _call(address(account), 0, abi.encodeCall(account.removeSignedHash, (h)));
        assertEq(account.isValidSignature(h, ""), bytes4(0xffffffff));

        _call(address(account), 0, abi.encodeCall(account.addSignedHash, (h, t0 + 10)));
        vm.warp(t0 + 11);
        assertEq(account.isValidSignature(h, ""), bytes4(0xffffffff));

        // after migration, isValidSignature delegates non-empty signatures to the ERC-7913 validator
        MockERC7913Verifier v = new MockERC7913Verifier();
        bytes memory key = hex"beef";
        bytes memory val = abi.encodePacked(address(v), key);
        assertEq(_validate(_migrateSig(key0, bytes32(uint256(13)), val), bytes32(uint256(13))), 0);
        assertEq(account.isValidSignature(h, abi.encode(key, h)), account.isValidSignature.selector);
        assertEq(account.isValidSignature(h, hex"dead"), bytes4(0xffffffff));
        assertEq(account.isValidSignature(h, ""), bytes4(0xffffffff));

        // on-chain approved hashes still work post-migration
        _call(address(account), 0, abi.encodeCall(account.addSignedHash, (h, uint48(vm.getBlockTimestamp()) + 10)));
        assertEq(account.isValidSignature(h, ""), account.isValidSignature.selector);
    }

    function test_executeAndUpgrade() public {
        vm.expectRevert(abi.encodeWithSelector(OZAccount.AccountUnauthorized.selector, address(this)));
        account.execute(BATCH_MODE, abi.encode(new Execution[](0)));

        _call(address(0xBEEF), 0.5 ether, "");
        assertEq(address(0xBEEF).balance, 0.5 ether);

        address newImpl = address(new BunkerAccount());
        vm.expectRevert(abi.encodeWithSelector(OZAccount.AccountUnauthorized.selector, address(this)));
        account.upgradeToAndCall(newImpl, "");
        _call(address(account), 0, abi.encodeCall(account.upgradeToAndCall, (newImpl, "")));
        assertEq(address(uint160(uint256(vm.load(address(account), ERC1967Utils.IMPLEMENTATION_SLOT)))), newImpl);
    }

    function test_entryPointFlow_rotatesSignerEvenWhenExecutionReverts() public {
        MiniEntryPoint miniEp = new MiniEntryPoint();
        vm.etch(ep, address(miniEp).code);

        RevertingTarget target = new RevertingTarget();
        Execution[] memory calls = new Execution[](1);
        calls[0] = Execution(address(target), 0, abi.encodeCall(RevertingTarget.fail, ()));

        address s1 = vm.addr(1);
        bytes32 opHash = keccak256("failing-exec-op");
        PackedUserOperation memory op;
        op.sender = address(account);
        op.callData = abi.encodeCall(account.execute, (BATCH_MODE, abi.encode(calls)));
        op.signature = _rotateSig(key0, opHash, s1);

        (uint256 validationData, bool execSuccess) = MiniEntryPoint(payable(ep)).handleOp(op, opHash, 0.01 ether);
        assertEq(validationData, ERC4337Utils.SIG_VALIDATION_SUCCESS);
        assertFalse(execSuccess);
        // signer rotated during validation even though execution reverted, and prefund was paid
        assertEq(account.signer(), s1);
        assertEq(ep.balance, 0.01 ether);
        // key0 is burned
        assertEq(_validate(_rotateSig(key0, bytes32(uint256(99)), vm.addr(2)), bytes32(uint256(99))), 1);
    }

    function test_implementationLocked() public {
        BunkerAccount impl = new BunkerAccount();
        vm.expectRevert(Initializable.InvalidInitialization.selector);
        impl.initialize(address(this));
    }

    function _slice65(bytes memory sig) internal pure returns (bytes memory out) {
        out = new bytes(65);
        for (uint256 i; i < 65; i++) {
            out[i] = sig[i];
        }
    }
}
