// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {BunkerAccount} from "../src/BunkerAccount.sol";
import {IBunkerValidator} from "../src/interfaces/IBunkerValidator.sol";
import {Account as OZAccount} from "@openzeppelin/contracts/account/Account.sol";
import {PackedUserOperation} from "@openzeppelin/contracts/interfaces/IERC4337.sol";
import {Execution} from "@openzeppelin/contracts/interfaces/draft-IERC7579.sol";
import {ERC4337Utils} from "@openzeppelin/contracts/account/utils/ERC4337Utils.sol";
import {Initializable} from "@openzeppelin/contracts/proxy/utils/Initializable.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";

contract MockValidator is IBunkerValidator {
    function validateSignature(bytes calldata data, bytes32 hash, bytes calldata sig) external pure returns (bool) {
        return keccak256(abi.encode(data, hash)) == keccak256(sig);
    }
}

contract BunkerAccountTest is Test {
    address ep = address(ERC4337Utils.ENTRYPOINT_V09);
    bytes32 constant BATCH_MODE = bytes32(bytes1(0x01));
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
        return abi.encodePacked(_sign(key, sh), newSigner);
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

    function test_rotateSigner() public {
        address s1 = vm.addr(1);
        assertEq(_validate(_rotateSig(key0, bytes32(uint256(7)), s1), bytes32(uint256(7))), 0);
        assertEq(account.signer(), s1);
        // old key is dead
        assertEq(_validate(_rotateSig(key0, bytes32(uint256(8)), vm.addr(2)), bytes32(uint256(8))), 1);
        // sig is bound to newSigner: swapping it fails
        bytes memory sig = _rotateSig(1, bytes32(uint256(8)), vm.addr(2));
        assertEq(_validate(abi.encodePacked(_slice65(sig), vm.addr(3)), bytes32(uint256(8))), 1);
        assertEq(_validate(sig, bytes32(uint256(8))), 0);
        assertEq(account.signer(), vm.addr(2));
    }

    function test_rejectsBadNewSigner() public {
        bytes memory sameSigner = _rotateSig(key0, bytes32(0), vm.addr(key0));
        bytes memory noExt = _slice65(_rotateSig(key0, bytes32(0), vm.addr(1)));
        vm.expectRevert(BunkerAccount.InvalidNewSigner.selector);
        _validate(sameSigner, bytes32(0));
        vm.expectRevert(BunkerAccount.SignerUpdateRequired.selector);
        _validate(noExt, bytes32(0));
    }

    function test_migrateValidation() public {
        MockValidator v = new MockValidator();
        bytes memory data = hex"c0ffee";
        bytes32 opHash = bytes32(uint256(9));
        bytes32 sh = keccak256(
            abi.encode(
                keccak256("UpdateValidation(bytes32 userOpHash,address validation,bytes validationData)"),
                opHash,
                address(v),
                keccak256(data)
            )
        );
        assertEq(_validate(abi.encodePacked(_sign(key0, sh), address(v), data), opHash), 0);
        assertEq(account.validation(), address(v));
        assertEq(account.signer(), address(0));
        // cannot re-initialize after migration
        vm.expectRevert(Initializable.InvalidInitialization.selector);
        account.initialize(address(this));
        // delegated
        assertEq(_validate(abi.encode(data, opHash), opHash), 0);
        assertEq(_validate(hex"00", opHash), 1);
    }

    function test_execute_onchainSig_upgrade() public {
        vm.expectRevert(abi.encodeWithSelector(OZAccount.AccountUnauthorized.selector, address(this)));
        account.execute(BATCH_MODE, abi.encode(new Execution[](0)));

        _call(address(0xBEEF), 0.5 ether, "");
        assertEq(address(0xBEEF).balance, 0.5 ether);

        bytes32 h = keccak256("msg");
        assertEq(account.isValidSignature(h, ""), bytes4(0xffffffff));
        _call(address(account), 0, abi.encodeCall(account.addSignedHash, (h, uint48(block.timestamp + 10))));
        assertEq(account.isValidSignature(h, ""), account.isValidSignature.selector);
        vm.warp(block.timestamp + 11);
        assertEq(account.isValidSignature(h, ""), bytes4(0xffffffff));

        address newImpl = address(new BunkerAccount());
        vm.expectRevert(abi.encodeWithSelector(OZAccount.AccountUnauthorized.selector, address(this)));
        account.upgradeToAndCall(newImpl, "");
        _call(address(account), 0, abi.encodeCall(account.upgradeToAndCall, (newImpl, "")));
        assertEq(address(uint160(uint256(vm.load(address(account), ERC1967Utils.IMPLEMENTATION_SLOT)))), newImpl);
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
