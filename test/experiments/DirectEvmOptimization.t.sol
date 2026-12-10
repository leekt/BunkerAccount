// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {LeanSphincs} from "lean-sphincs/LeanSphincs.sol";
import {ILeanSphincs} from "kernel-7579-plugins/interfaces/ILeanSphincs.sol";
import {LeanSphincsEncoding} from "kernel-7579-plugins/utils/LeanSphincsEncoding.sol";
import {LeanSphincsValidator} from "kernel-7579-plugins/validators/LeanSphincsValidator.sol";
import {LeanSphincsValidatorFast} from "../../src/experimental/LeanSphincsValidatorFast.sol";
import {LeanSphincsValidatorHandrolled} from "../../src/experimental/LeanSphincsValidatorHandrolled.sol";

contract DirectEvmOptimizationTest is Test {
    LeanSphincs internal solVerifier;
    LeanSphincsValidatorFast internal valFast;
    LeanSphincsValidatorHandrolled internal valHr;
    address internal constant MOCK_AGG = address(0x000000000000000000000000000000000000a661);

    function setUp() public {
        solVerifier = new LeanSphincs();
        vm.etch(MOCK_AGG, hex"00");
        valFast = new LeanSphincsValidatorFast(ILeanSphincs(address(solVerifier)), MOCK_AGG);
        valHr = new LeanSphincsValidatorHandrolled(MOCK_AGG);
    }

    function test_LifecycleAndCompactModeEquivalence() public {
        bytes memory pk = new bytes(36);
        for (uint256 i = 0; i < 36; i++) {
            pk[i] = bytes1(uint8(i + 1));
        }

        // isModuleType(1) == true, isModuleType(2) == false
        assertTrue(valFast.isModuleType(1));
        assertFalse(valFast.isModuleType(2));
        (bool ok, bytes memory res) = address(valHr).staticcall(abi.encodeWithSignature("isModuleType(uint256)", 1));
        assertTrue(ok && abi.decode(res, (bool)));
        (ok, res) = address(valHr).staticcall(abi.encodeWithSignature("isModuleType(uint256)", 2));
        assertTrue(ok && !abi.decode(res, (bool)));

        // Initially not initialized
        assertFalse(valFast.isInitialized(address(this)));
        (ok, res) = address(valHr).staticcall(abi.encodeWithSignature("isInitialized(address)", address(this)));
        assertTrue(ok && !abi.decode(res, (bool)));

        // onInstall
        valFast.onInstall(pk);
        (ok,) = address(valHr).call(abi.encodeWithSignature("onInstall(bytes)", pk));
        assertTrue(ok);
        assertTrue(valFast.isInitialized(address(this)));
        (ok, res) = address(valHr).staticcall(abi.encodeWithSignature("isInitialized(address)", address(this)));
        assertTrue(ok && abi.decode(res, (bool)));

        // Duplicate onInstall must revert
        vm.expectRevert();
        valFast.onInstall(pk);
        (ok,) = address(valHr).call(abi.encodeWithSignature("onInstall(bytes)", pk));
        assertFalse(ok);

        // COMPACT aggregated mode returns MOCK_AGG on both validators
        bytes memory compactSig = abi.encodePacked(LeanSphincsEncoding.PROFILE, uint8(2), pk);
        PackedUserOperation memory op;
        op.sender = address(this);
        op.nonce = 0;
        op.signature = compactSig;

        (ok, res) = address(valFast).call(abi.encodeWithSelector(0x97003203, op, bytes32(uint256(123))));
        assertTrue(ok);
        assertEq(abi.decode(res, (uint256)), uint256(uint160(MOCK_AGG)));

        (ok, res) = address(valHr).call(abi.encodeWithSelector(0x97003203, op, bytes32(uint256(123))));
        assertTrue(ok);
        assertEq(abi.decode(res, (uint256)), uint256(uint160(MOCK_AGG)));

        // Wrong key returns SIG_VALIDATION_FAILED (1)
        bytes memory badPk = bytes(pk);
        badPk[5] = bytes1(uint8(badPk[5]) ^ 1);
        op.signature = abi.encodePacked(LeanSphincsEncoding.PROFILE, uint8(2), badPk);
        (ok, res) = address(valFast).call(abi.encodeWithSelector(0x97003203, op, bytes32(uint256(123))));
        assertTrue(ok && abi.decode(res, (uint256)) == 1);
        (ok, res) = address(valHr).call(abi.encodeWithSelector(0x97003203, op, bytes32(uint256(123))));
        assertTrue(ok && abi.decode(res, (uint256)) == 1);

        // Wrong sender returns 1
        op.signature = compactSig;
        op.sender = address(0xBEEF);
        (ok, res) = address(valFast).call(abi.encodeWithSelector(0x97003203, op, bytes32(uint256(123))));
        assertTrue(ok && abi.decode(res, (uint256)) == 1);
        (ok, res) = address(valHr).call(abi.encodeWithSelector(0x97003203, op, bytes32(uint256(123))));
        assertTrue(ok && abi.decode(res, (uint256)) == 1);

        // onUninstall clears state
        valFast.onUninstall("");
        (ok,) = address(valHr).call(abi.encodeWithSignature("onUninstall(bytes)", bytes("")));
        assertTrue(ok);
        assertFalse(valFast.isInitialized(address(this)));
        (ok, res) = address(valHr).staticcall(abi.encodeWithSignature("isInitialized(address)", address(this)));
        assertTrue(ok && !abi.decode(res, (bool)));
    }
}
