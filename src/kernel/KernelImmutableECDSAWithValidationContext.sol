// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {KernelUUPSWithValidationContext} from "./KernelUUPSWithValidationContext.sol";
import {ECDSA} from "solady/utils/ECDSA.sol";
import {LibClone} from "solady/utils/LibClone.sol";
import {Install} from "kernel/types/Structs.sol";

/// @notice Opt-in KernelImmutableECDSA v4 implementation with the minimal transient
/// `consumeRootValidationContext` dispatch guard and identical ERC-1967 immutable-args fallback behavior.
contract KernelImmutableECDSAWithValidationContext is KernelUUPSWithValidationContext {
    constructor(IEntryPoint _entryPoint) KernelUUPSWithValidationContext(_entryPoint) {}

    function _verifyFallbackSignature(bytes32 hash, bytes calldata sig) internal view override returns (bool) {
        address signer = address(uint160(bytes20(LibClone.argsOnERC1967(address(this), 0, 20))));
        return ECDSA.tryRecoverCalldata(hash, sig) == signer;
    }

    function _fallbackValidatorAvailable() internal pure override returns (bool) {
        return true;
    }

    function _initialize(Install[] calldata packages) internal override {
        _install(packages);
    }
}
