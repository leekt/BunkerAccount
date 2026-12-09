// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {KernelWithValidationContext} from "./KernelWithValidationContext.sol";
import {Install} from "kernel/types/Structs.sol";
import {UUPSUpgradeable} from "solady/utils/UUPSUpgradeable.sol";
import {Initializable} from "solady/utils/Initializable.sol";

/// @notice Opt-in UUPS-upgradeable Kernel v4 implementation adding the minimal transient
/// `consumeRootValidationContext` dispatch guard while keeping 100% identical persistent storage layout.
contract KernelUUPSWithValidationContext is KernelWithValidationContext, UUPSUpgradeable, Initializable {
    constructor(IEntryPoint _entryPoint) KernelWithValidationContext(_entryPoint) {
        _disableInitializers();
    }

    function initialize(Install[] calldata packages) external payable override initializer {
        _initialize(packages);
    }

    function _authorizeUpgrade(address) internal view override {
        _onlyEntryPointOrSelf();
    }
}
