// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {EntryPoint as EntryPointV07} from "account-abstraction-07-0.7.0/contracts/core/EntryPoint.sol";
import {IEntryPoint as IEntryPointV07Kernel} from "kernel-v3/interfaces/IEntryPoint.sol";
import {Kernel as KernelV3} from "kernel-v3/Kernel.sol";

library KernelV3Deployer {
    function deployEntryPointV07() internal returns (address) {
        return address(new EntryPointV07());
    }

    function deployKernelV3Impl(address ep07) internal returns (address) {
        return address(new KernelV3(IEntryPointV07Kernel(ep07)));
    }
}
