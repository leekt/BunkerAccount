// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {EntryPoint as EntryPointV06} from "account-abstraction-06-0.6.0/contracts/core/EntryPoint.sol";
import {IEntryPoint as IEntryPointV06} from "account-abstraction-06-0.6.0/contracts/interfaces/IEntryPoint.sol";
import {Kernel as KernelV1} from "kernel-v1/Kernel.sol";

library KernelV1Deployer {
    function deployEntryPointV06() internal returns (address) {
        return address(new EntryPointV06());
    }

    function deployKernelV1Impl(address ep06) internal returns (address) {
        return address(new KernelV1(IEntryPointV06(ep06)));
    }
}
