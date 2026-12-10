// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IEntryPoint as IEntryPointV06} from "account-abstraction-06-0.6.0/contracts/interfaces/IEntryPoint.sol";
import {Kernel as KernelV2} from "kernel-v2/Kernel.sol";
import {ECDSAValidator as KernelV2ECDSAValidator} from "kernel-v2/validator/ECDSAValidator.sol";

library KernelV2Deployer {
    function deployKernelV2Impl(address ep06) internal returns (address) {
        return address(new KernelV2(IEntryPointV06(ep06)));
    }

    function deployKernelV2ECDSAValidator() internal returns (address) {
        return address(new KernelV2ECDSAValidator());
    }
}
