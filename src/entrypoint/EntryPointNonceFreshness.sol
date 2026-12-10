// SPDX-License-Identifier: GPL-3.0
pragma solidity ^0.8.28;

import {EntryPoint} from "account-abstraction/core/EntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {IAccount} from "account-abstraction/interfaces/IAccount.sol";
import {Exec} from "account-abstraction/utils/Exec.sol";

contract EntryPointNonceFreshness is EntryPoint {
    function _callValidateUserOp(
        uint256 opIndex,
        PackedUserOperation calldata op,
        UserOpInfo memory opInfo,
        uint256 missingAccountFunds
    ) internal override returns (uint256 validationData) {
        uint256 gasLimit = opInfo.mUserOp.verificationGasLimit;
        address sender = opInfo.mUserOp.sender;
        bool success;
        bool extended;
        uint256 nextKey;
        {
            uint256 saveFreePtr = _getFreePtr();
            bytes memory callData =
                abi.encodeCall(IAccount.validateUserOp, (op, opInfo.userOpHash, missingAccountFunds));
            assembly ("memory-safe") {
                success := call(gasLimit, sender, 0, add(callData, 0x20), mload(callData), 0, 32)
                validationData := mload(0)
                // Stock accounts return one word. Opt-in accounts append a uint192 lane.
                switch returndatasize()
                case 32 {}
                case 64 {
                    extended := 1
                    returndatacopy(32, 32, 32)
                    nextKey := mload(32)
                }
                default { success := 0 }
            }
            _restoreFreePtr(saveFreePtr);
        }
        if (!success) {
            if (sender.code.length == 0) {
                revert FailedOp(opIndex, "AA20 account not deployed");
            } else {
                revert FailedOpWithRevert(opIndex, "AA23 reverted", Exec.getReturnData(2048));
            }
        }
        if (extended) {
            require(
                nextKey <= type(uint192).max && nextKey != op.nonce >> 64
                    && nonceSequenceNumber[sender][uint192(nextKey)] == 0,
                FailedOp(opIndex, "next nonce lane unavailable")
            );
        }
    }
}
