// SPDX-License-Identifier: GPL-3.0
pragma solidity ^0.8.28;

import {EntryPoint} from "account-abstraction/core/EntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";

contract EntryPoint8037Accounting is EntryPoint {
    function _validatePrepayment(uint256 opIndex, PackedUserOperation calldata userOp, UserOpInfo memory outOpInfo)
        internal
        override
        returns (uint256 validationData, uint256 paymasterValidationData)
    {
        uint256 preGas = gasleft();
        MemoryUserOp memory mUserOp = outOpInfo.mUserOp;
        _copyUserOpToMemory(userOp, mUserOp);

        // 'getUserOpHash' uses temporary memory allocation and all data allocated inside can be reused after it returns
        uint256 freePtr = _getFreePtr();
        outOpInfo.userOpHash = getUserOpHash(userOp);
        _restoreFreePtr(freePtr);

        // Validate all numeric values in userOp are well below 128 bit, so they can safely be added
        // and multiplied without causing overflow.
        uint256 verificationGasLimit = mUserOp.verificationGasLimit;
        uint256 maxGasValues = mUserOp.preVerificationGas | verificationGasLimit | mUserOp.callGasLimit
            | mUserOp.paymasterVerificationGasLimit | mUserOp.paymasterPostOpGasLimit | mUserOp.maxFeePerGas
            | mUserOp.maxPriorityFeePerGas;
        require(maxGasValues <= type(uint120).max, FailedOp(opIndex, "AA94 gas values overflow"));

        uint256 requiredPreFund = _getRequiredPrefund(mUserOp);
        outOpInfo.prefund = requiredPreFund;
        validationData = _validateAccountPrepayment(opIndex, userOp, outOpInfo, requiredPreFund);

        (bool validNonce, uint256 reservoirCharge) = _consumeMeteredNonce(mUserOp.sender, mUserOp.nonce);
        require(validNonce, FailedOp(opIndex, "AA25 invalid account nonce"));

        unchecked {
            if (preGas - gasleft() + reservoirCharge > verificationGasLimit) {
                revert FailedOp(opIndex, "AA26 over verificationGasLimit");
            }
        }

        bytes memory context;
        if (mUserOp.paymaster != address(0)) {
            (context, paymasterValidationData) = _validatePaymasterPrepayment(opIndex, userOp, outOpInfo);
        }
        unchecked {
            outOpInfo.contextOffset = _getOffsetOfMemoryBytes(context);
            outOpInfo.preOpGas = preGas - gasleft() + reservoirCharge + userOp.preVerificationGas;
        }
    }

    /// Amsterdam experiment, scoped to the EntryPoint's own fresh nonce write.
    function _consumeMeteredNonce(address sender, uint256 nonce) private returns (bool, uint256) {
        if (uint64(nonce) != 0) return (_validateAndUpdateNonce(sender, nonce), 0);
        mapping(uint192 => uint256) storage lanes = nonceSequenceNumber[sender];
        uint256 beforeValue;
        uint256 regularDelta;
        assembly ("memory-safe") {
            mstore(0, shr(64, nonce))
            mstore(32, lanes.slot)
            let slot := keccak256(0, 64)
            beforeValue := sload(slot)
            if iszero(beforeValue) {
                let startGas := gas()
                sstore(slot, 1)
                regularDelta := sub(startGas, gas())
            }
        }
        if (beforeValue != 0) return (false, 0);
        // Pinned Amsterdam: 10,100 warm existing-access write cost, plus the
        // instructions between GAS samples. A fresh slot also costs 97,920
        // state gas; only the part paid by the reservoir is absent from GAS.
        uint256 emptyReservoirDelta = 108020 + 7;
        return (true, regularDelta < emptyReservoirDelta ? emptyReservoirDelta - regularDelta : 0);
    }
}
