// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {BunkerAccount} from "../BunkerAccount.sol";
import {BatchExecutionLib} from "../lib/BatchExecutionLib.sol";
import {PackedUserOperation} from "@openzeppelin/contracts/interfaces/IERC4337.sol";

/// @dev Share the stock account's signer selection, parsing, prefunding and transition logic.
/// EntryPoint reverts the provisional account write if the proposed lane has been spent.
abstract contract BunkerAccountFreshnessBase is BunkerAccount {
    function validateUserOp(PackedUserOperation calldata op, bytes32 hash, uint256 funds)
        public
        override
        returns (uint256 result)
    {
        result = super.validateUserOp(op, hash, funds);
        if (result == 0 && !_isERC7913Mode()) {
            (,, bytes calldata auth) = BatchExecutionLib.parseBatchOpData(op.callData);
            _checkFreshSigner(address(bytes20(auth)));
        }
    }

    function _checkFreshSigner(address nextSigner) internal view virtual;
}

contract BunkerAccountNextLaneControl is BunkerAccountFreshnessBase {
    function _checkFreshSigner(address nextSigner) internal view override {
        require(uint64(entryPoint().getNonce(address(this), uint192(uint160(nextSigner)))) == 0, InvalidNewSigner());
    }
}
