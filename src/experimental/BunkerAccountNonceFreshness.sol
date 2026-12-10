// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {BunkerAccountFreshnessBase} from "./BunkerAccountNextLaneControl.sol";

/// @notice Opt in to Patch B by returning the next nonce key as a second ABI word.
/// @dev The base calls this only after authentication, rotation and prefunding. Stock
/// v0.9 rejects the extended return, so an incompatible deployment fails closed.
contract BunkerAccountNonceFreshness is BunkerAccountFreshnessBase {
    function _checkFreshSigner(address nextSigner) internal pure override {
        assembly ("memory-safe") {
            mstore(0, 0)
            mstore(32, and(nextSigner, 0xffffffffffffffffffffffffffffffffffffffff))
            return(0, 64)
        }
    }
}
