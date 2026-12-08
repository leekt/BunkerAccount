// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @dev validation logic the account migrates to once bunker mode is no longer needed (e.g. leanSPHINCS)
interface IBunkerValidator {
    function validateSignature(bytes calldata validationData, bytes32 hash, bytes calldata signature)
        external
        view
        returns (bool);
}
