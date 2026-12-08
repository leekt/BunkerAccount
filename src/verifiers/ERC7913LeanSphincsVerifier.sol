// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ILeanSphincsVerifier} from "../interfaces/ILeanSphincsVerifier.sol";
import {IERC7913SignatureVerifier} from "@openzeppelin/contracts/interfaces/IERC7913.sol";

/// @notice ERC-7913 adapter wrapping an `ILeanSphincsVerifier` contract.
/// @dev Allows `BunkerAccount` (or any ERC-7913 consumer) to authenticate 32-byte leanSPHINCS public keys
/// via `credential = abi.encodePacked(address(erc7913Verifier), publicKey)` (52 bytes).
contract ERC7913LeanSphincsVerifier is IERC7913SignatureVerifier {
    ILeanSphincsVerifier public immutable VERIFIER;

    error InvalidVerifier();

    constructor(ILeanSphincsVerifier _verifier) {
        require(address(_verifier) != address(0) && address(_verifier).code.length > 0, InvalidVerifier());
        VERIFIER = _verifier;
    }

    /// @inheritdoc IERC7913SignatureVerifier
    function verify(bytes calldata key, bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        if (key.length != 32) return bytes4(0xffffffff);
        return
            VERIFIER.verify(bytes32(key), hash, signature)
                ? IERC7913SignatureVerifier.verify.selector
                : bytes4(0xffffffff);
    }
}
