// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Account} from "@openzeppelin/contracts/account/Account.sol";
import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";

/// @dev ERC-7201 slot: keccak256(abi.encode(uint256(keccak256("bunker.storage.OnchainSig")) - 1)) & ~bytes32(uint256(0xff))
bytes32 constant ONCHAIN_SIG_STORAGE_SLOT = 0x5b8066e29a201fd410a0e485b955c252a822e92d492337d3a6e4953224d1d500;

/// @dev ERC-1271 for a bunker account: off-chain ECDSA signatures would expose the signer's pubkey outside a userOp,
/// so Bunker Mode accepts only hashes approved on-chain (via a userOp) with an expiry timestamp.
/// Existing on-chain hash approvals survive migration to post-Bunker mode until expiry or explicit revocation;
/// in post-Bunker mode, non-empty signatures also fall back to `_rawSignatureValidation`.
abstract contract OnchainSignature is Account, IERC1271 {
    /// @custom:storage-location erc7201:bunker.storage.OnchainSig
    struct OnchainSig {
        /// @dev hash => block.timestamp until which the hash is valid (inclusive)
        mapping(bytes32 => uint48) validUntil;
    }

    error ExpiredSignature();

    event SignedHashAdded(bytes32 indexed hash, uint48 validUntil);
    event SignedHashRemoved(bytes32 indexed hash);

    /// @dev Restricts admin/self-call functions to the account itself (reachable only via ERC-7821 `execute`).
    /// EntryPoint can call only `validateUserOp` and ERC-7821 `execute`.
    modifier onlySelf() {
        _checkSelf();
        _;
    }

    function _checkSelf() internal view virtual {
        if (msg.sender != address(this)) {
            revert AccountUnauthorized(msg.sender);
        }
    }

    function _onchainSigStorage() internal pure returns (OnchainSig storage strg) {
        assembly {
            strg.slot := ONCHAIN_SIG_STORAGE_SLOT
        }
    }

    function addSignedHash(bytes32 _hash, uint48 _validUntil) external onlySelf {
        require(_validUntil >= block.timestamp, ExpiredSignature());
        _onchainSigStorage().validUntil[_hash] = _validUntil;
        emit SignedHashAdded(_hash, _validUntil);
    }

    function removeSignedHash(bytes32 _hash) external onlySelf {
        delete _onchainSigStorage().validUntil[_hash];
        emit SignedHashRemoved(_hash);
    }

    /// @dev checks on-chain approved hashes first; falls back to `_rawSignatureValidation` for non-empty signatures
    /// (which returns false in bunker mode so off-chain ECDSA signatures cannot leak the signer's pubkey, and
    /// delegates to the migrated validator afterwards).
    function isValidSignature(bytes32 _hash, bytes calldata _signature) external view virtual returns (bytes4) {
        uint48 validUntil = _onchainSigStorage().validUntil[_hash];
        if (validUntil != 0 && validUntil >= block.timestamp) {
            return this.isValidSignature.selector;
        }
        if (_signature.length > 0 && _rawSignatureValidation(_hash, _signature)) {
            return this.isValidSignature.selector;
        }
        return bytes4(0xffffffff);
    }
}
