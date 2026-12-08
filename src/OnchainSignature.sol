// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Account} from "@openzeppelin/contracts/account/Account.sol";

/// @dev ERC-7201 slot: keccak256(abi.encode(uint256(keccak256("bunker.storage.OnchainSig")) - 1)) & ~bytes32(uint256(0xff))
bytes32 constant ONCHAIN_SIG_STORAGE_SLOT = 0x5b8066e29a201fd410a0e485b955c252a822e92d492337d3a6e4953224d1d500;

/// @dev ERC-1271 for a bunker account: off-chain ECDSA signatures would expose the signer's pubkey outside a userOp,
/// so hashes are approved on-chain (via a userOp) instead.
abstract contract OnchainSignature is Account {
    /// @custom:storage-location erc7201:bunker.storage.OnchainSig
    struct OnchainSig {
        /// @dev hash => block.timestamp until which the hash is valid (inclusive)
        mapping(bytes32 => uint48) validUntil;
    }

    error ExpiredSignature();

    event SignedHashAdded(bytes32 indexed hash, uint48 validUntil);
    event SignedHashRemoved(bytes32 indexed hash);

    function _onchainSigStorage() internal pure returns (OnchainSig storage strg) {
        assembly {
            strg.slot := ONCHAIN_SIG_STORAGE_SLOT
        }
    }

    function addSignedHash(bytes32 _hash, uint48 _validUntil) external onlyEntryPointOrSelf {
        require(_validUntil >= block.timestamp, ExpiredSignature());
        _onchainSigStorage().validUntil[_hash] = _validUntil;
        emit SignedHashAdded(_hash, _validUntil);
    }

    function removeSignedHash(bytes32 _hash) external onlyEntryPointOrSelf {
        delete _onchainSigStorage().validUntil[_hash];
        emit SignedHashRemoved(_hash);
    }

    /// @dev only on-chain approved hashes: an off-chain ECDSA signature would leak the signer's pubkey
    function isValidSignature(bytes32 _hash, bytes calldata) external view returns (bytes4) {
        return
            _onchainSigStorage().validUntil[_hash] >= block.timestamp
                ? this.isValidSignature.selector
                : bytes4(0xffffffff);
    }
}
