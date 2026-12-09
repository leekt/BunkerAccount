// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {AccountBase} from "./AccountBase.sol";
import {ILeanSphincsVerifier} from "./interfaces/ILeanSphincsVerifier.sol";

/// @dev ERC-7201 slot: keccak256(abi.encode(uint256(keccak256("bunker.storage.LeanSphincsAccount")) - 1)) & ~bytes32(uint256(0xff))
bytes32 constant LEAN_SPHINCS_ACCOUNT_STORAGE_SLOT = 0x5c154150bdc851f1e8ca7c1dc5f340d0968b5acc2ed84b1317c8b76b9f372c00;

/// @notice Standalone ERC-4337 v0.9 + ERC-7821 + ERC-1271 leanSPHINCS smart account built on `AccountBase`.
/// @dev In `AuthMode.Primary`, signs canonical EntryPoint `userOpHash` and ERC-1271 message hashes directly with
/// stateless 7,740-byte leanSPHINCS signatures verified by an `ILeanSphincsVerifier` (e.g. `LeanSphincsVerifierUnrolled`).
/// Can also transition to `AuthMode.ERC7913` via `migrateToERC7913` without upgrading the implementation.
contract LeanSphincsAccount is AccountBase {
    /// @custom:storage-location erc7201:bunker.storage.LeanSphincsAccount
    struct LeanSphincsStorage {
        /// @dev 32-byte leanSPHINCS public key (`PK.seed || PK.root`), cleared on migration to `AuthMode.ERC7913`
        bytes32 publicKey;
        /// @dev leanSPHINCS verifier contract (e.g. `LeanSphincsVerifierUnrolled`), cleared on migration
        ILeanSphincsVerifier verifier;
    }

    error InvalidPublicKey();
    error InvalidVerifier();

    event PublicKeyUpdated(bytes32 indexed publicKey);
    event VerifierUpdated(address indexed verifier);

    function initialize(bytes32 _publicKey, address _verifier) external initializer {
        _checkInitializer();
        require(_publicKey != bytes32(0), InvalidPublicKey());
        require(_verifier != address(0) && _verifier.code.length > 0, InvalidVerifier());
        _setPublicKey(_publicKey);
        _setVerifier(_verifier);
    }

    function publicKey() public view returns (bytes32) {
        return _leanSphincsStorage().publicKey;
    }

    function verifier() public view returns (address) {
        return address(_leanSphincsStorage().verifier);
    }

    function updatePublicKey(bytes32 newPublicKey) external onlySelf {
        require(!_isERC7913Mode(), AlreadyMigrated());
        require(newPublicKey != bytes32(0), InvalidPublicKey());
        _setPublicKey(newPublicKey);
    }

    function updateVerifier(address newVerifier) external onlySelf {
        require(!_isERC7913Mode(), AlreadyMigrated());
        require(newVerifier != address(0) && newVerifier.code.length > 0, InvalidVerifier());
        _setVerifier(newVerifier);
    }

    /// @dev Terminal transition from direct leanSPHINCS (`AuthMode.Primary`) to `AuthMode.ERC7913`.
    /// Clears `publicKey` and `verifier` so subsequent ops authenticate exclusively via `postBunkerSigner`.
    function migrateToERC7913(bytes calldata newPostBunkerSigner) external onlySelf {
        require(!_isERC7913Mode(), AlreadyMigrated());
        _activateERC7913(newPostBunkerSigner);
        _setPublicKey(bytes32(0));
        _setVerifier(address(0));
    }

    function _leanSphincsStorage() internal pure returns (LeanSphincsStorage storage strg) {
        assembly ("memory-safe") {
            strg.slot := LEAN_SPHINCS_ACCOUNT_STORAGE_SLOT
        }
    }

    function _validatePrimarySignature(bytes32 hash, bytes calldata signature)
        internal
        view
        override
        returns (bool valid)
    {
        bytes32 pk;
        address v;
        assembly ("memory-safe") {
            pk := sload(LEAN_SPHINCS_ACCOUNT_STORAGE_SLOT)
            v := and(sload(add(LEAN_SPHINCS_ACCOUNT_STORAGE_SLOT, 1)), 0xffffffffffffffffffffffffffffffffffffffff)
        }
        if (v == address(0) || pk == bytes32(0)) return false;

        bytes4 selector = ILeanSphincsVerifier.verify.selector;
        assembly ("memory-safe") {
            let sigLen := signature.length
            let paddedSigLen := and(add(sigLen, 31), not(31))
            let ptr := mload(0x40)
            mstore(ptr, selector)
            mstore(add(ptr, 0x04), pk)
            mstore(add(ptr, 0x24), hash)
            mstore(add(ptr, 0x44), 0x60)
            mstore(add(ptr, 0x64), sigLen)
            let sigDst := add(ptr, 0x84)
            let sigRem := and(sigLen, 31)
            if sigRem { mstore(add(sigDst, sub(sigLen, sigRem)), 0) }
            calldatacopy(sigDst, signature.offset, sigLen)

            mstore(0x00, 0)
            let ok := staticcall(gas(), v, ptr, add(0x84, paddedSigLen), 0x00, 0x20)
            valid := and(and(ok, iszero(lt(returndatasize(), 0x20))), eq(mload(0x00), 1))
        }
    }

    function _setPublicKey(bytes32 newPublicKey) internal {
        _leanSphincsStorage().publicKey = newPublicKey;
        emit PublicKeyUpdated(newPublicKey);
    }

    function _setVerifier(address newVerifier) internal {
        _leanSphincsStorage().verifier = ILeanSphincsVerifier(newVerifier);
        emit VerifierUpdated(newVerifier);
    }
}
