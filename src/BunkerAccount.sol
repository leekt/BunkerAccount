// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {AccountBase} from "./AccountBase.sol";
import {PackedUserOperation} from "@openzeppelin/contracts/interfaces/IERC4337.sol";
import {ERC4337Utils} from "@openzeppelin/contracts/account/utils/ERC4337Utils.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";

/// @dev ERC-7201 slot: keccak256(abi.encode(uint256(keccak256("bunker.storage.BunkerAccount")) - 1)) & ~bytes32(uint256(0xff))
bytes32 constant BUNKER_ACCOUNT_STORAGE_SLOT = 0x1f51ac9109d9e1e60571f13a2a1c7f880e16a3b751b6d489aa0db672a3ea2900;

/// @notice ERC-4337 v0.9 + ERC-7821 Bunker Mode smart account built on `AccountBase`.
/// @dev In `AuthMode.Primary` (Bunker Mode):
/// - `userOp.callData` is for execution only (ordinary ERC-7821 `execute(BATCH_MODE, abi.encode(calls))`).
/// - Signature wire format: `ecdsaSignature[65] || nextAuth`, authenticated via EIP-712
///   `BunkerAuthorization(bytes32 userOpHash,bytes nextAuth)`.
/// - `nextAuth.length == 20`: rotates to ECDSA `address(bytes20(nextAuth))` consuming EntryPoint sequence 0
///   under `nonceKey = uint192(uint160(nextAddr))` (rejecting 0, current, and bootstrap signer).
/// - `nextAuth.length > 20`: terminal transition to `AuthMode.ERC7913` (`verifier(20) || non-empty key`)
///   on `MIGRATION_NONCE_KEY` (sequence 0), permanently clearing `signer`.
/// - ERC-1271 is approved-hash-only (`_validatePrimarySignature` returns `false`).
contract BunkerAccount is AccountBase, EIP712 {
    /// @custom:storage-location erc7201:bunker.storage.BunkerAccount
    struct BunkerStorage {
        /// @dev active ECDSA signer in Bunker Mode (cleared to address(0) once migrated to `AuthMode.ERC7913`)
        address signer;
        /// @dev initial ECDSA signer set in `initialize`; stored once so it can never be re-admitted
        /// (unlike rotated signers, it did not enter through an EntryPoint nonce-consuming rotation)
        address bootstrapSigner;
    }

    /// @dev EIP-712 typehash binding EntryPoint's `userOpHash` to the trailing `nextAuth` bytes in `userOp.signature`.
    bytes32 public constant BUNKER_AUTHORIZATION_TYPEHASH =
        keccak256("BunkerAuthorization(bytes32 userOpHash,bytes nextAuth)");

    /// @dev Dedicated EntryPoint 2D nonce key for terminal Bunker-to-7913 migration.
    /// Bit 191 is set, so it lies strictly outside the 160-bit address space used for successor admission.
    uint192 public constant MIGRATION_NONCE_KEY = uint192(1) << 191;

    /// @dev Full EntryPoint nonce for terminal Bunker-to-7913 migration (`MIGRATION_NONCE_KEY`, sequence 0).
    uint256 public constant MIGRATION_NONCE = uint256(MIGRATION_NONCE_KEY) << 64;

    error InvalidNewSigner();
    error InvalidNextAuth();
    error InvalidNonce();

    event SignerUpdated(address indexed newSigner);

    constructor() EIP712("BunkerAccount", "1") {}

    function initialize(address _signer) external initializer {
        require(_signer != address(0), InvalidNewSigner());
        _bunkerStorage().bootstrapSigner = _signer;
        _updateSigner(_signer);
    }

    function signer() public view returns (address) {
        return _bunkerStorage().signer;
    }

    function bootstrapSigner() public view returns (address) {
        return _bunkerStorage().bootstrapSigner;
    }

    function _bunkerStorage() internal pure returns (BunkerStorage storage strg) {
        assembly ("memory-safe") {
            strg.slot := BUNKER_ACCOUNT_STORAGE_SLOT
        }
    }

    function _validatePrimaryUserOp(PackedUserOperation calldata userOp, bytes32 userOpHash, bytes calldata signature)
        internal
        override
        returns (uint256)
    {
        // Bunker Mode: `userOp.signature = ecdsaSignature[65] || nextAuth`.
        if (signature.length < 65) return ERC4337Utils.SIG_VALIDATION_FAILED;

        bytes calldata ecdsaSig = signature[0:65];
        bytes calldata nextAuth = signature[65:];

        // Authenticate `userOpHash` + `nextAuth` via EIP-712 before enforcing structural/nonce checks,
        // so dummy signatures and tampered `nextAuth` suffixes return SIG_VALIDATION_FAILED cleanly.
        bytes32 structHash = keccak256(abi.encode(BUNKER_AUTHORIZATION_TYPEHASH, userOpHash, keccak256(nextAuth)));
        if (!_isSignerSig(structHash, ecdsaSig)) return ERC4337Utils.SIG_VALIDATION_FAILED;

        if (nextAuth.length < 20) revert InvalidNextAuth();

        uint192 nonceKey = uint192(userOp.nonce >> 64);
        uint64 nonceSeq = uint64(userOp.nonce);

        if (nextAuth.length == 20) {
            BunkerStorage storage $ = _bunkerStorage();
            address nextAddr = address(bytes20(nextAuth));
            // Reject zero, current, or bootstrap signer.
            // NOTE (multichain / off-chain): the on-chain EntryPoint nonce invariant is scoped to this account on
            // this chain and EntryPoint. Wallets MUST derive disjoint signer streams per chainId and MUST NOT
            // admit keys previously exposed off-chain, on another chain, or in an unfinalized/dropped tx.
            require(nextAddr != address(0) && nextAddr != $.signer && nextAddr != $.bootstrapSigner, InvalidNewSigner());
            // Incoming signer is the EntryPoint 2D nonce key at sequence 0. EntryPoint v0.9 validates and consumes
            // sequence 0 after validateUserOp returns (and rolls back this write if AA25 fails).
            require(nonceKey == uint192(uint160(nextAddr)) && nonceSeq == 0, InvalidNonce());

            _updateSigner(nextAddr);
        } else {
            // Terminal Bunker-to-ERC-7913 transition (`verifier(20) || non-empty key`) on dedicated nonce lane.
            require(nonceKey == MIGRATION_NONCE_KEY && nonceSeq == 0, InvalidNonce());
            _activateERC7913(nextAuth);
            _updateSigner(address(0));
        }

        return ERC4337Utils.SIG_VALIDATION_SUCCESS;
    }

    /// @dev Bunker Mode rejects off-chain ECDSA ERC-1271 signatures so pubkeys are never exposed outside a UserOp.
    function _validatePrimarySignature(bytes32, bytes calldata) internal pure override returns (bool) {
        return false;
    }

    function _isSignerSig(bytes32 structHash, bytes calldata sig) internal view returns (bool) {
        address currentSigner = _bunkerStorage().signer;
        if (currentSigner == address(0)) return false;
        (address recovered, ECDSA.RecoverError err,) = ECDSA.tryRecoverCalldata(_hashTypedDataV4(structHash), sig);
        return err == ECDSA.RecoverError.NoError && recovered == currentSigner;
    }

    function _updateSigner(address newSigner) internal {
        _bunkerStorage().signer = newSigner;
        emit SignerUpdated(newSigner);
    }
}
