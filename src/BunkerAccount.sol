// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {AccountBase} from "./AccountBase.sol";
import {
    BUNKER_ACCOUNT_STORAGE_SLOT,
    BUNKER_ACCOUNT_AUTH_TYPEHASH,
    BUNKER_ACCOUNT_NAME_HASH,
    VERSION_1_HASH,
    BUNKER_MIGRATION_NONCE_KEY,
    BUNKER_MIGRATION_NONCE,
    DEDICATED_MIGRATION_CALLDATA_HASH as CANONICAL_MIGRATION_CALLDATA_HASH
} from "./Constants.sol";
import {BatchExecutionLib} from "./lib/BatchExecutionLib.sol";
import {BunkerAuthLib} from "./lib/BunkerAuthLib.sol";
import {ECDSALib} from "./lib/ECDSALib.sol";
import {PackedUserOperation} from "@openzeppelin/contracts/interfaces/IERC4337.sol";
import {ERC4337Utils} from "@openzeppelin/contracts/account/utils/ERC4337Utils.sol";
import {EIP712} from "solady/utils/EIP712.sol";

/// @dev Minimal EntryPoint v0.9 nonce increment interface used by emergency recovery.
interface IEntryPointNonceManager {
    function incrementNonce(uint192 key) external;
}

/// @notice ERC-4337 v0.9 + ERC-7821 Bunker Mode smart account built on `AccountBase`.
/// @dev In `AuthMode.Primary` (Bunker Mode):
/// - `userOp.callData` is strictly ordinary ERC-7821 `execute(BATCH_MODE, abi.encode(calls))` (no `opData` mode).
/// - `userOp.signature` carries `ecdsaSignature[65] || nextAuth` (minimum 85 bytes):
///     * `nextAuth.length == 20`: rotates to ECDSA `address(bytes20(nextAuth))` consuming EntryPoint sequence 0
///       under `nonceKey = uint192(uint160(nextAddr))` (rejecting 0, current, bootstrap, and emergency signer).
///     * `nextAuth.length > 20`: dedicated terminal transition to `AuthMode.ERC7913` (`verifier(20) || non-empty key`)
///       on `MIGRATION_NONCE` (sequence 0), requiring empty `execute(BATCH_MODE, abi.encode([]))` callData and
///       permanently clearing `signer` and `emergencySigner`.
///     * `nextAuth.length < 20`: invalid (`InvalidNextAuth`).
/// - The 65-byte ECDSA signature authenticates the EIP-712 digest
///   `BunkerAuthorization(bytes32 userOpHash,bytes nextAuth)` (domain `BunkerAccount` v1), binding the entire
///   `nextAuth` payload to the chain- and EntryPoint-bound `userOpHash`.
/// - Optional cold `emergencySigner` (pubkey never exposed until recovery) can recover directly via plain L1 tx
///   (`recover` or `recoverToERC7913`) without a bundler, immediately burning/rotating `emergencySigner` and
///   consuming EntryPoint nonce sequence 0 for both the burned emergency key and the recovered signer.
/// - ERC-1271 is approved-hash-only (`_validatePrimarySignature` returns `false`).
contract BunkerAccount is AccountBase, EIP712 {
    /// @custom:storage-location erc7201:bunker.storage.BunkerAccount
    struct BunkerStorage {
        /// @dev active ECDSA signer in Bunker Mode (cleared to address(0) once migrated to `AuthMode.ERC7913`)
        address signer;
        /// @dev packed in the first struct word alongside `signer`; skips cold SLOAD of `emergencySigner` when unset
        bool hasEmergency;
        /// @dev initial ECDSA signer set in `initialize`; stored once so it can never be re-admitted
        /// (unlike rotated signers, it did not enter through an EntryPoint nonce-consuming rotation)
        address bootstrapSigner;
        /// @dev optional cold emergency ECDSA recovery key (pubkey hidden until recovery; cleared on ERC-7913 migration)
        address emergencySigner;
    }

    /// @dev EIP-712 typehash binding EntryPoint `userOpHash` to the full `nextAuth` suffix in `userOp.signature`.
    bytes32 public constant BUNKER_AUTHORIZATION_TYPEHASH = BUNKER_ACCOUNT_AUTH_TYPEHASH;

    /// @dev Dedicated EntryPoint 2D nonce key for terminal Bunker-to-7913 migration.
    uint192 public constant MIGRATION_NONCE_KEY = BUNKER_MIGRATION_NONCE_KEY;

    /// @dev Full EntryPoint nonce for terminal Bunker-to-7913 migration (`MIGRATION_NONCE_KEY`, sequence 0).
    uint256 public constant MIGRATION_NONCE = BUNKER_MIGRATION_NONCE;

    /// @dev Exact hash of canonical empty ERC-7821 batch `execute(BATCH_MODE, abi.encode(new Execution[](0)))` (164 bytes).
    bytes32 public constant DEDICATED_MIGRATION_CALLDATA_HASH = CANONICAL_MIGRATION_CALLDATA_HASH;

    error InvalidNewSigner();
    error InvalidNextAuth();
    error InvalidMigrationCallData();
    error InvalidNonce();

    event SignerUpdated(address indexed newSigner);
    event EmergencySignerUpdated(address indexed newEmergencySigner);
    event EmergencyRecovered(
        address indexed oldEmergencySigner, address indexed newSigner, address indexed newEmergencySigner
    );
    event EmergencyRecoveredToERC7913(address indexed oldEmergencySigner, bytes postBunkerSigner);

    function _domainNameAndVersion() internal pure override returns (string memory name, string memory version) {
        name = "BunkerAccount";
        version = "1";
    }

    /// @dev Initializes the account in Bunker Mode. `_emergencySigner` may be `address(0)` to omit cold recovery.
    /// Guarded by `_checkInitializer()` against EIP-7702 front-running.
    function initialize(address _signer, address _emergencySigner) external initializer {
        _checkInitializer();
        require(_signer != address(0) && _emergencySigner != _signer, InvalidNewSigner());
        _bunkerStorage().bootstrapSigner = _signer;
        _updateSigner(_signer);
        if (_emergencySigner != address(0)) {
            _updateEmergencySigner(_emergencySigner);
        }
    }

    function signer() public view returns (address) {
        return _bunkerStorage().signer;
    }

    function bootstrapSigner() public view returns (address) {
        return _bunkerStorage().bootstrapSigner;
    }

    function emergencySigner() public view returns (address) {
        return _bunkerStorage().emergencySigner;
    }

    /// @dev Computes the EIP-712 digest signed by the current Bunker ECDSA signer to authorize `(userOpHash, nextAuth)`.
    function bunkerAuthDigest(bytes32 userOpHash, bytes calldata nextAuth) public view returns (bytes32) {
        return _bunkerAuthDigest(userOpHash, nextAuth);
    }

    /// @dev Sets, replaces, or clears (`address(0)`) the cold emergency recovery key in Bunker Mode.
    function setEmergencySigner(address newEmergencySigner) external onlySelf {
        require(!_isERC7913Mode(), AlreadyMigrated());
        if (newEmergencySigner != address(0)) {
            BunkerStorage storage $ = _bunkerStorage();
            require(
                newEmergencySigner != $.signer && newEmergencySigner != $.bootstrapSigner
                    && newEmergencySigner != $.emergencySigner,
                InvalidNewSigner()
            );
            require(
                uint64(ERC4337Utils.ENTRYPOINT_V09.getNonce(address(this), uint192(uint160(newEmergencySigner)))) == 0,
                InvalidNewSigner()
            );
        }
        _updateEmergencySigner(newEmergencySigner);
    }

    /// @dev Bundler-free emergency recovery callable directly by `emergencySigner` via a normal L1 EOA tx.
    /// Immediately rotates/clears `emergencySigner` (since calling this exposes its pubkey) and consumes
    /// EntryPoint nonce sequence 0 for both the burned emergency key and `newSigner`.
    function recover(address newSigner, address newEmergencySigner) external {
        require(!_isERC7913Mode(), AlreadyMigrated());
        BunkerStorage storage $ = _bunkerStorage();
        address oldEmergency = $.emergencySigner;
        require(oldEmergency != address(0) && msg.sender == oldEmergency, AccountUnauthorized(msg.sender));

        require(
            newSigner != address(0) && newSigner != $.signer && newSigner != $.bootstrapSigner
                && newSigner != oldEmergency,
            InvalidNewSigner()
        );
        require(
            uint64(ERC4337Utils.ENTRYPOINT_V09.getNonce(address(this), uint192(uint160(newSigner)))) == 0,
            InvalidNewSigner()
        );

        if (newEmergencySigner != address(0)) {
            require(
                newEmergencySigner != newSigner && newEmergencySigner != $.signer
                    && newEmergencySigner != $.bootstrapSigner && newEmergencySigner != oldEmergency,
                InvalidNewSigner()
            );
            require(
                uint64(ERC4337Utils.ENTRYPOINT_V09.getNonce(address(this), uint192(uint160(newEmergencySigner)))) == 0,
                InvalidNewSigner()
            );
        }

        IEntryPointNonceManager epNonce = IEntryPointNonceManager(address(ERC4337Utils.ENTRYPOINT_V09));
        epNonce.incrementNonce(uint192(uint160(oldEmergency)));
        epNonce.incrementNonce(uint192(uint160(newSigner)));

        _updateSigner(newSigner);
        _updateEmergencySigner(newEmergencySigner);
        emit EmergencyRecovered(oldEmergency, newSigner, newEmergencySigner);
    }

    /// @dev Bundler-free emergency recovery straight to `AuthMode.ERC7913`, permanently retiring both ECDSA keys.
    function recoverToERC7913(bytes calldata newPostBunkerSigner) external {
        require(!_isERC7913Mode(), AlreadyMigrated());
        BunkerStorage storage $ = _bunkerStorage();
        address oldEmergency = $.emergencySigner;
        require(oldEmergency != address(0) && msg.sender == oldEmergency, AccountUnauthorized(msg.sender));

        _activateERC7913(newPostBunkerSigner);
        _updateSigner(address(0));
        _updateEmergencySigner(address(0));
        IEntryPointNonceManager(address(ERC4337Utils.ENTRYPOINT_V09)).incrementNonce(uint192(uint160(oldEmergency)));
        emit EmergencyRecoveredToERC7913(oldEmergency, newPostBunkerSigner);
    }

    function _bunkerStorage() internal pure returns (BunkerStorage storage strg) {
        assembly ("memory-safe") {
            strg.slot := BUNKER_ACCOUNT_STORAGE_SLOT
        }
    }

    function _bunkerAuthDigest(bytes32 userOpHash, bytes calldata nextAuth) internal view returns (bytes32) {
        bytes32 domSep = BunkerAuthLib.computeDomainSeparator(BUNKER_ACCOUNT_NAME_HASH, VERSION_1_HASH, address(this));
        return BunkerAuthLib.hashForAccount(domSep, userOpHash, nextAuth);
    }

    function _validatePrimaryUserOp(PackedUserOperation calldata userOp, bytes32 userOpHash, bytes calldata signature)
        internal
        override
        returns (uint256)
    {
        // Bunker Mode wire format: `ecdsaSignature[65] || nextAuth` (minimum 85 bytes).
        if (signature.length < 85) revert InvalidNextAuth();
        bytes calldata ecdsaSig = signature[:65];
        bytes calldata nextAuth = signature[65:];

        // Single SLOAD of the packed struct header yields both `signer` (low 160 bits) and `hasEmergency` (bit 160).
        uint256 packedHeader;
        address currentSigner;
        bool hasEmergency;
        assembly ("memory-safe") {
            packedHeader := sload(BUNKER_ACCOUNT_STORAGE_SLOT)
            currentSigner := and(packedHeader, 0xffffffffffffffffffffffffffffffffffffffff)
            hasEmergency := and(shr(160, packedHeader), 1)
        }

        if (nextAuth.length == 20) {
            address nextAddr = address(bytes20(nextAuth));
            // Reject zero, current, bootstrap, or active emergency signer.
            // NOTE (multichain / off-chain): the on-chain EntryPoint nonce invariant is scoped to this account on
            // this chain and EntryPoint. Wallets MUST derive disjoint signer streams per chainId and MUST NOT
            // admit keys previously exposed off-chain, on another chain, or in an unfinalized/dropped tx.
            if (nextAddr == address(0) || nextAddr == currentSigner) revert InvalidNewSigner();
            BunkerStorage storage $ = _bunkerStorage();
            if (nextAddr == $.bootstrapSigner || (hasEmergency && nextAddr == $.emergencySigner)) {
                revert InvalidNewSigner();
            }
            // Incoming signer is the EntryPoint 2D nonce key at sequence 0. EntryPoint v0.9 validates and consumes
            // sequence 0 after validateUserOp returns (and rolls back this write if AA25 fails).
            require(userOp.nonce == (uint256(uint160(nextAddr)) << 64), InvalidNonce());

            bytes32 digest = _bunkerAuthDigest(userOpHash, nextAuth);
            if (currentSigner == address(0) || ECDSALib.recoverCalldata(digest, ecdsaSig) != currentSigner) {
                return ERC4337Utils.SIG_VALIDATION_FAILED;
            }
            bytes32 signerUpdatedTopic = SignerUpdated.selector;
            assembly ("memory-safe") {
                sstore(
                    BUNKER_ACCOUNT_STORAGE_SLOT,
                    or(and(packedHeader, not(0xffffffffffffffffffffffffffffffffffffffff)), nextAddr)
                )
                log2(0x00, 0x00, signerUpdatedTopic, nextAddr)
            }
        } else {
            // Dedicated terminal Bunker-to-ERC-7913 transition (`verifier(20) || non-empty key`) on dedicated nonce lane.
            require(userOp.nonce == MIGRATION_NONCE, InvalidNonce());
            require(BatchExecutionLib.isDedicatedMigrationCallData(userOp.callData), InvalidMigrationCallData());
            _checkPostBunkerSigner(nextAuth);

            bytes32 digest = _bunkerAuthDigest(userOpHash, nextAuth);
            if (currentSigner == address(0) || ECDSALib.recoverCalldata(digest, ecdsaSig) != currentSigner) {
                return ERC4337Utils.SIG_VALIDATION_FAILED;
            }
            _activateERC7913(nextAuth);
            _updateSigner(address(0));
            if (hasEmergency) {
                _updateEmergencySigner(address(0));
            }
        }

        return ERC4337Utils.SIG_VALIDATION_SUCCESS;
    }

    /// @dev Bunker Mode rejects off-chain ECDSA ERC-1271 signatures so pubkeys are never exposed outside a UserOp.
    function _validatePrimarySignature(bytes32, bytes calldata) internal pure override returns (bool) {
        return false;
    }

    function _updateSigner(address newSigner) internal {
        _bunkerStorage().signer = newSigner;
        emit SignerUpdated(newSigner);
    }

    function _updateEmergencySigner(address newEmergencySigner) internal {
        BunkerStorage storage $ = _bunkerStorage();
        $.emergencySigner = newEmergencySigner;
        $.hasEmergency = newEmergencySigner != address(0);
        emit EmergencySignerUpdated(newEmergencySigner);
    }
}
