// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {OnchainSignature} from "./OnchainSignature.sol";
import {PackedUserOperation} from "@openzeppelin/contracts/interfaces/IERC4337.sol";
import {ERC4337Utils} from "@openzeppelin/contracts/account/utils/ERC4337Utils.sol";
import {ERC7821} from "@openzeppelin/contracts/account/extensions/draft-ERC7821.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {SignatureChecker} from "@openzeppelin/contracts/utils/cryptography/SignatureChecker.sol";
import {Initializable} from "@openzeppelin/contracts/proxy/utils/Initializable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts/proxy/utils/UUPSUpgradeable.sol";

/// @dev Minimal view interface for EntryPoint v0.9's transient currentUserOpHash getter.
interface IEntryPointCurrentOp {
    function getCurrentUserOpHash() external view returns (bytes32);
}

/// @dev ERC-7201 slot: keccak256(abi.encode(uint256(keccak256("bunker.storage.BunkerAccount")) - 1)) & ~bytes32(uint256(0xff))
bytes32 constant BUNKER_ACCOUNT_STORAGE_SLOT = 0x1f51ac9109d9e1e60571f13a2a1c7f880e16a3b751b6d489aa0db672a3ea2900;

/// @dev ERC-4337 v0.9 + ERC-7821 Bunker Mode smart account with ERC-7913 post-Bunker migration.
///
/// `userOp.callData` is for execution only (ordinary ERC-7821 `execute(BATCH_MODE, abi.encode(calls))`).
///
/// In Bunker Mode (`postBunkerSigner.length == 0`):
/// - Signature wire format: `ecdsaSignature[65] || nextAuth`
/// - The CURRENT ECDSA signer signs the EIP-712 digest of:
///     `BunkerAuthorization(bytes32 userOpHash,bytes nextAuth)`
/// - `nextAuth` is interpreted strictly by length (no mode byte or tag):
///     * `length == 20`: ordinary Bunker rotation to ECDSA `address(bytes20(nextAuth))`. Requires
///       `uint192(userOp.nonce >> 64) == uint192(uint160(nextAddr))` and `uint64(userOp.nonce) == 0`.
///       EntryPoint v0.9 consumes sequence 0 for `nextAddr` in the same accepted UserOp, enforcing one-time
///       on-chain key admission without a per-key account storage mapping.
///     * `length > 20`: terminal Bunker-to-ERC-7913 transition (`verifier(20) || non-empty key`) on the dedicated
///       non-colliding nonce lane (`MIGRATION_NONCE_KEY`, sequence 0). Installs `postBunkerSigner` and permanently
///       clears `signer` (no ECDSA fallback and no 20-byte address fallback).
///     * `length < 20`: invalid (`InvalidNextAuth`).
///
/// In post-Bunker Mode (`postBunkerSigner.length > 20`):
/// - UserOps use ordinary verifier-defined signatures directly over `userOpHash` (no Bunker suffix parsing).
/// - UserOps and ERC-1271 message signatures are authenticated exclusively by the registered ERC-7913 credential via
///   OpenZeppelin `SignatureChecker.isValidSignatureNow(postBunkerSigner, hash, signature)`.
/// - `updatePostBunkerSigner` is restricted to UserOps authenticated by the active post-Bunker verifier (verified via
///   transient storage keyed by EntryPoint v0.9's `getCurrentUserOpHash()` so multi-op bundles cannot bridge a
///   Bunker-authorized op into `updatePostBunkerSigner`).
/// - Credential state (`postBunkerSigner`) is stored independently of ERC-4337 transport structs.
contract BunkerAccount is OnchainSignature, ERC7821, EIP712, Initializable, UUPSUpgradeable {
    /// @custom:storage-location erc7201:bunker.storage.BunkerAccount
    struct BunkerStorage {
        /// @dev active ECDSA signer in Bunker Mode (cleared to address(0) once migrated to `postBunkerSigner`)
        address signer;
        /// @dev initial ECDSA signer set in `initialize`; stored once so it can never be re-admitted
        /// (unlike rotated signers, it did not enter through an EntryPoint nonce-consuming rotation)
        address bootstrapSigner;
        /// @dev account-local ERC-7913 credential (`verifier(20) || non-empty key`, transport-independent).
        /// Empty while in Bunker Mode; strictly `> 20` bytes once migrated to post-Bunker mode.
        bytes postBunkerSigner;
    }

    /// @dev EIP-712 typehash binding EntryPoint's `userOpHash` to the trailing `nextAuth` bytes in `userOp.signature`.
    bytes32 public constant BUNKER_AUTHORIZATION_TYPEHASH =
        keccak256("BunkerAuthorization(bytes32 userOpHash,bytes nextAuth)");

    /// @dev Dedicated EntryPoint 2D nonce key for terminal Bunker-to-7913 migration.
    /// Bit 191 is set, so it lies strictly outside the 160-bit address space used for successor admission.
    uint192 public constant MIGRATION_NONCE_KEY = uint192(1) << 191;

    /// @dev Full EntryPoint nonce for terminal Bunker-to-7913 migration (`MIGRATION_NONCE_KEY`, sequence 0).
    uint256 public constant MIGRATION_NONCE = uint256(MIGRATION_NONCE_KEY) << 64;

    /// @dev Transient storage namespace recording `userOpHash` values authenticated by the post-Bunker verifier.
    bytes32 internal constant POST_BUNKER_AUTHORIZED_PREFIX = keccak256("bunker.transient.PostBunkerAuthorized");

    error InvalidNewSigner();
    error InvalidNextAuth();
    error InvalidPostBunkerSigner();
    error InvalidNonce();
    error NotMigrated();
    error PostBunkerUpdateNotAuthorized();

    event SignerUpdated(address indexed newSigner);
    event PostBunkerSignerUpdated(bytes postBunkerSigner);

    constructor() EIP712("BunkerAccount", "1") {
        _disableInitializers();
    }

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

    /// @dev Returns the registered ERC-7913 credential (`verifier(20) || key`), or empty bytes while in Bunker Mode.
    function postBunkerSigner() public view returns (bytes memory) {
        return _bunkerStorage().postBunkerSigner;
    }

    /// @dev Post-Bunker ERC-7913 credential update (new verifier and/or non-empty key).
    /// Restricted to operations validated by the active post-Bunker verifier (not Bunker Mode ECDSA),
    /// verified via transient authorization bound to EntryPoint v0.9's `getCurrentUserOpHash()`.
    function updatePostBunkerSigner(bytes calldata newPostBunkerSigner) external onlyEntryPointOrSelf {
        BunkerStorage storage $ = _bunkerStorage();
        require($.postBunkerSigner.length > 20, NotMigrated());
        bytes32 currentOpHash = IEntryPointCurrentOp(address(entryPoint())).getCurrentUserOpHash();
        require(currentOpHash != bytes32(0) && _isPostBunkerAuthorized(currentOpHash), PostBunkerUpdateNotAuthorized());
        _checkPostBunkerSigner(newPostBunkerSigner);
        _setPostBunkerSigner(newPostBunkerSigner);
    }

    function _bunkerStorage() internal pure returns (BunkerStorage storage strg) {
        assembly ("memory-safe") {
            strg.slot := BUNKER_ACCOUNT_STORAGE_SLOT
        }
    }

    function _validateUserOp(PackedUserOperation calldata userOp, bytes32 userOpHash, bytes calldata signature)
        internal
        override
        returns (uint256)
    {
        BunkerStorage storage $ = _bunkerStorage();

        // Post-Bunker mode: delegate exclusively to the registered ERC-7913 credential over bare `userOpHash`.
        if ($.postBunkerSigner.length > 20) {
            uint256 res = super._validateUserOp(userOp, userOpHash, signature);
            if (res == ERC4337Utils.SIG_VALIDATION_SUCCESS) {
                _markPostBunkerAuthorized(userOpHash);
            }
            return res;
        }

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
            _checkPostBunkerSigner(nextAuth);

            _setPostBunkerSigner(nextAuth);
            _updateSigner(address(0));
        }

        return ERC4337Utils.SIG_VALIDATION_SUCCESS;
    }

    /// @dev Only reached in post-Bunker mode (via `_validateUserOp` or `OnchainSignature.isValidSignature`).
    /// Requires `postBunkerSigner.length > 20` so `SignatureChecker` always calls `IERC7913SignatureVerifier.verify`
    /// and never falls back to a 20-byte address signer.
    function _rawSignatureValidation(bytes32 hash, bytes calldata signature) internal view override returns (bool) {
        BunkerStorage storage $ = _bunkerStorage();
        return
            $.postBunkerSigner.length > 20 && SignatureChecker.isValidSignatureNow($.postBunkerSigner, hash, signature);
    }

    function _isSignerSig(bytes32 structHash, bytes calldata sig) internal view returns (bool) {
        address currentSigner = _bunkerStorage().signer;
        if (currentSigner == address(0)) return false;
        (address recovered, ECDSA.RecoverError err,) = ECDSA.tryRecoverCalldata(_hashTypedDataV4(structHash), sig);
        return err == ECDSA.RecoverError.NoError && recovered == currentSigner;
    }

    /// @dev Requires a non-empty key (`length > 20`, rejecting 20-byte address credentials) and a deployed verifier.
    function _checkPostBunkerSigner(bytes calldata credential) internal view {
        require(credential.length > 20, InvalidPostBunkerSigner());
        address verifier = address(bytes20(credential[0:20]));
        require(verifier != address(0) && verifier.code.length > 0, InvalidPostBunkerSigner());
    }

    function _postBunkerAuthorizedSlot(bytes32 userOpHash) internal pure returns (bytes32 slot) {
        bytes32 prefix = POST_BUNKER_AUTHORIZED_PREFIX;
        assembly ("memory-safe") {
            mstore(0x00, prefix)
            mstore(0x20, userOpHash)
            slot := keccak256(0x00, 0x40)
        }
    }

    function _markPostBunkerAuthorized(bytes32 userOpHash) internal {
        bytes32 slot = _postBunkerAuthorizedSlot(userOpHash);
        assembly ("memory-safe") {
            tstore(slot, 1)
        }
    }

    function _isPostBunkerAuthorized(bytes32 userOpHash) internal view returns (bool authorized) {
        bytes32 slot = _postBunkerAuthorizedSlot(userOpHash);
        assembly ("memory-safe") {
            authorized := tload(slot)
        }
    }

    function _updateSigner(address newSigner) internal {
        _bunkerStorage().signer = newSigner;
        emit SignerUpdated(newSigner);
    }

    function _setPostBunkerSigner(bytes calldata newPostBunkerSigner) internal {
        _bunkerStorage().postBunkerSigner = newPostBunkerSigner;
        emit PostBunkerSignerUpdated(newPostBunkerSigner);
    }

    function _erc7821AuthorizedExecutor(address caller, bytes32 mode, bytes calldata executionData)
        internal
        view
        override
        returns (bool)
    {
        return caller == address(entryPoint()) || super._erc7821AuthorizedExecutor(caller, mode, executionData);
    }

    function _authorizeUpgrade(address) internal override onlyEntryPointOrSelf {}
}
