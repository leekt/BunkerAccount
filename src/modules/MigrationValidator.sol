// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {PackedUserOperation} from "@openzeppelin/contracts/interfaces/IERC4337.sol";
import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {ERC4337Utils} from "@openzeppelin/contracts/account/utils/ERC4337Utils.sol";
import {EIP712} from "solady/utils/EIP712.sol";
import {BatchExecutionLib} from "../lib/BatchExecutionLib.sol";
import {ECDSALib} from "../lib/ECDSALib.sol";
import {ERC7913Lib} from "../lib/ERC7913Lib.sol";
import {TransientAuthLib} from "../lib/TransientAuthLib.sol";

/// @notice Shared ERC-7579 Type 1 validator supporting mutually exclusive Bunker Mode (one-time rotating ECDSA)
/// and ERC-7913 (e.g. leanSPHINCS) authentication with in-place same-address migration.
/// @dev Design highlights:
/// - **Host-agnostic ERC-7579 Type 1 validator**: account-specific installation and legacy-authority teardown live in
///   separate host adapters (`KernelV4MigrationAdapter`, `ERC7579MigrationAdapter`). Once installed, `Bunker -> ERC-7913`
///   updates credentials inside this module without swapping the account root or upgrading the account implementation.
/// - **Mutually exclusive modes**: each account is in `Uninitialized`, `Bunker`, or `ERC7913`. After `ERC7913`
///   activation, the Bunker ECDSA signer is permanently cleared and no ECDSA or recovery fallback exists.
/// - **Signature-only Bunker wire format**: `userOp.signature = ecdsaSig[65] || nextAuth` (min 85 bytes).
///     * `nextAuth.length == 20`: rotates to next ECDSA signer `address(bytes20(nextAuth))`.
///     * `nextAuth.length > 20`: dedicated terminal migration to ERC-7913 (`verifier(20) || non-empty key`), requiring
///       canonical empty batch `execute(BATCH_MODE, abi.encode([]))` calldata so migration is never coupled to app calls.
///     * `nextAuth.length < 20`: reverts `InvalidNextAuth`.
///   The 65-byte ECDSA signature authenticates EIP-712 `BunkerAuthorization(address account,bytes32 userOpHash,bytes nextAuth)`,
///   binding the full `nextAuth` payload to the chain-bound `userOpHash` and `account`.
/// - **Portable ERC-7562-associated signer registry**: retired Bunker signers (including the bootstrap signer) are stored
///   in `mapping(address signer => mapping(address account => bool))` so `account` is the innermost key (`keccak256(account || h)`),
///   satisfying ERC-7562 associated-storage rules during `validateUserOp` without relying on host-specific nonce bits.
///   Retired signers are NEVER cleared on `onUninstall`, keeping signer retirement intact across lifecycle operations.
/// - **ERC-1271**: in Bunker Mode, accepts only explicit on-chain hash approvals (`addSignedHash` / `removeSignedHash`)
///   with expiry and revocation (never raw ECDSA signatures). Existing approvals survive `Bunker -> ERC-7913` migration
///   until expiry or revocation; in `ERC7913` mode, non-empty signatures fall through to the registered ERC-7913 verifier.
contract MigrationValidator is EIP712 {
    enum AuthMode {
        Uninitialized,
        Bunker,
        ERC7913
    }

    struct AccountState {
        // Slot +0 (240 bits)
        address signer;
        AuthMode mode;
        bool bunkerEverUsed;
        uint64 hashEpoch;
        // Slots +1..+3 (verifier|keyLen, keyInline at ERC-7562 associated offset +2, keyLong overflow)
        ERC7913Lib.Credential credential;
    }

    /// @dev ERC-7579 validator module type identifier.
    uint256 public constant MODULE_TYPE_VALIDATOR = 1;

    /// @dev EIP-712 typehash binding account, EntryPoint `userOpHash`, and the full `nextAuth` suffix.
    bytes32 public constant BUNKER_AUTHORIZATION_TYPEHASH =
        keccak256("BunkerAuthorization(address account,bytes32 userOpHash,bytes nextAuth)");

    /// @dev Exact hash of canonical empty ERC-7579/ERC-7821 batch `execute(BATCH_MODE, abi.encode([]))` (164 bytes).
    bytes32 public constant DEDICATED_MIGRATION_CALLDATA_HASH = BatchExecutionLib.DEDICATED_MIGRATION_CALLDATA_HASH;

    /// @dev Transient storage namespace for ERC-7913-authorized `userOpHash` values (associated with `account`).
    bytes32 private constant ERC7913_AUTH_PREFIX = keccak256("bunker.migrationValidator.transient.ERC7913Auth");

    bytes4 private constant ERC1271_MAGIC_VALUE = IERC1271.isValidSignature.selector;
    bytes4 private constant ERC1271_INVALID = 0xffffffff;

    /// @dev Per-account active state (slot `keccak256(account || slot)` + offset `0..2`: ERC-7562 associated).
    mapping(address account => AccountState) private _accounts;

    /// @dev Retired Bunker ECDSA signers per account (`account` innermost for ERC-7562 associated storage).
    /// Entries are NEVER cleared on `onUninstall`.
    mapping(address signer => mapping(address account => bool)) private _usedSigners;

    /// @dev Explicit on-chain ERC-1271 hash approvals (`scopedHash => account => validUntil`).
    mapping(bytes32 scopedHash => mapping(address account => uint48)) private _approvedHashes;

    error AlreadyInitialized();
    error NotInitialized();
    error NotERC7913Mode();
    error InvalidInitData();
    error InvalidNewSigner();
    error InvalidNextAuth();
    error InvalidMigrationCallData();
    error InvalidERC7913Credential();
    error InvalidSender();
    error ExpiredSignature();
    error CredentialUpdateNotAuthorized();

    event BunkerInstalled(address indexed account, address indexed initialSigner);
    event ERC7913Installed(address indexed account, bytes credential);
    event Uninstalled(address indexed account);
    event SignerRotated(address indexed account, address indexed previousSigner, address indexed newSigner);
    event MigratedToERC7913(address indexed account, bytes credential);
    event ERC7913CredentialUpdated(address indexed account, bytes credential);
    event SignedHashAdded(address indexed account, bytes32 indexed hash, uint48 validUntil);
    event SignedHashRemoved(address indexed account, bytes32 indexed hash);

    function _domainNameAndVersion() internal pure override returns (string memory name, string memory version) {
        name = "MigrationValidator";
        version = "1";
    }

    // -------------------------------------------------------------------------
    // ERC-7579 IModule / IValidator Interface
    // -------------------------------------------------------------------------

    function isModuleType(uint256 moduleTypeId) external pure returns (bool) {
        return moduleTypeId == MODULE_TYPE_VALIDATOR;
    }

    function isInitialized(address smartAccount) external view returns (bool) {
        return _accounts[smartAccount].mode != AuthMode.Uninitialized;
    }

    /// @notice Installs the validator for `msg.sender` in either Bunker Mode (`data.length == 20`)
    /// or directly in ERC-7913 mode (`data.length > 20`: `verifier(20) || non-empty key`).
    function onInstall(bytes calldata data) external {
        AccountState storage $ = _accounts[msg.sender];
        if ($.mode != AuthMode.Uninitialized) revert AlreadyInitialized();
        if (data.length < 20) revert InvalidInitData();

        if (data.length == 20) {
            address initialSigner = address(bytes20(data));
            if (initialSigner == address(0) || _usedSigners[initialSigner][msg.sender]) {
                revert InvalidNewSigner();
            }
            _usedSigners[initialSigner][msg.sender] = true;
            $.signer = initialSigner;
            $.mode = AuthMode.Bunker;
            $.bunkerEverUsed = true;
            emit BunkerInstalled(msg.sender, initialSigner);
        } else {
            _setERC7913Credential($, data);
            $.signer = address(0);
            $.mode = AuthMode.ERC7913;
            emit ERC7913Installed(msg.sender, data);
        }
    }

    /// @notice Clears active authentication state for `msg.sender` while permanently preserving `_usedSigners`.
    /// Increments `hashEpoch` so prior ERC-1271 hash approvals do not carry over across a future reinstall.
    function onUninstall(bytes calldata) external {
        AccountState storage $ = _accounts[msg.sender];
        if ($.mode == AuthMode.Uninitialized) revert NotInitialized();

        $.signer = address(0);
        $.mode = AuthMode.Uninitialized;
        unchecked {
            ++$.hashEpoch;
        }
        ERC7913Lib.clear($.credential);
        emit Uninstalled(msg.sender);
    }

    /// @notice ERC-7579 Type 1 `validateUserOp`.
    /// @dev Applies Bunker rotation or dedicated terminal ERC-7913 migration during validation so an application
    /// execution revert keeps the transition while a full EntryPoint bundle revert rolls it back.
    function validateUserOp(PackedUserOperation calldata userOp, bytes32 userOpHash) external returns (uint256) {
        address account = msg.sender;
        if (userOp.sender != account) revert InvalidSender();

        AccountState storage $ = _accounts[account];
        AuthMode mode = $.mode;

        if (mode == AuthMode.Bunker) {
            bytes calldata signature = userOp.signature;
            if (signature.length < 85) revert InvalidNextAuth();

            bytes calldata ecdsaSig = signature[:65];
            bytes calldata nextAuth = signature[65:];
            address currentSigner = $.signer;

            if (nextAuth.length == 20) {
                address nextAddr = address(bytes20(nextAuth));
                // Reject zero or any previously admitted Bunker signer (including bootstrap and current).
                if (nextAddr == address(0) || _usedSigners[nextAddr][account]) {
                    revert InvalidNewSigner();
                }
                bytes32 digest = _bunkerAuthDigest(account, userOpHash, nextAuth);
                if (currentSigner == address(0) || ECDSALib.recoverCalldata(digest, ecdsaSig) != currentSigner) {
                    return ERC4337Utils.SIG_VALIDATION_FAILED;
                }
                _usedSigners[nextAddr][account] = true;
                $.signer = nextAddr;
                emit SignerRotated(account, currentSigner, nextAddr);
                return ERC4337Utils.SIG_VALIDATION_SUCCESS;
            } else {
                // Dedicated terminal Bunker -> ERC-7913 migration: reject any coupled application execution.
                if (!BatchExecutionLib.isDedicatedMigrationCallData(userOp.callData)) {
                    revert InvalidMigrationCallData();
                }
                (bool ok, address verifier, uint256 keyLen) = ERC7913Lib.tryParseCalldata(nextAuth);
                if (!ok) revert InvalidERC7913Credential();

                bytes32 digest = _bunkerAuthDigest(account, userOpHash, nextAuth);
                if (currentSigner == address(0) || ECDSALib.recoverCalldata(digest, ecdsaSig) != currentSigner) {
                    return ERC4337Utils.SIG_VALIDATION_FAILED;
                }
                ERC7913Lib.storeCalldata($.credential, nextAuth, verifier, keyLen);
                $.signer = address(0);
                $.mode = AuthMode.ERC7913;
                emit MigratedToERC7913(account, nextAuth);
                return ERC4337Utils.SIG_VALIDATION_SUCCESS;
            }
        }

        if (mode == AuthMode.ERC7913) {
            if (ERC7913Lib.verify($.credential, userOpHash, userOp.signature)) {
                TransientAuthLib.markForAccount(ERC7913_AUTH_PREFIX, account, userOpHash);
                return ERC4337Utils.SIG_VALIDATION_SUCCESS;
            }
            return ERC4337Utils.SIG_VALIDATION_FAILED;
        }

        return ERC4337Utils.SIG_VALIDATION_FAILED;
    }

    /// @notice ERC-7579 `isValidSignatureWithSender`.
    /// @dev In Bunker Mode, accepts only unexpired on-chain approved hashes (never raw ECDSA signatures).
    /// Existing approvals survive in-place `Bunker -> ERC-7913` migration until expiry or revocation.
    /// In `ERC7913` mode, non-empty signatures are verified by the registered ERC-7913 verifier.
    function isValidSignatureWithSender(address, bytes32 hash, bytes calldata signature)
        external
        view
        returns (bytes4)
    {
        address account = msg.sender;
        AccountState storage $ = _accounts[account];
        AuthMode mode = $.mode;
        if (mode == AuthMode.Uninitialized) return ERC1271_INVALID;

        uint48 validUntil = _approvedHashes[_scopedHash(hash, $.hashEpoch)][account];
        if (validUntil != 0 && validUntil >= block.timestamp) {
            return ERC1271_MAGIC_VALUE;
        }

        if (mode == AuthMode.ERC7913 && signature.length != 0 && ERC7913Lib.verify($.credential, hash, signature)) {
            return ERC1271_MAGIC_VALUE;
        }
        return ERC1271_INVALID;
    }

    // -------------------------------------------------------------------------
    // Account-Initiated Management Functions
    // -------------------------------------------------------------------------

    /// @notice Approves an ERC-1271 `hash` on-chain for `msg.sender` until `validUntil` (inclusive).
    /// @dev On ERC-7739 hosts (e.g. Kernel v4), approve the exact wrapped hash forwarded to `isValidSignatureWithSender`.
    function addSignedHash(bytes32 hash, uint48 validUntil) external {
        AccountState storage $ = _accounts[msg.sender];
        if ($.mode == AuthMode.Uninitialized) revert NotInitialized();
        if (validUntil == 0 || validUntil < block.timestamp) revert ExpiredSignature();
        _approvedHashes[_scopedHash(hash, $.hashEpoch)][msg.sender] = validUntil;
        emit SignedHashAdded(msg.sender, hash, validUntil);
    }

    /// @notice Revokes an on-chain ERC-1271 hash approval for `msg.sender`.
    function removeSignedHash(bytes32 hash) external {
        AccountState storage $ = _accounts[msg.sender];
        if ($.mode == AuthMode.Uninitialized) revert NotInitialized();
        delete _approvedHashes[_scopedHash(hash, $.hashEpoch)][msg.sender];
        emit SignedHashRemoved(msg.sender, hash);
    }

    /// @notice Updates the ERC-7913 credential for `msg.sender` after ERC-7913 activation.
    /// @dev Guarded by EntryPoint v0.9's transient `getCurrentUserOpHash()` so an op validated in Bunker Mode
    /// (or a non-ERC-7913 path) bundled ahead of migration cannot overwrite the newly installed ERC-7913 credential.
    function updateERC7913Credential(bytes calldata newCredential) external {
        AccountState storage $ = _accounts[msg.sender];
        if ($.mode != AuthMode.ERC7913) revert NotERC7913Mode();
        bytes32 currentOpHash = TransientAuthLib.currentUserOpHash();
        if (
            currentOpHash == bytes32(0)
                || !TransientAuthLib.isAuthorizedForAccount(ERC7913_AUTH_PREFIX, msg.sender, currentOpHash)
        ) {
            revert CredentialUpdateNotAuthorized();
        }
        _setERC7913Credential($, newCredential);
        emit ERC7913CredentialUpdated(msg.sender, newCredential);
    }

    // -------------------------------------------------------------------------
    // Views
    // -------------------------------------------------------------------------

    function authMode(address account) external view returns (AuthMode) {
        return _accounts[account].mode;
    }

    function bunkerSigner(address account) external view returns (address) {
        return _accounts[account].signer;
    }

    function isSignerUsed(address account, address signerAddr) external view returns (bool) {
        return _usedSigners[signerAddr][account];
    }

    /// @notice Returns true if `account` has ever been initialized in Bunker Mode on this validator
    /// (persists across `onUninstall` so opt-in nonce-lane validators can refuse policy switches that would
    /// forget previously retired signers).
    function hasEverUsedBunker(address account) external view returns (bool) {
        return _accounts[account].bunkerEverUsed;
    }

    function approvedHashExpiry(address account, bytes32 hash) external view returns (uint48) {
        AccountState storage $ = _accounts[account];
        if ($.mode == AuthMode.Uninitialized) return 0;
        return _approvedHashes[_scopedHash(hash, $.hashEpoch)][account];
    }

    function erc7913Credential(address account) external view returns (bytes memory) {
        return ERC7913Lib.encode(_accounts[account].credential);
    }

    function bunkerAuthDigest(address account, bytes32 userOpHash, bytes calldata nextAuth)
        external
        view
        returns (bytes32)
    {
        return _bunkerAuthDigest(account, userOpHash, nextAuth);
    }

    // -------------------------------------------------------------------------
    // Internal Helpers
    // -------------------------------------------------------------------------

    function _bunkerAuthDigest(address account, bytes32 userOpHash, bytes calldata nextAuth)
        internal
        view
        returns (bytes32)
    {
        return _hashTypedData(
            keccak256(abi.encode(BUNKER_AUTHORIZATION_TYPEHASH, account, userOpHash, keccak256(nextAuth)))
        );
    }

    function _scopedHash(bytes32 hash, uint64 epoch) internal pure returns (bytes32) {
        return keccak256(abi.encode(epoch, hash));
    }

    function _setERC7913Credential(AccountState storage $, bytes calldata credential) internal {
        (bool ok, address verifier, uint256 keyLen) = ERC7913Lib.tryParseCalldata(credential);
        if (!ok) revert InvalidERC7913Credential();
        ERC7913Lib.storeCalldata($.credential, credential, verifier, keyLen);
    }
}
