// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {PackedUserOperation} from "@openzeppelin/contracts/interfaces/IERC4337.sol";
import {ERC4337Utils} from "@openzeppelin/contracts/account/utils/ERC4337Utils.sol";
import {EIP712} from "solady/utils/EIP712.sol";
import {
    ERC7579_MODULE_TYPE_VALIDATOR,
    BUNKER_VALIDATOR_AUTH_TYPEHASH,
    DEDICATED_MIGRATION_CALLDATA_HASH as CANONICAL_MIGRATION_CALLDATA_HASH,
    MIGRATION_VALIDATOR_ERC7913_AUTH_PREFIX,
    MIGRATION_VALIDATOR_NAME_HASH,
    VERSION_1_HASH,
    ERC1271_MAGIC_VALUE,
    ERC1271_INVALID
} from "../Constants.sol";
import {BatchExecutionLib} from "../lib/BatchExecutionLib.sol";
import {BunkerAuthLib} from "../lib/BunkerAuthLib.sol";
import {ECDSALib} from "../lib/ECDSALib.sol";
import {ERC7913Lib} from "../lib/ERC7913Lib.sol";
import {TransientAuthLib} from "../lib/TransientAuthLib.sol";

/// @notice Shared ERC-7579 Type 1 validator supporting mutually exclusive Bunker Mode (one-time rotating ECDSA)
/// and ERC-7913 (e.g. leanSPHINCS) authentication with in-place same-address migration.
/// @dev Storage layout packs mutually exclusive `signer` (Bunker) / `verifier` (ERC-7913) + `mode` + `bunkerEverUsed`
/// + `hashEpoch` + `keyLen` into Slot `+0` of `_accounts[account]` (256 bits) and 32-byte inline keys at Slot `+1`:
/// - Steady-state ERC-7913 / leanSPHINCS `validateUserOp` reads only 2 associated slots (`+0`, `+1`).
/// - Terminal `Bunker -> leanSPHINCS` migration reuses warm Slot `+0` and writes only 1 fresh slot (`+1`).
/// - Retired signers live in ERC-7562-associated `_usedSigners[signer][account]` and persist across `onUninstall`.
contract MigrationValidator is EIP712 {
    enum AuthMode {
        Uninitialized,
        Bunker,
        ERC7913
    }

    struct AccountState {
        // Slot +0 (exact 256 bits: 160 + 8 + 8 + 40 + 40)
        // `activeAddr` stores Bunker ECDSA signer in `AuthMode.Bunker` and ERC-7913 verifier in `AuthMode.ERC7913`.
        address activeAddr;
        AuthMode mode;
        bool bunkerEverUsed;
        uint40 hashEpoch;
        uint40 keyLen;
        // Slot +1 (inline key <= 32B, e.g. 32B leanSPHINCS public key; ERC-7562 associated offset +1)
        bytes32 keyInline;
        // Slot +2 (overflow key > 32B)
        bytes keyLong;
    }

    uint256 public constant MODULE_TYPE_VALIDATOR = ERC7579_MODULE_TYPE_VALIDATOR;
    bytes32 public constant BUNKER_AUTHORIZATION_TYPEHASH = BUNKER_VALIDATOR_AUTH_TYPEHASH;
    bytes32 public constant DEDICATED_MIGRATION_CALLDATA_HASH = CANONICAL_MIGRATION_CALLDATA_HASH;

    /// @dev Mask preserving `bunkerEverUsed` (bits 168..175) and `hashEpoch` (bits 176..215) in Slot +0.
    uint256 private constant _KEEP_FLAGS_AND_EPOCH_MASK =
        0x0000000000ffffffffffff000000000000000000000000000000000000000000;

    bytes32 private immutable _CACHED_DOMAIN_SEPARATOR;
    uint256 private immutable _CACHED_CHAIN_ID;

    /// @dev Per-account active state (Slot 0: `keccak256(account || 0) + 0..1`, ERC-7562 associated).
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

    constructor() {
        _CACHED_CHAIN_ID = block.chainid;
        _CACHED_DOMAIN_SEPARATOR =
            BunkerAuthLib.computeDomainSeparator(MIGRATION_VALIDATOR_NAME_HASH, VERSION_1_HASH, address(this));
    }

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
            $.activeAddr = initialSigner;
            $.mode = AuthMode.Bunker;
            $.bunkerEverUsed = true;
            $.keyLen = 0;
            emit BunkerInstalled(msg.sender, initialSigner);
        } else {
            _setERC7913Credential($, data);
            emit ERC7913Installed(msg.sender, data);
        }
    }

    /// @notice Clears active authentication state for `msg.sender` while permanently preserving `_usedSigners`.
    /// Increments `hashEpoch` so prior ERC-1271 hash approvals do not carry over across a future reinstall.
    function onUninstall(bytes calldata) external {
        AccountState storage $ = _accounts[msg.sender];
        if ($.mode == AuthMode.Uninitialized) revert NotInitialized();

        $.activeAddr = address(0);
        $.mode = AuthMode.Uninitialized;
        unchecked {
            ++$.hashEpoch;
        }
        $.keyLen = 0;
        if ($.keyInline != bytes32(0)) $.keyInline = bytes32(0);
        if ($.keyLong.length != 0) delete $.keyLong;
        emit Uninstalled(msg.sender);
    }

    /// @notice ERC-7579 Type 1 `validateUserOp`.
    /// @dev Applies Bunker rotation or dedicated terminal ERC-7913 migration during validation so an application
    /// execution revert keeps the transition while a full EntryPoint bundle revert rolls it back.
    function validateUserOp(PackedUserOperation calldata userOp, bytes32 userOpHash) external returns (uint256) {
        address account = msg.sender;
        if (userOp.sender != account) revert InvalidSender();

        AccountState storage $ = _accounts[account];
        uint256 state0;
        assembly ("memory-safe") {
            state0 := sload($.slot)
        }
        uint256 mode = (state0 >> 160) & 0xff;
        // casting to 'uint160' is safe because low 160 bits hold `activeAddr`
        // forge-lint: disable-next-line(unsafe-typecast)
        address activeAddr = address(uint160(state0));

        if (mode == uint256(AuthMode.Bunker)) {
            bytes calldata signature = userOp.signature;
            if (signature.length < 85) revert InvalidNextAuth();

            bytes calldata ecdsaSig = signature[:65];
            bytes calldata nextAuth = signature[65:];

            if (nextAuth.length == 20) {
                address nextAddr = address(bytes20(nextAuth));
                if (nextAddr == address(0)) revert InvalidNewSigner();

                // Compute ERC-7562-associated `_usedSigners[nextAddr][account]` slot once for both read and write.
                bytes32 usedSlot;
                uint256 alreadyUsed;
                assembly ("memory-safe") {
                    mstore(0x00, nextAddr)
                    mstore(0x20, _usedSigners.slot)
                    let inner := keccak256(0x00, 0x40)
                    mstore(0x00, account)
                    mstore(0x20, inner)
                    usedSlot := keccak256(0x00, 0x40)
                    alreadyUsed := sload(usedSlot)
                }
                if (alreadyUsed != 0) revert InvalidNewSigner();

                bytes32 digest = _bunkerAuthDigest(account, userOpHash, nextAuth);
                if (activeAddr == address(0) || ECDSALib.recoverCalldata(digest, ecdsaSig) != activeAddr) {
                    return ERC4337Utils.SIG_VALIDATION_FAILED;
                }

                bytes32 rotatedTopic = SignerRotated.selector;
                assembly ("memory-safe") {
                    sstore(usedSlot, 1)
                    sstore($.slot, or(and(state0, not(0xffffffffffffffffffffffffffffffffffffffff)), nextAddr))
                    log4(0x00, 0x00, rotatedTopic, account, activeAddr, nextAddr)
                }
                return ERC4337Utils.SIG_VALIDATION_SUCCESS;
            } else {
                // Dedicated terminal Bunker -> ERC-7913 migration: reject any coupled application execution.
                if (!BatchExecutionLib.isDedicatedMigrationCallData(userOp.callData)) {
                    revert InvalidMigrationCallData();
                }
                (bool ok, address verifier, uint256 keyLen) =
                    ERC7913Lib.tryParseCalldataBounded(nextAuth, type(uint40).max);
                if (!ok) revert InvalidERC7913Credential();

                bytes32 digest = _bunkerAuthDigest(account, userOpHash, nextAuth);
                if (activeAddr == address(0) || ECDSALib.recoverCalldata(digest, ecdsaSig) != activeAddr) {
                    return ERC4337Utils.SIG_VALIDATION_FAILED;
                }

                // Single warm Slot +0 SSTORE packs `verifier | ERC7913 | preserved(bunkerEverUsed, hashEpoch) | keyLen`.
                // For 32-byte leanSPHINCS keys, only 1 fresh SSTORE (`keyInline` at Slot +1) is needed.
                uint256 newState0 = (state0 & _KEEP_FLAGS_AND_EPOCH_MASK) | uint256(uint160(verifier))
                    | (uint256(AuthMode.ERC7913) << 160) | (keyLen << 216);
                assembly ("memory-safe") {
                    sstore($.slot, newState0)
                }
                if (keyLen <= 32) {
                    bytes32 inlineKey = ERC7913Lib.loadInlineKeyCalldata(nextAuth, keyLen);
                    assembly ("memory-safe") {
                        sstore(add($.slot, 1), inlineKey)
                    }
                    if ($.keyLong.length != 0) delete $.keyLong;
                } else {
                    if ($.keyInline != bytes32(0)) $.keyInline = bytes32(0);
                    $.keyLong = nextAuth[20:];
                }
                emit MigratedToERC7913(account, nextAuth);
                return ERC4337Utils.SIG_VALIDATION_SUCCESS;
            }
        }

        if (mode == uint256(AuthMode.ERC7913)) {
            uint256 keyLen = state0 >> 216;
            bool valid;
            if (keyLen <= 32) {
                bytes32 inlineKey;
                assembly ("memory-safe") {
                    inlineKey := sload(add($.slot, 1))
                }
                valid = ERC7913Lib.verifyInline(activeAddr, keyLen, inlineKey, userOpHash, userOp.signature);
            } else {
                valid = ERC7913Lib.verifyLong(activeAddr, keyLen, $.keyLong, userOpHash, userOp.signature);
            }
            if (valid) {
                TransientAuthLib.markForAccount(MIGRATION_VALIDATOR_ERC7913_AUTH_PREFIX, account, userOpHash);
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
        uint256 state0;
        assembly ("memory-safe") {
            state0 := sload($.slot)
        }
        uint256 mode = (state0 >> 160) & 0xff;
        if (mode == uint256(AuthMode.Uninitialized)) return ERC1271_INVALID;

        uint256 epoch = (state0 >> 176) & 0xffffffffff;
        uint48 validUntil = _approvedHashes[_scopedHash(hash, epoch)][account];
        if (validUntil != 0 && validUntil >= block.timestamp) {
            return ERC1271_MAGIC_VALUE;
        }

        if (mode == uint256(AuthMode.ERC7913) && signature.length != 0) {
            // casting to 'uint160' is safe because low 160 bits hold `verifier`
            // forge-lint: disable-next-line(unsafe-typecast)
            address verifier = address(uint160(state0));
            uint256 keyLen = state0 >> 216;
            bool valid = keyLen <= 32
                ? ERC7913Lib.verifyInline(verifier, keyLen, $.keyInline, hash, signature)
                : ERC7913Lib.verifyLong(verifier, keyLen, $.keyLong, hash, signature);
            if (valid) return ERC1271_MAGIC_VALUE;
        }
        return ERC1271_INVALID;
    }

    // -------------------------------------------------------------------------
    // Account-Initiated Management Functions
    // -------------------------------------------------------------------------

    /// @notice Approves an ERC-1271 `hash` on-chain for `msg.sender` until `validUntil` (inclusive).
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
    function updateERC7913Credential(bytes calldata newCredential) external {
        AccountState storage $ = _accounts[msg.sender];
        if ($.mode != AuthMode.ERC7913) revert NotERC7913Mode();
        bytes32 currentOpHash = TransientAuthLib.currentUserOpHash();
        if (
            currentOpHash == bytes32(0)
                || !TransientAuthLib.isAuthorizedForAccount(
                    MIGRATION_VALIDATOR_ERC7913_AUTH_PREFIX, msg.sender, currentOpHash
                )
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
        AccountState storage $ = _accounts[account];
        return $.mode == AuthMode.Bunker ? $.activeAddr : address(0);
    }

    function isSignerUsed(address account, address signerAddr) external view returns (bool) {
        return _usedSigners[signerAddr][account];
    }

    function hasEverUsedBunker(address account) external view returns (bool) {
        return _accounts[account].bunkerEverUsed;
    }

    function approvedHashExpiry(address account, bytes32 hash) external view returns (uint48) {
        AccountState storage $ = _accounts[account];
        if ($.mode == AuthMode.Uninitialized) return 0;
        return _approvedHashes[_scopedHash(hash, $.hashEpoch)][account];
    }

    function erc7913Credential(address account) external view returns (bytes memory) {
        AccountState storage $ = _accounts[account];
        if ($.mode != AuthMode.ERC7913) return "";
        return ERC7913Lib.encodeParts($.activeAddr, $.keyLen, $.keyInline, $.keyLong);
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
        bytes32 domSep = block.chainid == _CACHED_CHAIN_ID
            ? _CACHED_DOMAIN_SEPARATOR
            : BunkerAuthLib.computeDomainSeparator(MIGRATION_VALIDATOR_NAME_HASH, VERSION_1_HASH, address(this));
        return BunkerAuthLib.hashForValidator(domSep, account, userOpHash, nextAuth);
    }

    function _scopedHash(bytes32 hash, uint256 epoch) internal pure returns (bytes32 scoped) {
        assembly ("memory-safe") {
            mstore(0x00, epoch)
            mstore(0x20, hash)
            scoped := keccak256(0x00, 0x40)
        }
    }

    function _setERC7913Credential(AccountState storage $, bytes calldata credential) internal {
        (bool ok, address verifier, uint256 keyLen) = ERC7913Lib.tryParseCalldataBounded(credential, type(uint40).max);
        if (!ok) revert InvalidERC7913Credential();
        $.activeAddr = verifier;
        $.mode = AuthMode.ERC7913;
        // casting to 'uint40' is safe because tryParseCalldataBounded bounds keyLen <= type(uint40).max
        // forge-lint: disable-next-line(unsafe-typecast)
        $.keyLen = uint40(keyLen);
        if (keyLen <= 32) {
            $.keyInline = ERC7913Lib.loadInlineKeyCalldata(credential, keyLen);
            if ($.keyLong.length != 0) delete $.keyLong;
        } else {
            if ($.keyInline != bytes32(0)) $.keyInline = bytes32(0);
            $.keyLong = credential[20:];
        }
    }
}
