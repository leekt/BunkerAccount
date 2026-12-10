// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {PackedUserOperation} from "@openzeppelin/contracts/interfaces/IERC4337.sol";
import {ERC4337Utils} from "@openzeppelin/contracts/account/utils/ERC4337Utils.sol";
import {
    ERC7579_MODULE_TYPE_VALIDATOR,
    BATCH_OPDATA_MODE as DEFAULT_BATCH_OPDATA_MODE,
    MIGRATION_VALIDATOR_ERC7913_AUTH_PREFIX,
    ERC1271_MAGIC_VALUE,
    ERC1271_INVALID
} from "../Constants.sol";
import {BatchExecutionLib} from "../lib/BatchExecutionLib.sol";
import {ECDSALib} from "../lib/ECDSALib.sol";
import {ERC7913Lib} from "../lib/ERC7913Lib.sol";
import {TransientAuthLib} from "../lib/TransientAuthLib.sol";

/// @notice Shared ERC-7579 Type 1 validator supporting mutually exclusive Bunker Mode (up to 2 independent
/// one-time rotating ECDSA signers) and ERC-7913 (e.g. leanSPHINCS) authentication with in-place migration.
/// @dev Pure-signature wire format (`userOp.signature` holds ONLY the signature itself):
/// - In `AuthMode.Bunker`:
///   * The account holds up to **2 independent rotating ECDSA signers** (`slot 0` and optional `slot 1`). Either
///     registered signer can independently authorize UserOps and rotates itself whenever used.
///   * `userOp.callData` is ERC-7821 `execute(BATCH_OPDATA_MODE, abi.encode(calls, nextAuth))`:
///     - `nextAuth.length == 20`: rotates the signing slot (`0` or `1`) to `address(bytes20(nextAuth))` (may accompany
///       arbitrary `calls`).
///     - `nextAuth.length > 20`: dedicated terminal migration to ERC-7913 `verifier(20) || non-empty key`
///       (requires empty `calls = []` and permanently clears both Bunker signers).
///     - `nextAuth.length < 20` or malformed `BATCH_OPDATA_MODE`: reverts `InvalidNextAuth`.
///   * `userOp.signature` is strictly the 65-byte ECDSA signature over canonical EntryPoint `userOpHash`.
/// - In `AuthMode.ERC7913`: `userOp.callData` is ordinary ERC-7821/ERC-7579 execution calldata and `userOp.signature`
///   is the verbatim verifier-defined signature (e.g. 5,646-byte Ethereum leanSPHINCS signature) over `userOpHash`.
contract MigrationValidator {
    enum AuthMode {
        Uninitialized,
        Bunker,
        ERC7913
    }

    struct AccountState {
        // Slot +0 (exact 256 bits: 160 + 8 + 8 + 24 + 24 + 32):
        // - `activeAddr` (bits 0..159): Bunker `signer0` in `AuthMode.Bunker`, or ERC-7913 verifier in `AuthMode.ERC7913`.
        // - `mode` (bits 160..167): `AuthMode`.
        // - `flags` (bits 168..175): bit 0 = `bunkerEverUsed`, bit 1 = `hasSigner1`.
        // - `hashEpoch` (bits 176..199): monotonic uninstall epoch for ERC-1271 approved hashes.
        // - `keyLen` (bits 200..223): ERC-7913 key length in bytes (up to 16.7 MB).
        // - `keyTail` (bits 224..255): trailing 4 bytes (32..35) of 33..36-byte inline keys (e.g. 36-byte Ethereum
        //   leanSPHINCS `P(18) || root(18)`), eliminating the cold SLOAD of Slot +1 on every ERC-7913 UserOp!
        address activeAddr;
        AuthMode mode;
        uint8 flags;
        uint24 hashEpoch;
        uint24 keyLen;
        bytes4 keyTail;
        // Slot +1 (160 bits): optional second rotating Bunker ECDSA signer (`address(0)` in `ERC7913` mode).
        address signer1;
        // Slot +2 (inline key bytes 0..31 when `1 <= keyLen <= 36`; ERC-7562 associated offset +2)
        bytes32 keyInline;
        // Slot +3 (overflow key when `keyLen > 36`)
        bytes keyLong;
    }

    uint256 public constant MODULE_TYPE_VALIDATOR = ERC7579_MODULE_TYPE_VALIDATOR;
    bytes32 public constant BATCH_OPDATA_MODE = DEFAULT_BATCH_OPDATA_MODE;

    uint8 private constant _FLAG_BUNKER_EVER_USED = 1;
    uint8 private constant _FLAG_HAS_SIGNER1 = 2;

    /// @dev Mask preserving `FLAG_BUNKER_EVER_USED` (bit 168) and `hashEpoch` (bits 176..199) in Slot +0.
    uint256 private constant _KEEP_BUNKER_AND_EPOCH_MASK =
        (uint256(_FLAG_BUNKER_EVER_USED) << 168) | (uint256(0xffffff) << 176);

    /// @dev Per-account active state (Slot 0: `keccak256(account || 0) + 0..2`, ERC-7562 associated).
    mapping(address account => AccountState) private _accounts;

    /// @dev Retired/admitted Bunker ECDSA signers per account (`account` innermost for ERC-7562 associated storage).
    /// Entries are NEVER cleared on `onUninstall`.
    mapping(address signer => mapping(address account => bool)) private _usedSigners;

    /// @dev Explicit on-chain ERC-1271 hash approvals (`scopedHash => account => validUntil`).
    mapping(bytes32 scopedHash => mapping(address account => uint48)) private _approvedHashes;

    error AlreadyInitialized();
    error NotInitialized();
    error NotBunkerMode();
    error NotERC7913Mode();
    error InvalidInitData();
    error InvalidNewSigner();
    error InvalidSignerSlot();
    error InvalidNextAuth();
    error InvalidMigrationCallData();
    error InvalidERC7913Credential();
    error InvalidSender();
    error ExpiredSignature();
    error CredentialUpdateNotAuthorized();

    event BunkerInstalled(address indexed account, address indexed initialSigner);
    event ERC7913Installed(address indexed account, bytes credential);
    event Uninstalled(address indexed account);
    event SignerUpdated(address indexed account, uint8 indexed slot, address indexed newSigner);
    event SignerRotated(address indexed account, uint8 indexed slot, address indexed previousSigner, address newSigner);
    event MigratedToERC7913(address indexed account, bytes credential);
    event ERC7913CredentialUpdated(address indexed account, bytes credential);
    event SignedHashAdded(address indexed account, bytes32 indexed hash, uint48 validUntil);
    event SignedHashRemoved(address indexed account, bytes32 indexed hash);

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
    /// A second Bunker signer can be registered in the same cutover batch via `setSigner(1, signer1)`.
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
            uint256 state0;
            assembly ("memory-safe") {
                state0 := sload($.slot)
            }
            uint256 newState0 = (state0 & _KEEP_BUNKER_AND_EPOCH_MASK) | uint256(uint160(initialSigner))
                | (uint256(AuthMode.Bunker) << 160) | (uint256(_FLAG_BUNKER_EVER_USED) << 168);
            assembly ("memory-safe") {
                sstore($.slot, newState0)
            }
            if ((state0 & (uint256(_FLAG_HAS_SIGNER1) << 168)) != 0 || $.signer1 != address(0)) {
                $.signer1 = address(0);
            }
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

        bool hadSigner1 = ($.flags & _FLAG_HAS_SIGNER1) != 0;
        $.activeAddr = address(0);
        $.mode = AuthMode.Uninitialized;
        $.flags = $.flags & _FLAG_BUNKER_EVER_USED;
        unchecked {
            ++$.hashEpoch;
        }
        $.keyLen = 0;
        $.keyTail = bytes4(0);
        if (hadSigner1 || $.signer1 != address(0)) $.signer1 = address(0);
        if ($.keyInline != bytes32(0)) $.keyInline = bytes32(0);
        if ($.keyLong.length != 0) delete $.keyLong;
        emit Uninstalled(msg.sender);
    }

    /// @notice ERC-7579 Type 1 `validateUserOp`.
    /// @dev Applies Bunker rotation (of whichever registered slot signed) or dedicated terminal ERC-7913 migration
    /// during validation so an application execution revert keeps the transition while a full bundle revert rolls it back.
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
            (bool okOp, uint256 callsCount, bytes calldata nextAuth) =
                BatchExecutionLib.parseBatchOpData(userOp.callData);
            if (!okOp || nextAuth.length < 20) revert InvalidNextAuth();

            bool hasSigner1 = (state0 & (uint256(_FLAG_HAS_SIGNER1) << 168)) != 0;
            bytes calldata ecdsaSig = userOp.signature;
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

                if (ecdsaSig.length != 65) return ERC4337Utils.SIG_VALIDATION_FAILED;
                address recovered = ECDSALib.recoverCalldata(userOpHash, ecdsaSig);
                if (recovered == address(0)) return ERC4337Utils.SIG_VALIDATION_FAILED;

                bytes32 rotatedTopic = SignerRotated.selector;
                if (recovered == activeAddr) {
                    // Fast path (slot 0): zero SLOAD on Slot +1!
                    assembly ("memory-safe") {
                        sstore(usedSlot, 1)
                        sstore($.slot, or(and(state0, not(0xffffffffffffffffffffffffffffffffffffffff)), nextAddr))
                        mstore(0x00, nextAddr)
                        log4(0x00, 0x20, rotatedTopic, account, 0, recovered)
                    }
                    return ERC4337Utils.SIG_VALIDATION_SUCCESS;
                }

                if (!hasSigner1) return ERC4337Utils.SIG_VALIDATION_FAILED;
                address s1;
                assembly ("memory-safe") {
                    s1 := and(sload(add($.slot, 1)), 0xffffffffffffffffffffffffffffffffffffffff)
                }
                if (recovered != s1) return ERC4337Utils.SIG_VALIDATION_FAILED;

                assembly ("memory-safe") {
                    sstore(usedSlot, 1)
                    sstore(add($.slot, 1), nextAddr)
                    mstore(0x00, nextAddr)
                    log4(0x00, 0x20, rotatedTopic, account, 1, recovered)
                }
                return ERC4337Utils.SIG_VALIDATION_SUCCESS;
            } else {
                // Dedicated terminal Bunker -> ERC-7913 migration: reject any coupled application execution.
                if (callsCount != 0) revert InvalidMigrationCallData();

                (bool ok, address verifier, uint256 keyLen) =
                    ERC7913Lib.tryParseCalldataBounded(nextAuth, type(uint24).max);
                if (!ok) revert InvalidERC7913Credential();

                if (ecdsaSig.length != 65) return ERC4337Utils.SIG_VALIDATION_FAILED;
                address recovered = ECDSALib.recoverCalldata(userOpHash, ecdsaSig);
                if (recovered == address(0)) return ERC4337Utils.SIG_VALIDATION_FAILED;

                if (recovered != activeAddr) {
                    if (!hasSigner1) return ERC4337Utils.SIG_VALIDATION_FAILED;
                    address s1;
                    assembly ("memory-safe") {
                        s1 := and(sload(add($.slot, 1)), 0xffffffffffffffffffffffffffffffffffffffff)
                    }
                    if (recovered != s1) return ERC4337Utils.SIG_VALIDATION_FAILED;
                }

                // Single warm Slot +0 SSTORE packs `verifier | ERC7913 | preserved(bunkerEverUsed, hashEpoch) | keyLen | keyTail`.
                // Slot +1 (`signer1`) is untouched when `!hasSigner1` (saves 20,000 gas on single-signer migration!).
                if (keyLen <= ERC7913Lib.MAX_INLINE_KEY_BYTES) {
                    (bytes32 inlineKey, bytes4 keyTail) = ERC7913Lib.loadInlineKeyCalldata(nextAuth, keyLen);
                    uint256 newState0 = (state0 & _KEEP_BUNKER_AND_EPOCH_MASK) | uint256(uint160(verifier))
                        | (uint256(AuthMode.ERC7913) << 160) | (keyLen << 200) | uint256(bytes32(keyTail));
                    assembly ("memory-safe") {
                        sstore($.slot, newState0)
                        sstore(add($.slot, 2), inlineKey)
                    }
                    if (hasSigner1) {
                        assembly ("memory-safe") {
                            sstore(add($.slot, 1), 0)
                        }
                    }
                    if ($.keyLong.length != 0) delete $.keyLong;
                } else {
                    uint256 newState0 = (state0 & _KEEP_BUNKER_AND_EPOCH_MASK) | uint256(uint160(verifier))
                        | (uint256(AuthMode.ERC7913) << 160) | (keyLen << 200);
                    assembly ("memory-safe") {
                        sstore($.slot, newState0)
                    }
                    if (hasSigner1) {
                        assembly ("memory-safe") {
                            sstore(add($.slot, 1), 0)
                        }
                    }
                    if ($.keyInline != bytes32(0)) $.keyInline = bytes32(0);
                    $.keyLong = nextAuth[20:];
                }
                emit MigratedToERC7913(account, nextAuth);
                return ERC4337Utils.SIG_VALIDATION_SUCCESS;
            }
        }

        if (mode == uint256(AuthMode.ERC7913)) {
            uint256 keyLen = (state0 >> 200) & 0xffffff;
            bool valid;
            if (keyLen <= ERC7913Lib.MAX_INLINE_KEY_BYTES) {
                // Only 2 SLOADs total (`state0` already holds `verifier`, `keyLen`, and `keyTail`!).
                bytes32 inlineKey;
                assembly ("memory-safe") {
                    inlineKey := sload(add($.slot, 2))
                }
                // casting to 'uint32' is safe because bits 224..255 hold `bytes4 keyTail`
                // forge-lint: disable-next-line(unsafe-typecast)
                bytes4 keyTail = bytes4(uint32(state0 >> 224));
                valid = ERC7913Lib.verifyInline(activeAddr, keyLen, inlineKey, keyTail, userOpHash, userOp.signature);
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

        uint256 epoch = (state0 >> 176) & 0xffffff;
        uint48 validUntil = _approvedHashes[_scopedHash(hash, epoch)][account];
        if (validUntil != 0 && validUntil >= block.timestamp) {
            return ERC1271_MAGIC_VALUE;
        }

        if (mode == uint256(AuthMode.ERC7913) && signature.length != 0) {
            // casting to 'uint160' is safe because low 160 bits hold `verifier`
            // forge-lint: disable-next-line(unsafe-typecast)
            address verifier = address(uint160(state0));
            uint256 keyLen = (state0 >> 200) & 0xffffff;
            bool valid;
            if (keyLen <= ERC7913Lib.MAX_INLINE_KEY_BYTES) {
                bytes32 inlineKey;
                assembly ("memory-safe") {
                    inlineKey := sload(add($.slot, 2))
                }
                // casting to 'uint32' is safe because bits 224..255 hold `bytes4 keyTail`
                // forge-lint: disable-next-line(unsafe-typecast)
                bytes4 keyTail = bytes4(uint32(state0 >> 224));
                valid = ERC7913Lib.verifyInline(verifier, keyLen, inlineKey, keyTail, hash, signature);
            } else {
                valid = ERC7913Lib.verifyLong(verifier, keyLen, $.keyLong, hash, signature);
            }
            if (valid) return ERC1271_MAGIC_VALUE;
        }
        return ERC1271_INVALID;
    }

    // -------------------------------------------------------------------------
    // Account-Initiated Management Functions
    // -------------------------------------------------------------------------

    /// @notice Sets, replaces, or clears (`address(0)`) one of the two Bunker signer slots (`0` or `1`) for `msg.sender`.
    /// Enforces that at least one signer remains active and that any non-zero signer has never been used before.
    function setSigner(uint8 slot, address newSigner) external {
        AccountState storage $ = _accounts[msg.sender];
        if ($.mode != AuthMode.Bunker) revert NotBunkerMode();
        if (slot >= 2) revert InvalidSignerSlot();

        if (newSigner == address(0)) {
            address other = slot == 0 ? $.signer1 : $.activeAddr;
            if (other == address(0)) revert InvalidNewSigner();
        } else {
            if (_usedSigners[newSigner][msg.sender]) revert InvalidNewSigner();
            _usedSigners[newSigner][msg.sender] = true;
        }

        if (slot == 0) {
            $.activeAddr = newSigner;
        } else {
            $.signer1 = newSigner;
            if (newSigner != address(0)) {
                $.flags |= _FLAG_HAS_SIGNER1;
            } else {
                $.flags &= ~_FLAG_HAS_SIGNER1;
            }
        }
        emit SignerUpdated(msg.sender, slot, newSigner);
    }

    /// @notice Approves an ERC-1271 `hash` on-chain for `msg.sender` until `validUntil` (inclusive).
    function addSignedHash(bytes32 hash, uint48 validUntil) external {
        AccountState storage $ = _accounts[msg.sender];
        if ($.mode == AuthMode.Uninitialized) revert NotInitialized();
        if (validUntil < block.timestamp) revert ExpiredSignature();
        _approvedHashes[_scopedHash(hash, $.hashEpoch)][msg.sender] = validUntil;
        emit SignedHashAdded(msg.sender, hash, validUntil);
    }

    /// @notice Revokes an on-chain ERC-1271 `hash` approval for `msg.sender`.
    function removeSignedHash(bytes32 hash) external {
        AccountState storage $ = _accounts[msg.sender];
        if ($.mode == AuthMode.Uninitialized) revert NotInitialized();
        delete _approvedHashes[_scopedHash(hash, $.hashEpoch)][msg.sender];
        emit SignedHashRemoved(msg.sender, hash);
    }

    /// @notice Updates the registered ERC-7913 credential for `msg.sender` (post-migration updates only).
    /// @dev Requires both `AuthMode.ERC7913` and transient proof that this account's active ERC-7913 credential
    /// authorized a `validateUserOp` call in this transaction.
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
    // View Helpers
    // -------------------------------------------------------------------------

    function authMode(address account) external view returns (AuthMode) {
        return _accounts[account].mode;
    }

    function bunkerSigner(address account) external view returns (address) {
        AccountState storage $ = _accounts[account];
        return $.mode == AuthMode.Bunker ? $.activeAddr : address(0);
    }

    function bunkerSigner(address account, uint8 slot) external view returns (address) {
        AccountState storage $ = _accounts[account];
        if ($.mode != AuthMode.Bunker) return address(0);
        if (slot == 0) return $.activeAddr;
        if (slot == 1) return $.signer1;
        return address(0);
    }

    function hasEverUsedBunker(address account) external view returns (bool) {
        return (_accounts[account].flags & _FLAG_BUNKER_EVER_USED) != 0;
    }

    function erc7913Credential(address account) external view returns (bytes memory) {
        AccountState storage $ = _accounts[account];
        if ($.mode != AuthMode.ERC7913) return "";
        return ERC7913Lib.encodeParts($.activeAddr, $.keyLen, $.keyInline, $.keyTail, $.keyLong);
    }

    function isSignerUsed(address account, address candidate) external view returns (bool) {
        return _usedSigners[candidate][account];
    }

    function signedHashValidUntil(address account, bytes32 hash) external view returns (uint48) {
        AccountState storage $ = _accounts[account];
        if ($.mode == AuthMode.Uninitialized) return 0;
        return _approvedHashes[_scopedHash(hash, $.hashEpoch)][account];
    }

    // -------------------------------------------------------------------------
    // Internal Helpers
    // -------------------------------------------------------------------------

    function _setERC7913Credential(AccountState storage $, bytes calldata credential) internal {
        (bool ok, address verifier, uint256 keyLen) = ERC7913Lib.tryParseCalldataBounded(credential, type(uint24).max);
        if (!ok) revert InvalidERC7913Credential();

        uint256 state0;
        assembly ("memory-safe") {
            state0 := sload($.slot)
        }
        bool hadSigner1 = (state0 & (uint256(_FLAG_HAS_SIGNER1) << 168)) != 0;
        if (keyLen <= ERC7913Lib.MAX_INLINE_KEY_BYTES) {
            (bytes32 inlineKey, bytes4 keyTail) = ERC7913Lib.loadInlineKeyCalldata(credential, keyLen);
            uint256 newState0 = (state0 & _KEEP_BUNKER_AND_EPOCH_MASK) | uint256(uint160(verifier))
                | (uint256(AuthMode.ERC7913) << 160) | (keyLen << 200) | uint256(bytes32(keyTail));
            assembly ("memory-safe") {
                sstore($.slot, newState0)
                sstore(add($.slot, 2), inlineKey)
            }
            if (hadSigner1) {
                assembly ("memory-safe") {
                    sstore(add($.slot, 1), 0)
                }
            }
            if ($.keyLong.length != 0) delete $.keyLong;
        } else {
            uint256 newState0 = (state0 & _KEEP_BUNKER_AND_EPOCH_MASK) | uint256(uint160(verifier))
                | (uint256(AuthMode.ERC7913) << 160) | (keyLen << 200);
            assembly ("memory-safe") {
                sstore($.slot, newState0)
            }
            if (hadSigner1) {
                assembly ("memory-safe") {
                    sstore(add($.slot, 1), 0)
                }
            }
            if ($.keyInline != bytes32(0)) $.keyInline = bytes32(0);
            $.keyLong = credential[20:];
        }
    }

    function _scopedHash(bytes32 hash, uint256 epoch) internal pure returns (bytes32 scoped) {
        assembly ("memory-safe") {
            mstore(0x00, epoch)
            mstore(0x20, hash)
            scoped := keccak256(0x00, 0x40)
        }
    }
}
