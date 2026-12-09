// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {PackedUserOperation} from "@openzeppelin/contracts/interfaces/IERC4337.sol";
import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {IERC7913SignatureVerifier} from "@openzeppelin/contracts/interfaces/IERC7913.sol";
import {ERC4337Utils} from "@openzeppelin/contracts/account/utils/ERC4337Utils.sol";
import {EIP712} from "solady/utils/EIP712.sol";
import {IEntryPointCurrentOp} from "../AccountBase.sol";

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
        // Slot +1 (256 bits)
        address verifier;
        uint96 keyLen;
        // Slot +2 (inline key <= 32B, e.g. 32B leanSPHINCS public key; ERC-7562 associated offset +2)
        bytes32 keyInline;
        // Slot +3 (overflow key > 32B)
        bytes keyLong;
    }

    /// @dev ERC-7579 validator module type identifier.
    uint256 public constant MODULE_TYPE_VALIDATOR = 1;

    /// @dev EIP-712 typehash binding account, EntryPoint `userOpHash`, and the full `nextAuth` suffix.
    bytes32 public constant BUNKER_AUTHORIZATION_TYPEHASH =
        keccak256("BunkerAuthorization(address account,bytes32 userOpHash,bytes nextAuth)");

    /// @dev Exact hash of canonical empty ERC-7579/ERC-7821 batch `execute(BATCH_MODE, abi.encode([]))` (164 bytes).
    /// Terminal Bunker -> ERC-7913 migration must be a dedicated operation using this exact no-op calldata.
    bytes32 public constant DEDICATED_MIGRATION_CALLDATA_HASH = keccak256(
        abi.encodePacked(
            bytes4(0xe9ae5c53),
            bytes32(0x0100000000000000000000000000000000000000000000000000000000000000),
            uint256(0x40),
            uint256(0x40),
            uint256(0x20),
            uint256(0x00)
        )
    );

    /// @dev Transient storage namespace for ERC-7913-authorized `userOpHash` values (associated with `account`).
    bytes32 private constant ERC7913_AUTH_PREFIX = keccak256("bunker.migrationValidator.transient.ERC7913Auth");

    /// @dev secp256k1 half curve order `n / 2` for EIP-2 signature malleability rejection.
    uint256 private constant SECP256K1_HALF_N = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    bytes4 private constant ERC1271_MAGIC_VALUE = IERC1271.isValidSignature.selector;
    bytes4 private constant ERC1271_INVALID = 0xffffffff;

    /// @dev Per-account active state (slot `keccak256(account || slot)` + offset `0..2`: ERC-7562 associated).
    mapping(address account => AccountState) private _accounts;

    /// @dev Retired Bunker ECDSA signers per account.
    /// `account` is the innermost mapping key so slot `keccak256(account || keccak256(signer || slot))`
    /// satisfies ERC-7562 associated-storage rules during `validateUserOp`.
    /// Entries are NEVER cleared on `onUninstall`.
    mapping(address signer => mapping(address account => bool)) private _usedSigners;

    /// @dev Explicit on-chain ERC-1271 hash approvals (`scopedHash => account => validUntil`).
    /// `account` is the innermost mapping key for ERC-7562 association consistency.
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
        $.verifier = address(0);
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
                if (currentSigner == address(0) || _recoverECDSA(digest, ecdsaSig) != currentSigner) {
                    return ERC4337Utils.SIG_VALIDATION_FAILED;
                }
                _usedSigners[nextAddr][account] = true;
                $.signer = nextAddr;
                emit SignerRotated(account, currentSigner, nextAddr);
                return ERC4337Utils.SIG_VALIDATION_SUCCESS;
            } else {
                // Dedicated terminal Bunker -> ERC-7913 migration: reject any coupled application execution.
                if (userOp.callData.length != 164 || keccak256(userOp.callData) != DEDICATED_MIGRATION_CALLDATA_HASH) {
                    revert InvalidMigrationCallData();
                }
                _checkERC7913Credential(nextAuth);

                bytes32 digest = _bunkerAuthDigest(account, userOpHash, nextAuth);
                if (currentSigner == address(0) || _recoverECDSA(digest, ecdsaSig) != currentSigner) {
                    return ERC4337Utils.SIG_VALIDATION_FAILED;
                }
                _setERC7913Credential($, nextAuth);
                $.signer = address(0);
                $.mode = AuthMode.ERC7913;
                emit MigratedToERC7913(account, nextAuth);
                return ERC4337Utils.SIG_VALIDATION_SUCCESS;
            }
        }

        if (mode == AuthMode.ERC7913) {
            if (_verifyERC7913($, userOpHash, userOp.signature)) {
                _markERC7913Authorized(account, userOpHash);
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

        if (mode == AuthMode.ERC7913 && signature.length != 0 && _verifyERC7913($, hash, signature)) {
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
        bytes32 currentOpHash = IEntryPointCurrentOp(address(ERC4337Utils.ENTRYPOINT_V09)).getCurrentUserOpHash();
        if (currentOpHash == bytes32(0) || !_isERC7913Authorized(msg.sender, currentOpHash)) {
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

    function erc7913Credential(address account) external view returns (bytes memory out) {
        AccountState storage $ = _accounts[account];
        address verifier = $.verifier;
        if (verifier == address(0)) return "";
        uint256 keyLen = $.keyLen;
        if (keyLen <= 32) {
            bytes32 inlineKey = $.keyInline;
            out = new bytes(20 + keyLen);
            assembly ("memory-safe") {
                mstore(add(out, 32), or(shl(96, verifier), shr(160, inlineKey)))
                if gt(keyLen, 12) { mstore(add(out, 64), shl(96, inlineKey)) }
            }
            return out;
        }
        return abi.encodePacked(verifier, $.keyLong);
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

    function _checkERC7913Credential(bytes calldata credential)
        internal
        view
        returns (address verifier, uint256 keyLen)
    {
        uint256 len = credential.length;
        if (len <= 20 || len - 20 > type(uint96).max) revert InvalidERC7913Credential();
        verifier = address(bytes20(credential[:20]));
        if (verifier == address(0) || verifier.code.length == 0) revert InvalidERC7913Credential();
        keyLen = len - 20;
    }

    function _setERC7913Credential(AccountState storage $, bytes calldata credential) internal {
        (address verifier, uint256 keyLen) = _checkERC7913Credential(credential);
        $.verifier = verifier;
        // casting to 'uint96' is safe because _checkERC7913Credential bounds keyLen <= type(uint96).max
        // forge-lint: disable-next-line(unsafe-typecast)
        $.keyLen = uint96(keyLen);
        if (keyLen <= 32) {
            bytes32 inlineKey;
            assembly ("memory-safe") {
                inlineKey := and(calldataload(add(credential.offset, 20)), not(shr(shl(3, keyLen), not(0))))
            }
            $.keyInline = inlineKey;
            if ($.keyLong.length != 0) delete $.keyLong;
        } else {
            if ($.keyInline != bytes32(0)) $.keyInline = bytes32(0);
            $.keyLong = credential[20:];
        }
    }

    /// @dev Single-copy low-level `staticcall` to `IERC7913SignatureVerifier.verify(key, hash, signature)`.
    function _verifyERC7913(AccountState storage $, bytes32 hash, bytes calldata signature)
        internal
        view
        returns (bool valid)
    {
        address verifier = $.verifier;
        uint256 keyLen = $.keyLen;
        bytes4 selector = IERC7913SignatureVerifier.verify.selector;

        if (keyLen <= 32) {
            bytes32 inlineKey = $.keyInline;
            assembly ("memory-safe") {
                let sigLen := signature.length
                let paddedSigLen := and(add(sigLen, 31), not(31))

                let ptr := mload(0x40)
                mstore(ptr, selector)
                mstore(add(ptr, 0x04), 0x60)
                mstore(add(ptr, 0x24), hash)
                mstore(add(ptr, 0x44), 0xa0)
                mstore(add(ptr, 0x64), keyLen)
                mstore(add(ptr, 0x84), inlineKey)

                mstore(add(ptr, 0xa4), sigLen)
                let sigDst := add(ptr, 0xc4)
                let sigRem := and(sigLen, 31)
                if sigRem { mstore(add(sigDst, sub(sigLen, sigRem)), 0) }
                calldatacopy(sigDst, signature.offset, sigLen)

                mstore(0x00, 0)
                let ok := staticcall(gas(), verifier, ptr, add(0xc4, paddedSigLen), 0x00, 0x20)
                valid := and(and(ok, iszero(lt(returndatasize(), 0x20))), eq(mload(0x00), selector))
            }
            return valid;
        }

        bytes memory longKey = $.keyLong;
        assembly ("memory-safe") {
            let paddedKeyLen := and(add(keyLen, 31), not(31))
            let sigLen := signature.length
            let paddedSigLen := and(add(sigLen, 31), not(31))

            let ptr := mload(0x40)
            mstore(ptr, selector)
            mstore(add(ptr, 0x04), 0x60)
            mstore(add(ptr, 0x24), hash)
            mstore(add(ptr, 0x44), add(0x80, paddedKeyLen))

            mstore(add(ptr, 0x64), keyLen)
            let keyDst := add(ptr, 0x84)
            let keyRem := and(keyLen, 31)
            if keyRem { mstore(add(keyDst, sub(keyLen, keyRem)), 0) }
            mcopy(keyDst, add(longKey, 32), keyLen)

            let sigLenPos := add(keyDst, paddedKeyLen)
            mstore(sigLenPos, sigLen)
            let sigDst := add(sigLenPos, 0x20)
            let sigRem := and(sigLen, 31)
            if sigRem { mstore(add(sigDst, sub(sigLen, sigRem)), 0) }
            calldatacopy(sigDst, signature.offset, sigLen)

            mstore(0x00, 0)
            let ok := staticcall(gas(), verifier, ptr, add(add(0xa4, paddedKeyLen), paddedSigLen), 0x00, 0x20)
            valid := and(and(ok, iszero(lt(returndatasize(), 0x20))), eq(mload(0x00), selector))
        }
    }

    /// @dev Zero-allocation EIP-2-compliant ECDSA recovery from a raw 65-byte calldata signature in scratch space.
    function _recoverECDSA(bytes32 hash, bytes calldata sig) internal view returns (address recovered) {
        if (sig.length != 65) return address(0);
        assembly ("memory-safe") {
            let off := sig.offset
            let r := calldataload(off)
            let s := calldataload(add(off, 0x20))
            let v := byte(0, calldataload(add(off, 0x40)))
            if and(iszero(gt(s, SECP256K1_HALF_N)), or(eq(v, 27), eq(v, 28))) {
                let ptr := mload(0x40)
                mstore(0x00, hash)
                mstore(0x20, v)
                mstore(0x40, r)
                mstore(0x60, s)
                let ok := staticcall(gas(), 1, 0x00, 0x80, 0x00, 0x20)
                if and(ok, iszero(lt(returndatasize(), 0x20))) {
                    recovered := mload(0x00)
                }
                mstore(0x40, ptr)
                mstore(0x60, 0)
            }
        }
    }

    /// @dev ERC-7562-associated transient storage slot: `keccak256(abi.encode(account, keccak256(abi.encode(PREFIX, userOpHash))))`.
    function _erc7913AuthSlot(address account, bytes32 userOpHash) internal pure returns (bytes32 slot) {
        bytes32 prefix = ERC7913_AUTH_PREFIX;
        assembly ("memory-safe") {
            mstore(0x00, prefix)
            mstore(0x20, userOpHash)
            let inner := keccak256(0x00, 0x40)
            mstore(0x00, account)
            mstore(0x20, inner)
            slot := keccak256(0x00, 0x40)
        }
    }

    function _markERC7913Authorized(address account, bytes32 userOpHash) internal {
        bytes32 slot = _erc7913AuthSlot(account, userOpHash);
        assembly ("memory-safe") {
            tstore(slot, 1)
        }
    }

    function _isERC7913Authorized(address account, bytes32 userOpHash) internal view returns (bool authorized) {
        bytes32 slot = _erc7913AuthSlot(account, userOpHash);
        assembly ("memory-safe") {
            authorized := tload(slot)
        }
    }
}
