// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {PackedUserOperation} from "@openzeppelin/contracts/interfaces/IERC4337.sol";
import {ERC4337Utils} from "@openzeppelin/contracts/account/utils/ERC4337Utils.sol";
import {
    ERC7579_MODULE_TYPE_VALIDATOR,
    BATCH_OPDATA_MODE as DEFAULT_BATCH_OPDATA_MODE,
    KERNEL_BUNKER_LANE_TAG,
    KERNEL_NONCE_LANE_ERC7913_AUTH_PREFIX,
    ERC1271_MAGIC_VALUE,
    ERC1271_INVALID
} from "../Constants.sol";
import {BatchExecutionLib} from "../lib/BatchExecutionLib.sol";
import {ECDSALib} from "../lib/ECDSALib.sol";
import {ERC7913Lib} from "../lib/ERC7913Lib.sol";
import {TransientAuthLib} from "../lib/TransientAuthLib.sol";
import {IKernelValidationContext} from "../interfaces/IKernelValidationContext.sol";
import {MigrationValidator} from "./MigrationValidator.sol";

/// @notice Kernel-v4-specific ERC-7579 Type 1 validator using EntryPoint v0.9's signing-address 2D nonce lane
/// (`STANDARD | ROOT | signingAddr(20B) | BUNKER_LANE_TAG(2B) | seq=0`) backed by Kernel's scoped transient
/// root validation context (`IKernelValidationContext.consumeRootValidationContext`) — with NO per-signer storage
/// mapping and a pure-signature wire format:
/// - Holds up to **2 independent rotating ECDSA signers** (`slot 0` and optional `slot 1`) in Bunker Mode.
/// - `userOp.nonce` strictly identifies the signing address being spent at sequence 0 (never a mode flag). EntryPoint
///   consumes sequence 0 on that signing address's lane, guaranteeing no ECDSA pubKey can ever be used twice.
/// - `userOp.signature` holds ONLY the 65-byte ECDSA signature over canonical `userOpHash` (in Bunker Mode) or the
///   verbatim verifier-defined signature (in `ERC7913` mode).
/// - `userOp.callData` in Bunker Mode is `execute(BATCH_OPDATA_MODE, abi.encode(calls, nextAuth))`:
///   * `nextAuth.length == 20`: rotates the signing slot (`0` or `1`) to `nextSigner`.
///   * `nextAuth.length > 20`: dedicated terminal migration (`calls.length == 0`) to ERC-7913, clearing both signers.
contract KernelNonceLaneValidator {
    enum AuthMode {
        Uninitialized,
        Bunker,
        ERC7913
    }

    struct AccountState {
        // Slot +0 (exact 256 bits: 160 + 8 + 8 + 24 + 24 + 32):
        // - `activeAddr` (bits 0..159): Bunker `signer0` in `AuthMode.Bunker`, or ERC-7913 verifier in `AuthMode.ERC7913`.
        // - `mode` (bits 160..167): `AuthMode`.
        // - `hasSigner1` (bits 168..175): true iff Slot +1 holds an active Bunker `signer1`.
        // - `hashEpoch` (bits 176..199): monotonic uninstall epoch for ERC-1271 approved hashes.
        // - `keyLen` (bits 200..223): ERC-7913 key length in bytes (up to 16.7 MB).
        // - `keyTail` (bits 224..255): trailing 4 bytes (32..35) of 33..36-byte inline keys (e.g. 36-byte Ethereum
        //   leanSPHINCS `P(18) || root(18)`), eliminating the cold SLOAD of Slot +1 on every ERC-7913 UserOp!
        address activeAddr;
        AuthMode mode;
        bool hasSigner1;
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
    uint16 public constant BUNKER_LANE_TAG = KERNEL_BUNKER_LANE_TAG;

    /// @dev Mask preserving `hashEpoch` (bits 176..199) in Slot +0 while clearing `activeAddr`, `mode`, `hasSigner1`, `keyLen`, `keyTail`.
    uint256 private constant _KEEP_EPOCH_MASK = uint256(0xffffff) << 176;

    /// @dev Optional reference to the portable `MigrationValidator` so on-chain `onInstall` refuses switching
    /// any account with prior portable Bunker history onto the EntryPoint nonce-lane policy.
    address public immutable PORTABLE_VALIDATOR;

    /// @dev Per-account active state (Slot 0: `keccak256(account || 0) + 0..2`, ERC-7562 associated).
    /// Intentionally contains NO per-signer retirement mapping.
    mapping(address account => AccountState) private _accounts;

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
    error InvalidNonce();
    error InvalidMigrationCallData();
    error InvalidERC7913Credential();
    error InvalidSender();
    error ExpiredSignature();
    error ValidationContextInactive();
    error ActivePortableBunkerCannotSwitchPolicy();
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

    constructor(address portableValidator) {
        PORTABLE_VALIDATOR = portableValidator;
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

    /// @notice Installs the validator for `msg.sender` in Bunker Mode (`data.length == 20`) or directly in
    /// ERC-7913 mode (`data.length > 20`). A second Bunker signer can be registered via `setSigner(1, signer1)`.
    function onInstall(bytes calldata data) external {
        AccountState storage $ = _accounts[msg.sender];
        if ($.mode != AuthMode.Uninitialized) revert AlreadyInitialized();
        if (data.length < 20) revert InvalidInitData();

        if (data.length == 20) {
            if (
                PORTABLE_VALIDATOR != address(0) && MigrationValidator(PORTABLE_VALIDATOR).hasEverUsedBunker(msg.sender)
            ) {
                revert ActivePortableBunkerCannotSwitchPolicy();
            }
            address initialSigner = address(bytes20(data));
            if (initialSigner == address(0)) revert InvalidNewSigner();
            if (
                uint64(
                        ERC4337Utils.ENTRYPOINT_V09
                        .getNonce(msg.sender, uint192(encodeSignerNonce(initialSigner) >> 64))
                    ) != 0
            ) {
                revert InvalidNewSigner();
            }

            uint256 state0;
            assembly ("memory-safe") {
                state0 := sload($.slot)
            }
            uint256 newState0 =
                (state0 & _KEEP_EPOCH_MASK) | uint256(uint160(initialSigner)) | (uint256(AuthMode.Bunker) << 160);
            assembly ("memory-safe") {
                sstore($.slot, newState0)
            }
            if (((state0 >> 168) & 1) != 0 || $.signer1 != address(0)) $.signer1 = address(0);
            emit BunkerInstalled(msg.sender, initialSigner);
        } else {
            _setERC7913Credential($, data);
            emit ERC7913Installed(msg.sender, data);
        }
    }

    /// @notice Clears active credentials on uninstall. EntryPoint's consumed signer nonce lanes remain permanent.
    function onUninstall(bytes calldata) external {
        AccountState storage $ = _accounts[msg.sender];
        if ($.mode == AuthMode.Uninitialized) revert NotInitialized();

        bool hadSigner1 = $.hasSigner1;
        $.activeAddr = address(0);
        $.mode = AuthMode.Uninitialized;
        $.hasSigner1 = false;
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

    /// @notice ERC-7579 Type 1 `validateUserOp` backed by Kernel's one-shot scoped validation context.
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
            // Prove this call is inside a genuine EntryPoint -> Kernel.validateUserOp standard root dispatch
            // for the exact chain-bound `userOpHash` and full 256-bit `userOp.nonce` EntryPoint will consume.
            if (!IKernelValidationContext(account).consumeRootValidationContext(userOpHash, userOp.nonce)) {
                revert ValidationContextInactive();
            }

            // `userOp.nonce` strictly identifies the signing address being spent at seq 0 (never a mode flag):
            // `[0x00 vMode | 0x00 vType | 20B signingAddr | 2B BUNKER_LANE_TAG | 8B seq=0]`.
            uint256 nonce = userOp.nonce;
            if ((nonce >> 240) != 0 || uint16(nonce >> 64) != BUNKER_LANE_TAG || uint64(nonce) != 0) {
                revert InvalidNonce();
            }
            // casting to 'uint160' is safe because bits 80..239 hold the 160-bit signing address
            // forge-lint: disable-next-line(unsafe-typecast)
            address signingAddr = address(uint160(nonce >> 80));

            bool hasSigner1 = ((state0 >> 168) & 1) != 0;
            address s1;
            if (hasSigner1) {
                assembly ("memory-safe") {
                    s1 := and(sload(add($.slot, 1)), 0xffffffffffffffffffffffffffffffffffffffff)
                }
            }

            bool isSlot0 = signingAddr != address(0) && signingAddr == activeAddr;
            bool isSlot1 = !isSlot0 && hasSigner1 && signingAddr == s1;
            if (!isSlot0 && !isSlot1) return ERC4337Utils.SIG_VALIDATION_FAILED;

            // Parse transition payload strictly from `execute(BATCH_OPDATA_MODE, abi.encode(calls, nextAuth))`.
            (bool okOp, uint256 callsCount, bytes calldata nextAuth) =
                BatchExecutionLib.parseBatchOpData(userOp.callData);
            if (!okOp || nextAuth.length < 20) revert InvalidNextAuth();

            bytes calldata ecdsaSig = userOp.signature;
            if (nextAuth.length == 20) {
                address nextAddr = address(bytes20(nextAuth));
                if (nextAddr == address(0) || nextAddr == activeAddr || nextAddr == s1) revert InvalidNewSigner();

                if (ecdsaSig.length != 65 || ECDSALib.recoverCalldata(userOpHash, ecdsaSig) != signingAddr) {
                    return ERC4337Utils.SIG_VALIDATION_FAILED;
                }

                // Warm slot update only (0 fresh validator slots); EntryPoint consumes seq 0 on `signingAddr`'s lane.
                bytes32 rotatedTopic = SignerRotated.selector;
                if (isSlot0) {
                    assembly ("memory-safe") {
                        sstore($.slot, or(and(state0, not(0xffffffffffffffffffffffffffffffffffffffff)), nextAddr))
                        mstore(0x00, nextAddr)
                        log4(0x00, 0x20, rotatedTopic, account, 0, signingAddr)
                    }
                } else {
                    assembly ("memory-safe") {
                        sstore(add($.slot, 1), nextAddr)
                        mstore(0x00, nextAddr)
                        log4(0x00, 0x20, rotatedTopic, account, 1, signingAddr)
                    }
                }
                return ERC4337Utils.SIG_VALIDATION_SUCCESS;
            } else {
                // Dedicated terminal migration (`calls` must be empty; clears both Bunker signers).
                if (callsCount != 0) revert InvalidMigrationCallData();

                (bool ok, address verifier, uint256 keyLen) =
                    ERC7913Lib.tryParseCalldataBounded(nextAuth, type(uint24).max);
                if (!ok) revert InvalidERC7913Credential();

                if (ecdsaSig.length != 65 || ECDSALib.recoverCalldata(userOpHash, ecdsaSig) != signingAddr) {
                    return ERC4337Utils.SIG_VALIDATION_FAILED;
                }

                if (keyLen <= ERC7913Lib.MAX_INLINE_KEY_BYTES) {
                    (bytes32 inlineKey, bytes4 keyTail) = ERC7913Lib.loadInlineKeyCalldata(nextAuth, keyLen);
                    uint256 newState0 = (state0 & _KEEP_EPOCH_MASK) | uint256(uint160(verifier))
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
                    uint256 newState0 = (state0 & _KEEP_EPOCH_MASK) | uint256(uint160(verifier))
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
                TransientAuthLib.markForAccount(KERNEL_NONCE_LANE_ERC7913_AUTH_PREFIX, account, userOpHash);
                return ERC4337Utils.SIG_VALIDATION_SUCCESS;
            }
            return ERC4337Utils.SIG_VALIDATION_FAILED;
        }

        return ERC4337Utils.SIG_VALIDATION_FAILED;
    }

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
    /// Enforces that at least one signer remains active and that any non-zero signer has unused EntryPoint lane seq 0.
    function setSigner(uint8 slot, address newSigner) external {
        AccountState storage $ = _accounts[msg.sender];
        if ($.mode != AuthMode.Bunker) revert NotBunkerMode();
        if (slot >= 2) revert InvalidSignerSlot();

        if (newSigner == address(0)) {
            address other = slot == 0 ? $.signer1 : $.activeAddr;
            if (other == address(0)) revert InvalidNewSigner();
        } else {
            if (newSigner == $.activeAddr || newSigner == $.signer1) revert InvalidNewSigner();
            if (
                uint64(ERC4337Utils.ENTRYPOINT_V09.getNonce(msg.sender, uint192(encodeSignerNonce(newSigner) >> 64)))
                    != 0
            ) {
                revert InvalidNewSigner();
            }
        }

        if (slot == 0) {
            $.activeAddr = newSigner;
        } else {
            $.signer1 = newSigner;
            $.hasSigner1 = newSigner != address(0);
        }
        emit SignerUpdated(msg.sender, slot, newSigner);
    }

    function addSignedHash(bytes32 hash, uint48 validUntil) external {
        AccountState storage $ = _accounts[msg.sender];
        if ($.mode == AuthMode.Uninitialized) revert NotInitialized();
        if (validUntil < block.timestamp) revert ExpiredSignature();
        _approvedHashes[_scopedHash(hash, $.hashEpoch)][msg.sender] = validUntil;
        emit SignedHashAdded(msg.sender, hash, validUntil);
    }

    function removeSignedHash(bytes32 hash) external {
        AccountState storage $ = _accounts[msg.sender];
        if ($.mode == AuthMode.Uninitialized) revert NotInitialized();
        delete _approvedHashes[_scopedHash(hash, $.hashEpoch)][msg.sender];
        emit SignedHashRemoved(msg.sender, hash);
    }

    function updateERC7913Credential(bytes calldata newCredential) external {
        AccountState storage $ = _accounts[msg.sender];
        if ($.mode != AuthMode.ERC7913) revert NotERC7913Mode();
        bytes32 currentOpHash = TransientAuthLib.currentUserOpHash();
        if (
            currentOpHash == bytes32(0)
                || !TransientAuthLib.isAuthorizedForAccount(
                    KERNEL_NONCE_LANE_ERC7913_AUTH_PREFIX, msg.sender, currentOpHash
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

    function erc7913Credential(address account) external view returns (bytes memory) {
        AccountState storage $ = _accounts[account];
        if ($.mode != AuthMode.ERC7913) return "";
        return ERC7913Lib.encodeParts($.activeAddr, $.keyLen, $.keyInline, $.keyTail, $.keyLong);
    }

    function signedHashValidUntil(address account, bytes32 hash) external view returns (uint48) {
        AccountState storage $ = _accounts[account];
        if ($.mode == AuthMode.Uninitialized) return 0;
        return _approvedHashes[_scopedHash(hash, $.hashEpoch)][account];
    }

    /// @notice Encodes the canonical Kernel v4 root nonce for `signingAddr`:
    /// `[0x00 vMode | 0x00 vType | 20B signingAddr | 2B BUNKER_LANE_TAG | 8B seq=0]`.
    function encodeSignerNonce(address signingAddr) public pure returns (uint256) {
        return (uint256(uint160(signingAddr)) << 80) | (uint256(BUNKER_LANE_TAG) << 64);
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
        bool hadSigner1 = ((state0 >> 168) & 1) != 0;
        if (keyLen <= ERC7913Lib.MAX_INLINE_KEY_BYTES) {
            (bytes32 inlineKey, bytes4 keyTail) = ERC7913Lib.loadInlineKeyCalldata(credential, keyLen);
            uint256 newState0 = (state0 & _KEEP_EPOCH_MASK) | uint256(uint160(verifier))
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
            uint256 newState0 = (state0 & _KEEP_EPOCH_MASK) | uint256(uint160(verifier))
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
