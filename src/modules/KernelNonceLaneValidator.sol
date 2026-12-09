// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {PackedUserOperation} from "@openzeppelin/contracts/interfaces/IERC4337.sol";
import {ERC4337Utils} from "@openzeppelin/contracts/account/utils/ERC4337Utils.sol";
import {EIP712} from "solady/utils/EIP712.sol";
import {
    ERC7579_MODULE_TYPE_VALIDATOR,
    KERNEL_BUNKER_LANE_TAG,
    KERNEL_MIGRATION_LANE_TAG,
    KERNEL_MIGRATION_NONCE,
    BUNKER_VALIDATOR_AUTH_TYPEHASH,
    DEDICATED_MIGRATION_CALLDATA_HASH as CANONICAL_MIGRATION_CALLDATA_HASH,
    KERNEL_NONCE_LANE_ERC7913_AUTH_PREFIX,
    KERNEL_NONCE_LANE_VALIDATOR_NAME_HASH,
    VERSION_1_HASH,
    ERC1271_MAGIC_VALUE,
    ERC1271_INVALID
} from "../Constants.sol";
import {BatchExecutionLib} from "../lib/BatchExecutionLib.sol";
import {BunkerAuthLib} from "../lib/BunkerAuthLib.sol";
import {ECDSALib} from "../lib/ECDSALib.sol";
import {ERC7913Lib} from "../lib/ERC7913Lib.sol";
import {TransientAuthLib} from "../lib/TransientAuthLib.sol";
import {IKernelValidationContext} from "../interfaces/IKernelValidationContext.sol";
import {MigrationValidator} from "./MigrationValidator.sol";

/// @notice Kernel-v4-specific ERC-7579 Type 1 validator using EntryPoint v0.9's incoming-signer 2D nonce lane
/// (`STANDARD | ROOT | nextSigner(20B) | BUNKER_LANE_TAG(2B) | seq=0`) backed by Kernel's scoped transient
/// root validation context (`IKernelValidationContext.consumeRootValidationContext`) — with NO duplicate
/// per-signer storage mapping.
contract KernelNonceLaneValidator is EIP712 {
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
        bool bunkerBootstrapped;
        uint40 hashEpoch;
        uint40 keyLen;
        // Slot +1 (160 bits): stored once on initial Bunker install; never cleared
        address bootstrapSigner;
        // Slot +2 (inline key <= 32B, e.g. 32B leanSPHINCS public key; ERC-7562 associated offset +2)
        bytes32 keyInline;
        // Slot +3 (overflow key > 32B)
        bytes keyLong;
    }

    uint256 public constant MODULE_TYPE_VALIDATOR = ERC7579_MODULE_TYPE_VALIDATOR;
    uint16 public constant BUNKER_LANE_TAG = KERNEL_BUNKER_LANE_TAG;
    uint16 public constant MIGRATION_LANE_TAG = KERNEL_MIGRATION_LANE_TAG;
    uint256 public constant MIGRATION_NONCE = KERNEL_MIGRATION_NONCE;
    bytes32 public constant BUNKER_AUTHORIZATION_TYPEHASH = BUNKER_VALIDATOR_AUTH_TYPEHASH;
    bytes32 public constant DEDICATED_MIGRATION_CALLDATA_HASH = CANONICAL_MIGRATION_CALLDATA_HASH;

    /// @dev Mask preserving `bunkerBootstrapped` (bits 168..175) and `hashEpoch` (bits 176..215) in Slot +0.
    uint256 private constant _KEEP_FLAGS_AND_EPOCH_MASK =
        0x0000000000ffffffffffff000000000000000000000000000000000000000000;

    /// @dev Optional reference to the portable `MigrationValidator` so on-chain `onInstall` refuses switching
    /// any account with prior portable Bunker history onto the EntryPoint nonce-lane policy.
    address public immutable PORTABLE_VALIDATOR;

    bytes32 private immutable _CACHED_DOMAIN_SEPARATOR;
    uint256 private immutable _CACHED_CHAIN_ID;

    /// @dev Per-account active state (Slot 0: `keccak256(account || 0) + 0..2`, ERC-7562 associated).
    /// Intentionally contains NO per-signer retirement mapping.
    mapping(address account => AccountState) private _accounts;

    /// @dev Explicit on-chain ERC-1271 hash approvals (`scopedHash => account => validUntil`).
    mapping(bytes32 scopedHash => mapping(address account => uint48)) private _approvedHashes;

    error AlreadyInitialized();
    error NotInitialized();
    error NotERC7913Mode();
    error InvalidInitData();
    error InvalidNewSigner();
    error InvalidNextAuth();
    error InvalidNonce();
    error InvalidMigrationCallData();
    error InvalidERC7913Credential();
    error InvalidSender();
    error ExpiredSignature();
    error ValidationContextInactive();
    error BunkerReinstallForbidden();
    error ActivePortableBunkerCannotSwitchPolicy();
    error CredentialUpdateNotAuthorized();

    event BunkerInstalled(address indexed account, address indexed bootstrapSigner);
    event ERC7913Installed(address indexed account, bytes credential);
    event Uninstalled(address indexed account);
    event SignerRotated(address indexed account, address indexed previousSigner, address indexed newSigner);
    event MigratedToERC7913(address indexed account, bytes credential);
    event ERC7913CredentialUpdated(address indexed account, bytes credential);
    event SignedHashAdded(address indexed account, bytes32 indexed hash, uint48 validUntil);
    event SignedHashRemoved(address indexed account, bytes32 indexed hash);

    constructor(address portableValidator) {
        PORTABLE_VALIDATOR = portableValidator;
        _CACHED_CHAIN_ID = block.chainid;
        _CACHED_DOMAIN_SEPARATOR =
            BunkerAuthLib.computeDomainSeparator(KERNEL_NONCE_LANE_VALIDATOR_NAME_HASH, VERSION_1_HASH, address(this));
    }

    function _domainNameAndVersion() internal pure override returns (string memory name, string memory version) {
        name = "KernelNonceLaneValidator";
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

    /// @notice Installs the validator for `msg.sender` in Bunker Mode (`data.length == 20`) or directly in
    /// ERC-7913 mode (`data.length > 20`).
    function onInstall(bytes calldata data) external {
        AccountState storage $ = _accounts[msg.sender];
        if ($.mode != AuthMode.Uninitialized) revert AlreadyInitialized();
        if (data.length < 20) revert InvalidInitData();

        if (data.length == 20) {
            if ($.bunkerBootstrapped) revert BunkerReinstallForbidden();
            if (
                PORTABLE_VALIDATOR != address(0) && MigrationValidator(PORTABLE_VALIDATOR).hasEverUsedBunker(msg.sender)
            ) {
                revert ActivePortableBunkerCannotSwitchPolicy();
            }
            address initialSigner = address(bytes20(data));
            if (initialSigner == address(0)) revert InvalidNewSigner();

            $.activeAddr = initialSigner;
            $.mode = AuthMode.Bunker;
            $.bunkerBootstrapped = true;
            $.keyLen = 0;
            $.bootstrapSigner = initialSigner;
            emit BunkerInstalled(msg.sender, initialSigner);
        } else {
            _setERC7913Credential($, data);
            emit ERC7913Installed(msg.sender, data);
        }
    }

    /// @notice Clears active credentials while preserving `bunkerBootstrapped` and `bootstrapSigner` permanently.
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
            bytes calldata signature = userOp.signature;
            if (signature.length < 85) revert InvalidNextAuth();

            // Prove this call is inside a genuine EntryPoint -> Kernel.validateUserOp standard root dispatch
            // for the exact chain-bound `userOpHash` and full 256-bit `userOp.nonce` EntryPoint will consume.
            if (!IKernelValidationContext(account).consumeRootValidationContext(userOpHash, userOp.nonce)) {
                revert ValidationContextInactive();
            }

            bytes calldata ecdsaSig = signature[:65];
            bytes calldata nextAuth = signature[65:];

            if (nextAuth.length == 20) {
                address nextAddr = address(bytes20(nextAuth));
                if (nextAddr == address(0) || nextAddr == activeAddr || nextAddr == $.bootstrapSigner) {
                    revert InvalidNewSigner();
                }
                if (userOp.nonce != encodeRotationNonce(nextAddr)) revert InvalidNonce();

                bytes32 digest = _bunkerAuthDigest(account, userOpHash, nextAuth);
                if (activeAddr == address(0) || ECDSALib.recoverCalldata(digest, ecdsaSig) != activeAddr) {
                    return ERC4337Utils.SIG_VALIDATION_FAILED;
                }
                // Warm Slot +0 update only (0 fresh validator slots); EntryPoint consumes seq 0 on `expectedNonce`.
                bytes32 rotatedTopic = SignerRotated.selector;
                assembly ("memory-safe") {
                    sstore($.slot, or(and(state0, not(0xffffffffffffffffffffffffffffffffffffffff)), nextAddr))
                    log4(0x00, 0x00, rotatedTopic, account, activeAddr, nextAddr)
                }
                return ERC4337Utils.SIG_VALIDATION_SUCCESS;
            } else {
                if (userOp.nonce != MIGRATION_NONCE) revert InvalidNonce();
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

                uint256 newState0 = (state0 & _KEEP_FLAGS_AND_EPOCH_MASK) | uint256(uint160(verifier))
                    | (uint256(AuthMode.ERC7913) << 160) | (keyLen << 216);
                assembly ("memory-safe") {
                    sstore($.slot, newState0)
                }
                if (keyLen <= 32) {
                    bytes32 inlineKey = ERC7913Lib.loadInlineKeyCalldata(nextAuth, keyLen);
                    assembly ("memory-safe") {
                        sstore(add($.slot, 2), inlineKey)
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
                    inlineKey := sload(add($.slot, 2))
                }
                valid = ERC7913Lib.verifyInline(activeAddr, keyLen, inlineKey, userOpHash, userOp.signature);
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

    function addSignedHash(bytes32 hash, uint48 validUntil) external {
        AccountState storage $ = _accounts[msg.sender];
        if ($.mode == AuthMode.Uninitialized) revert NotInitialized();
        if (validUntil == 0 || validUntil < block.timestamp) revert ExpiredSignature();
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
    // Views & Nonce Helpers
    // -------------------------------------------------------------------------

    function encodeRotationNonce(address nextSigner) public pure returns (uint256) {
        return (uint256(uint160(nextSigner)) << 80) | (uint256(BUNKER_LANE_TAG) << 64);
    }

    function authMode(address account) external view returns (AuthMode) {
        return _accounts[account].mode;
    }

    function bunkerSigner(address account) external view returns (address) {
        AccountState storage $ = _accounts[account];
        return $.mode == AuthMode.Bunker ? $.activeAddr : address(0);
    }

    function bootstrapSigner(address account) external view returns (address) {
        return _accounts[account].bootstrapSigner;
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
            : BunkerAuthLib.computeDomainSeparator(KERNEL_NONCE_LANE_VALIDATOR_NAME_HASH, VERSION_1_HASH, address(this));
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
