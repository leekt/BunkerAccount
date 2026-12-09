// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {PackedUserOperation} from "@openzeppelin/contracts/interfaces/IERC4337.sol";
import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {IERC7913SignatureVerifier} from "@openzeppelin/contracts/interfaces/IERC7913.sol";
import {ERC4337Utils} from "@openzeppelin/contracts/account/utils/ERC4337Utils.sol";
import {EIP712} from "solady/utils/EIP712.sol";
import {IEntryPointCurrentOp} from "../AccountBase.sol";
import {IKernelValidationContext} from "../interfaces/IKernelValidationContext.sol";
import {MigrationValidator} from "./MigrationValidator.sol";

/// @notice Kernel-v4-specific ERC-7579 Type 1 validator using EntryPoint v0.9's incoming-signer 2D nonce lane
/// (`STANDARD | ROOT | nextSigner(20B) | BUNKER_LANE_TAG(2B) | seq=0`) backed by Kernel's scoped transient
/// root validation context (`IKernelValidationContext.consumeRootValidationContext`) — with NO duplicate
/// per-signer storage mapping.
/// @dev Key invariants:
/// - **Scoped Kernel dispatch enforcement**: Every Bunker transition consumes Kernel's one-shot transient
///   `consumeRootValidationContext(userOpHash, userOp.nonce)` slot, which Kernel sets strictly during
///   `EntryPoint -> Kernel.validateUserOp` when `vMode == 0x00` (standard chain-bound), `vType == 0x00` (root),
///   and the selected root validator is `address(this)`. Execution, nested calls, executors, fallbacks,
///   non-root routing, replayable/enable modes, and unmodified Kernel accounts are all rejected.
/// - **No duplicate signer registry**: Retired rotated signers are enforced exclusively by EntryPoint v0.9
///   consuming `seq = 0` on the canonical incoming-signer nonce lane; only `bootstrapSigner` (which did not enter
///   through a nonce-consuming rotation) is stored once on first Bunker installation and never overwritten.
/// - **No policy switch that forgets retired signers**:
///   1. Rejects Bunker reinstall (`BunkerReinstallForbidden`) if the account was ever bootstrapped here.
///   2. If `PORTABLE_VALIDATOR` is configured, rejects Bunker installation (`ActivePortableBunkerCannotSwitchPolicy`)
///      for any account with prior Bunker history (`hasEverUsedBunker(account) == true`).
/// - **Signature-only wire format**: identical `ecdsaSig[65] || nextAuth` format and dedicated 164-byte empty-batch
///   terminal migration to ERC-7913 (e.g. leanSPHINCS), with mutually exclusive Bunker vs ERC-7913 modes and
///   no ECDSA fallback after ERC-7913 activation.
contract KernelNonceLaneValidator is EIP712 {
    enum AuthMode {
        Uninitialized,
        Bunker,
        ERC7913
    }

    struct AccountState {
        // Slot +0 (240 bits)
        address signer;
        AuthMode mode;
        bool bunkerBootstrapped;
        uint64 hashEpoch;
        // Slot +1 (160 bits): stored once on initial Bunker install; never cleared
        address bootstrapSigner;
        // Slot +2 (256 bits)
        address verifier;
        uint96 keyLen;
        // Slot +3 (inline key <= 32B, e.g. 32B leanSPHINCS public key)
        bytes32 keyInline;
        // Slot +4 (overflow key > 32B)
        bytes keyLong;
    }

    uint256 public constant MODULE_TYPE_VALIDATOR = 1;

    /// @dev Fixed 2-byte lane tag for ordinary Bunker successor admission:
    /// `[0x00 vMode | 0x00 vType | nextSigner(20B) | BUNKER_LANE_TAG(2B) | seq=0(8B)]`.
    uint16 public constant BUNKER_LANE_TAG = 0xB007;

    /// @dev Fixed 2-byte lane tag for dedicated terminal Bunker -> ERC-7913 migration:
    /// `[0x00 vMode | 0x00 vType | address(0)(20B) | MIGRATION_LANE_TAG(2B) | seq=0(8B)]`.
    uint16 public constant MIGRATION_LANE_TAG = 0xB008;

    /// @dev Full 256-bit EntryPoint nonce for dedicated terminal migration (disjoint from all non-zero `nextSigner` lanes).
    uint256 public constant MIGRATION_NONCE = uint256(MIGRATION_LANE_TAG) << 64;

    bytes32 public constant BUNKER_AUTHORIZATION_TYPEHASH =
        keccak256("BunkerAuthorization(address account,bytes32 userOpHash,bytes nextAuth)");

    /// @dev Exact hash of canonical 164-byte empty batch `execute(BATCH_MODE, abi.encode(new Execution[](0)))`.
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

    bytes32 private constant ERC7913_AUTH_PREFIX = keccak256("bunker.kernelNonceLaneValidator.transient.ERC7913Auth");
    uint256 private constant SECP256K1_HALF_N = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;
    bytes4 private constant ERC1271_MAGIC_VALUE = IERC1271.isValidSignature.selector;
    bytes4 private constant ERC1271_INVALID = 0xffffffff;

    /// @dev Optional reference to the portable `MigrationValidator` so on-chain `onInstall` refuses switching
    /// any account with prior portable Bunker history onto the EntryPoint nonce-lane policy.
    address public immutable PORTABLE_VALIDATOR;

    /// @dev Per-account active state (Slot 0: `keccak256(account || 0) + 0..3`, ERC-7562 associated).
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

            $.signer = initialSigner;
            $.bootstrapSigner = initialSigner;
            $.bunkerBootstrapped = true;
            $.mode = AuthMode.Bunker;
            emit BunkerInstalled(msg.sender, initialSigner);
        } else {
            _setERC7913Credential($, data);
            $.signer = address(0);
            $.mode = AuthMode.ERC7913;
            emit ERC7913Installed(msg.sender, data);
        }
    }

    /// @notice Clears active credentials while preserving `bunkerBootstrapped` and `bootstrapSigner` permanently.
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

    /// @notice ERC-7579 Type 1 `validateUserOp` backed by Kernel's one-shot scoped validation context.
    function validateUserOp(PackedUserOperation calldata userOp, bytes32 userOpHash) external returns (uint256) {
        address account = msg.sender;
        if (userOp.sender != account) revert InvalidSender();

        AccountState storage $ = _accounts[account];
        AuthMode mode = $.mode;

        if (mode == AuthMode.Bunker) {
            bytes calldata signature = userOp.signature;
            if (signature.length < 85) revert InvalidNextAuth();

            // Prove this call is inside a genuine EntryPoint -> Kernel.validateUserOp standard root dispatch
            // for the exact chain-bound `userOpHash` and full 256-bit `userOp.nonce` EntryPoint will consume.
            if (!IKernelValidationContext(account).consumeRootValidationContext(userOpHash, userOp.nonce)) {
                revert ValidationContextInactive();
            }

            bytes calldata ecdsaSig = signature[:65];
            bytes calldata nextAuth = signature[65:];
            address currentSigner = $.signer;

            if (nextAuth.length == 20) {
                address nextAddr = address(bytes20(nextAuth));
                if (nextAddr == address(0) || nextAddr == currentSigner || nextAddr == $.bootstrapSigner) {
                    revert InvalidNewSigner();
                }
                uint256 expectedNonce = encodeRotationNonce(nextAddr);
                if (userOp.nonce != expectedNonce) revert InvalidNonce();

                bytes32 digest = _bunkerAuthDigest(account, userOpHash, nextAuth);
                if (currentSigner == address(0) || _recoverECDSA(digest, ecdsaSig) != currentSigner) {
                    return ERC4337Utils.SIG_VALIDATION_FAILED;
                }
                // Warm Slot +0 update only (0 fresh validator slots); EntryPoint consumes seq 0 on `expectedNonce`.
                $.signer = nextAddr;
                emit SignerRotated(account, currentSigner, nextAddr);
                return ERC4337Utils.SIG_VALIDATION_SUCCESS;
            } else {
                if (userOp.nonce != MIGRATION_NONCE) revert InvalidNonce();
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
        bytes32 currentOpHash = IEntryPointCurrentOp(address(ERC4337Utils.ENTRYPOINT_V09)).getCurrentUserOpHash();
        if (currentOpHash == bytes32(0) || !_isERC7913Authorized(msg.sender, currentOpHash)) {
            revert CredentialUpdateNotAuthorized();
        }
        _setERC7913Credential($, newCredential);
        emit ERC7913CredentialUpdated(msg.sender, newCredential);
    }

    // -------------------------------------------------------------------------
    // Views & Nonce Helpers
    // -------------------------------------------------------------------------

    /// @notice Encodes the canonical Kernel v4 Bunker rotation nonce:
    /// `[0x00 vMode | 0x00 vType | nextSigner(20B) | BUNKER_LANE_TAG(2B) | seq=0(8B)]`.
    function encodeRotationNonce(address nextSigner) public pure returns (uint256) {
        return (uint256(uint160(nextSigner)) << 80) | (uint256(BUNKER_LANE_TAG) << 64);
    }

    function authMode(address account) external view returns (AuthMode) {
        return _accounts[account].mode;
    }

    function bunkerSigner(address account) external view returns (address) {
        return _accounts[account].signer;
    }

    function bootstrapSigner(address account) external view returns (address) {
        return _accounts[account].bootstrapSigner;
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
