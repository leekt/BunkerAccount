// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {OnchainSignature} from "./OnchainSignature.sol";
import {PackedUserOperation} from "@openzeppelin/contracts/interfaces/IERC4337.sol";
import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {IERC7821} from "@openzeppelin/contracts/interfaces/draft-IERC7821.sol";
import {IERC7913SignatureVerifier} from "@openzeppelin/contracts/interfaces/IERC7913.sol";
import {IERC721Receiver} from "@openzeppelin/contracts/token/ERC721/IERC721Receiver.sol";
import {ERC4337Utils} from "@openzeppelin/contracts/account/utils/ERC4337Utils.sol";
import {ERC7821} from "@openzeppelin/contracts/account/extensions/draft-ERC7821.sol";
import {ERC721Holder} from "@openzeppelin/contracts/token/ERC721/utils/ERC721Holder.sol";
import {ERC1155Holder} from "@openzeppelin/contracts/token/ERC1155/utils/ERC1155Holder.sol";
import {Initializable} from "@openzeppelin/contracts/proxy/utils/Initializable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts/proxy/utils/UUPSUpgradeable.sol";

/// @dev Minimal view interface for EntryPoint v0.9's transient currentUserOpHash getter.
interface IEntryPointCurrentOp {
    function getCurrentUserOpHash() external view returns (bytes32);
}

/// @dev ERC-7201 slot: keccak256(abi.encode(uint256(keccak256("bunker.storage.AccountBase")) - 1)) & ~bytes32(uint256(0xff))
bytes32 constant ACCOUNT_BASE_STORAGE_SLOT = 0xc97ce59f9b3417264c1fe31ff33f2a4efc38923b6ea9d33f1c96ab4a66977b00;

/// @notice Shared ERC-4337 v0.9 + ERC-7821 + ERC-1271 + UUPS account base defining the dual authentication mode.
/// @dev Two mutually exclusive authentication modes:
/// - `AuthMode.Primary` (`postBunkerVerifier == address(0)`): delegates UserOp validation to `_validatePrimaryUserOp`
///   and message signature validation to `_validatePrimarySignature` (e.g. rotating Bunker ECDSA or direct leanSPHINCS).
/// - `AuthMode.ERC7913` (`postBunkerVerifier != address(0)`): delegates both UserOp validation (over bare `userOpHash`)
///   and ERC-1271 message verification exclusively to the registered ERC-7913 credential (`verifier(20) || non-empty key`)
///   via a single-copy low-level `staticcall` to `IERC7913SignatureVerifier.verify(key, hash, signature)`.
///   Keys up to 32 bytes (e.g., 32-byte leanSPHINCS public keys) are stored inline in a single fixed slot (2 slots total
///   including verifier + length) to minimize cold SLOAD/SSTORE costs.
///
/// Post-migration `updatePostBunkerSigner` calls are bound to EntryPoint v0.9's transient `getCurrentUserOpHash()`
/// so a `Primary`-authorized op bundled ahead of migration (or the migration op itself) cannot invoke it.
abstract contract AccountBase is
    OnchainSignature,
    ERC7821,
    ERC721Holder,
    ERC1155Holder,
    Initializable,
    UUPSUpgradeable
{
    /// @custom:storage-location erc7201:bunker.storage.AccountBase
    struct AccountBaseStorage {
        /// @dev ERC-7913 verifier contract (`address(0)` while in `AuthMode.Primary`).
        address postBunkerVerifier;
        /// @dev Non-empty ERC-7913 key length (`0` in Primary; `1..32` inline in `postBunkerKeyInline`; `>32` in `postBunkerKeyLong`).
        uint96 postBunkerKeyLen;
        /// @dev Left-aligned inline key storage for keys `<= 32` bytes (e.g., 32-byte leanSPHINCS public key).
        bytes32 postBunkerKeyInline;
        /// @dev Overflow key storage for keys `> 32` bytes.
        bytes postBunkerKeyLong;
    }

    enum AuthMode {
        Primary,
        ERC7913
    }

    /// @dev Standard ERC-7821 single-batch mode without `opData`.
    bytes32 public constant BATCH_MODE = 0x0100000000000000000000000000000000000000000000000000000000000000;

    /// @dev Transient storage namespace recording `userOpHash` values authenticated in `AuthMode.ERC7913`.
    bytes32 internal constant POST_BUNKER_AUTHORIZED_PREFIX = keccak256("bunker.transient.PostBunkerAuthorized");

    /// @dev secp256k1 half curve order `n / 2` for EIP-2 signature malleability rejection.
    uint256 private constant SECP256K1_HALF_N = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    error InvalidCallData();
    error InvalidPostBunkerSigner();
    error NotMigrated();
    error AlreadyMigrated();
    error PostBunkerUpdateNotAuthorized();

    event PostBunkerSignerUpdated(bytes postBunkerSigner);

    constructor() {
        _disableInitializers();
    }

    /// @dev Returns the current authentication mode (`Primary` or `ERC7913`).
    function authMode() public view returns (AuthMode) {
        return _isERC7913Mode() ? AuthMode.ERC7913 : AuthMode.Primary;
    }

    /// @dev Returns the registered ERC-7913 credential (`verifier(20) || key`), or empty bytes while in `Primary` mode.
    function postBunkerSigner() public view returns (bytes memory out) {
        AccountBaseStorage storage $ = _accountBaseStorage();
        address verifier = $.postBunkerVerifier;
        if (verifier == address(0)) return "";
        uint256 keyLen = $.postBunkerKeyLen;
        if (keyLen <= 32) {
            bytes32 inlineKey = $.postBunkerKeyInline;
            out = new bytes(20 + keyLen);
            assembly ("memory-safe") {
                mstore(add(out, 32), or(shl(96, verifier), shr(160, inlineKey)))
                if gt(keyLen, 12) { mstore(add(out, 64), shl(96, inlineKey)) }
            }
            return out;
        }
        return abi.encodePacked(verifier, $.postBunkerKeyLong);
    }

    /// @inheritdoc ERC7821
    function execute(bytes32 mode, bytes calldata executionData) public payable virtual override {
        if (msg.sender != address(ERC4337Utils.ENTRYPOINT_V09) && msg.sender != address(this)) {
            revert AccountUnauthorized(msg.sender);
        }
        if (mode != BATCH_MODE) revert UnsupportedExecutionMode();
        _execBatchCalldata(executionData);
    }

    /// @inheritdoc ERC7821
    function supportsExecutionMode(bytes32 mode) public view virtual override returns (bool) {
        return mode == BATCH_MODE;
    }

    /// @inheritdoc ERC1155Holder
    function supportsInterface(bytes4 interfaceId) public view virtual override returns (bool) {
        return interfaceId == type(IERC721Receiver).interfaceId || interfaceId == type(IERC1271).interfaceId
            || interfaceId == type(IERC7821).interfaceId || super.supportsInterface(interfaceId);
    }

    /// @dev Post-migration ERC-7913 credential update (new verifier and/or non-empty key).
    /// Restricted to self-calls (via ERC-7821 `execute`) from operations validated in `AuthMode.ERC7913`
    /// (not `Primary` mode), verified via transient authorization bound to EntryPoint v0.9's `getCurrentUserOpHash()`.
    function updatePostBunkerSigner(bytes calldata newPostBunkerSigner) external onlySelf {
        require(_isERC7913Mode(), NotMigrated());
        bytes32 currentOpHash = IEntryPointCurrentOp(address(ERC4337Utils.ENTRYPOINT_V09)).getCurrentUserOpHash();
        require(currentOpHash != bytes32(0) && _isPostBunkerAuthorized(currentOpHash), PostBunkerUpdateNotAuthorized());
        _activateERC7913(newPostBunkerSigner);
    }

    function _accountBaseStorage() internal pure returns (AccountBaseStorage storage strg) {
        assembly ("memory-safe") {
            strg.slot := ACCOUNT_BASE_STORAGE_SLOT
        }
    }

    function _isERC7913Mode() internal view returns (bool) {
        return _accountBaseStorage().postBunkerVerifier != address(0);
    }

    function _validateUserOp(PackedUserOperation calldata userOp, bytes32 userOpHash, bytes calldata signature)
        internal
        override
        returns (uint256)
    {
        bytes calldata cd = userOp.callData;
        bytes4 expectedSel = ERC7821.execute.selector;
        bool hasExecuteSelector;
        assembly ("memory-safe") {
            if iszero(lt(cd.length, 4)) {
                hasExecuteSelector := eq(and(calldataload(cd.offset), shl(224, 0xffffffff)), expectedSel)
            }
        }
        if (!hasExecuteSelector) revert InvalidCallData();

        // Single SLOAD of Slot 0 yields both `postBunkerVerifier` (low 160 bits) and `postBunkerKeyLen` (high 96 bits).
        uint256 slot0;
        assembly ("memory-safe") {
            slot0 := sload(ACCOUNT_BASE_STORAGE_SLOT)
        }
        address verifier = address(uint160(slot0));
        if (verifier != address(0)) {
            if (_verifyERC7913(verifier, slot0 >> 160, userOpHash, signature)) {
                _markPostBunkerAuthorized(userOpHash);
                return ERC4337Utils.SIG_VALIDATION_SUCCESS;
            }
            return ERC4337Utils.SIG_VALIDATION_FAILED;
        }
        return _validatePrimaryUserOp(userOp, userOpHash, signature);
    }

    /// @dev Dual-mode raw signature validation (used by `OnchainSignature.isValidSignature`).
    function _rawSignatureValidation(bytes32 hash, bytes calldata signature) internal view override returns (bool) {
        uint256 slot0;
        assembly ("memory-safe") {
            slot0 := sload(ACCOUNT_BASE_STORAGE_SLOT)
        }
        address verifier = address(uint160(slot0));
        if (verifier != address(0)) {
            return _verifyERC7913(verifier, slot0 >> 160, hash, signature);
        }
        return _validatePrimarySignature(hash, signature);
    }

    /// @dev Single-copy low-level `staticcall` to `IERC7913SignatureVerifier.verify(key, hash, signature)`.
    /// Reads keys `<= 32` bytes directly from fixed inline storage (1 SLOAD, zero `keccak256`) and copies `signature`
    /// once directly from calldata via `calldatacopy`. Strictly requires `returndatasize >= 32` and exact right-padded
    /// `verify.selector` (rejecting reverts, short returns, and dirty low bits without throwing).
    function _verifyERC7913(address verifier, uint256 keyLen, bytes32 hash, bytes calldata signature)
        internal
        view
        returns (bool valid)
    {
        bytes4 selector = IERC7913SignatureVerifier.verify.selector;
        if (keyLen <= 32) {
            assembly ("memory-safe") {
                let inlineKey := sload(add(ACCOUNT_BASE_STORAGE_SLOT, 1))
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

        bytes memory longKey = _accountBaseStorage().postBunkerKeyLong;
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

    /// @dev Zero-copy ERC-7821 `BATCH_MODE` executor reading `abi.encode(Execution[] calls)` straight from calldata.
    /// Avoids allocating `Execution[] memory` and skips copying `returndata` on success; bubbles full revert data on failure.
    function _execBatchCalldata(bytes calldata executionData) internal {
        assembly ("memory-safe") {
            let base := executionData.offset
            let totalLen := executionData.length
            if lt(totalLen, 0x40) { revert(0, 0) }
            let arrOff := calldataload(base)
            if gt(arrOff, sub(totalLen, 0x20)) { revert(0, 0) }
            let arrPtr := add(base, arrOff)
            let count := calldataload(arrPtr)
            let heads := add(arrPtr, 0x20)
            let endPtr := add(base, totalLen)
            let bodyRem := sub(endPtr, heads)
            if gt(count, shr(5, bodyRem)) { revert(0, 0) }

            let ptr := mload(0x40)
            for { let i := 0 } lt(i, count) { i := add(i, 1) } {
                let elemOff := calldataload(add(heads, shl(5, i)))
                if gt(elemOff, bodyRem) { revert(0, 0) }
                let elemPtr := add(heads, elemOff)
                let elemRem := sub(endPtr, elemPtr)
                if lt(elemRem, 0x60) { revert(0, 0) }
                let target := and(calldataload(elemPtr), 0xffffffffffffffffffffffffffffffffffffffff)
                if iszero(target) { target := address() }
                let value := calldataload(add(elemPtr, 0x20))
                let cdOff := calldataload(add(elemPtr, 0x40))
                if gt(cdOff, elemRem) { revert(0, 0) }
                let cdPtr := add(elemPtr, cdOff)
                let cdRem := sub(endPtr, cdPtr)
                if lt(cdRem, 0x20) { revert(0, 0) }
                let cdLen := calldataload(cdPtr)
                let cdData := add(cdPtr, 0x20)
                if gt(cdLen, sub(cdRem, 0x20)) { revert(0, 0) }

                calldatacopy(ptr, cdData, cdLen)
                if iszero(call(gas(), target, value, ptr, cdLen, 0, 0)) {
                    returndatacopy(0, 0, returndatasize())
                    revert(0, returndatasize())
                }
            }
        }
    }

    /// @dev Zero-allocation EIP-2-compliant ECDSA recovery from a raw 65-byte calldata signature in scratch space.
    /// Returns `address(0)` on malformed length, invalid `v`, malleable `s > SECP256K1_HALF_N`, or failed precompile call.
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
                // Scratch slots 0x00..0x7f: restore 0x40 and zero 0x60 after precompile call.
                let ok := staticcall(gas(), 1, 0x00, 0x80, 0x00, 0x20)
                if and(ok, iszero(lt(returndatasize(), 0x20))) {
                    recovered := mload(0x00)
                }
                mstore(0x40, ptr)
                mstore(0x60, 0)
            }
        }
    }

    /// @dev Prevents EIP-7702 / post-deployment front-running of `initialize()`:
    /// allows atomic proxy construction (`address(this).code.length == 0`) and EIP-7702 self-initialization
    /// (`msg.sender == address(this)`), while blocking external callers once code is present.
    function _checkInitializer() internal view {
        if (msg.sender != address(this) && address(this).code.length != 0) {
            revert AccountUnauthorized(msg.sender);
        }
    }

    /// @dev UserOp validation hook for `AuthMode.Primary`. Defaults to `_validatePrimarySignature` over `_signableUserOpHash`.
    function _validatePrimaryUserOp(PackedUserOperation calldata userOp, bytes32 userOpHash, bytes calldata signature)
        internal
        virtual
        returns (uint256)
    {
        return _validatePrimarySignature(_signableUserOpHash(userOp, userOpHash), signature)
            ? ERC4337Utils.SIG_VALIDATION_SUCCESS
            : ERC4337Utils.SIG_VALIDATION_FAILED;
    }

    /// @dev Raw signature verification hook for `AuthMode.Primary` (called by ERC-1271 and default `_validatePrimaryUserOp`).
    function _validatePrimarySignature(bytes32 hash, bytes calldata signature) internal view virtual returns (bool);

    /// @dev Validates and installs an ERC-7913 credential (`verifier(20) || non-empty key`).
    function _activateERC7913(bytes memory newPostBunkerSigner) internal {
        (address verifier, uint256 keyLen) = _checkPostBunkerSigner(newPostBunkerSigner);
        AccountBaseStorage storage $ = _accountBaseStorage();
        $.postBunkerVerifier = verifier;
        $.postBunkerKeyLen = uint96(keyLen);
        if (keyLen <= 32) {
            bytes32 inlineKey;
            assembly ("memory-safe") {
                inlineKey := and(mload(add(newPostBunkerSigner, 52)), not(shr(shl(3, keyLen), not(0))))
            }
            $.postBunkerKeyInline = inlineKey;
            if ($.postBunkerKeyLong.length != 0) delete $.postBunkerKeyLong;
        } else {
            if ($.postBunkerKeyInline != bytes32(0)) $.postBunkerKeyInline = bytes32(0);
            bytes memory longKey = new bytes(keyLen);
            assembly ("memory-safe") {
                let dst := add(longKey, 32)
                let rem := and(keyLen, 31)
                if rem { mstore(add(dst, sub(keyLen, rem)), 0) }
                mcopy(dst, add(newPostBunkerSigner, 52), keyLen)
            }
            $.postBunkerKeyLong = longKey;
        }
        emit PostBunkerSignerUpdated(newPostBunkerSigner);
    }

    /// @dev Requires a non-empty key (`length > 20`, rejecting 20-byte address credentials) and a deployed verifier.
    function _checkPostBunkerSigner(bytes memory credential) internal view returns (address verifier, uint256 keyLen) {
        uint256 len = credential.length;
        require(len > 20 && len - 20 <= type(uint96).max, InvalidPostBunkerSigner());
        assembly ("memory-safe") {
            verifier := shr(96, mload(add(credential, 32)))
        }
        require(verifier != address(0) && verifier.code.length > 0, InvalidPostBunkerSigner());
        keyLen = len - 20;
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

    function _erc7821AuthorizedExecutor(address caller, bytes32 mode, bytes calldata executionData)
        internal
        view
        override
        returns (bool)
    {
        return caller == address(ERC4337Utils.ENTRYPOINT_V09)
            || super._erc7821AuthorizedExecutor(caller, mode, executionData);
    }

    function _authorizeUpgrade(address) internal override onlySelf {}
}
