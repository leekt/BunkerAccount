// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {OnchainSignature} from "./OnchainSignature.sol";
import {PackedUserOperation} from "@openzeppelin/contracts/interfaces/IERC4337.sol";
import {ERC4337Utils} from "@openzeppelin/contracts/account/utils/ERC4337Utils.sol";
import {ERC7821} from "@openzeppelin/contracts/account/extensions/draft-ERC7821.sol";
import {SignatureChecker} from "@openzeppelin/contracts/utils/cryptography/SignatureChecker.sol";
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
/// - `AuthMode.Primary` (`postBunkerSigner.length == 0`): delegates UserOp validation to `_validatePrimaryUserOp`
///   and message signature validation to `_validatePrimarySignature` (e.g. rotating Bunker ECDSA or direct leanSPHINCS).
/// - `AuthMode.ERC7913` (`postBunkerSigner.length > 20`): delegates both UserOp validation (over bare `userOpHash`)
///   and ERC-1271 message verification exclusively to the registered ERC-7913 credential (`verifier(20) || non-empty key`)
///   via OpenZeppelin `SignatureChecker.isValidSignatureNow(bytes, bytes32, bytes)`.
///
/// Post-migration `updatePostBunkerSigner` calls are bound to EntryPoint v0.9's transient `getCurrentUserOpHash()`
/// so a `Primary`-authorized op bundled ahead of migration (or the migration op itself) cannot invoke it.
abstract contract AccountBase is OnchainSignature, ERC7821, Initializable, UUPSUpgradeable {
    /// @custom:storage-location erc7201:bunker.storage.AccountBase
    struct AccountBaseStorage {
        /// @dev account-local ERC-7913 credential (`verifier(20) || non-empty key`, transport-independent).
        /// Empty while in `AuthMode.Primary`; strictly `> 20` bytes once migrated to `AuthMode.ERC7913`.
        bytes postBunkerSigner;
    }

    enum AuthMode {
        Primary,
        ERC7913
    }

    /// @dev Transient storage namespace recording `userOpHash` values authenticated in `AuthMode.ERC7913`.
    bytes32 internal constant POST_BUNKER_AUTHORIZED_PREFIX = keccak256("bunker.transient.PostBunkerAuthorized");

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
    function postBunkerSigner() public view returns (bytes memory) {
        return _accountBaseStorage().postBunkerSigner;
    }

    /// @dev Post-migration ERC-7913 credential update (new verifier and/or non-empty key).
    /// Restricted to self-calls (via ERC-7821 `execute`) from operations validated in `AuthMode.ERC7913`
    /// (not `Primary` mode), verified via transient authorization bound to EntryPoint v0.9's `getCurrentUserOpHash()`.
    function updatePostBunkerSigner(bytes calldata newPostBunkerSigner) external onlySelf {
        require(_isERC7913Mode(), NotMigrated());
        bytes32 currentOpHash = IEntryPointCurrentOp(address(entryPoint())).getCurrentUserOpHash();
        require(currentOpHash != bytes32(0) && _isPostBunkerAuthorized(currentOpHash), PostBunkerUpdateNotAuthorized());
        _activateERC7913(newPostBunkerSigner);
    }

    function _accountBaseStorage() internal pure returns (AccountBaseStorage storage strg) {
        assembly ("memory-safe") {
            strg.slot := ACCOUNT_BASE_STORAGE_SLOT
        }
    }

    function _isERC7913Mode() internal view returns (bool) {
        return _accountBaseStorage().postBunkerSigner.length > 20;
    }

    function _validateUserOp(PackedUserOperation calldata userOp, bytes32 userOpHash, bytes calldata signature)
        internal
        override
        returns (uint256)
    {
        require(
            userOp.callData.length >= 4 && bytes4(userOp.callData[:4]) == ERC7821.execute.selector, InvalidCallData()
        );
        if (_isERC7913Mode()) {
            uint256 res = super._validateUserOp(userOp, userOpHash, signature);
            if (res == ERC4337Utils.SIG_VALIDATION_SUCCESS) {
                _markPostBunkerAuthorized(userOpHash);
            }
            return res;
        }
        return _validatePrimaryUserOp(userOp, userOpHash, signature);
    }

    /// @dev Dual-mode raw signature validation (used by post-migration `_validateUserOp` and `OnchainSignature.isValidSignature`).
    /// In `AuthMode.ERC7913`, requires `postBunkerSigner.length > 20` so `SignatureChecker` always calls
    /// `IERC7913SignatureVerifier.verify` and never falls back to a 20-byte address signer.
    function _rawSignatureValidation(bytes32 hash, bytes calldata signature) internal view override returns (bool) {
        AccountBaseStorage storage $ = _accountBaseStorage();
        if ($.postBunkerSigner.length > 20) {
            return SignatureChecker.isValidSignatureNow($.postBunkerSigner, hash, signature);
        }
        return _validatePrimarySignature(hash, signature);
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
        _checkPostBunkerSigner(newPostBunkerSigner);
        _accountBaseStorage().postBunkerSigner = newPostBunkerSigner;
        emit PostBunkerSignerUpdated(newPostBunkerSigner);
    }

    /// @dev Requires a non-empty key (`length > 20`, rejecting 20-byte address credentials) and a deployed verifier.
    function _checkPostBunkerSigner(bytes memory credential) internal view {
        require(credential.length > 20, InvalidPostBunkerSigner());
        address verifier;
        assembly ("memory-safe") {
            verifier := shr(96, mload(add(credential, 32)))
        }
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

    function _erc7821AuthorizedExecutor(address caller, bytes32 mode, bytes calldata executionData)
        internal
        view
        override
        returns (bool)
    {
        return caller == address(entryPoint()) || super._erc7821AuthorizedExecutor(caller, mode, executionData);
    }

    function _authorizeUpgrade(address) internal override onlySelf {}
}
