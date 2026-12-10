// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {OnchainSignature} from "./OnchainSignature.sol";
import {
    ACCOUNT_BASE_STORAGE_SLOT,
    BATCH_MODE as DEFAULT_BATCH_MODE,
    BATCH_OPDATA_MODE as DEFAULT_BATCH_OPDATA_MODE,
    POST_BUNKER_AUTHORIZED_PREFIX
} from "./Constants.sol";
import {BatchExecutionLib} from "./lib/BatchExecutionLib.sol";
import {ERC7913Lib} from "./lib/ERC7913Lib.sol";
import {TransientAuthLib} from "./lib/TransientAuthLib.sol";
import {PackedUserOperation} from "@openzeppelin/contracts/interfaces/IERC4337.sol";
import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {IERC7821} from "@openzeppelin/contracts/interfaces/draft-IERC7821.sol";
import {IERC721Receiver} from "@openzeppelin/contracts/token/ERC721/IERC721Receiver.sol";
import {ERC4337Utils} from "@openzeppelin/contracts/account/utils/ERC4337Utils.sol";
import {ERC7821} from "@openzeppelin/contracts/account/extensions/draft-ERC7821.sol";
import {ERC721Holder} from "@openzeppelin/contracts/token/ERC721/utils/ERC721Holder.sol";
import {ERC1155Holder} from "@openzeppelin/contracts/token/ERC1155/utils/ERC1155Holder.sol";
import {Initializable} from "@openzeppelin/contracts/proxy/utils/Initializable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts/proxy/utils/UUPSUpgradeable.sol";

/// @notice Shared ERC-4337 v0.9 + ERC-7821 + ERC-1271 + UUPS account base defining the dual authentication mode.
/// @dev Two mutually exclusive authentication modes:
/// - `AuthMode.Primary` (`postBunker.verifier == address(0)`): delegates UserOp validation to `_validatePrimaryUserOp`
///   and message signature validation to `_validatePrimarySignature` (e.g. rotating Bunker ECDSA or direct leanSPHINCS).
/// - `AuthMode.ERC7913` (`postBunker.verifier != address(0)`): delegates both UserOp validation (over bare `userOpHash`)
///   and ERC-1271 message verification exclusively to the registered ERC-7913 credential (`ERC7913Lib.Credential`).
///
/// Post-migration `updatePostBunkerSigner` calls are bound to EntryPoint v0.9's transient `getCurrentUserOpHash()`
/// via `TransientAuthLib` so a `Primary`-authorized op bundled ahead of migration cannot invoke it.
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
        /// @dev Registered ERC-7913 credential (3 slots: `verifier|keyLen|keyTail`, `keyInline`, `keyLong`).
        ERC7913Lib.Credential postBunker;
    }

    enum AuthMode {
        Primary,
        ERC7913
    }

    /// @dev Standard ERC-7821 single-batch mode without `opData`.
    bytes32 public constant BATCH_MODE = DEFAULT_BATCH_MODE;

    /// @dev Standard ERC-7821 single-batch mode with `opData`: `abi.encode(Execution[] calls, bytes opData)`.
    bytes32 public constant BATCH_OPDATA_MODE = DEFAULT_BATCH_OPDATA_MODE;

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
        return ERC7913Lib.encode(_accountBaseStorage().postBunker);
    }

    /// @inheritdoc ERC7821
    function execute(bytes32 mode, bytes calldata executionData) public payable virtual override {
        if (msg.sender != address(ERC4337Utils.ENTRYPOINT_V09) && msg.sender != address(this)) {
            revert AccountUnauthorized(msg.sender);
        }
        if (mode == BATCH_MODE) {
            BatchExecutionLib.executeBatchCalldata(executionData);
        } else if (mode == BATCH_OPDATA_MODE) {
            BatchExecutionLib.executeBatchOpDataCalldata(executionData);
        } else {
            revert UnsupportedExecutionMode();
        }
    }

    /// @inheritdoc ERC7821
    function supportsExecutionMode(bytes32 mode) public view virtual override returns (bool) {
        return mode == BATCH_MODE || mode == BATCH_OPDATA_MODE;
    }

    /// @inheritdoc ERC1155Holder
    function supportsInterface(bytes4 interfaceId) public view virtual override returns (bool) {
        return interfaceId == type(IERC721Receiver).interfaceId || interfaceId == type(IERC1271).interfaceId
            || interfaceId == type(IERC7821).interfaceId || super.supportsInterface(interfaceId);
    }

    /// @dev Post-migration ERC-7913 credential update (new verifier and/or non-empty key).
    /// Restricted to self-calls (via ERC-7821 `execute`) from operations validated in `AuthMode.ERC7913`.
    function updatePostBunkerSigner(bytes calldata newPostBunkerSigner) external onlySelf {
        require(_isERC7913Mode(), NotMigrated());
        bytes32 currentOpHash = TransientAuthLib.currentUserOpHash();
        require(
            currentOpHash != bytes32(0) && TransientAuthLib.isAuthorized(POST_BUNKER_AUTHORIZED_PREFIX, currentOpHash),
            PostBunkerUpdateNotAuthorized()
        );
        _activateERC7913(newPostBunkerSigner);
    }

    function _accountBaseStorage() internal pure returns (AccountBaseStorage storage strg) {
        assembly ("memory-safe") {
            strg.slot := ACCOUNT_BASE_STORAGE_SLOT
        }
    }

    function _isERC7913Mode() internal view returns (bool) {
        return _accountBaseStorage().postBunker.verifier != address(0);
    }

    function _validateUserOp(PackedUserOperation calldata userOp, bytes32 userOpHash, bytes calldata signature)
        internal
        override
        returns (uint256)
    {
        if (!BatchExecutionLib.hasExecuteSelector(userOp.callData)) revert InvalidCallData();

        // Single SLOAD of the packed credential header yields `verifier` (bits 0..159),
        // `keyLen` (bits 160..223), and `keyTail` (bits 224..255).
        uint256 packedHeader;
        assembly ("memory-safe") {
            packedHeader := sload(ACCOUNT_BASE_STORAGE_SLOT)
        }
        // casting to 'uint160' is safe because low 160 bits hold `address verifier`
        // forge-lint: disable-next-line(unsafe-typecast)
        address verifier = address(uint160(packedHeader));
        if (verifier != address(0)) {
            uint256 keyLen = (packedHeader >> 160) & type(uint64).max;
            // casting to 'uint32' is safe because bits 224..255 hold `bytes4 keyTail`
            // forge-lint: disable-next-line(unsafe-typecast)
            bytes4 keyTail = bytes4(uint32(packedHeader >> 224));
            if (ERC7913Lib.verifyWithHeader(
                    _accountBaseStorage().postBunker, verifier, keyLen, keyTail, userOpHash, signature
                )) {
                TransientAuthLib.mark(POST_BUNKER_AUTHORIZED_PREFIX, userOpHash);
                return ERC4337Utils.SIG_VALIDATION_SUCCESS;
            }
            return ERC4337Utils.SIG_VALIDATION_FAILED;
        }
        return _validatePrimaryUserOp(userOp, userOpHash, signature);
    }

    /// @dev Dual-mode raw signature validation (used by `OnchainSignature.isValidSignature`).
    function _rawSignatureValidation(bytes32 hash, bytes calldata signature) internal view override returns (bool) {
        uint256 packedHeader;
        assembly ("memory-safe") {
            packedHeader := sload(ACCOUNT_BASE_STORAGE_SLOT)
        }
        // casting to 'uint160' is safe because low 160 bits hold `address verifier`
        // forge-lint: disable-next-line(unsafe-typecast)
        address verifier = address(uint160(packedHeader));
        if (verifier != address(0)) {
            uint256 keyLen = (packedHeader >> 160) & type(uint64).max;
            // casting to 'uint32' is safe because bits 224..255 hold `bytes4 keyTail`
            // forge-lint: disable-next-line(unsafe-typecast)
            bytes4 keyTail = bytes4(uint32(packedHeader >> 224));
            return
                ERC7913Lib.verifyWithHeader(
                    _accountBaseStorage().postBunker, verifier, keyLen, keyTail, hash, signature
                );
        }
        return _validatePrimarySignature(hash, signature);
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

    /// @dev Validates and installs a calldata ERC-7913 credential (`verifier(20) || non-empty key`).
    function _activateERC7913(bytes calldata newPostBunkerSigner) internal {
        (address verifier, uint256 keyLen) = _checkPostBunkerSigner(newPostBunkerSigner);
        ERC7913Lib.storeCalldata(_accountBaseStorage().postBunker, newPostBunkerSigner, verifier, keyLen);
        emit PostBunkerSignerUpdated(newPostBunkerSigner);
    }

    /// @dev Requires a non-empty key (`length > 20`, rejecting 20-byte address credentials) and a deployed verifier.
    function _checkPostBunkerSigner(bytes calldata credential)
        internal
        view
        returns (address verifier, uint256 keyLen)
    {
        bool ok;
        (ok, verifier, keyLen) = ERC7913Lib.tryParseCalldata(credential);
        require(ok, InvalidPostBunkerSigner());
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
