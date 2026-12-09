// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {AccountBase} from "./AccountBase.sol";
import {PackedUserOperation} from "@openzeppelin/contracts/interfaces/IERC4337.sol";
import {Execution} from "@openzeppelin/contracts/interfaces/draft-IERC7579.sol";
import {ERC4337Utils} from "@openzeppelin/contracts/account/utils/ERC4337Utils.sol";
import {ERC7821} from "@openzeppelin/contracts/account/extensions/draft-ERC7821.sol";
import {ERC7579Utils} from "@openzeppelin/contracts/account/utils/draft-ERC7579Utils.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {Address} from "@openzeppelin/contracts/utils/Address.sol";

/// @dev ERC-7201 slot: keccak256(abi.encode(uint256(keccak256("bunker.storage.BunkerAccount")) - 1)) & ~bytes32(uint256(0xff))
bytes32 constant BUNKER_ACCOUNT_STORAGE_SLOT = 0x1f51ac9109d9e1e60571f13a2a1c7f880e16a3b751b6d489aa0db672a3ea2900;

/// @notice ERC-4337 v0.9 + ERC-7821 Bunker Mode smart account built on `AccountBase`.
/// @dev In `AuthMode.Primary` (Bunker Mode):
/// - `userOp.signature` carries only the raw 65-byte ECDSA signature over the canonical EntryPoint v0.9 `userOpHash`.
/// - `userOp.callData` must be the canonical ERC-7821 `execute(BATCH_OPDATA_MODE, abi.encode(calls, opData))` envelope,
///   parsed identically by validation and execution.
/// - `opData` is interpreted strictly by length (no mode byte or tag):
///     * `length == 20`: rotates to ECDSA `address(bytes20(opData))` consuming EntryPoint sequence 0
///       under `nonceKey = uint192(uint160(nextAddr))` (rejecting 0, current, and bootstrap signer).
///     * `length > 20`: terminal transition to `AuthMode.ERC7913` (`verifier(20) || non-empty key`)
///       on `MIGRATION_NONCE_KEY` (sequence 0), permanently clearing `signer`.
///     * `length < 20`: invalid (`InvalidNextAuth`).
/// - ERC-1271 is approved-hash-only (`_validatePrimarySignature` returns `false`).
contract BunkerAccount is AccountBase {
    using ERC7579Utils for bytes;

    /// @custom:storage-location erc7201:bunker.storage.BunkerAccount
    struct BunkerStorage {
        /// @dev active ECDSA signer in Bunker Mode (cleared to address(0) once migrated to `AuthMode.ERC7913`)
        address signer;
        /// @dev initial ECDSA signer set in `initialize`; stored once so it can never be re-admitted
        /// (unlike rotated signers, it did not enter through an EntryPoint nonce-consuming rotation)
        address bootstrapSigner;
    }

    /// @dev Standard ERC-7821 single-batch mode without `opData`.
    bytes32 public constant BATCH_MODE = 0x0100000000000000000000000000000000000000000000000000000000000000;

    /// @dev Standard ERC-7821 single-batch mode with `opData`: `abi.encode(Execution[] calls, bytes opData)`.
    bytes32 public constant BATCH_OPDATA_MODE = 0x0100000000007821000100000000000000000000000000000000000000000000;

    /// @dev Dedicated EntryPoint 2D nonce key for terminal Bunker-to-7913 migration.
    /// Bit 191 is set, so it lies strictly outside the 160-bit address space used for successor admission.
    uint192 public constant MIGRATION_NONCE_KEY = uint192(1) << 191;

    /// @dev Full EntryPoint nonce for terminal Bunker-to-7913 migration (`MIGRATION_NONCE_KEY`, sequence 0).
    uint256 public constant MIGRATION_NONCE = uint256(MIGRATION_NONCE_KEY) << 64;

    error InvalidNewSigner();
    error InvalidNextAuth();
    error InvalidExecutionData();
    error InvalidNonce();

    event SignerUpdated(address indexed newSigner);

    function initialize(address _signer) external initializer {
        require(_signer != address(0), InvalidNewSigner());
        _bunkerStorage().bootstrapSigner = _signer;
        _updateSigner(_signer);
    }

    function signer() public view returns (address) {
        return _bunkerStorage().signer;
    }

    function bootstrapSigner() public view returns (address) {
        return _bunkerStorage().bootstrapSigner;
    }

    /// @inheritdoc ERC7821
    function execute(bytes32 mode, bytes calldata executionData) public payable virtual override {
        if (!_erc7821AuthorizedExecutor(msg.sender, mode, executionData)) {
            revert AccountUnauthorized(msg.sender);
        }
        if (mode == BATCH_MODE) {
            executionData.execBatch(ERC7579Utils.EXECTYPE_DEFAULT);
        } else if (mode == BATCH_OPDATA_MODE) {
            (Execution[] memory calls, bytes memory opData) = _decodeBatchWithOpData(executionData);
            if (opData.length != 0 && opData.length < 20) revert InvalidNextAuth();
            _execCalls(calls);
        } else {
            revert UnsupportedExecutionMode();
        }
    }

    /// @inheritdoc ERC7821
    function supportsExecutionMode(bytes32 mode) public view virtual override returns (bool) {
        return mode == BATCH_MODE || mode == BATCH_OPDATA_MODE;
    }

    function _bunkerStorage() internal pure returns (BunkerStorage storage strg) {
        assembly ("memory-safe") {
            strg.slot := BUNKER_ACCOUNT_STORAGE_SLOT
        }
    }

    function _validatePrimaryUserOp(PackedUserOperation calldata userOp, bytes32 userOpHash, bytes calldata signature)
        internal
        override
        returns (uint256)
    {
        // Bunker Mode: parse canonical ERC-7821 opData envelope from signed userOp.callData.
        bytes calldata executionData = _extractBatchOpDataExecution(userOp.callData);
        (, bytes memory opData) = _decodeBatchWithOpData(executionData);
        if (opData.length < 20) revert InvalidNextAuth();

        uint192 nonceKey = uint192(userOp.nonce >> 64);
        uint64 nonceSeq = uint64(userOp.nonce);

        if (opData.length == 20) {
            BunkerStorage storage $ = _bunkerStorage();
            address nextAddr;
            assembly ("memory-safe") {
                nextAddr := shr(96, mload(add(opData, 32)))
            }
            // Reject zero, current, or bootstrap signer.
            // NOTE (multichain / off-chain): the on-chain EntryPoint nonce invariant is scoped to this account on
            // this chain and EntryPoint. Wallets MUST derive disjoint signer streams per chainId and MUST NOT
            // admit keys previously exposed off-chain, on another chain, or in an unfinalized/dropped tx.
            require(nextAddr != address(0) && nextAddr != $.signer && nextAddr != $.bootstrapSigner, InvalidNewSigner());
            // Incoming signer is the EntryPoint 2D nonce key at sequence 0. EntryPoint v0.9 validates and consumes
            // sequence 0 after validateUserOp returns (and rolls back this write if AA25 fails).
            require(nonceKey == uint192(uint160(nextAddr)) && nonceSeq == 0, InvalidNonce());

            if (!_isSignerSig(userOpHash, signature)) return ERC4337Utils.SIG_VALIDATION_FAILED;
            _updateSigner(nextAddr);
        } else {
            // Terminal Bunker-to-ERC-7913 transition (`verifier(20) || non-empty key`) on dedicated nonce lane.
            require(nonceKey == MIGRATION_NONCE_KEY && nonceSeq == 0, InvalidNonce());
            _checkPostBunkerSigner(opData);

            if (!_isSignerSig(userOpHash, signature)) return ERC4337Utils.SIG_VALIDATION_FAILED;
            _activateERC7913(opData);
            _updateSigner(address(0));
        }

        return ERC4337Utils.SIG_VALIDATION_SUCCESS;
    }

    /// @dev Bunker Mode rejects off-chain ECDSA ERC-1271 signatures so pubkeys are never exposed outside a UserOp.
    function _validatePrimarySignature(bytes32, bytes calldata) internal pure override returns (bool) {
        return false;
    }

    function _isSignerSig(bytes32 hash, bytes calldata sig) internal view returns (bool) {
        address currentSigner = _bunkerStorage().signer;
        if (currentSigner == address(0)) return false;
        (address recovered, ECDSA.RecoverError err,) = ECDSA.tryRecoverCalldata(hash, sig);
        return err == ECDSA.RecoverError.NoError && recovered == currentSigner;
    }

    /// @dev Strictly extracts `executionData` from a canonical `execute(BATCH_OPDATA_MODE, executionData)` callData.
    /// Assumes `AccountBase._validateUserOp` already verified `ERC7821.execute.selector`.
    function _extractBatchOpDataExecution(bytes calldata callData) internal pure returns (bytes calldata) {
        if (callData.length < 100) revert InvalidNextAuth();
        if (bytes32(callData[4:36]) != BATCH_OPDATA_MODE) revert InvalidNextAuth();
        if (uint256(bytes32(callData[36:68])) != 0x40) revert InvalidNextAuth();

        uint256 execLen = uint256(bytes32(callData[68:100]));
        if (execLen > callData.length - 100) revert InvalidNextAuth();
        uint256 paddedLen = (execLen + 31) & ~uint256(31);
        if (callData.length != 100 + paddedLen) revert InvalidNextAuth();

        for (uint256 i = 100 + execLen; i < callData.length; ++i) {
            if (callData[i] != 0) revert InvalidNextAuth();
        }
        return callData[100:100 + execLen];
    }

    /// @dev Canonical parser for ERC-7821 `BATCH_OPDATA_MODE` `executionData = abi.encode(Execution[], bytes)`.
    /// Shared by validation and execution so both interpret the exact same envelope and reject ambiguous encodings.
    function _decodeBatchWithOpData(bytes calldata executionData)
        internal
        pure
        returns (Execution[] memory calls, bytes memory opData)
    {
        (calls, opData) = abi.decode(executionData, (Execution[], bytes));
        require(keccak256(abi.encode(calls, opData)) == keccak256(executionData), InvalidExecutionData());
    }

    function _execCalls(Execution[] memory calls) internal {
        uint256 len = calls.length;
        for (uint256 i; i < len; ++i) {
            address target = calls[i].target == address(0) ? address(this) : calls[i].target;
            (bool success, bytes memory returndata) = target.call{value: calls[i].value}(calls[i].callData);
            Address.verifyCallResult(success, returndata);
        }
    }

    function _updateSigner(address newSigner) internal {
        _bunkerStorage().signer = newSigner;
        emit SignerUpdated(newSigner);
    }
}
