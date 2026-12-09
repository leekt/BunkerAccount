// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {AccountBase} from "./AccountBase.sol";
import {PackedUserOperation} from "@openzeppelin/contracts/interfaces/IERC4337.sol";
import {ERC4337Utils} from "@openzeppelin/contracts/account/utils/ERC4337Utils.sol";
import {ERC7821} from "@openzeppelin/contracts/account/extensions/draft-ERC7821.sol";

/// @dev Minimal EntryPoint v0.9 nonce increment interface used by emergency recovery.
interface IEntryPointNonceManager {
    function incrementNonce(uint192 key) external;
}

/// @dev ERC-7201 slot: keccak256(abi.encode(uint256(keccak256("bunker.storage.BunkerAccount")) - 1)) & ~bytes32(uint256(0xff))
bytes32 constant BUNKER_ACCOUNT_STORAGE_SLOT = 0x1f51ac9109d9e1e60571f13a2a1c7f880e16a3b751b6d489aa0db672a3ea2900;

/// @notice ERC-4337 v0.9 + ERC-7821 Bunker Mode smart account built on `AccountBase`.
/// @dev In `AuthMode.Primary` (Bunker Mode):
/// - `userOp.signature` carries only the raw 65-byte ECDSA signature over the canonical EntryPoint v0.9 `userOpHash`.
/// - `userOp.callData` must be the canonical ERC-7821 `execute(BATCH_OPDATA_MODE, abi.encode(calls, opData))` envelope,
///   parsed identically by validation and execution via zero-copy canonical calldata slicing.
/// - `opData` is interpreted strictly by length (no mode byte or tag):
///     * `length == 20`: rotates to ECDSA `address(bytes20(opData))` consuming EntryPoint sequence 0
///       under `nonceKey = uint192(uint160(nextAddr))` (rejecting 0, current, bootstrap, and emergency signer).
///     * `length > 20`: terminal transition to `AuthMode.ERC7913` (`verifier(20) || non-empty key`)
///       on `MIGRATION_NONCE_KEY` (sequence 0), permanently clearing `signer` and `emergencySigner`.
///     * `length < 20`: invalid (`InvalidNextAuth`).
/// - Optional cold `emergencySigner` (pubkey never exposed until recovery) can recover directly via plain L1 tx
///   (`recover` or `recoverToERC7913`) without a bundler, immediately burning/rotating `emergencySigner` and
///   consuming EntryPoint nonce sequence 0 for both the burned emergency key and the recovered signer.
/// - ERC-1271 is approved-hash-only (`_validatePrimarySignature` returns `false`).
contract BunkerAccount is AccountBase {
    /// @custom:storage-location erc7201:bunker.storage.BunkerAccount
    struct BunkerStorage {
        /// @dev active ECDSA signer in Bunker Mode (cleared to address(0) once migrated to `AuthMode.ERC7913`)
        address signer;
        /// @dev packed in Slot 0 alongside `signer`; skips cold SLOAD of `emergencySigner` when unset
        bool hasEmergency;
        /// @dev initial ECDSA signer set in `initialize`; stored once so it can never be re-admitted
        /// (unlike rotated signers, it did not enter through an EntryPoint nonce-consuming rotation)
        address bootstrapSigner;
        /// @dev optional cold emergency ECDSA recovery key (pubkey hidden until recovery; cleared on ERC-7913 migration)
        address emergencySigner;
    }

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
    event EmergencySignerUpdated(address indexed newEmergencySigner);
    event EmergencyRecovered(
        address indexed oldEmergencySigner, address indexed newSigner, address indexed newEmergencySigner
    );
    event EmergencyRecoveredToERC7913(address indexed oldEmergencySigner, bytes postBunkerSigner);

    /// @dev Initializes the account in Bunker Mode. `_emergencySigner` may be `address(0)` to omit cold recovery.
    /// Guarded by `_checkInitializer()` against EIP-7702 front-running.
    function initialize(address _signer, address _emergencySigner) external initializer {
        _checkInitializer();
        require(_signer != address(0) && _emergencySigner != _signer, InvalidNewSigner());
        _bunkerStorage().bootstrapSigner = _signer;
        _updateSigner(_signer);
        if (_emergencySigner != address(0)) {
            _updateEmergencySigner(_emergencySigner);
        }
    }

    function signer() public view returns (address) {
        return _bunkerStorage().signer;
    }

    function bootstrapSigner() public view returns (address) {
        return _bunkerStorage().bootstrapSigner;
    }

    function emergencySigner() public view returns (address) {
        return _bunkerStorage().emergencySigner;
    }

    /// @dev Sets, replaces, or clears (`address(0)`) the cold emergency recovery key in Bunker Mode.
    function setEmergencySigner(address newEmergencySigner) external onlySelf {
        require(!_isERC7913Mode(), AlreadyMigrated());
        if (newEmergencySigner != address(0)) {
            BunkerStorage storage $ = _bunkerStorage();
            require(
                newEmergencySigner != $.signer && newEmergencySigner != $.bootstrapSigner
                    && newEmergencySigner != $.emergencySigner,
                InvalidNewSigner()
            );
            require(
                uint64(ERC4337Utils.ENTRYPOINT_V09.getNonce(address(this), uint192(uint160(newEmergencySigner)))) == 0,
                InvalidNewSigner()
            );
        }
        _updateEmergencySigner(newEmergencySigner);
    }

    /// @dev Bundler-free emergency recovery callable directly by `emergencySigner` via a normal L1 EOA tx.
    /// Immediately rotates/clears `emergencySigner` (since calling this exposes its pubkey) and consumes
    /// EntryPoint nonce sequence 0 for both the burned emergency key and `newSigner`.
    function recover(address newSigner, address newEmergencySigner) external {
        require(!_isERC7913Mode(), AlreadyMigrated());
        BunkerStorage storage $ = _bunkerStorage();
        address oldEmergency = $.emergencySigner;
        require(oldEmergency != address(0) && msg.sender == oldEmergency, AccountUnauthorized(msg.sender));

        require(
            newSigner != address(0) && newSigner != $.signer && newSigner != $.bootstrapSigner
                && newSigner != oldEmergency,
            InvalidNewSigner()
        );
        require(
            uint64(ERC4337Utils.ENTRYPOINT_V09.getNonce(address(this), uint192(uint160(newSigner)))) == 0,
            InvalidNewSigner()
        );

        if (newEmergencySigner != address(0)) {
            require(
                newEmergencySigner != newSigner && newEmergencySigner != $.signer
                    && newEmergencySigner != $.bootstrapSigner && newEmergencySigner != oldEmergency,
                InvalidNewSigner()
            );
            require(
                uint64(ERC4337Utils.ENTRYPOINT_V09.getNonce(address(this), uint192(uint160(newEmergencySigner)))) == 0,
                InvalidNewSigner()
            );
        }

        IEntryPointNonceManager epNonce = IEntryPointNonceManager(address(ERC4337Utils.ENTRYPOINT_V09));
        epNonce.incrementNonce(uint192(uint160(oldEmergency)));
        epNonce.incrementNonce(uint192(uint160(newSigner)));

        _updateSigner(newSigner);
        _updateEmergencySigner(newEmergencySigner);
        emit EmergencyRecovered(oldEmergency, newSigner, newEmergencySigner);
    }

    /// @dev Bundler-free emergency recovery straight to `AuthMode.ERC7913`, permanently retiring both ECDSA keys.
    function recoverToERC7913(bytes calldata newPostBunkerSigner) external {
        require(!_isERC7913Mode(), AlreadyMigrated());
        BunkerStorage storage $ = _bunkerStorage();
        address oldEmergency = $.emergencySigner;
        require(oldEmergency != address(0) && msg.sender == oldEmergency, AccountUnauthorized(msg.sender));

        _activateERC7913(newPostBunkerSigner);
        _updateSigner(address(0));
        _updateEmergencySigner(address(0));
        IEntryPointNonceManager(address(ERC4337Utils.ENTRYPOINT_V09)).incrementNonce(uint192(uint160(oldEmergency)));
        emit EmergencyRecoveredToERC7913(oldEmergency, newPostBunkerSigner);
    }

    /// @inheritdoc ERC7821
    function execute(bytes32 mode, bytes calldata executionData) public payable virtual override {
        if (msg.sender != address(ERC4337Utils.ENTRYPOINT_V09) && msg.sender != address(this)) {
            revert AccountUnauthorized(msg.sender);
        }
        if (mode == BATCH_MODE) {
            _execBatchCalldata(executionData);
        } else if (mode == BATCH_OPDATA_MODE) {
            _extractCanonicalOpData(executionData);
            _execCanonicalBatchCalls(executionData);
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
        // Bunker Mode: strictly extract `opData` directly from calldata without decoding/copying `calls`.
        bytes calldata opData = _extractCanonicalOpData(_extractBatchOpDataExecution(userOp.callData));
        if (opData.length < 20) revert InvalidNextAuth();

        // Single SLOAD of Slot 0 yields both `signer` (low 160 bits) and `hasEmergency` (bit 160).
        address currentSigner;
        bool hasEmergency;
        assembly ("memory-safe") {
            let slot0 := sload(BUNKER_ACCOUNT_STORAGE_SLOT)
            currentSigner := and(slot0, 0xffffffffffffffffffffffffffffffffffffffff)
            hasEmergency := and(shr(160, slot0), 1)
        }

        if (opData.length == 20) {
            BunkerStorage storage $ = _bunkerStorage();
            address nextAddr = address(bytes20(opData));
            // Reject zero, current, bootstrap, or active emergency signer.
            // NOTE (multichain / off-chain): the on-chain EntryPoint nonce invariant is scoped to this account on
            // this chain and EntryPoint. Wallets MUST derive disjoint signer streams per chainId and MUST NOT
            // admit keys previously exposed off-chain, on another chain, or in an unfinalized/dropped tx.
            if (
                nextAddr == address(0) || nextAddr == currentSigner || nextAddr == $.bootstrapSigner
                    || (hasEmergency && nextAddr == $.emergencySigner)
            ) {
                revert InvalidNewSigner();
            }
            // Incoming signer is the EntryPoint 2D nonce key at sequence 0. EntryPoint v0.9 validates and consumes
            // sequence 0 after validateUserOp returns (and rolls back this write if AA25 fails).
            require(userOp.nonce == (uint256(uint160(nextAddr)) << 64), InvalidNonce());

            if (currentSigner == address(0) || _recoverECDSA(userOpHash, signature) != currentSigner) {
                return ERC4337Utils.SIG_VALIDATION_FAILED;
            }
            _updateSigner(nextAddr);
        } else {
            // Terminal Bunker-to-ERC-7913 transition (`verifier(20) || non-empty key`) on dedicated nonce lane.
            require(userOp.nonce == MIGRATION_NONCE, InvalidNonce());
            _checkPostBunkerSigner(opData);

            if (currentSigner == address(0) || _recoverECDSA(userOpHash, signature) != currentSigner) {
                return ERC4337Utils.SIG_VALIDATION_FAILED;
            }
            _activateERC7913(opData);
            _updateSigner(address(0));
            if (hasEmergency) {
                _updateEmergencySigner(address(0));
            }
        }

        return ERC4337Utils.SIG_VALIDATION_SUCCESS;
    }

    /// @dev Bunker Mode rejects off-chain ECDSA ERC-1271 signatures so pubkeys are never exposed outside a UserOp.
    function _validatePrimarySignature(bytes32, bytes calldata) internal pure override returns (bool) {
        return false;
    }

    /// @dev Strictly extracts `executionData` from canonical `execute(BATCH_OPDATA_MODE, executionData)` callData.
    /// Assumes `AccountBase._validateUserOp` already verified `ERC7821.execute.selector`.
    function _extractBatchOpDataExecution(bytes calldata callData)
        internal
        pure
        returns (bytes calldata executionData)
    {
        uint256 cdLen = callData.length;
        bytes32 expectedMode = BATCH_OPDATA_MODE;
        bool valid;
        uint256 execLen;
        assembly ("memory-safe") {
            let base := callData.offset
            if iszero(lt(cdLen, 100)) {
                let mode := calldataload(add(base, 4))
                let off := calldataload(add(base, 36))
                execLen := calldataload(add(base, 68))
                let maxExec := sub(cdLen, 100)
                if and(and(eq(mode, expectedMode), eq(off, 0x40)), iszero(gt(execLen, maxExec))) {
                    let paddedLen := and(add(execLen, 31), not(31))
                    if eq(paddedLen, maxExec) {
                        let rem := and(execLen, 31)
                        valid := 1
                        if rem {
                            let lastWord := calldataload(add(base, sub(add(100, execLen), rem)))
                            if shl(shl(3, rem), lastWord) { valid := 0 }
                        }
                    }
                }
            }
        }
        if (!valid) revert InvalidNextAuth();
        assembly ("memory-safe") {
            executionData.offset := add(callData.offset, 100)
            executionData.length := execLen
        }
    }

    /// @dev Zero-copy strict canonical validator and `opData` slicer for `abi.encode(Execution[] calls, bytes opData)`.
    /// Shared by validation and execution so both interpret the exact same envelope and reject non-canonical offsets,
    /// dirty address bits, overlapping slices, non-zero padding, or trailing bytes—without allocating memory or hashing.
    function _extractCanonicalOpData(bytes calldata executionData) internal pure returns (bytes calldata opData) {
        uint256 len = executionData.length;
        bool valid;
        uint256 opDataStart;
        uint256 opLen;
        assembly ("memory-safe") {
            let base := executionData.offset
            for {} iszero(lt(len, 0x80)) {} {
                if iszero(eq(calldataload(base), 0x40)) { break }
                let opDataOffset := calldataload(add(base, 0x20))
                if or(or(lt(opDataOffset, 0x60), gt(opDataOffset, sub(len, 0x20))), and(opDataOffset, 31)) {
                    break
                }

                let count := calldataload(add(base, 0x40))
                let callsBodyLen := sub(opDataOffset, 0x60)
                if gt(count, shr(5, callsBodyLen)) { break }

                let expectedTail := shl(5, count)
                let ok := 1
                for { let i := 0 } lt(i, count) { i := add(i, 1) } {
                    if iszero(eq(calldataload(add(base, add(0x60, shl(5, i)))), expectedTail)) {
                        ok := 0
                        break
                    }
                    let elemPos := add(0x60, expectedTail)
                    if gt(add(elemPos, 0x80), opDataOffset) {
                        ok := 0
                        break
                    }
                    let elemPtr := add(base, elemPos)
                    if shr(160, calldataload(elemPtr)) {
                        ok := 0
                        break
                    }
                    if iszero(eq(calldataload(add(elemPtr, 0x40)), 0x60)) {
                        ok := 0
                        break
                    }
                    let cdLen := calldataload(add(elemPtr, 0x60))
                    let maxCd := sub(opDataOffset, add(elemPos, 0x80))
                    if gt(cdLen, maxCd) {
                        ok := 0
                        break
                    }
                    let paddedCd := and(add(cdLen, 31), not(31))
                    if gt(paddedCd, maxCd) {
                        ok := 0
                        break
                    }
                    let cdRem := and(cdLen, 31)
                    if cdRem {
                        let lastWord := calldataload(add(elemPtr, sub(add(0x80, cdLen), cdRem)))
                        if shl(shl(3, cdRem), lastWord) {
                            ok := 0
                            break
                        }
                    }
                    expectedTail := add(expectedTail, add(0x80, paddedCd))
                }
                if or(iszero(ok), iszero(eq(add(0x60, expectedTail), opDataOffset))) { break }

                opLen := calldataload(add(base, opDataOffset))
                let maxOp := sub(sub(len, opDataOffset), 0x20)
                if gt(opLen, maxOp) { break }
                let paddedOp := and(add(opLen, 31), not(31))
                if iszero(eq(paddedOp, maxOp)) { break }

                opDataStart := add(opDataOffset, 0x20)
                let opRem := and(opLen, 31)
                if opRem {
                    let lastWord := calldataload(add(base, sub(add(opDataStart, opLen), opRem)))
                    if shl(shl(3, opRem), lastWord) { break }
                }

                valid := 1
                break
            }
        }
        if (!valid) revert InvalidExecutionData();
        assembly ("memory-safe") {
            opData.offset := add(executionData.offset, opDataStart)
            opData.length := opLen
        }
    }

    /// @dev Zero-allocation executor for already-validated canonical `BATCH_OPDATA_MODE` calldata.
    /// Skips copying `returndata` on success and bubbles exact revert data on failure.
    function _execCanonicalBatchCalls(bytes calldata executionData) internal {
        assembly ("memory-safe") {
            let base := executionData.offset
            let count := calldataload(add(base, 0x40))
            let ptr := mload(0x40)
            for { let i := 0 } lt(i, count) { i := add(i, 1) } {
                let elemPtr := add(base, add(0x60, calldataload(add(base, add(0x60, shl(5, i))))))
                let target := calldataload(elemPtr)
                if iszero(target) { target := address() }
                let value := calldataload(add(elemPtr, 0x20))
                let cdLen := calldataload(add(elemPtr, 0x60))
                calldatacopy(ptr, add(elemPtr, 0x80), cdLen)
                if iszero(call(gas(), target, value, ptr, cdLen, 0, 0)) {
                    returndatacopy(0, 0, returndatasize())
                    revert(0, returndatasize())
                }
            }
        }
    }

    function _updateSigner(address newSigner) internal {
        _bunkerStorage().signer = newSigner;
        emit SignerUpdated(newSigner);
    }

    function _updateEmergencySigner(address newEmergencySigner) internal {
        BunkerStorage storage $ = _bunkerStorage();
        $.emergencySigner = newEmergencySigner;
        $.hasEmergency = newEmergencySigner != address(0);
        emit EmergencySignerUpdated(newEmergencySigner);
    }
}
