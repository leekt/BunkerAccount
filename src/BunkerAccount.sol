// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {AccountBase} from "./AccountBase.sol";
import {BUNKER_ACCOUNT_STORAGE_SLOT} from "./Constants.sol";
import {BatchExecutionLib} from "./lib/BatchExecutionLib.sol";
import {ECDSALib} from "./lib/ECDSALib.sol";
import {PackedUserOperation} from "@openzeppelin/contracts/interfaces/IERC4337.sol";
import {ERC4337Utils} from "@openzeppelin/contracts/account/utils/ERC4337Utils.sol";

/// @notice ERC-4337 v0.9 + ERC-7821 Bunker Mode smart account built on `AccountBase`.
/// @dev In `AuthMode.Primary` (Bunker Mode):
/// - The account holds up to **2 independent rotating ECDSA signers** (`slot 0` and optional `slot 1`). There is no
///   special non-rotating emergency role: either registered signer can independently authorize UserOps and rotates
///   itself whenever used.
/// - `userOp.nonce` is strictly for the **signing address** being spent (`uint256(uint160(signingAddr)) << 64`,
///   sequence 0, high 32 bits 0) — never a mode flag. EntryPoint v0.9 enforces and consumes sequence 0 for
///   `signingAddr`, guaranteeing on-chain that no ECDSA public key can ever authorize two accepted UserOps.
/// - The account checks that `signingAddr` is one of its registered signers (`slot 0` or `slot 1`) and verifies
///   `userOp.signature` (strictly 65 bytes) directly over EntryPoint's canonical `userOpHash` (no EIP-712 wrapper,
///   no suffix in `userOp.signature`).
/// - `userOp.callData` is canonical ERC-7821 `execute(BATCH_OPDATA_MODE, abi.encode(calls, nextAuth))`:
///   * `nextAuth.length == 20`: rotates the signing slot (`slot 0` or `slot 1`) to `address(bytes20(nextAuth))`
///     (rejecting zero or either currently active signer); may accompany arbitrary `calls`.
///   * `nextAuth.length > 20`: dedicated terminal transition to `AuthMode.ERC7913` (`verifier(20) || non-empty key`);
///     requires `calls.length == 0` and permanently clears both Bunker signers.
///   * `nextAuth.length < 20` or non-canonical `BATCH_OPDATA_MODE`: reverts `InvalidNextAuth`.
/// - ERC-1271 is approved-hash-only in Bunker Mode (`_validatePrimarySignature` returns `false`).
contract BunkerAccount is AccountBase {
    /// @custom:storage-location erc7201:bunker.storage.BunkerAccount
    struct BunkerStorage {
        /// @dev Slot +0: primary active rotating ECDSA signer (cleared to address(0) on ERC-7913 migration)
        address signer0;
        /// @dev packed in Slot +0 alongside `signer0`; skips cold SLOAD of `signer1` when slot 1 is unset
        bool hasSigner1;
        /// @dev Slot +1: optional second independent rotating ECDSA signer (cleared to address(0) on ERC-7913 migration)
        address signer1;
    }

    error InvalidNewSigner();
    error InvalidSignerSlot();
    error InvalidNextAuth();
    error InvalidMigrationCallData();
    error InvalidNonce();

    event SignerUpdated(uint8 indexed slot, address indexed newSigner);

    /// @dev Initializes the account in Bunker Mode with primary `_signer0` (required) and optional independent
    /// rotating `_signer1` (`address(0)` to start with a single signer).
    /// Guarded by `_checkInitializer()` against EIP-7702 front-running.
    function initialize(address _signer0, address _signer1) external initializer {
        _checkInitializer();
        require(_signer0 != address(0) && _signer1 != _signer0, InvalidNewSigner());
        _setSlot(0, _signer0);
        if (_signer1 != address(0)) {
            _setSlot(1, _signer1);
        }
    }

    /// @dev Returns the active signer in `slot` (`0` or `1`, or `address(0)` if unset/migrated/out-of-range).
    function signer(uint8 slot) public view returns (address) {
        if (slot == 0) return _bunkerStorage().signer0;
        if (slot == 1) return _bunkerStorage().signer1;
        return address(0);
    }

    function signer0() public view returns (address) {
        return _bunkerStorage().signer0;
    }

    function signer1() public view returns (address) {
        return _bunkerStorage().signer1;
    }

    function isRegisteredSigner(address candidate) public view returns (bool) {
        if (candidate == address(0)) return false;
        BunkerStorage storage $ = _bunkerStorage();
        return candidate == $.signer0 || ($.hasSigner1 && candidate == $.signer1);
    }

    /// @dev Encodes the canonical EntryPoint 2D nonce for `signingAddr` (sequence 0, top 32 bits 0).
    function encodeSignerNonce(address signingAddr) public pure returns (uint256) {
        return uint256(uint160(signingAddr)) << 64;
    }

    /// @dev Sets, replaces, or clears (`address(0)`) one of the two Bunker signer slots via self-call during
    /// execution (e.g. using `signer1` to replace a lost `signer0`, or adding/removing a backup signer).
    /// Enforces that at least one signer remains active and that any newly installed signer has unused EntryPoint
    /// nonce sequence 0.
    function setSigner(uint8 slot, address newSigner) external onlySelf {
        require(!_isERC7913Mode(), AlreadyMigrated());
        require(slot < 2, InvalidSignerSlot());

        BunkerStorage storage $ = _bunkerStorage();
        if (newSigner == address(0)) {
            address other = slot == 0 ? $.signer1 : $.signer0;
            require(other != address(0), InvalidNewSigner());
        } else {
            require(newSigner != $.signer0 && newSigner != $.signer1, InvalidNewSigner());
            require(
                uint64(ERC4337Utils.ENTRYPOINT_V09.getNonce(address(this), uint192(uint160(newSigner)))) == 0,
                InvalidNewSigner()
            );
        }
        _setSlot(slot, newSigner);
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
        // `userOp.nonce` strictly identifies the signing address being spent at sequence 0 (no mode bits).
        uint256 nonce = userOp.nonce;
        if ((nonce >> 224) != 0 || uint64(nonce) != 0) revert InvalidNonce();
        // casting to 'uint160' is safe because bits 64..223 hold the 160-bit signing address
        // forge-lint: disable-next-line(unsafe-typecast)
        address signingAddr = address(uint160(nonce >> 64));

        // Single SLOAD of Slot +0 yields both `signer0` (low 160 bits) and `hasSigner1` (bit 160).
        uint256 packed0;
        address s0;
        bool hasSigner1;
        assembly ("memory-safe") {
            packed0 := sload(BUNKER_ACCOUNT_STORAGE_SLOT)
            s0 := and(packed0, 0xffffffffffffffffffffffffffffffffffffffff)
            hasSigner1 := and(shr(160, packed0), 1)
        }

        address s1;
        if (hasSigner1) {
            assembly ("memory-safe") {
                s1 := and(sload(add(BUNKER_ACCOUNT_STORAGE_SLOT, 1)), 0xffffffffffffffffffffffffffffffffffffffff)
            }
        }

        bool isSlot0 = signingAddr != address(0) && signingAddr == s0;
        bool isSlot1 = !isSlot0 && hasSigner1 && signingAddr == s1;
        if (!isSlot0 && !isSlot1) return ERC4337Utils.SIG_VALIDATION_FAILED;

        // Parse transition payload strictly from `execute(BATCH_OPDATA_MODE, abi.encode(calls, nextAuth))`.
        (bool ok, uint256 callsCount, bytes calldata nextAuth) = BatchExecutionLib.parseBatchOpData(userOp.callData);
        if (!ok || nextAuth.length < 20) revert InvalidNextAuth();

        if (nextAuth.length == 20) {
            // Ordinary Bunker rotation of the signing slot (`0` or `1`).
            // NOTE (multichain / off-chain): EntryPoint's nonce invariant prevents any ECDSA key from signing two
            // UserOps on this account, chain, and EntryPoint. Wallets MUST derive disjoint signer streams per chainId
            // and MUST NOT admit keys previously exposed off-chain, on another chain, or in an unfinalized/dropped tx.
            address nextAddr = address(bytes20(nextAuth));
            if (nextAddr == address(0) || nextAddr == s0 || nextAddr == s1) revert InvalidNewSigner();

            if (signature.length != 65 || ECDSALib.recoverCalldata(userOpHash, signature) != signingAddr) {
                return ERC4337Utils.SIG_VALIDATION_FAILED;
            }

            bytes32 signerUpdatedTopic = SignerUpdated.selector;
            if (isSlot0) {
                assembly ("memory-safe") {
                    sstore(
                        BUNKER_ACCOUNT_STORAGE_SLOT,
                        or(and(packed0, not(0xffffffffffffffffffffffffffffffffffffffff)), nextAddr)
                    )
                    log3(0x00, 0x00, signerUpdatedTopic, 0, nextAddr)
                }
            } else {
                assembly ("memory-safe") {
                    sstore(add(BUNKER_ACCOUNT_STORAGE_SLOT, 1), nextAddr)
                    log3(0x00, 0x00, signerUpdatedTopic, 1, nextAddr)
                }
            }
        } else {
            // Dedicated terminal Bunker-to-ERC-7913 transition (`calls` must be empty; clears both Bunker signers).
            if (callsCount != 0) revert InvalidMigrationCallData();
            _checkPostBunkerSigner(nextAuth);

            if (signature.length != 65 || ECDSALib.recoverCalldata(userOpHash, signature) != signingAddr) {
                return ERC4337Utils.SIG_VALIDATION_FAILED;
            }

            _activateERC7913(nextAuth);
            // Single SSTORE clears both `signer0` and `hasSigner1`; clear Slot +1 only when `hasSigner1`.
            bytes32 signerUpdatedTopic = SignerUpdated.selector;
            assembly ("memory-safe") {
                sstore(BUNKER_ACCOUNT_STORAGE_SLOT, 0)
            }
            if (s0 != address(0)) {
                assembly ("memory-safe") {
                    log3(0x00, 0x00, signerUpdatedTopic, 0, 0)
                }
            }
            if (hasSigner1) {
                assembly ("memory-safe") {
                    sstore(add(BUNKER_ACCOUNT_STORAGE_SLOT, 1), 0)
                    log3(0x00, 0x00, signerUpdatedTopic, 1, 0)
                }
            }
        }

        return ERC4337Utils.SIG_VALIDATION_SUCCESS;
    }

    /// @dev Bunker Mode rejects off-chain ECDSA ERC-1271 signatures so pubkeys are never exposed outside a UserOp.
    function _validatePrimarySignature(bytes32, bytes calldata) internal pure override returns (bool) {
        return false;
    }

    function _setSlot(uint8 slot, address newSigner) internal {
        BunkerStorage storage $ = _bunkerStorage();
        if (slot == 0) {
            $.signer0 = newSigner;
        } else {
            $.signer1 = newSigner;
            $.hasSigner1 = newSigner != address(0);
        }
        emit SignerUpdated(slot, newSigner);
    }
}
