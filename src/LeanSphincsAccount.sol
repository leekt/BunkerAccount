// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {AccountBase} from "./AccountBase.sol";
import {
    ACCOUNT_BASE_STORAGE_SLOT,
    LEAN_SPHINCS_ACCOUNT_STORAGE_SLOT,
    LEAN_SPHINCS_PUBLIC_KEY_BYTES,
    LEAN_SPHINCS_SIGNATURE_BYTES
} from "./Constants.sol";
import {ILeanSphincs} from "kernel-7579-plugins/interfaces/ILeanSphincs.sol";
import {PackedUserOperation} from "@openzeppelin/contracts/interfaces/IERC4337.sol";
import {ERC4337Utils} from "@openzeppelin/contracts/account/utils/ERC4337Utils.sol";

/// @notice Standalone ERC-4337 v0.9 + ERC-7821 + ERC-1271 leanSPHINCS smart account built on `AccountBase`
/// matching Ethereum's finalized leanSPHINCS specification (`ethereum/lean-sphincs` commit `164608f`:
/// `leanSPHINCS:n18:h5.5.18:k16a10w16v36T340`).
/// @dev In `AuthMode.Primary`, signs canonical EntryPoint `userOpHash` and ERC-1271 message hashes (zero-padded to
/// 36 bytes: `m0 = hash`, `m1 = bytes32(0)`) with stateless 5,646-byte leanSPHINCS signatures verified directly by
/// `ILeanSphincs` (`LeanSphincs.sol`, zero wrapper hop).
/// The 36-byte public key (`P(18) || root(18)`) and 20-byte verifier address pack cleanly into 2 ERC-7201 storage slots.
/// Can also transition to `AuthMode.ERC7913` via `migrateToERC7913` without upgrading the implementation.
contract LeanSphincsAccount is AccountBase {
    /// @custom:storage-location erc7201:bunker.storage.LeanSphincsAccount
    struct LeanSphincsStorage {
        /// @dev Slot +0: bytes 0..31 of the 36-byte public key (`P[0..17] || root[0..13]`)
        bytes32 pkWord0;
        /// @dev Slot +1 (packed: 160 + 32 = 192 bits): verifier address + trailing 4 bytes of public key (`root[14..17]`)
        ILeanSphincs verifier;
        bytes4 pkTail;
    }

    error InvalidPublicKey();
    error InvalidVerifier();

    event PublicKeyUpdated(bytes publicKey);
    event VerifierUpdated(address indexed verifier);

    function initialize(bytes calldata _publicKey, address _verifier) external initializer {
        _checkInitializer();
        _validatePublicKey(_publicKey);
        require(_verifier != address(0) && _verifier.code.length > 0, InvalidVerifier());
        _setPublicKey(_publicKey);
        _setVerifier(_verifier);
    }

    /// @notice Fast-path `validateUserOp` skipping Solidity's full `PackedUserOperation` ABI struct decoding in Primary mode.
    function validateUserOp(PackedUserOperation calldata userOp, bytes32 userOpHash, uint256 missingAccountFunds)
        public
        override
        returns (uint256 validationData)
    {
        if (msg.sender != address(ERC4337Utils.ENTRYPOINT_V09)) {
            revert AccountUnauthorized(msg.sender);
        }
        uint256 packedHeader;
        assembly ("memory-safe") {
            packedHeader := sload(ACCOUNT_BASE_STORAGE_SLOT)
        }
        if (address(uint160(packedHeader)) != address(0)) {
            return super.validateUserOp(userOp, userOpHash, missingAccountFunds);
        }

        bytes4 execSel = this.execute.selector;
        bytes4 verifySel = ILeanSphincs.verify.selector;
        bytes4 invalidCdSel = InvalidCallData.selector;
        assembly ("memory-safe") {
            let opBase := add(4, calldataload(4))
            let cdPtr := add(opBase, calldataload(add(opBase, 0x60)))
            let cdLen := calldataload(cdPtr)
            if or(lt(cdLen, 4), iszero(eq(shr(224, calldataload(add(cdPtr, 32))), shr(224, execSel)))) {
                mstore(0x00, invalidCdSel)
                revert(0x00, 4)
            }
            if missingAccountFunds {
                pop(call(gas(), caller(), missingAccountFunds, 0, 0, 0, 0))
            }

            let sigPtr := add(opBase, calldataload(add(opBase, 0x100)))
            let sigLen := calldataload(sigPtr)
            if iszero(eq(sigLen, 5646)) {
                mstore(0x00, 1)
                return(0x00, 32)
            }

            let w0 := sload(LEAN_SPHINCS_ACCOUNT_STORAGE_SLOT)
            let slot1 := sload(add(LEAN_SPHINCS_ACCOUNT_STORAGE_SLOT, 1))
            let v := and(slot1, 0xffffffffffffffffffffffffffffffffffffffff)
            if iszero(v) {
                mstore(0x00, 1)
                return(0x00, 32)
            }

            let mask18 := 0xffffffffffffffffffffffffffffffffffff0000000000000000000000000000
            let pWord := and(w0, mask18)
            let tailShifted := and(shr(48, slot1), 0x0000000000000000000000000000ffffffff0000000000000000000000000000)
            let rootWord := or(shl(144, w0), tailShifted)
            if iszero(or(pWord, rootWord)) {
                mstore(0x00, 1)
                return(0x00, 32)
            }

            let ptr := mload(0x40)
            mstore(ptr, verifySel)
            mstore(add(ptr, 0x04), pWord)
            mstore(add(ptr, 0x24), rootWord)
            mstore(add(ptr, 0x44), userOpHash)
            mstore(add(ptr, 0x64), 0)
            mstore(add(ptr, 0x84), 0xa0)
            mstore(add(ptr, 0xa4), 5646)
            mstore(add(ptr, 0x16c4), 0)
            calldatacopy(add(ptr, 0xc4), add(sigPtr, 32), 5646)

            let ok := staticcall(gas(), v, ptr, 0x16e4, 0x00, 0x20)
            let valid := and(and(ok, iszero(lt(returndatasize(), 0x20))), eq(mload(0x00), 1))
            mstore(0x00, iszero(valid))
            return(0x00, 32)
        }
    }

    /// @notice Returns the 36-byte leanSPHINCS public key (`P(18) || root(18)`), or empty bytes after ERC-7913 migration.
    function publicKey() public view returns (bytes memory out) {
        LeanSphincsStorage storage $ = _leanSphincsStorage();
        if (address($.verifier) == address(0) && $.pkWord0 == bytes32(0) && $.pkTail == bytes4(0)) return "";
        bytes32 w0 = $.pkWord0;
        bytes4 tail = $.pkTail;
        out = new bytes(LEAN_SPHINCS_PUBLIC_KEY_BYTES);
        assembly ("memory-safe") {
            mstore(add(out, 32), w0)
            mstore(add(out, 64), tail)
        }
    }

    /// @notice Returns the two 18-byte left-aligned `bytes32` words `(P, root)` passed to `ILeanSphincs.verify`.
    function publicKeyParts() public view returns (bytes32 pWord, bytes32 rootWord) {
        LeanSphincsStorage storage $ = _leanSphincsStorage();
        bytes32 w0 = $.pkWord0;
        bytes4 tail = $.pkTail;
        assembly ("memory-safe") {
            let mask18 := 0xffffffffffffffffffffffffffffffffffff0000000000000000000000000000
            pWord := and(w0, mask18)
            // root[0..13] = low 14 bytes of w0 shifted left by 18 bytes (144 bits); root[14..17] = tail shifted right by 14 bytes (112 bits)
            rootWord := or(shl(144, w0), shr(112, tail))
        }
    }

    function verifier() public view returns (address) {
        return address(_leanSphincsStorage().verifier);
    }

    function updatePublicKey(bytes calldata newPublicKey) external onlySelf {
        require(!_isERC7913Mode(), AlreadyMigrated());
        _validatePublicKey(newPublicKey);
        _setPublicKey(newPublicKey);
    }

    function updateVerifier(address newVerifier) external onlySelf {
        require(!_isERC7913Mode(), AlreadyMigrated());
        require(newVerifier != address(0) && newVerifier.code.length > 0, InvalidVerifier());
        _setVerifier(newVerifier);
    }

    /// @dev Terminal transition from direct leanSPHINCS (`AuthMode.Primary`) to `AuthMode.ERC7913`.
    /// Clears `pkWord0`, `pkTail`, and `verifier` so subsequent ops authenticate exclusively via `postBunkerSigner`.
    function migrateToERC7913(bytes calldata newPostBunkerSigner) external onlySelf {
        require(!_isERC7913Mode(), AlreadyMigrated());
        _activateERC7913(newPostBunkerSigner);
        LeanSphincsStorage storage $ = _leanSphincsStorage();
        $.pkWord0 = bytes32(0);
        $.pkTail = bytes4(0);
        $.verifier = ILeanSphincs(address(0));
        emit PublicKeyUpdated("");
        emit VerifierUpdated(address(0));
    }

    function _leanSphincsStorage() internal pure returns (LeanSphincsStorage storage strg) {
        assembly ("memory-safe") {
            strg.slot := LEAN_SPHINCS_ACCOUNT_STORAGE_SLOT
        }
    }

    function _validatePrimarySignature(bytes32 hash, bytes calldata signature)
        internal
        view
        override
        returns (bool valid)
    {
        if (signature.length != LEAN_SPHINCS_SIGNATURE_BYTES) return false;

        bytes32 w0;
        uint256 slot1;
        assembly ("memory-safe") {
            w0 := sload(LEAN_SPHINCS_ACCOUNT_STORAGE_SLOT)
            slot1 := sload(add(LEAN_SPHINCS_ACCOUNT_STORAGE_SLOT, 1))
        }
        // casting to 'uint160' is safe because low 160 bits hold `ILeanSphincs verifier`
        // forge-lint: disable-next-line(unsafe-typecast)
        address v = address(uint160(slot1));
        if (v == address(0)) return false;

        bytes32 pWord;
        bytes32 rootWord;
        assembly ("memory-safe") {
            let mask18 := 0xffffffffffffffffffffffffffffffffffff0000000000000000000000000000
            pWord := and(w0, mask18)
            // `pkTail` (bytes4) sits at bits 160..191 of slot1; `shr(48, ...)` aligns it to bits 112..143 (`root[14..17]`).
            let tailShifted := and(shr(48, slot1), 0x0000000000000000000000000000ffffffff0000000000000000000000000000)
            rootWord := or(shl(144, w0), tailShifted)
        }
        if (pWord == bytes32(0) && rootWord == bytes32(0)) return false;

        // Direct single-copy `staticcall` to `ILeanSphincs.verify(pWord, rootWord, hash, bytes32(0), signature)`.
        bytes4 selector = ILeanSphincs.verify.selector;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, selector)
            mstore(add(ptr, 0x04), pWord)
            mstore(add(ptr, 0x24), rootWord)
            mstore(add(ptr, 0x44), hash)
            mstore(add(ptr, 0x64), 0)
            mstore(add(ptr, 0x84), 0xa0)
            mstore(add(ptr, 0xa4), 5646)
            // Zero-pad the trailing 18 bytes of the last 32-byte word (`0xc4 + 5632 = 0x16c4`; padded = 5664).
            mstore(add(ptr, 0x16c4), 0)
            calldatacopy(add(ptr, 0xc4), signature.offset, 5646)

            let ok := staticcall(gas(), v, ptr, 0x16e4, 0x00, 0x20)
            valid := and(and(ok, iszero(lt(returndatasize(), 0x20))), eq(mload(0x00), 1))
        }
    }

    function _validatePublicKey(bytes calldata pk) internal pure {
        if (pk.length != LEAN_SPHINCS_PUBLIC_KEY_BYTES) revert InvalidPublicKey();
        bytes32 w0;
        bytes4 tail;
        assembly ("memory-safe") {
            w0 := calldataload(pk.offset)
            tail := and(
                calldataload(add(pk.offset, 32)),
                0xffffffff00000000000000000000000000000000000000000000000000000000
            )
        }
        if (w0 == bytes32(0) && tail == bytes4(0)) revert InvalidPublicKey();
    }

    function _setPublicKey(bytes calldata newPublicKey) internal {
        bytes32 w0;
        bytes4 tail;
        assembly ("memory-safe") {
            w0 := calldataload(newPublicKey.offset)
            tail := and(
                calldataload(add(newPublicKey.offset, 32)),
                0xffffffff00000000000000000000000000000000000000000000000000000000
            )
        }
        LeanSphincsStorage storage $ = _leanSphincsStorage();
        $.pkWord0 = w0;
        $.pkTail = tail;
        emit PublicKeyUpdated(newPublicKey);
    }

    function _setVerifier(address newVerifier) internal {
        _leanSphincsStorage().verifier = ILeanSphincs(newVerifier);
        emit VerifierUpdated(newVerifier);
    }
}
