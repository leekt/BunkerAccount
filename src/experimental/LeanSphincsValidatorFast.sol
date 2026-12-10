// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ILeanSphincs} from "kernel-7579-plugins/interfaces/ILeanSphincs.sol";
import {LeanSphincsEncoding as Encoding} from "kernel-7579-plugins/utils/LeanSphincsEncoding.sol";

/// @notice Optimized ERC-7579 Type 1 validator wrapping an external `ILeanSphincs` verifier (e.g. upstream
/// Solidity `LeanSphincs.sol` @ 164608f).
/// @dev Optimizations over stock `LeanSphincsValidator`:
/// 1. 1-slot ERC-7562-associated storage (`bytes32 pkHash = keccak256(pk36)`) instead of 2 slots (`pkWord0` + `pkTail/installed`),
///    cutting 1 cold `SLOAD` (-2,100 gas) per UserOp and 1 `SSTORE` (-20,000 gas) on install.
/// 2. Direct calldata parsing of `validateUserOp(PackedUserOperation, bytes32)` via `fallback()`, skipping Solidity's
///    full-struct ABI validation (~80 `JUMPI`s / ~1,600 gas) since only `op.sender`, `op.nonce`, `op.signature`, and
///    `userOpHash` are read.
contract LeanSphincsValidatorFast {
    mapping(address account => bytes32 pkHash) private _pkHash;

    ILeanSphincs public immutable VERIFIER;
    address public immutable AGGREGATOR;

    error InvalidConfiguration();
    error InvalidKeyData();
    error KeyAlreadyInstalled();
    error UnexpectedKey();

    bytes4 private constant SEL_VALIDATE_USER_OP = 0x97003203; // validateUserOp((address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes),bytes32)
    bytes4 private constant SEL_ON_INSTALL = 0x6d61fe70;
    bytes4 private constant SEL_ON_UNINSTALL = 0x8a91b0e3;
    bytes4 private constant SEL_IS_MODULE_TYPE = 0xecd05961;
    bytes4 private constant SEL_IS_INITIALIZED = 0xd60b347f;
    bytes4 private constant SEL_IS_VALID_SIG = 0xf551e2ee; // isValidSignatureWithSender(address,bytes32,bytes)

    constructor(ILeanSphincs verifier, address aggregator) {
        if (address(verifier).code.length == 0 || (aggregator != address(0) && aggregator.code.length == 0)) {
            revert InvalidConfiguration();
        }
        VERIFIER = verifier;
        AGGREGATOR = aggregator;
    }

    function onInstall(bytes calldata data) external payable {
        if (_pkHash[msg.sender] != bytes32(0)) revert KeyAlreadyInstalled();
        if (data.length != Encoding.PUBLIC_KEY_SIZE) revert InvalidKeyData();
        _pkHash[msg.sender] = keccak256(data);
    }

    function onUninstall(bytes calldata data) external payable {
        if (data.length != 0) revert InvalidKeyData();
        if (_pkHash[msg.sender] == bytes32(0)) revert UnexpectedKey();
        delete _pkHash[msg.sender];
    }

    function isModuleType(uint256 moduleTypeId) external pure returns (bool) {
        return moduleTypeId == 1;
    }

    function isInitialized(address account) external view returns (bool) {
        return _pkHash[account] != bytes32(0);
    }

    function pkHashOf(address account) external view returns (bytes32) {
        return _pkHash[account];
    }

    function isValidSignatureWithSender(address, bytes32 hash, bytes calldata signature)
        external
        view
        returns (bytes4)
    {
        bytes32 stored = _pkHash[msg.sender];
        if (stored == bytes32(0) || signature.length != Encoding.HEADER_SIZE + Encoding.SIGNATURE_SIZE) {
            return 0xffffffff;
        }
        if (bytes3(signature[0:3]) != Encoding.PROFILE || uint8(signature[3]) != Encoding.DIRECT) {
            return 0xffffffff;
        }
        if (keccak256(signature[4:40]) != stored) return 0xffffffff;
        (bytes32 w0, bytes4 tail) = Encoding.parsePublicKey(signature[4:40]);
        return _verifyDirect(w0, tail, Encoding.kernelDigest(msg.sender, hash), signature[40:])
            ? bytes4(0x1626ba7e)
            : bytes4(0xffffffff);
    }

    /// @dev Fast-path assembly dispatch for `validateUserOp(PackedUserOperation calldata op, bytes32 userOpHash)`.
    fallback() external payable {
        address target = address(VERIFIER);
        address agg = AGGREGATOR;
        bytes32 typeHash = Encoding.USER_OP_TYPEHASH;
        bytes4 verifySel = ILeanSphincs.verify.selector;

        assembly ("memory-safe") {
            let sel := shr(224, calldataload(0))
            if iszero(eq(sel, 0x97003203)) { revert(0, 0) }
            // Head: [0x04: op_rel_offset] [0x24: userOpHash]
            let opBase := add(4, calldataload(4))
            let sender := and(calldataload(opBase), 0xffffffffffffffffffffffffffffffffffffffff)
            if iszero(eq(caller(), sender)) {
                mstore(0, 1)
                return(0, 32)
            }
            // Signature field is index 8 in PackedUserOperation tuple -> offset at opBase + 0x100
            let sigPtr := add(opBase, calldataload(add(opBase, 0x100)))
            let sigLen := calldataload(sigPtr)
            let sigOff := add(sigPtr, 32)

            if lt(sigLen, 40) {
                mstore(0, 1)
                return(0, 32)
            }
            let w0 := calldataload(sigOff)
            if iszero(eq(shr(232, w0), 0x4c0201)) {
                mstore(0, 1)
                return(0, 32)
            }
            let mode := byte(3, w0)
            let validLen := or(and(eq(mode, 2), eq(sigLen, 40)), and(lt(mode, 2), eq(sigLen, 5686)))
            if iszero(validLen) {
                mstore(0, 1)
                return(0, 32)
            }

            // Single SLOAD of _pkHash[sender] (mapping at slot 0)
            mstore(0x00, sender)
            mstore(0x20, 0)
            let stored := sload(keccak256(0x00, 0x40))
            if iszero(stored) {
                mstore(0, 1)
                return(0, 32)
            }

            // Hash 36-byte public key from calldata directly into scratch [0x00..0x24]
            let pkW0 := calldataload(add(sigOff, 4))
            let pkTail := and(
                calldataload(add(sigOff, 36)),
                0xffffffff00000000000000000000000000000000000000000000000000000000
            )
            mstore(0x00, pkW0)
            mstore(0x20, pkTail)
            if iszero(eq(keccak256(0x00, 36), stored)) {
                mstore(0, 1)
                return(0, 32)
            }

            let nonceMode := shr(248, calldataload(add(opBase, 0x20)))
            if iszero(mode) {
                // DIRECT mode
                if and(iszero(iszero(nonceMode)), iszero(eq(nonceMode, 0x08))) {
                    mstore(0, 1)
                    return(0, 32)
                }
                // Compute userOpDigest = keccak256(USER_OP_TYPEHASH || userOpHash)
                mstore(0x00, typeHash)
                mstore(0x20, calldataload(0x24))
                let digest := keccak256(0x00, 0x40)

                let mask18 := 0xffffffffffffffffffffffffffffffffffff0000000000000000000000000000
                let pWord := and(pkW0, mask18)
                let rootWord := or(shl(144, pkW0), shr(112, pkTail))

                let ptr := mload(0x40)
                mstore(ptr, verifySel)
                mstore(add(ptr, 0x04), pWord)
                mstore(add(ptr, 0x24), rootWord)
                mstore(add(ptr, 0x44), digest)
                mstore(add(ptr, 0x64), 0)
                mstore(add(ptr, 0x84), 0xa0)
                mstore(add(ptr, 0xa4), 5646)
                mstore(add(ptr, 0x16c4), 0)
                calldatacopy(add(ptr, 0xc4), add(sigOff, 40), 5646)

                let ok := staticcall(gas(), target, ptr, 0x16e4, 0x00, 0x20)
                let valid := and(and(ok, iszero(lt(returndatasize(), 0x20))), eq(mload(0x00), 1))
                mstore(0x00, iszero(valid))
                return(0x00, 0x20)
            }

            // Aggregated mode (ORIGINAL or COMPACT)
            if or(iszero(iszero(nonceMode)), iszero(agg)) {
                mstore(0, 1)
                return(0, 32)
            }
            mstore(0, agg)
            return(0, 32)
        }
    }

    function _verifyDirect(bytes32 pkWord0, bytes4 pkTail, bytes32 digest, bytes calldata sig)
        internal
        view
        returns (bool valid)
    {
        if (sig.length != Encoding.SIGNATURE_SIZE) return false;
        (bytes32 pWord, bytes32 rootWord) = Encoding.splitPublicKey(pkWord0, pkTail);
        address target = address(VERIFIER);
        bytes4 verifySel = ILeanSphincs.verify.selector;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, verifySel)
            mstore(add(ptr, 0x04), pWord)
            mstore(add(ptr, 0x24), rootWord)
            mstore(add(ptr, 0x44), digest)
            mstore(add(ptr, 0x64), 0)
            mstore(add(ptr, 0x84), 0xa0)
            mstore(add(ptr, 0xa4), 5646)
            mstore(add(ptr, 0x16c4), 0)
            calldatacopy(add(ptr, 0xc4), sig.offset, 5646)

            let ok := staticcall(gas(), target, ptr, 0x16e4, 0x00, 0x20)
            valid := and(and(ok, iszero(lt(returndatasize(), 0x20))), eq(mload(0x00), 1))
        }
    }
}
