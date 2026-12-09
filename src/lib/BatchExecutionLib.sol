// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ERC7821} from "@openzeppelin/contracts/account/extensions/draft-ERC7821.sol";

/// @notice Zero-copy ERC-7821 `BATCH_MODE` execution and canonical dedicated-migration calldata checks.
library BatchExecutionLib {
    /// @dev Standard ERC-7821 single-batch mode without `opData`.
    bytes32 internal constant BATCH_MODE = 0x0100000000000000000000000000000000000000000000000000000000000000;

    /// @dev Exact byte length of canonical empty ERC-7821 batch `execute(BATCH_MODE, abi.encode(new Execution[](0)))`.
    uint256 internal constant DEDICATED_MIGRATION_CALLDATA_LENGTH = 164;

    /// @dev Exact hash of canonical empty ERC-7821 batch `execute(BATCH_MODE, abi.encode(new Execution[](0)))` (164 bytes).
    /// Terminal Bunker -> ERC-7913 migration must be a dedicated operation using this exact no-op calldata.
    bytes32 internal constant DEDICATED_MIGRATION_CALLDATA_HASH = keccak256(
        abi.encodePacked(bytes4(0xe9ae5c53), BATCH_MODE, uint256(0x40), uint256(0x40), uint256(0x20), uint256(0x00))
    );

    /// @dev Returns true iff `cd` starts with `ERC7821.execute.selector` (`0xe9ae5c53`).
    function hasExecuteSelector(bytes calldata cd) internal pure returns (bool ok) {
        bytes4 expectedSel = ERC7821.execute.selector;
        assembly ("memory-safe") {
            if iszero(lt(cd.length, 4)) {
                ok := eq(and(calldataload(cd.offset), shl(224, 0xffffffff)), expectedSel)
            }
        }
    }

    /// @dev Returns true iff `cd` is the exact 164-byte canonical empty ERC-7821 batch.
    function isDedicatedMigrationCallData(bytes calldata cd) internal pure returns (bool) {
        return cd.length == DEDICATED_MIGRATION_CALLDATA_LENGTH && keccak256(cd) == DEDICATED_MIGRATION_CALLDATA_HASH;
    }

    /// @dev Zero-copy ERC-7821 `BATCH_MODE` executor reading `abi.encode(Execution[] calls)` straight from calldata.
    /// Avoids allocating `Execution[] memory` and skips copying `returndata` on success; bubbles full revert data on failure.
    function executeBatchCalldata(bytes calldata executionData) internal {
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
}
