// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ERC7821} from "@openzeppelin/contracts/account/extensions/draft-ERC7821.sol";
import {BATCH_OPDATA_MODE} from "../Constants.sol";

/// @notice Zero-copy ERC-7821 `BATCH_MODE` & `BATCH_OPDATA_MODE` parsing and execution.
library BatchExecutionLib {
    /// @dev Returns true iff `cd` starts with `ERC7821.execute.selector` (`0xe9ae5c53`).
    function hasExecuteSelector(bytes calldata cd) internal pure returns (bool ok) {
        bytes4 expectedSel = ERC7821.execute.selector;
        assembly ("memory-safe") {
            if iszero(lt(cd.length, 4)) {
                ok := eq(and(calldataload(cd.offset), shl(224, 0xffffffff)), expectedSel)
            }
        }
    }

    /// @dev Strictly parses canonical `execute(BATCH_OPDATA_MODE, abi.encode(Execution[] calls, bytes opData))`.
    /// Rejects non-canonical offsets, trailing garbage, out-of-bounds `opData`, or gap bytes when `callsCount == 0`.
    function parseBatchOpData(bytes calldata cd)
        internal
        pure
        returns (bool ok, uint256 callsCount, bytes calldata opData)
    {
        opData = cd[0:0];
        bytes4 expectedSel = ERC7821.execute.selector;
        bytes32 expectedMode = BATCH_OPDATA_MODE;
        assembly ("memory-safe") {
            let len := cd.length
            // Minimum canonical length: 4(sel) + 32(mode) + 32(execOff) + 32(execLen) + 32(callsOff) + 32(opOff) + 32(callsLen) + 32(opLen) = 228
            if iszero(lt(len, 228)) {
                let base := cd.offset
                let selOk := eq(and(calldataload(base), shl(224, 0xffffffff)), expectedSel)
                let modeOk := eq(calldataload(add(base, 4)), expectedMode)
                let execOff := calldataload(add(base, 36))
                let execLen := calldataload(add(base, 68))
                if and(
                    and(selOk, modeOk),
                    and(eq(execOff, 0x40), and(iszero(and(execLen, 31)), eq(execLen, sub(len, 100))))
                ) {
                    let execBase := add(base, 100)
                    let callsOff := calldataload(execBase)
                    let opOff := calldataload(add(execBase, 0x20))
                    if and(
                        eq(callsOff, 0x40),
                        and(iszero(lt(opOff, 0x60)), and(iszero(and(opOff, 31)), iszero(gt(opOff, sub(execLen, 0x20)))))
                    ) {
                        let count := calldataload(add(execBase, 0x40))
                        // If calls is empty, forbid any gap bytes between calls (0x40..0x5f) and opData (0x60).
                        if or(iszero(iszero(count)), eq(opOff, 0x60)) {
                            let opLen := calldataload(add(execBase, opOff))
                            let rem := sub(execLen, add(opOff, 0x20))
                            if iszero(gt(opLen, rem)) {
                                let paddedOp := and(add(opLen, 31), not(31))
                                if eq(paddedOp, rem) {
                                    ok := 1
                                    callsCount := count
                                    opData.offset := add(add(execBase, opOff), 0x20)
                                    opData.length := opLen
                                }
                            }
                        }
                    }
                }
            }
        }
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

                if cdLen { calldatacopy(ptr, cdData, cdLen) }
                if iszero(call(gas(), target, value, ptr, cdLen, 0, 0)) {
                    returndatacopy(0, 0, returndatasize())
                    revert(0, returndatasize())
                }
            }
        }
    }

    /// @dev Zero-copy ERC-7821 `BATCH_OPDATA_MODE` executor validating `abi.encode(Execution[] calls, bytes opData)`
    /// and executing `calls` identically to `executeBatchCalldata`.
    function executeBatchOpDataCalldata(bytes calldata executionData) internal {
        assembly ("memory-safe") {
            let base := executionData.offset
            let totalLen := executionData.length
            if lt(totalLen, 0x80) { revert(0, 0) }
            let callsOff := calldataload(base)
            let opOff := calldataload(add(base, 0x20))
            if or(iszero(eq(callsOff, 0x40)), or(lt(opOff, 0x60), gt(add(opOff, 0x20), totalLen))) { revert(0, 0) }
            let opLen := calldataload(add(base, opOff))
            if gt(opLen, sub(totalLen, add(opOff, 0x20))) { revert(0, 0) }
        }
        executeBatchCalldata(executionData);
    }
}
