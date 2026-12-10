// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {LibSort} from "solady/utils/LibSort.sol";
import {ILeanSphincsAggregateVerifier} from "kernel-7579-plugins/interfaces/ILeanSphincsAggregateVerifier.sol";
import {LeanSphincsEncoding as Encoding} from "kernel-7579-plugins/utils/LeanSphincsEncoding.sol";
import {AuthenticatedClaim, IClaimAggregator} from "../interfaces/IClaimAggregator.sol";

/// @notice Claim-based leanSPHINCS aggregator for EntryPoint v0.9 Patch A (`handleClaimAggregatedOps`) and
/// Compact Chunk Aggregation (`handleCompactAggregatedOps` / `verifyAndCommitClaimChunks`).
/// @dev Calls the EXACT SAME `ILeanSphincsAggregateVerifier.verifyAggregate(statement, proof)` with the EXACT SAME
/// canonical 68-byte sorted `(publicKey(36) || digest(32))` statement format as stock `LeanSphincsAggregator`,
/// isolating the EntryPoint change cleanly.
contract LeanSphincsClaimAggregator is IClaimAggregator {
    uint256 public constant MAX_BATCH = 1024;
    uint256 public constant MAX_PROOF_BYTES = 1024 * 1024;
    uint256 public constant CLAIM_BYTES = 68;

    ILeanSphincsAggregateVerifier public immutable AGGREGATE_VERIFIER;

    error InvalidConfiguration();
    error InvalidBatch();
    error DuplicateOperation();
    error InvalidProof();

    constructor(ILeanSphincsAggregateVerifier aggregateVerifier) {
        if (address(aggregateVerifier).code.length == 0) revert InvalidConfiguration();
        AGGREGATE_VERIFIER = aggregateVerifier;
    }

    /// @inheritdoc IClaimAggregator
    function validateClaims(AuthenticatedClaim[] calldata claims, bytes calldata proof) external view override {
        if (proof.length == 0 || proof.length > MAX_PROOF_BYTES) revert InvalidProof();
        bytes memory statement = statementFor(claims);
        address verifier = address(AGGREGATE_VERIFIER);
        bytes4 sel = ILeanSphincsAggregateVerifier.verifyAggregate.selector;
        bool valid;
        assembly ("memory-safe") {
            let stLen := mload(statement)
            let paddedSt := and(add(stLen, 31), not(31))
            let prLen := proof.length
            let paddedPr := and(add(prLen, 31), not(31))

            let ptr := mload(0x40)
            mstore(ptr, sel)
            mstore(add(ptr, 0x04), 0x40)
            mstore(add(ptr, 0x24), add(0x60, paddedSt))
            mstore(add(ptr, 0x44), stLen)
            let stDst := add(ptr, 0x64)
            let stRem := and(stLen, 31)
            if stRem { mstore(add(stDst, sub(stLen, stRem)), 0) }
            mcopy(stDst, add(statement, 32), stLen)

            let prLenPos := add(stDst, paddedSt)
            mstore(prLenPos, prLen)
            let prDst := add(prLenPos, 0x20)
            let prRem := and(prLen, 31)
            if prRem { mstore(add(prDst, sub(prLen, prRem)), 0) }
            calldatacopy(prDst, proof.offset, prLen)

            let ok := staticcall(gas(), verifier, ptr, add(add(0x84, paddedSt), paddedPr), 0x00, 0x20)
            valid := and(and(ok, iszero(lt(returndatasize(), 0x20))), eq(mload(0x00), 1))
        }
        if (!valid) revert InvalidProof();
    }

    /// @notice Canonical 68-byte-per-claim sorted verifier statement `(pkWord0(32) || pkTail(4) || digest(32))`
    /// matching stock `LeanSphincsAggregator.claimsFor()` byte-for-byte.
    function statementFor(AuthenticatedClaim[] calldata claims) public pure returns (bytes memory statement) {
        uint256 count = claims.length;
        if (count == 0 || count > MAX_BATCH) revert InvalidBatch();

        statement = new bytes(CLAIM_BYTES * count);

        if (count == 1) {
            bytes32 pkWord0 = claims[0].pkWord0;
            bytes4 pkTail = claims[0].pkTail;
            bytes32 digest = Encoding.userOpDigest(claims[0].userOpHash);
            assembly ("memory-safe") {
                let record := add(statement, 32)
                mstore(record, pkWord0)
                mstore(add(record, 32), pkTail)
                mstore(add(record, 36), digest)
            }
            return statement;
        }

        bytes32[] memory digests = new bytes32[](count);
        for (uint256 i; i < count;) {
            bytes32 pkWord0 = claims[i].pkWord0;
            bytes4 pkTail = claims[i].pkTail;
            bytes32 digest = Encoding.userOpDigest(claims[i].userOpHash);
            assembly ("memory-safe") {
                mstore(add(add(digests, 32), shl(5, i)), digest)
                let record := add(add(statement, 32), mul(i, 68))
                mstore(record, pkWord0)
                mstore(add(record, 32), pkTail)
                mstore(add(record, 36), digest)
            }
            unchecked {
                ++i;
            }
        }
        if (LibSort.hasDuplicate(digests)) revert DuplicateOperation();

        unchecked {
            for (uint256 i = count >> 1; i > 0; --i) {
                _siftDownStatement(statement, i - 1, count);
            }
            for (uint256 end = count - 1; end > 0; --end) {
                _swapRecord(statement, 0, end);
                _siftDownStatement(statement, 0, end);
            }
        }
    }

    function _siftDownStatement(bytes memory statement, uint256 parent, uint256 end) private pure {
        assembly ("memory-safe") {
            let base := add(statement, 32)
            let mask4 := 0xffffffff00000000000000000000000000000000000000000000000000000000
            for {} 1 {} {
                let child := add(shl(1, parent), 1)
                if iszero(lt(child, end)) { break }

                let cPtr := add(base, mul(child, 68))
                let cW0 := mload(cPtr)
                let cT := and(mload(add(cPtr, 32)), mask4)
                let cD := mload(add(cPtr, 36))

                let right := add(child, 1)
                if lt(right, end) {
                    let rPtr := add(cPtr, 68)
                    let rW0 := mload(rPtr)
                    let rT := and(mload(add(rPtr, 32)), mask4)
                    let rD := mload(add(rPtr, 36))
                    let childLtRight := 0
                    switch eq(cW0, rW0)
                    case 0 { childLtRight := lt(cW0, rW0) }
                    default {
                        switch eq(cT, rT)
                        case 0 { childLtRight := lt(cT, rT) }
                        default { childLtRight := lt(cD, rD) }
                    }
                    if childLtRight {
                        child := right
                        cPtr := rPtr
                        cW0 := rW0
                        cT := rT
                        cD := rD
                    }
                }

                let pPtr := add(base, mul(parent, 68))
                let pW0 := mload(pPtr)
                let pT := and(mload(add(pPtr, 32)), mask4)
                let pD := mload(add(pPtr, 36))
                let parentLtChild := 0
                switch eq(pW0, cW0)
                case 0 { parentLtChild := lt(pW0, cW0) }
                default {
                    switch eq(pT, cT)
                    case 0 { parentLtChild := lt(pT, cT) }
                    default { parentLtChild := lt(pD, cD) }
                }
                if iszero(parentLtChild) { break }

                mstore(pPtr, cW0)
                mstore(add(pPtr, 32), cT)
                mstore(add(pPtr, 36), cD)
                mstore(cPtr, pW0)
                mstore(add(cPtr, 32), pT)
                mstore(add(cPtr, 36), pD)

                parent := child
            }
        }
    }

    function _swapRecord(bytes memory statement, uint256 a, uint256 b) private pure {
        assembly ("memory-safe") {
            let base := add(statement, 32)
            let mask4 := 0xffffffff00000000000000000000000000000000000000000000000000000000
            let aPtr := add(base, mul(a, 68))
            let bPtr := add(base, mul(b, 68))
            let aW0 := mload(aPtr)
            let aT := and(mload(add(aPtr, 32)), mask4)
            let aD := mload(add(aPtr, 36))
            let bW0 := mload(bPtr)
            let bT := and(mload(add(bPtr, 32)), mask4)
            let bD := mload(add(bPtr, 36))
            mstore(aPtr, bW0)
            mstore(add(aPtr, 32), bT)
            mstore(add(aPtr, 36), bD)
            mstore(bPtr, aW0)
            mstore(add(bPtr, 32), aT)
            mstore(add(bPtr, 36), aD)
        }
    }
}
