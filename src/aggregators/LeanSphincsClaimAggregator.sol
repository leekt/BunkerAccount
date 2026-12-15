// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {LibSort} from "solady/utils/LibSort.sol";
import {ILeanSphincsAggregateVerifier} from "kernel-7579-plugins/interfaces/ILeanSphincsAggregateVerifier.sol";
import {LeanSphincsEncoding as Encoding} from "kernel-7579-plugins/utils/LeanSphincsEncoding.sol";
import {AuthenticatedClaim, IClaimAggregator} from "../interfaces/IClaimAggregator.sol";

/// @notice Claim-based leanSPHINCS aggregator for EntryPoint v0.9 Patch A (`handleClaimAggregatedOps`) and
/// Compact Chunk Aggregation (`handleCompactBatch` / `verifyAndCommitClaimChunks`).
/// @dev Calls the EXACT SAME `ILeanSphincsAggregateVerifier.verifyAggregate(statement, proof)` with the EXACT SAME
/// canonical 68-byte sorted `(publicKey(36) || digest(32))` statement format as stock `LeanSphincsAggregator`.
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
        uint256 count = claims.length;
        if (count == 0 || count > MAX_BATCH) revert InvalidBatch();
        uint256 prLen = proof.length;
        if (prLen == 0 || prLen > MAX_PROOF_BYTES) revert InvalidProof();

        uint256 stLen = count * CLAIM_BYTES;
        uint256 paddedSt = (stLen + 31) & ~uint256(31);
        uint256 paddedPr = (prLen + 31) & ~uint256(31);
        uint256 ptr;
        uint256 stDst;
        uint256 scratch;
        assembly ("memory-safe") {
            ptr := mload(0x40)
            stDst := add(ptr, 0x64)
            scratch := add(add(0x84, paddedSt), paddedPr)
            scratch := add(ptr, scratch)
            // Reserve staticcall buffer in free memory pointer so any helper allocation stays above it.
            mstore(0x40, scratch)
        }

        address verifier = address(AGGREGATE_VERIFIER);
        bytes4 sel = ILeanSphincsAggregateVerifier.verifyAggregate.selector;
        assembly ("memory-safe") {
            mstore(add(stDst, sub(paddedSt, 32)), 0)
        }
        _buildSortedStatement(claims, stDst, scratch);

        bool valid;
        assembly ("memory-safe") {
            mstore(ptr, sel)
            mstore(add(ptr, 0x04), 0x40)
            mstore(add(ptr, 0x24), add(0x60, paddedSt))
            mstore(add(ptr, 0x44), stLen)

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
        uint256 dst;
        uint256 scratch;
        assembly ("memory-safe") {
            dst := add(statement, 32)
            scratch := mload(0x40)
        }
        _buildSortedStatement(claims, dst, scratch);
    }

    /// @dev Writes canonical sorted 68-byte `(pkWord0 || pkTail || digest)` records directly to `dst`
    /// and rejects duplicate operation digests. Uses single-pass in-place insertion for `count <= 32`
    /// and O(N log N) LibSort + heapsort for larger batches (`33..1024`).
    function _buildSortedStatement(AuthenticatedClaim[] calldata claims, uint256 dst, uint256 scratch) private pure {
        uint256 count = claims.length;
        bytes32 typeHash = Encoding.USER_OP_TYPEHASH;

        if (count == 1) {
            assembly ("memory-safe") {
                let cPtr := claims.offset
                let mask4 := 0xffffffff00000000000000000000000000000000000000000000000000000000
                mstore(0x00, typeHash)
                mstore(0x20, calldataload(add(cPtr, 0x40)))
                let digest := keccak256(0x00, 0x40)
                mstore(dst, calldataload(cPtr))
                mstore(add(dst, 32), and(calldataload(add(cPtr, 0x20)), mask4))
                mstore(add(dst, 36), digest)
            }
            return;
        }

        if (count <= 12) {
            bool dup;
            assembly ("memory-safe") {
                let mask4 := 0xffffffff00000000000000000000000000000000000000000000000000000000
                let cPtr := claims.offset
                let cEnd := add(cPtr, mul(count, 0x60))
                let recEnd := dst
                let dupEnd := scratch
                mstore(0x00, typeHash)

                for {} lt(cPtr, cEnd) { cPtr := add(cPtr, 0x60) } {
                    let w0 := calldataload(cPtr)
                    let tail := and(calldataload(add(cPtr, 0x20)), mask4)
                    mstore(0x20, calldataload(add(cPtr, 0x40)))
                    let digest := keccak256(0x00, 0x40)

                    // Insert digest into sorted scratch[scratch..dupEnd) and check duplicates.
                    let dp := dupEnd
                    for {} gt(dp, scratch) {} {
                        let prevD := mload(sub(dp, 32))
                        if eq(prevD, digest) {
                            dup := 1
                            break
                        }
                        if lt(prevD, digest) { break }
                        mstore(dp, prevD)
                        dp := sub(dp, 32)
                    }
                    if dup { break }
                    mstore(dp, digest)
                    dupEnd := add(dupEnd, 32)

                    // Insert 68-byte record directly into sorted dst[dst..recEnd).
                    let rp := recEnd
                    for {} gt(rp, dst) {} {
                        let prevPtr := sub(rp, 68)
                        let pW0 := mload(prevPtr)
                        if lt(pW0, w0) { break }
                        let pTWord := mload(add(prevPtr, 32))
                        let pD := mload(add(prevPtr, 36))
                        if eq(pW0, w0) {
                            let pT := and(pTWord, mask4)
                            let prevGt := 0
                            switch eq(pT, tail)
                            case 0 { prevGt := gt(pT, tail) }
                            default { prevGt := gt(pD, digest) }
                            if iszero(prevGt) { break }
                        }
                        mstore(rp, pW0)
                        mstore(add(rp, 32), pTWord)
                        mstore(add(rp, 36), pD)
                        rp := prevPtr
                    }
                    mstore(rp, w0)
                    mstore(add(rp, 32), tail)
                    mstore(add(rp, 36), digest)
                    recEnd := add(recEnd, 68)
                }
            }
            if (dup) revert DuplicateOperation();
            return;
        }

        _buildSortedStatementLarge(claims, dst, typeHash);
    }

    function _buildSortedStatementLarge(AuthenticatedClaim[] calldata claims, uint256 dst, bytes32 typeHash)
        private
        pure
    {
        uint256 count = claims.length;
        uint256[] memory keys;
        bytes32[] memory opHashes;
        assembly ("memory-safe") {
            let byteLen := shl(5, count)
            keys := mload(0x40)
            mstore(keys, count)
            opHashes := add(add(keys, 32), byteLen)
            mstore(opHashes, count)
            mstore(0x40, add(add(opHashes, 32), byteLen))
            let cPtr := claims.offset
            let kPtr := add(keys, 32)
            let hPtr := add(opHashes, 32)
            let hiMask := not(0xffff)
            for { let i := 0 } lt(i, count) {
                i := add(i, 1)
                cPtr := add(cPtr, 0x60)
                kPtr := add(kPtr, 32)
                hPtr := add(hPtr, 32)
            } {
                mstore(kPtr, or(and(calldataload(cPtr), hiMask), i))
                mstore(hPtr, calldataload(add(cPtr, 0x40)))
            }
        }
        if (LibSort.hasDuplicate(opHashes)) revert DuplicateOperation();
        LibSort.sort(keys);

        assembly ("memory-safe") {
            let mask4 := 0xffffffff00000000000000000000000000000000000000000000000000000000
            let hiMask := not(0xffff)
            let kPtr := add(keys, 32)
            let cBase := claims.offset
            let rPtr := dst
            let prevHi := 0
            mstore(0x00, typeHash)
            for { let i := 0 } lt(i, count) {
                i := add(i, 1)
                kPtr := add(kPtr, 32)
                rPtr := add(rPtr, 68)
            } {
                let key := mload(kPtr)
                let idx := and(key, 0xffff)
                let hi := and(key, hiMask)
                let cPtr := add(cBase, mul(idx, 0x60))
                let w0 := calldataload(cPtr)
                let tail := and(calldataload(add(cPtr, 0x20)), mask4)
                mstore(0x20, calldataload(add(cPtr, 0x40)))
                let digest := keccak256(0x00, 0x40)

                switch and(gt(i, 0), eq(hi, prevHi))
                case 0 {
                    mstore(rPtr, w0)
                    mstore(add(rPtr, 32), tail)
                    mstore(add(rPtr, 36), digest)
                }
                default {
                    let rp := rPtr
                    for {} gt(rp, dst) {} {
                        let prevPtr := sub(rp, 68)
                        let pW0 := mload(prevPtr)
                        if iszero(eq(and(pW0, hiMask), hi)) { break }
                        let pT := and(mload(add(prevPtr, 32)), mask4)
                        let pD := mload(add(prevPtr, 36))
                        let prevGt := 0
                        switch eq(pW0, w0)
                        case 0 { prevGt := gt(pW0, w0) }
                        default {
                            switch eq(pT, tail)
                            case 0 { prevGt := gt(pT, tail) }
                            default { prevGt := gt(pD, digest) }
                        }
                        if iszero(prevGt) { break }
                        mstore(rp, pW0)
                        mstore(add(rp, 32), pT)
                        mstore(add(rp, 36), pD)
                        rp := prevPtr
                    }
                    mstore(rp, w0)
                    mstore(add(rp, 32), tail)
                    mstore(add(rp, 36), digest)
                }
                prevHi := hi
            }
        }
    }
}
