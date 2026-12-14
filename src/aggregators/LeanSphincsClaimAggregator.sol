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

        _buildSortedStatement(claims, stDst, scratch);

        address verifier = address(AGGREGATE_VERIFIER);
        bytes4 sel = ILeanSphincsAggregateVerifier.verifyAggregate.selector;
        bool valid;
        assembly ("memory-safe") {
            mstore(ptr, sel)
            mstore(add(ptr, 0x04), 0x40)
            mstore(add(ptr, 0x24), add(0x60, paddedSt))
            mstore(add(ptr, 0x44), stLen)
            // Zero-pad trailing bytes of statement before writing proof length.
            let stRem := and(stLen, 31)
            if stRem {
                let tailPos := add(stDst, sub(stLen, stRem))
                let keepMask := not(sub(shl(mul(sub(32, stRem), 8), 1), 1))
                mstore(tailPos, and(mload(tailPos), keepMask))
            }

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

        if (count <= 32) {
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
                    recEnd := add(recEnd, 68)
                }
            }
            if (dup) revert DuplicateOperation();
            return;
        }

        // General O(N log N) path for 33..1024 claims.
        bytes32[] memory digests = new bytes32[](count);
        assembly ("memory-safe") {
            let mask4 := 0xffffffff00000000000000000000000000000000000000000000000000000000
            let cPtr := claims.offset
            let dPtr := add(digests, 32)
            let rPtr := dst
            let cEnd := add(cPtr, mul(count, 0x60))
            mstore(0x00, typeHash)
            for {} lt(cPtr, cEnd) {
                cPtr := add(cPtr, 0x60)
                dPtr := add(dPtr, 32)
                rPtr := add(rPtr, 68)
            } {
                mstore(0x20, calldataload(add(cPtr, 0x40)))
                let digest := keccak256(0x00, 0x40)
                mstore(dPtr, digest)
                mstore(rPtr, calldataload(cPtr))
                mstore(add(rPtr, 32), and(calldataload(add(cPtr, 0x20)), mask4))
                mstore(add(rPtr, 36), digest)
            }
        }
        if (LibSort.hasDuplicate(digests)) revert DuplicateOperation();

        unchecked {
            for (uint256 i = count >> 1; i > 0; --i) {
                _siftDownStatement(dst, i - 1, count);
            }
            for (uint256 end = count - 1; end > 0; --end) {
                _swapRecord(dst, 0, end);
                _siftDownStatement(dst, 0, end);
            }
        }
    }

    function _siftDownStatement(uint256 base, uint256 parent, uint256 end) private pure {
        assembly ("memory-safe") {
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

    function _swapRecord(uint256 base, uint256 a, uint256 b) private pure {
        assembly ("memory-safe") {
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
