// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @dev Each opening contains BE-u32 leaf scalars followed by 30-byte sibling
/// encodings. Keccak digests retain their first 30 bytes and zero the last two.
library LeanVmMerkle {
    uint256 internal constant MODULUS = 2_130_706_433;
    uint256 internal constant DIGEST_MASK = type(uint256).max << 16;

    /// @dev The batch contains full rows at sorted unique query indices, followed
    /// by 30-byte sibling digests in bottom-up, left-to-right frontier order.
    function openBatch(
        bytes calldata proof,
        uint256 offset,
        uint256 leafScalars,
        uint256 height,
        uint256[] calldata indices,
        bytes32 expectedRoot
    ) internal pure returns (uint256[] memory leafOffsets, uint256 nextOffset) {
        uint256 n = indices.length;
        require(height < 31, "MERKLE_INDEX");
        require(n != 0, "MERKLE_EMPTY");
        require((uint256(expectedRoot) & 0xffff) == 0, "ROOT_DIGEST");
        leafOffsets = new uint256[](n);
        uint256 scratchStart;
        assembly ("memory-safe") { scratchStart := mload(0x40) }
        (uint256[] memory sorted, uint256 unique) = _sortedUniqueCalldata(height, indices);
        uint256 rowBytes = leafScalars << 2;
        assembly ("memory-safe") {
            let sortedData := add(sorted, 32)
            let outData := add(leafOffsets, 32)
            let idxBase := indices.offset
            for { let i := 0 } lt(i, n) { i := add(i, 1) } {
                let target := calldataload(add(idxBase, shl(5, i)))
                let low := 0
                let high := unique
                for { } lt(low, high) { } {
                    let mid := shr(1, add(low, high))
                    switch lt(mload(add(sortedData, shl(5, mid))), target)
                    case 1 { low := add(mid, 1) }
                    default { high := mid }
                }
                mstore(add(outData, shl(5, i)), add(offset, mul(low, rowBytes)))
            }
        }
        bytes32[] memory hashes = new bytes32[](unique);
        nextOffset = _openCanonicalBatch(
            proof, offset, leafScalars, height, sorted, hashes, unique, expectedRoot
        );
        assembly ("memory-safe") { mstore(0x40, scratchStart) }
    }

    /// @dev Three roots share one sorted query set and one node frontier.
    function openThreeBatches(
        bytes calldata proof,
        uint256 offset,
        uint256 leafScalars,
        uint256 height,
        uint256[] calldata indices,
        bytes32[3] calldata roots
    ) internal pure returns (uint256[] memory rowNumbers, uint256 batchBytes, uint256 nextOffset) {
        uint256 n = indices.length;
        require(height < 31, "MERKLE_INDEX");
        require(n != 0, "MERKLE_EMPTY");
        require(
            ((uint256(roots[0]) | uint256(roots[1]) | uint256(roots[2])) & 0xffff) == 0,
            "ROOT_DIGEST"
        );
        rowNumbers = new uint256[](n);
        uint256 scratchStart;
        assembly ("memory-safe") { scratchStart := mload(0x40) }
        (uint256[] memory nodes, uint256 unique) = _sortedUniqueCalldata(height, indices);
        uint256 internalNodes = height;
        assembly ("memory-safe") {
            let nodeData := add(nodes, 32)
            let prev := mload(nodeData)
            for { let i := 1 } lt(i, unique) { i := add(i, 1) } {
                let cur := mload(add(nodeData, shl(5, i)))
                let x := xor(cur, prev)
                prev := cur
                let highest := 0
                if gt(x, 0xffff) {
                    x := shr(16, x)
                    highest := 16
                }
                if gt(x, 0xff) {
                    x := shr(8, x)
                    highest := add(highest, 8)
                }
                if gt(x, 0xf) {
                    x := shr(4, x)
                    highest := add(highest, 4)
                }
                if gt(x, 3) {
                    x := shr(2, x)
                    highest := add(highest, 2)
                }
                if gt(x, 1) { highest := add(highest, 1) }
                internalNodes := add(internalNodes, highest)
            }
            let outData := add(rowNumbers, 32)
            let idxBase := indices.offset
            for { let i := 0 } lt(i, n) { i := add(i, 1) } {
                let target := calldataload(add(idxBase, shl(5, i)))
                let low := 0
                let high := unique
                for { } lt(low, high) { } {
                    let mid := shr(1, add(low, high))
                    switch lt(mload(add(nodeData, shl(5, mid))), target)
                    case 1 { low := add(mid, 1) }
                    default { high := mid }
                }
                mstore(add(outData, shl(5, i)), low)
            }
        }
        uint256 rowBytes = leafScalars << 2;
        unchecked {
            batchBytes = unique * rowBytes + (internalNodes + 1 - unique) * 30;
            nextOffset = offset + 3 * batchBytes;
        }
        require(nextOffset <= proof.length, "MERKLE_END");
        _openCanonicalThree(proof, offset, leafScalars, height, nodes, unique, batchBytes, roots);
        assembly ("memory-safe") { mstore(0x40, scratchStart) }
    }

    function _openCanonicalThree(
        bytes calldata proof,
        uint256 offset,
        uint256 leafScalars,
        uint256 height,
        uint256[] memory nodes,
        uint256 unique,
        uint256 batchBytes,
        bytes32[3] calldata roots
    ) private pure {
        uint256 rowBytes = leafScalars << 2;
        uint256 leafBytes = rowBytes + 1;
        // Allocate enough for leafBytes rounded up to 32 + 32 slack for full-word writes.
        bytes memory scratch = new bytes((leafBytes > 65 ? leafBytes : 65) + 32);
        bytes32[] memory hashes = new bytes32[](3 * unique);
        uint256 invalidFields;
        uint256 proofCursor = offset + unique * rowBytes;
        uint256 live = unique;
        assembly ("memory-safe") {
            let buffer := add(scratch, 32)
            let buf1 := add(buffer, 1)
            let digests := add(hashes, 32)
            let highMask := 0x8000000080000000800000008000000080000000800000008000000080000000
            let low31Mask := 0x7fffffff7fffffff7fffffff7fffffff7fffffff7fffffff7fffffff7fffffff
            let biasMask := 0x00ffffff00ffffff00ffffff00ffffff00ffffff00ffffff00ffffff00ffffff
            let notMask := not(0xffff)
            let fullWordsBytes := and(rowBytes, not(31))
            let tailStart := shr(2, fullWordsBytes)
            let baseProof := add(proof.offset, offset)

            // Domain separator 0x00 for leaf hashing, written once.
            mstore8(buffer, 0)
            for { let tree := 0 } lt(tree, 3) { tree := add(tree, 1) } {
                let rowPtr := add(baseProof, mul(tree, batchBytes))
                let outPtr := add(digests, shl(5, tree))
                for { let i := 0 } lt(i, unique) {
                    i := add(i, 1)
                    rowPtr := add(rowPtr, rowBytes)
                    outPtr := add(outPtr, 96)
                } {
                    for { let off := 0 } lt(off, fullWordsBytes) { off := add(off, 32) } {
                        let word := calldataload(add(rowPtr, off))
                        mstore(add(buf1, off), word)
                        invalidFields := or(
                            invalidFields,
                            or(
                                and(word, highMask),
                                and(add(and(word, low31Mask), biasMask), highMask)
                            )
                        )
                    }
                    if lt(tailStart, leafScalars) {
                        for { let j := tailStart } lt(j, leafScalars) { j := add(j, 1) } {
                            let w := calldataload(add(rowPtr, shl(2, j)))
                            invalidFields := or(invalidFields, iszero(lt(shr(224, w), 0x7f000001)))
                        }
                        calldatacopy(
                            add(buf1, fullWordsBytes),
                            add(rowPtr, fullWordsBytes),
                            sub(rowBytes, fullWordsBytes)
                        )
                    }
                    mstore(outPtr, and(keccak256(buffer, leafBytes), notMask))
                }
            }
        }
        require(invalidFields == 0, "LEAF_SCALAR");

        assembly ("memory-safe") {
            let nodeWords := add(nodes, 32)
            let digests := add(hashes, 32)
            let buffer := add(scratch, 32)
            let buf1 := add(buffer, 1)
            let buf33 := add(buffer, 33)
            let notMask := not(0xffff)
            let p0 := add(proof.offset, proofCursor)
            let p1 := add(p0, batchBytes)
            let p2 := add(p1, batchBytes)
            mstore8(buffer, 1)

            for { let level := 0 } lt(level, height) { level := add(level, 1) } {
                let read := 0
                let written := 0
                let readPos := digests
                let outPos := digests
                for { } lt(read, live) { } {
                    let node := mload(add(nodeWords, shl(5, read)))
                    let paired := 0
                    if and(iszero(and(node, 1)), lt(add(read, 1), live)) {
                        paired := eq(mload(add(nodeWords, shl(5, add(read, 1)))), add(node, 1))
                    }
                    let side := shl(5, and(node, 1))
                    let currentSlot := add(buf1, side)
                    let siblingSlot := sub(buf33, side)

                    switch paired
                    case 1 {
                        mstore(currentSlot, mload(readPos))
                        mstore(siblingSlot, mload(add(readPos, 96)))
                        mstore(outPos, and(keccak256(buffer, 65), notMask))

                        mstore(currentSlot, mload(add(readPos, 32)))
                        mstore(siblingSlot, mload(add(readPos, 128)))
                        mstore(add(outPos, 32), and(keccak256(buffer, 65), notMask))

                        mstore(currentSlot, mload(add(readPos, 64)))
                        mstore(siblingSlot, mload(add(readPos, 160)))
                        mstore(add(outPos, 64), and(keccak256(buffer, 65), notMask))

                        read := add(read, 2)
                        readPos := add(readPos, 192)
                    }
                    default {
                        mstore(currentSlot, mload(readPos))
                        mstore(siblingSlot, and(calldataload(p0), notMask))
                        mstore(outPos, and(keccak256(buffer, 65), notMask))

                        mstore(currentSlot, mload(add(readPos, 32)))
                        mstore(siblingSlot, and(calldataload(p1), notMask))
                        mstore(add(outPos, 32), and(keccak256(buffer, 65), notMask))

                        mstore(currentSlot, mload(add(readPos, 64)))
                        mstore(siblingSlot, and(calldataload(p2), notMask))
                        mstore(add(outPos, 64), and(keccak256(buffer, 65), notMask))

                        p0 := add(p0, 30)
                        p1 := add(p1, 30)
                        p2 := add(p2, 30)
                        read := add(read, 1)
                        readPos := add(readPos, 96)
                    }
                    mstore(add(nodeWords, shl(5, written)), shr(1, node))
                    written := add(written, 1)
                    outPos := add(outPos, 96)
                }
                live := written
            }
            proofCursor := sub(p0, proof.offset)
        }
        require(proofCursor == offset + batchBytes, "MERKLE_END");
        require(
            live == 1 && nodes[0] == 0 && hashes[0] == roots[0] && hashes[1] == roots[1]
                && hashes[2] == roots[2],
            "MERKLE_ROOT"
        );
    }

    function _sortedUniqueCalldata(uint256 height, uint256[] calldata indices)
        private
        pure
        returns (uint256[] memory sorted, uint256 unique)
    {
        uint256 n = indices.length;
        sorted = new uint256[](n);
        uint256 limit = uint256(1) << height;
        bool badIndex;
        assembly ("memory-safe") {
            let dst := add(sorted, 32)
            let idxBase := indices.offset
            for { let i := 0 } lt(i, n) { i := add(i, 1) } {
                let value := calldataload(add(idxBase, shl(5, i)))
                if iszero(lt(value, limit)) {
                    badIndex := 1
                    break
                }
                let j := i
                for { } gt(j, 0) { } {
                    let prev := mload(add(dst, shl(5, sub(j, 1))))
                    if iszero(gt(prev, value)) { break }
                    mstore(add(dst, shl(5, j)), prev)
                    j := sub(j, 1)
                }
                mstore(add(dst, shl(5, j)), value)
            }
            if iszero(badIndex) {
                for { let i := 0 } lt(i, n) { i := add(i, 1) } {
                    let v := mload(add(dst, shl(5, i)))
                    let keep := 1
                    if gt(unique, 0) {
                        keep := iszero(eq(v, mload(add(dst, shl(5, sub(unique, 1))))))
                    }
                    if keep {
                        mstore(add(dst, shl(5, unique)), v)
                        unique := add(unique, 1)
                    }
                }
            }
        }
        require(!badIndex, "MERKLE_INDEX");
    }

    function _openCanonicalBatch(
        bytes calldata proof,
        uint256 offset,
        uint256 leafScalars,
        uint256 height,
        uint256[] memory nodes,
        bytes32[] memory hashes,
        uint256 unique,
        bytes32 expectedRoot
    ) private pure returns (uint256 nextOffset) {
        uint256 rowBytes = leafScalars << 2;
        nextOffset = offset + unique * rowBytes;
        require(nextOffset <= proof.length, "MERKLE_END");
        uint256 scratchStart;
        assembly ("memory-safe") { scratchStart := mload(0x40) }
        uint256 leafBytes = rowBytes + 1;
        bytes memory scratch = new bytes((leafBytes > 65 ? leafBytes : 65) + 32);
        uint256 invalidFields;
        uint256 live = unique;
        assembly ("memory-safe") {
            let buffer := add(scratch, 32)
            let buf1 := add(buffer, 1)
            let digests := add(hashes, 32)
            let highMask := 0x8000000080000000800000008000000080000000800000008000000080000000
            let low31Mask := 0x7fffffff7fffffff7fffffff7fffffff7fffffff7fffffff7fffffff7fffffff
            let biasMask := 0x00ffffff00ffffff00ffffff00ffffff00ffffff00ffffff00ffffff00ffffff
            let notMask := not(0xffff)
            let fullWordsBytes := and(rowBytes, not(31))
            let tailStart := shr(2, fullWordsBytes)
            let rowPtr := add(proof.offset, offset)
            let outPtr := digests

            mstore8(buffer, 0)
            for { let i := 0 } lt(i, unique) {
                i := add(i, 1)
                rowPtr := add(rowPtr, rowBytes)
                outPtr := add(outPtr, 32)
            } {
                for { let off := 0 } lt(off, fullWordsBytes) { off := add(off, 32) } {
                    let word := calldataload(add(rowPtr, off))
                    mstore(add(buf1, off), word)
                    invalidFields := or(
                        invalidFields,
                        or(
                            and(word, highMask),
                            and(add(and(word, low31Mask), biasMask), highMask)
                        )
                    )
                }
                if lt(tailStart, leafScalars) {
                    for { let j := tailStart } lt(j, leafScalars) { j := add(j, 1) } {
                        let w := calldataload(add(rowPtr, shl(2, j)))
                        invalidFields := or(invalidFields, iszero(lt(shr(224, w), 0x7f000001)))
                    }
                    calldatacopy(
                        add(buf1, fullWordsBytes),
                        add(rowPtr, fullWordsBytes),
                        sub(rowBytes, fullWordsBytes)
                    )
                }
                mstore(outPtr, and(keccak256(buffer, leafBytes), notMask))
            }
        }
        require(invalidFields == 0, "LEAF_SCALAR");

        assembly ("memory-safe") {
            let nodeWords := add(nodes, 32)
            let digests := add(hashes, 32)
            let buffer := add(scratch, 32)
            let buf1 := add(buffer, 1)
            let buf33 := add(buffer, 33)
            let notMask := not(0xffff)
            let pPtr := add(proof.offset, nextOffset)
            mstore8(buffer, 1)
            for { let level := 0 } lt(level, height) { level := add(level, 1) } {
                let readPos := 0
                let writePos := 0
                let liveBytes := shl(5, live)
                for { } lt(readPos, liveBytes) { } {
                    let node := mload(add(nodeWords, readPos))
                    let current := mload(add(digests, readPos))
                    let sibling
                    let paired := 0
                    let nextRead := add(readPos, 32)
                    if and(iszero(and(node, 1)), lt(nextRead, liveBytes)) {
                        paired := eq(mload(add(nodeWords, nextRead)), add(node, 1))
                    }
                    switch paired
                    case 1 {
                        sibling := mload(add(digests, nextRead))
                        readPos := add(readPos, 64)
                    }
                    default {
                        sibling := and(calldataload(pPtr), notMask)
                        pPtr := add(pPtr, 30)
                        readPos := nextRead
                    }
                    let side := shl(5, and(node, 1))
                    mstore(add(buf1, side), current)
                    mstore(sub(buf33, side), sibling)
                    mstore(add(nodeWords, writePos), shr(1, node))
                    mstore(add(digests, writePos), and(keccak256(buffer, 65), notMask))
                    writePos := add(writePos, 32)
                }
                live := shr(5, writePos)
            }
            nextOffset := sub(pPtr, proof.offset)
        }
        require(nextOffset <= proof.length, "MERKLE_END");
        require(live == 1 && nodes[0] == 0 && hashes[0] == expectedRoot, "MERKLE_ROOT");
        assembly ("memory-safe") { mstore(0x40, scratchStart) }
    }
}
