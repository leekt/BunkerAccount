// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @dev Each opening contains BE-u32 leaf scalars followed by 30-byte sibling
/// encodings. Keccak digests retain their first 30 bytes and zero the last two.
library LeanVmMerkle {
    uint256 internal constant MODULUS = 2_130_706_433;
    uint256 internal constant DIGEST_MASK = type(uint256).max << 16;

    error InvalidMerkle();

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
        if (height >= 31 || n == 0 || (uint256(expectedRoot) & 0xffff) != 0) revert InvalidMerkle();
        leafOffsets = new uint256[](n);
        uint256 scratchStart;
        assembly ("memory-safe") { scratchStart := mload(0x40) }
        uint256 rowBytes = leafScalars << 2;
        (uint256[] memory sorted, uint256 unique) =
            _sortedUniqueMapCalldata(height, indices, leafOffsets, offset, rowBytes);
        bytes32[] memory hashes = new bytes32[](unique);
        nextOffset = _openCanonicalBatch(proof, offset, leafScalars, height, sorted, hashes, unique, expectedRoot);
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
        if (height >= 31 || n == 0 || ((uint256(roots[0]) | uint256(roots[1]) | uint256(roots[2])) & 0xffff) != 0) {
            revert InvalidMerkle();
        }
        rowNumbers = new uint256[](n);
        uint256 scratchStart;
        assembly ("memory-safe") { scratchStart := mload(0x40) }
        (uint256[] memory nodes, uint256 unique) = _sortedUniqueMapCalldata(height, indices, rowNumbers, 0, 1);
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
        }
        uint256 rowBytes = leafScalars << 2;
        unchecked {
            batchBytes = unique * rowBytes + (internalNodes + 1 - unique) * 30;
            nextOffset = offset + 3 * batchBytes;
        }
        if (nextOffset > proof.length) revert InvalidMerkle();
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
            let is128 := eq(rowBytes, 128)
            for { let tree := 0 } lt(tree, 3) { tree := add(tree, 1) } {
                let rowPtr := add(baseProof, mul(tree, batchBytes))
                let outPtr := add(digests, shl(5, tree))
                switch is128
                case 1 {
                    for { let i := 0 } lt(i, unique) {
                        i := add(i, 1)
                        rowPtr := add(rowPtr, 128)
                        outPtr := add(outPtr, 96)
                    } {
                        let w0 := calldataload(rowPtr)
                        mstore(buf1, w0)
                        invalidFields := or(invalidFields, or(w0, add(and(w0, low31Mask), biasMask)))
                        let w1 := calldataload(add(rowPtr, 32))
                        mstore(add(buf1, 32), w1)
                        invalidFields := or(invalidFields, or(w1, add(and(w1, low31Mask), biasMask)))
                        let w2 := calldataload(add(rowPtr, 64))
                        mstore(add(buf1, 64), w2)
                        invalidFields := or(invalidFields, or(w2, add(and(w2, low31Mask), biasMask)))
                        let w3 := calldataload(add(rowPtr, 96))
                        mstore(add(buf1, 96), w3)
                        invalidFields := or(invalidFields, or(w3, add(and(w3, low31Mask), biasMask)))
                        mstore(outPtr, and(keccak256(buffer, 129), notMask))
                    }
                }
                default {
                    for { let i := 0 } lt(i, unique) {
                        i := add(i, 1)
                        rowPtr := add(rowPtr, rowBytes)
                        outPtr := add(outPtr, 96)
                    } {
                        for { let off := 0 } lt(off, fullWordsBytes) { off := add(off, 32) } {
                            let word := calldataload(add(rowPtr, off))
                            mstore(add(buf1, off), word)
                            invalidFields := or(invalidFields, or(word, add(and(word, low31Mask), biasMask)))
                        }
                        if lt(tailStart, leafScalars) {
                            for { let j := tailStart } lt(j, leafScalars) { j := add(j, 1) } {
                                let w := calldataload(add(rowPtr, shl(2, j)))
                                invalidFields := or(invalidFields, shl(31, iszero(lt(shr(224, w), 0x7f000001))))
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
            invalidFields := and(invalidFields, highMask)
        }
        if (invalidFields != 0) revert InvalidMerkle();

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
                let nRead := nodeWords
                let nWrite := nodeWords
                let nEnd := add(nodeWords, shl(5, live))
                let readPos := digests
                let outPos := digests
                for {} lt(nRead, nEnd) {} {
                    let node := mload(nRead)
                    let nextRead := add(nRead, 32)
                    switch and(node, 1)
                    case 1 {
                        mstore(buf1, and(calldataload(p0), notMask))
                        mstore(buf33, mload(readPos))
                        mstore(outPos, and(keccak256(buffer, 65), notMask))

                        mstore(buf1, and(calldataload(p1), notMask))
                        mstore(buf33, mload(add(readPos, 32)))
                        mstore(add(outPos, 32), and(keccak256(buffer, 65), notMask))

                        mstore(buf1, and(calldataload(p2), notMask))
                        mstore(buf33, mload(add(readPos, 64)))
                        mstore(add(outPos, 64), and(keccak256(buffer, 65), notMask))

                        p0 := add(p0, 30)
                        p1 := add(p1, 30)
                        p2 := add(p2, 30)
                        nRead := nextRead
                        readPos := add(readPos, 96)
                    }
                    default {
                        let paired := 0
                        if lt(nextRead, nEnd) {
                            paired := eq(mload(nextRead), add(node, 1))
                        }
                        switch paired
                        case 1 {
                            mstore(buf1, mload(readPos))
                            mstore(buf33, mload(add(readPos, 96)))
                            mstore(outPos, and(keccak256(buffer, 65), notMask))

                            mstore(buf1, mload(add(readPos, 32)))
                            mstore(buf33, mload(add(readPos, 128)))
                            mstore(add(outPos, 32), and(keccak256(buffer, 65), notMask))

                            mstore(buf1, mload(add(readPos, 64)))
                            mstore(buf33, mload(add(readPos, 160)))
                            mstore(add(outPos, 64), and(keccak256(buffer, 65), notMask))

                            nRead := add(nRead, 64)
                            readPos := add(readPos, 192)
                        }
                        default {
                            mstore(buf1, mload(readPos))
                            mstore(buf33, and(calldataload(p0), notMask))
                            mstore(outPos, and(keccak256(buffer, 65), notMask))

                            mstore(buf1, mload(add(readPos, 32)))
                            mstore(buf33, and(calldataload(p1), notMask))
                            mstore(add(outPos, 32), and(keccak256(buffer, 65), notMask))

                            mstore(buf1, mload(add(readPos, 64)))
                            mstore(buf33, and(calldataload(p2), notMask))
                            mstore(add(outPos, 64), and(keccak256(buffer, 65), notMask))

                            p0 := add(p0, 30)
                            p1 := add(p1, 30)
                            p2 := add(p2, 30)
                            nRead := nextRead
                            readPos := add(readPos, 96)
                        }
                    }
                    mstore(nWrite, shr(1, node))
                    nWrite := add(nWrite, 32)
                    outPos := add(outPos, 96)
                }
                live := shr(5, sub(nWrite, nodeWords))
            }
            proofCursor := sub(p0, proof.offset)
        }
        if (proofCursor != offset + batchBytes) revert InvalidMerkle();
        if (live != 1 || nodes[0] != 0 || hashes[0] != roots[0] || hashes[1] != roots[1] || hashes[2] != roots[2]) {
            revert InvalidMerkle();
        }
    }

    function _sortedUniqueMapCalldata(
        uint256 height,
        uint256[] calldata indices,
        uint256[] memory mapped,
        uint256 baseOffset,
        uint256 stride
    ) private pure returns (uint256[] memory sorted, uint256 unique) {
        uint256 n = indices.length;
        if (n > 0xffff) revert InvalidMerkle();
        sorted = new uint256[](n);
        uint256 limit = uint256(1) << height;
        bool badIndex;
        assembly ("memory-safe") {
            let dst := add(sorted, 32)
            let idxBase := indices.offset
            let endDst := add(dst, shl(5, n))
            let curDst := dst
            for { let i := 0 } lt(curDst, endDst) {
                i := add(i, 1)
                curDst := add(curDst, 32)
            } {
                let value := calldataload(add(idxBase, shl(5, i)))
                if iszero(lt(value, limit)) {
                    badIndex := 1
                    break
                }
                let packed := or(shl(16, value), i)
                let p := curDst
                for {} gt(p, dst) {} {
                    let prevP := sub(p, 32)
                    let prev := mload(prevP)
                    if iszero(gt(prev, packed)) { break }
                    mstore(p, prev)
                    p := prevP
                }
                mstore(p, packed)
            }
            if iszero(badIndex) {
                let mapData := add(mapped, 32)
                let prevVal := not(0)
                let curMapped := sub(baseOffset, stride)
                let uPtr := dst
                for { let p := dst } lt(p, endDst) { p := add(p, 32) } {
                    let packed := mload(p)
                    let v := shr(16, packed)
                    if iszero(eq(v, prevVal)) {
                        mstore(uPtr, v)
                        uPtr := add(uPtr, 32)
                        prevVal := v
                        curMapped := add(curMapped, stride)
                    }
                    mstore(add(mapData, shl(5, and(packed, 0xffff))), curMapped)
                }
                unique := shr(5, sub(uPtr, dst))
            }
        }
        if (badIndex) revert InvalidMerkle();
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
        if (nextOffset > proof.length) revert InvalidMerkle();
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
            switch eq(rowBytes, 320)
            case 1 {
                for { let i := 0 } lt(i, unique) {
                    i := add(i, 1)
                    rowPtr := add(rowPtr, 320)
                    outPtr := add(outPtr, 32)
                } {
                    let w := calldataload(rowPtr)
                    mstore(buf1, w)
                    invalidFields := or(invalidFields, or(w, add(and(w, low31Mask), biasMask)))
                    w := calldataload(add(rowPtr, 32))
                    mstore(add(buf1, 32), w)
                    invalidFields := or(invalidFields, or(w, add(and(w, low31Mask), biasMask)))
                    w := calldataload(add(rowPtr, 64))
                    mstore(add(buf1, 64), w)
                    invalidFields := or(invalidFields, or(w, add(and(w, low31Mask), biasMask)))
                    w := calldataload(add(rowPtr, 96))
                    mstore(add(buf1, 96), w)
                    invalidFields := or(invalidFields, or(w, add(and(w, low31Mask), biasMask)))
                    w := calldataload(add(rowPtr, 128))
                    mstore(add(buf1, 128), w)
                    invalidFields := or(invalidFields, or(w, add(and(w, low31Mask), biasMask)))
                    w := calldataload(add(rowPtr, 160))
                    mstore(add(buf1, 160), w)
                    invalidFields := or(invalidFields, or(w, add(and(w, low31Mask), biasMask)))
                    w := calldataload(add(rowPtr, 192))
                    mstore(add(buf1, 192), w)
                    invalidFields := or(invalidFields, or(w, add(and(w, low31Mask), biasMask)))
                    w := calldataload(add(rowPtr, 224))
                    mstore(add(buf1, 224), w)
                    invalidFields := or(invalidFields, or(w, add(and(w, low31Mask), biasMask)))
                    w := calldataload(add(rowPtr, 256))
                    mstore(add(buf1, 256), w)
                    invalidFields := or(invalidFields, or(w, add(and(w, low31Mask), biasMask)))
                    w := calldataload(add(rowPtr, 288))
                    mstore(add(buf1, 288), w)
                    invalidFields := or(invalidFields, or(w, add(and(w, low31Mask), biasMask)))
                    mstore(outPtr, and(keccak256(buffer, 321), notMask))
                }
            }
            default {
                for { let i := 0 } lt(i, unique) {
                    i := add(i, 1)
                    rowPtr := add(rowPtr, rowBytes)
                    outPtr := add(outPtr, 32)
                } {
                    for { let off := 0 } lt(off, fullWordsBytes) { off := add(off, 32) } {
                        let word := calldataload(add(rowPtr, off))
                        mstore(add(buf1, off), word)
                        invalidFields := or(invalidFields, or(word, add(and(word, low31Mask), biasMask)))
                    }
                    if lt(tailStart, leafScalars) {
                        for { let j := tailStart } lt(j, leafScalars) { j := add(j, 1) } {
                            let w := calldataload(add(rowPtr, shl(2, j)))
                            invalidFields := or(invalidFields, shl(31, iszero(lt(shr(224, w), 0x7f000001))))
                        }
                        calldatacopy(
                            add(buf1, fullWordsBytes), add(rowPtr, fullWordsBytes), sub(rowBytes, fullWordsBytes)
                        )
                    }
                    mstore(outPtr, and(keccak256(buffer, leafBytes), notMask))
                }
            }
            invalidFields := and(invalidFields, highMask)
        }
        if (invalidFields != 0) revert InvalidMerkle();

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
                let nRead := nodeWords
                let nWrite := nodeWords
                let nEnd := add(nodeWords, shl(5, live))
                let dRead := digests
                let dWrite := digests
                for {} lt(nRead, nEnd) {} {
                    let node := mload(nRead)
                    let current := mload(dRead)
                    let nextRead := add(nRead, 32)
                    switch and(node, 1)
                    case 1 {
                        mstore(buf1, and(calldataload(pPtr), notMask))
                        mstore(buf33, current)
                        pPtr := add(pPtr, 30)
                        nRead := nextRead
                        dRead := add(dRead, 32)
                    }
                    default {
                        let paired := 0
                        if lt(nextRead, nEnd) {
                            paired := eq(mload(nextRead), add(node, 1))
                        }
                        mstore(buf1, current)
                        switch paired
                        case 1 {
                            mstore(buf33, mload(add(dRead, 32)))
                            nRead := add(nRead, 64)
                            dRead := add(dRead, 64)
                        }
                        default {
                            mstore(buf33, and(calldataload(pPtr), notMask))
                            pPtr := add(pPtr, 30)
                            nRead := nextRead
                            dRead := add(dRead, 32)
                        }
                    }
                    mstore(nWrite, shr(1, node))
                    mstore(dWrite, and(keccak256(buffer, 65), notMask))
                    nWrite := add(nWrite, 32)
                    dWrite := add(dWrite, 32)
                }
                live := shr(5, sub(nWrite, nodeWords))
            }
            nextOffset := sub(pPtr, proof.offset)
        }
        if (nextOffset > proof.length || live != 1 || nodes[0] != 0 || hashes[0] != expectedRoot) {
            revert InvalidMerkle();
        }
        assembly ("memory-safe") { mstore(0x40, scratchStart) }
    }
}
