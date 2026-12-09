// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title MerkleWotsCVerifier
/// @notice Experimental verifier for a 32-chain, depth-10 (1,024-leaf) randomized Merkle-WOTS+C signature.
/// @dev Profile:
///   - n = 16 bytes (128-bit nodes, big-endian top-16-byte packing)
///   - L = 32 chains, w = 16 (4-bit radix) over a 128-bit randomized digest
///   - Default target digit sum T = 240 (mean 32 * 7.5), yielding exactly 480 - 240 = 240 chain hashes
///   - h = 10 Merkle tree height (1,024 one-time leaves)
///   - Public key (32 bytes): pkSeed(16) || merkleRoot(16)
///   - Signature (696 bytes): leafIndex(4) || randomizer(16) || ctr(4) || chains(32 * 16 = 512) || authPath(10 * 16 = 160)
contract MerkleWotsCVerifier {
    uint256 public constant SIGNATURE_BYTES = 696;
    uint256 public constant TREE_HEIGHT = 10;
    uint256 public constant MAX_LEAVES = 1024;
    uint256 public constant CHAINS = 32;
    uint256 public constant RADIX = 16;
    uint256 public constant DEFAULT_TARGET_SUM = 240;

    /// @notice Verifies a 696-byte randomized 32-chain depth-10 Merkle-WOTS+C signature with default target sum 240.
    function verify(bytes32 publicKey, bytes32 digest, bytes calldata signature) external pure returns (bool valid) {
        return _verify(publicKey, digest, signature, DEFAULT_TARGET_SUM);
    }

    /// @notice Verifies a 696-byte signature against a caller-specified target digit sum (e.g., 240 or 320).
    function verifyWithTargetSum(bytes32 publicKey, bytes32 digest, bytes calldata signature, uint256 targetSum)
        external
        pure
        returns (bool valid)
    {
        if (targetSum > CHAINS * (RADIX - 1)) return false;
        return _verify(publicKey, digest, signature, targetSum);
    }

    function _verify(bytes32 publicKey, bytes32 digest, bytes calldata signature, uint256 targetSum)
        internal
        pure
        returns (bool valid)
    {
        if (signature.length != SIGNATURE_BYTES) return false;

        assembly ("memory-safe") {
            function verifySig(pk, msgHash, sigOff, tSum) -> ok {
                let leafIndex := shr(224, calldataload(sigOff))
                if iszero(lt(leafIndex, 1024)) { leave }

                let work := mload(0x40)
                let list := add(work, 128)
                let pkSeedTop := and(pk, 0xffffffffffffffffffffffffffffffff00000000000000000000000000000000)

                // H_enc (76 bytes): pkSeed(16) || DOMAIN_ENC=1(4) || leafIndex(4) || R(16) || digest(32) || ctr(4)
                mstore(work, or(pkSeedTop, or(shl(96, 1), shl(64, leafIndex))))
                mstore(add(work, 24), calldataload(add(sigOff, 4)))
                mstore(add(work, 40), msgHash)
                mstore(add(work, 72), calldataload(add(sigOff, 20)))
                let digits := shr(128, keccak256(work, 76))

                // SWAR sum of 32 4-bit nibbles in `digits` (max 480).
                let even := and(digits, 0x0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f)
                let odd := and(shr(4, digits), 0x0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f)
                let byteSums := add(even, odd)
                let lo := and(byteSums, 0x00ff00ff00ff00ff00ff00ff00ff00ff)
                let hi := and(shr(8, byteSums), 0x00ff00ff00ff00ff00ff00ff00ff00ff)
                let pairSums := add(lo, hi)
                let sum := and(shr(112, mul(pairSums, 0x00010001000100010001000100010001)), 0xffff)
                if iszero(eq(sum, tSum)) { leave }

                // Prefix for T_leaf (536 bytes): pkSeed(16) || DOMAIN_LEAF=3(4) || leafIndex(4) || endpoints(512)
                mstore(list, or(pkSeedTop, or(shl(96, 3), shl(64, leafIndex))))

                // Walk each WOTS+C chain from step = digit to 14 (15 - digit hashes).
                // F_chain (48 bytes): pkSeed(16) || DOMAIN_CHAIN=2(4) || leafIndex(4) || chain(4) || step(4) || val(16)
                let chainPrefix := or(pkSeedTop, or(shl(96, 2), shl(64, leafIndex)))
                let ptr := add(sigOff, 24)
                for { let chain := 0 } lt(chain, 32) { chain := add(chain, 1) } {
                    let adrs := or(chainPrefix, shl(32, chain))
                    let val := calldataload(ptr)
                    let digit := and(shr(sub(124, shl(2, chain)), digits), 15)
                    for { let step := digit } lt(step, 15) { step := add(step, 1) } {
                        mstore(work, or(adrs, step))
                        mstore(add(work, 32), val)
                        val := keccak256(work, 48)
                    }
                    mstore(add(list, add(24, shl(4, chain))), val)
                    ptr := add(ptr, 16)
                }

                // Compress 32 chain endpoints to the 16-byte leaf node.
                let node := keccak256(list, 536)

                // Climb the depth-10 Merkle authentication path.
                // H_node (64 bytes): pkSeed(16) || DOMAIN_NODE=4(4) || height(4) || parent(4) || 0(4) || left(16) || right(16)
                let nodePrefix := or(pkSeedTop, shl(96, 4))
                let idx := leafIndex
                for { let h := 1 } iszero(gt(h, 10)) { h := add(h, 1) } {
                    let parent := shr(1, idx)
                    let sibling := calldataload(ptr)
                    let swap := and(sub(0, and(idx, 1)), xor(node, sibling))
                    mstore(work, or(nodePrefix, or(shl(64, h), shl(32, parent))))
                    mstore(add(work, 32), xor(node, swap))
                    mstore(add(work, 48), xor(sibling, swap))
                    node := keccak256(work, 64)
                    idx := parent
                    ptr := add(ptr, 16)
                }

                ok := eq(shr(128, node), and(pk, 0xffffffffffffffffffffffffffffffff))
            }

            valid := verifySig(publicKey, digest, signature.offset, targetSum)
        }
    }
}
