// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import { LeanVmMerkle } from "./leanvm/LeanVmMerkle.sol";

interface IKoalaWhirMerkleEngine {
    function openThreeBatches(
        bytes calldata proof,
        uint256 offset,
        uint256 leafScalars,
        uint256 height,
        uint256[] calldata indices,
        bytes32[3] calldata roots
    ) external pure returns (uint256[] memory rowNumbers, uint256 batchBytes, uint256 nextOffset);

    function openBatch(
        bytes calldata proof,
        uint256 offset,
        uint256 leafScalars,
        uint256 height,
        uint256[] calldata indices,
        bytes32 expectedRoot
    ) external pure returns (uint256[] memory leafOffsets, uint256 nextOffset);
}

/// @notice Pure external Merkle opening engine for EIP-170 modularization.
contract KoalaWhirMerkleEngine is IKoalaWhirMerkleEngine {
    function openThreeBatches(
        bytes calldata proof,
        uint256 offset,
        uint256 leafScalars,
        uint256 height,
        uint256[] calldata indices,
        bytes32[3] calldata roots
    ) external pure override returns (uint256[] memory rowNumbers, uint256 batchBytes, uint256 nextOffset) {
        return LeanVmMerkle.openThreeBatches(proof, offset, leafScalars, height, indices, roots);
    }

    function openBatch(
        bytes calldata proof,
        uint256 offset,
        uint256 leafScalars,
        uint256 height,
        uint256[] calldata indices,
        bytes32 expectedRoot
    ) external pure override returns (uint256[] memory leafOffsets, uint256 nextOffset) {
        return LeanVmMerkle.openBatch(proof, offset, leafScalars, height, indices, expectedRoot);
    }
}
