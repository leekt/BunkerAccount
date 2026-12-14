// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {LeanVmMerkle} from "./leanvm/LeanVmMerkle.sol";
import {LeanVmWhir} from "./leanvm/LeanVmWhir.sol";
import {LeanVmWhirFolding as Folding} from "./leanvm/LeanVmWhirFolding.sol";
import {KoalaBearExt5 as EF} from "./field/KoalaBearExt5.sol";
import {KoalaBearPackedField as Packed} from "./field/KoalaBearPackedField.sol";

interface IKoalaWhirMerkleEngine {
    function openAndFoldThreeBatches(
        bytes calldata proof,
        uint256 fold,
        uint256 height,
        uint256 generator,
        uint256[] calldata indices,
        bytes32[3] calldata roots,
        uint256[] calldata foldPoint,
        uint256 polynomialRandomness
    ) external pure returns (uint256[] memory points, uint256[] memory values, uint256 consumed);

    function openAndFoldBatch(
        bytes calldata proof,
        uint256 fold,
        uint256 height,
        uint256 generator,
        uint256[] calldata indices,
        bytes32 expectedRoot,
        uint256[] calldata foldPoint
    ) external pure returns (uint256[] memory points, uint256[] memory values, uint256 consumed);

    function evaluateThreeGroupWeights(
        LeanVmWhir.Statement[][3] calldata groups,
        uint256 gamma,
        uint256 theta,
        uint256 thetaPower,
        uint256[] calldata point
    ) external pure returns (uint256 contribution);
}

/// @notice Pure external Merkle opening, row-folding & WHIR group-weight engine for EIP-170 modularization.
contract KoalaWhirMerkleEngine is IKoalaWhirMerkleEngine {
    function _preparePow16Table(uint256 gen, uint256 height) private pure returns (uint256 tablePtr) {
        uint256 groups = (height + 3) >> 2;
        assembly ("memory-safe") {
            let m := 0x7f000001
            tablePtr := mload(0x40)
            let ptr := tablePtr
            let end := add(tablePtr, shl(9, groups))
            mstore(0x40, end)
            let g := mod(gen, m)
            for {} lt(ptr, end) { ptr := add(ptr, 512) } {
                mstore(ptr, 1)
                let cur := g
                for { let k := 32 } lt(k, 512) { k := add(k, 32) } {
                    mstore(add(ptr, k), cur)
                    cur := mulmod(cur, g, m)
                }
                g := cur
            }
        }
    }

    function _pow16Table(uint256 tablePtr, uint256 exponent) private pure returns (uint256 result) {
        assembly ("memory-safe") {
            let m := 0x7f000001
            let ptr := tablePtr
            result := mload(add(ptr, and(shl(5, exponent), 480)))
            exponent := shr(4, exponent)
            for {} gt(exponent, 0) { exponent := shr(4, exponent) } {
                ptr := add(ptr, 512)
                result := mulmod(result, mload(add(ptr, and(shl(5, exponent), 480))), m)
            }
        }
    }

    function openAndFoldThreeBatches(
        bytes calldata proof,
        uint256 fold,
        uint256 height,
        uint256 generator,
        uint256[] calldata indices,
        bytes32[3] calldata roots,
        uint256[] calldata foldPoint,
        uint256 polynomialRandomness
    ) external pure override returns (uint256[] memory points, uint256[] memory values, uint256 consumed) {
        uint256 width = uint256(1) << fold;
        uint256[] memory fp = foldPoint;
        uint256 weightsPtr;
        if (fold == 4) weightsPtr = Folding.prepare16(fp, true);
        else if (fold == 5) weightsPtr = Folding.prepare32(fp, true);

        uint256[] memory rowNumbers;
        uint256 batchBytes;
        (rowNumbers, batchBytes, consumed) = LeanVmMerkle.openThreeBatches(proof, 0, width, height, indices, roots);

        uint256 qCount = indices.length;
        points = new uint256[](qCount);
        values = new uint256[](qCount);
        uint256 lambdaSquared = EF.square(polynomialRandomness);
        uint256 powTable = _preparePow16Table(generator, height);
        uint256 rowBytes = width << 2;
        uint256 helperOffset = batchBytes << 1;
        unchecked {
            for (uint256 i; i < qCount; ++i) {
                uint256 off = rowNumbers[i] * rowBytes;
                uint256 primary = Folding.foldBase(proof, off, weightsPtr, rowBytes);
                uint256 secondary = Folding.foldBase(proof, batchBytes + off, weightsPtr, rowBytes);
                uint256 helper = Folding.foldBase(proof, helperOffset + off, weightsPtr, rowBytes);
                points[i] = _pow16Table(powTable, indices[i]);
                values[i] = EF.add(
                    EF.add(primary, Packed.mul(polynomialRandomness, secondary)), Packed.mul(lambdaSquared, helper)
                );
            }
        }
    }

    function openAndFoldBatch(
        bytes calldata proof,
        uint256 fold,
        uint256 height,
        uint256 generator,
        uint256[] calldata indices,
        bytes32 expectedRoot,
        uint256[] calldata foldPoint
    ) external pure override returns (uint256[] memory points, uint256[] memory values, uint256 consumed) {
        uint256 width = uint256(1) << fold;
        uint256[] memory fp = foldPoint;
        uint256 weightsPtr;
        if (fold == 4) weightsPtr = Folding.prepare16(fp, false);
        else if (fold == 5) weightsPtr = Folding.prepare32(fp, false);

        uint256[] memory relLeafOffsets;
        (relLeafOffsets, consumed) = LeanVmMerkle.openBatch(proof, 0, width * 5, height, indices, expectedRoot);

        uint256 qCount = indices.length;
        points = new uint256[](qCount);
        values = new uint256[](qCount);
        uint256 powTable = _preparePow16Table(generator, height);
        unchecked {
            for (uint256 i; i < qCount; ++i) {
                points[i] = _pow16Table(powTable, indices[i]);
                uint256 off = relLeafOffsets[i];
                if (width == 16) {
                    values[i] = Folding.fold16(proof, off, weightsPtr, false);
                } else {
                    values[i] = Folding.fold32(proof, off, weightsPtr, false, fp[0]);
                }
            }
        }
    }

    function evaluateThreeGroupWeights(
        LeanVmWhir.Statement[][3] calldata groups,
        uint256 gamma,
        uint256 theta,
        uint256 thetaPower,
        uint256[] calldata point
    ) external pure override returns (uint256 contribution) {
        return LeanVmWhir.evaluateThreeGroupWeights(groups, gamma, theta, thetaPower, point);
    }
}
