// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {LibSort} from "solady/utils/LibSort.sol";
import {LeanSphincsEncoding as Encoding} from "kernel-7579-plugins/utils/LeanSphincsEncoding.sol";
import {AuthenticatedClaim, IClaimAggregator} from "../interfaces/IClaimAggregator.sol";

/// @notice Production-shape bn254 Groth16 claim aggregator (Layer 5 benchmark).
/// @dev Reconstructs the exact same canonical sorted 64-byte `(credential || digest)` statement as
/// `LeanSphincsClaimAggregator`, hashes it to a single BN254 scalar field public input
/// `pubInput = uint256(keccak256(statement)) % SNARK_SCALAR_FIELD`, and verifies a 256-byte Groth16 proof
/// `(A, B, C)` using real EVM precompiles `ecMul` (`0x07`), `ecAdd` (`0x06`), and 4-pair `ecPairing` (`0x08`).
contract Groth16ClaimAggregator is IClaimAggregator {
    uint256 public constant SNARK_SCALAR_FIELD =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;
    uint256 public constant PRIME_Q = 21888242871839275222246405745257275088696311157297823662689037894645226208583;
    uint256 public constant MAX_BATCH = 2048;

    // Verifying key points (immutable for zero cold SLOADs during verification).
    uint256 public immutable ALPHA_X;
    uint256 public immutable ALPHA_Y;
    uint256 public immutable BETA_X1;
    uint256 public immutable BETA_X2;
    uint256 public immutable BETA_Y1;
    uint256 public immutable BETA_Y2;
    uint256 public immutable GAMMA_X1;
    uint256 public immutable GAMMA_X2;
    uint256 public immutable GAMMA_Y1;
    uint256 public immutable GAMMA_Y2;
    uint256 public immutable DELTA_X1;
    uint256 public immutable DELTA_X2;
    uint256 public immutable DELTA_Y1;
    uint256 public immutable DELTA_Y2;
    uint256 public immutable IC0_X;
    uint256 public immutable IC0_Y;
    uint256 public immutable IC1_X;
    uint256 public immutable IC1_Y;

    error InvalidBatch();
    error DuplicateOperation();
    error InvalidProof();

    struct VerifyingKey {
        uint256[2] alpha;
        uint256[4] beta; // [x1, x2, y1, y2] in EIP-197 G2 order (imaginary, real)
        uint256[4] gamma;
        uint256[4] delta;
        uint256[2] ic0;
        uint256[2] ic1;
    }

    constructor(VerifyingKey memory vk) {
        ALPHA_X = vk.alpha[0];
        ALPHA_Y = vk.alpha[1];
        BETA_X1 = vk.beta[0];
        BETA_X2 = vk.beta[1];
        BETA_Y1 = vk.beta[2];
        BETA_Y2 = vk.beta[3];
        GAMMA_X1 = vk.gamma[0];
        GAMMA_X2 = vk.gamma[1];
        GAMMA_Y1 = vk.gamma[2];
        GAMMA_Y2 = vk.gamma[3];
        DELTA_X1 = vk.delta[0];
        DELTA_X2 = vk.delta[1];
        DELTA_Y1 = vk.delta[2];
        DELTA_Y2 = vk.delta[3];
        IC0_X = vk.ic0[0];
        IC0_Y = vk.ic0[1];
        IC1_X = vk.ic1[0];
        IC1_Y = vk.ic1[1];
    }

    /// @inheritdoc IClaimAggregator
    /// @dev Expects `proof` to be 256 bytes: `abi.encode(aX, aY, bX1, bX2, bY1, bY2, cX, cY)`.
    function validateClaims(AuthenticatedClaim[] calldata claims, bytes calldata proof) external view override {
        if (proof.length != 256) revert InvalidProof();
        uint256 pubInput = uint256(keccak256(statementFor(claims))) % SNARK_SCALAR_FIELD;

        (uint256 aX, uint256 aY, uint256 bX1, uint256 bX2, uint256 bY1, uint256 bY2, uint256 cX, uint256 cY) =
            abi.decode(proof, (uint256, uint256, uint256, uint256, uint256, uint256, uint256, uint256));

        if (aX >= PRIME_Q || aY >= PRIME_Q || cX >= PRIME_Q || cY >= PRIME_Q) revert InvalidProof();

        // Compute vk_x = IC0 + pubInput * IC1 using bn254 ecMul (0x07) and ecAdd (0x06).
        uint256 vkX;
        uint256 vkY;
        uint256 ic0x = IC0_X;
        uint256 ic0y = IC0_Y;
        uint256 ic1x = IC1_X;
        uint256 ic1y = IC1_Y;
        bool ok;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, ic1x)
            mstore(add(ptr, 32), ic1y)
            mstore(add(ptr, 64), pubInput)
            ok := staticcall(gas(), 0x07, ptr, 96, ptr, 64)
            if ok {
                mstore(add(ptr, 64), ic0x)
                mstore(add(ptr, 96), ic0y)
                ok := staticcall(gas(), 0x06, ptr, 128, ptr, 64)
                vkX := mload(ptr)
                vkY := mload(add(ptr, 32))
            }
        }
        if (!ok) revert InvalidProof();

        // Negate A: (-A) = (aX, PRIME_Q - aY) for pairing check:
        // e(-A, B) * e(alpha, beta) * e(vk_x, gamma) * e(C, delta) == 1.
        uint256 negAY = aY == 0 ? 0 : PRIME_Q - aY;
        uint256[24] memory input;
        input[0] = aX;
        input[1] = negAY;
        input[2] = bX1;
        input[3] = bX2;
        input[4] = bY1;
        input[5] = bY2;

        input[6] = ALPHA_X;
        input[7] = ALPHA_Y;
        input[8] = BETA_X1;
        input[9] = BETA_X2;
        input[10] = BETA_Y1;
        input[11] = BETA_Y2;

        input[12] = vkX;
        input[13] = vkY;
        input[14] = GAMMA_X1;
        input[15] = GAMMA_X2;
        input[16] = GAMMA_Y1;
        input[17] = GAMMA_Y2;

        input[18] = cX;
        input[19] = cY;
        input[20] = DELTA_X1;
        input[21] = DELTA_X2;
        input[22] = DELTA_Y1;
        input[23] = DELTA_Y2;

        uint256 paired;
        assembly ("memory-safe") {
            ok := staticcall(gas(), 0x08, input, 768, 0x00, 32)
            paired := mload(0x00)
        }
        if (!ok || paired != 1) revert InvalidProof();
    }

    /// @notice Exact same canonical 68-byte-per-claim sorted statement as `LeanSphincsClaimAggregator`.
    function statementFor(AuthenticatedClaim[] calldata claims) public pure returns (bytes memory statement) {
        uint256 count = claims.length;
        if (count == 0 || count > MAX_BATCH) revert InvalidBatch();

        AuthenticatedClaim[] memory sorted = new AuthenticatedClaim[](count);
        bytes32[] memory digests = new bytes32[](count);
        for (uint256 i; i < count; ++i) {
            bytes32 digest = Encoding.userOpDigest(claims[i].userOpHash);
            digests[i] = digest;
            sorted[i] =
                AuthenticatedClaim({pkWord0: claims[i].pkWord0, pkTail: claims[i].pkTail, userOpHash: digest});
        }

        LibSort.insertionSort(digests);
        if (LibSort.hasDuplicate(digests)) revert DuplicateOperation();

        for (uint256 i = 1; i < count; ++i) {
            AuthenticatedClaim memory current = sorted[i];
            uint256 j = i;
            while (j > 0 && _less(current, sorted[j - 1])) {
                sorted[j] = sorted[j - 1];
                unchecked {
                    --j;
                }
            }
            sorted[j] = current;
        }

        statement = new bytes(count * 68);
        for (uint256 i; i < count; ++i) {
            bytes32 w0 = sorted[i].pkWord0;
            bytes4 tail = sorted[i].pkTail;
            bytes32 digest = sorted[i].userOpHash;
            assembly ("memory-safe") {
                let dst := add(add(statement, 32), mul(i, 68))
                mstore(dst, w0)
                mstore(add(dst, 32), tail)
                mstore(add(dst, 36), digest)
            }
        }
    }

    function _less(AuthenticatedClaim memory a, AuthenticatedClaim memory b) private pure returns (bool) {
        if (a.pkWord0 != b.pkWord0) return a.pkWord0 < b.pkWord0;
        if (a.pkTail != b.pkTail) return a.pkTail < b.pkTail;
        return a.userOpHash < b.userOpHash;
    }
}
