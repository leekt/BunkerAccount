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

        uint256 aX;
        uint256 aY;
        uint256 cX;
        uint256 cY;
        assembly ("memory-safe") {
            let p := proof.offset
            aX := calldataload(p)
            aY := calldataload(add(p, 32))
            cX := calldataload(add(p, 192))
            cY := calldataload(add(p, 224))
        }
        if (aX >= PRIME_Q || aY >= PRIME_Q || cX >= PRIME_Q || cY >= PRIME_Q) revert InvalidProof();

        uint256 alphaX = ALPHA_X;
        uint256 alphaY = ALPHA_Y;
        uint256 betaX1 = BETA_X1;
        uint256 betaX2 = BETA_X2;
        uint256 betaY1 = BETA_Y1;
        uint256 betaY2 = BETA_Y2;
        uint256 gammaX1 = GAMMA_X1;
        uint256 gammaX2 = GAMMA_X2;
        uint256 gammaY1 = GAMMA_Y1;
        uint256 gammaY2 = GAMMA_Y2;
        uint256 deltaX1 = DELTA_X1;
        uint256 deltaX2 = DELTA_X2;
        uint256 deltaY1 = DELTA_Y1;
        uint256 deltaY2 = DELTA_Y2;
        uint256 ic0x = IC0_X;
        uint256 ic0y = IC0_Y;
        uint256 ic1x = IC1_X;
        uint256 ic1y = IC1_Y;
        uint256 negAY = aY == 0 ? 0 : PRIME_Q - aY;

        bool valid;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            // Compute vk_x = IC0 + pubInput * IC1 via ecMul (0x07) + ecAdd (0x06) directly into pairing slot [12..13]
            mstore(ptr, ic1x)
            mstore(add(ptr, 32), ic1y)
            mstore(add(ptr, 64), pubInput)
            let ok := staticcall(gas(), 0x07, ptr, 96, ptr, 64)
            if ok {
                mstore(add(ptr, 64), ic0x)
                mstore(add(ptr, 96), ic0y)
                ok := staticcall(gas(), 0x06, ptr, 128, add(ptr, 384), 64)
            }
            if ok {
                // Build 24-word ecPairing input in-place at ptr (768 bytes)
                mstore(ptr, aX)
                mstore(add(ptr, 32), negAY)
                calldatacopy(add(ptr, 64), add(proof.offset, 64), 128) // bX1, bX2, bY1, bY2

                mstore(add(ptr, 192), alphaX)
                mstore(add(ptr, 224), alphaY)
                mstore(add(ptr, 256), betaX1)
                mstore(add(ptr, 288), betaX2)
                mstore(add(ptr, 320), betaY1)
                mstore(add(ptr, 352), betaY2)

                // ptr + 384, ptr + 416 already hold (vkX, vkY) from ecAdd output!
                mstore(add(ptr, 448), gammaX1)
                mstore(add(ptr, 480), gammaX2)
                mstore(add(ptr, 512), gammaY1)
                mstore(add(ptr, 544), gammaY2)

                mstore(add(ptr, 576), cX)
                mstore(add(ptr, 608), cY)
                mstore(add(ptr, 640), deltaX1)
                mstore(add(ptr, 672), deltaX2)
                mstore(add(ptr, 704), deltaY1)
                mstore(add(ptr, 736), deltaY2)

                ok := staticcall(gas(), 0x08, ptr, 768, 0x00, 32)
                valid := and(ok, eq(mload(0x00), 1))
            }
        }
        if (!valid) revert InvalidProof();
    }

    /// @notice Exact same canonical 68-byte-per-claim sorted statement as `LeanSphincsClaimAggregator`.
    function statementFor(AuthenticatedClaim[] calldata claims) public pure returns (bytes memory statement) {
        uint256 count = claims.length;
        if (count == 0 || count > MAX_BATCH) revert InvalidBatch();

        statement = new bytes(count * 68);
        bytes32 typeHash = Encoding.USER_OP_TYPEHASH;

        if (count == 1) {
            assembly ("memory-safe") {
                let c := claims.offset
                let w0 := calldataload(c)
                let tail := calldataload(add(c, 32))
                mstore(0x00, typeHash)
                mstore(0x20, calldataload(add(c, 64)))
                let digest := keccak256(0x00, 0x40)
                let dst := add(statement, 32)
                mstore(dst, w0)
                mstore(add(dst, 32), tail)
                mstore(add(dst, 36), digest)
            }
            return statement;
        }

        bytes32[] memory digests = new bytes32[](count);
        assembly ("memory-safe") {
            let cBase := claims.offset
            let dBase := add(digests, 32)
            let sBase := add(statement, 32)
            let mask4 := 0xffffffff00000000000000000000000000000000000000000000000000000000
            mstore(0x00, typeHash)

            for { let i := 0 } lt(i, count) { i := add(i, 1) } {
                let c := add(cBase, mul(i, 96))
                let w0 := calldataload(c)
                let tail := and(calldataload(add(c, 32)), mask4)
                mstore(0x20, calldataload(add(c, 64)))
                let digest := keccak256(0x00, 0x40)
                mstore(add(dBase, shl(5, i)), digest)

                // In-place insertion sort directly into 68-byte statement buffer
                let pos := i
                for {} gt(pos, 0) {} {
                    let prevOff := add(sBase, mul(sub(pos, 1), 68))
                    let pw0 := mload(prevOff)
                    let less := 0
                    switch eq(w0, pw0)
                    case 0 { less := lt(w0, pw0) }
                    default {
                        let ptail := and(mload(add(prevOff, 32)), mask4)
                        switch eq(tail, ptail)
                        case 0 { less := lt(tail, ptail) }
                        default { less := lt(digest, mload(add(prevOff, 36))) }
                    }
                    if iszero(less) { break }
                    let curOff := add(prevOff, 68)
                    mstore(curOff, pw0)
                    mstore(add(curOff, 32), mload(add(prevOff, 32)))
                    mstore(add(curOff, 36), mload(add(prevOff, 36)))
                    pos := sub(pos, 1)
                }
                let dst := add(sBase, mul(pos, 68))
                mstore(dst, w0)
                mstore(add(dst, 32), tail)
                mstore(add(dst, 36), digest)
            }
        }
        if (LibSort.hasDuplicate(digests)) revert DuplicateOperation();
    }
}
