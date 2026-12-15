// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {LibSort} from "solady/utils/LibSort.sol";
import {AuthenticatedClaim, IClaimAggregator} from "../interfaces/IClaimAggregator.sol";
import {Groth16ClaimAggregator} from "./Groth16ClaimAggregator.sol";

/// @notice Order-committed streaming-hash BN254 Groth16 claim aggregator.
/// @dev Alternative signature aggregation algorithm to sorted-statement `Groth16ClaimAggregator`:
/// instead of sorting N 68-byte records on-chain and computing N per-claim `userOpDigest` keccaks,
/// the SNARK prover commits directly to the bundler's ordered claim batch via a single domain-separated
/// streaming Keccak hash `x = keccak256(DOMAIN || (pkWord0 || pkTail || userOpHash)[0..N-1]) % R`,
/// while still enforcing strict duplicate-`userOpHash` rejection and full 4-pair BN254 Groth16 verification.
contract StreamingGroth16ClaimAggregator is IClaimAggregator {
    uint256 public constant SNARK_SCALAR_FIELD =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;
    uint256 public constant PRIME_Q = 21888242871839275222246405745257275088696311157297823662689037894645226208583;
    uint256 public constant MAX_BATCH = 2048;
    bytes32 public constant DOMAIN_TAG = keccak256("StreamingGroth16ClaimBatchV1");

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

    constructor(Groth16ClaimAggregator.VerifyingKey memory vk) {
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

    /// @notice Computes the public scalar input `keccak256(DOMAIN_TAG || packedClaims) % R` and rejects duplicates.
    function publicInputFor(AuthenticatedClaim[] calldata claims) public pure returns (uint256 pubInput) {
        uint256 count = claims.length;
        if (count == 0 || count > MAX_BATCH) revert InvalidBatch();

        bytes32 domain = DOMAIN_TAG;
        if (count <= 16) {
            bool dup;
            assembly ("memory-safe") {
                let mask4 := 0xffffffff00000000000000000000000000000000000000000000000000000000
                let ptr := mload(0x40)
                mstore(ptr, domain)
                let dst := add(ptr, 32)
                let dupBase := add(dst, mul(count, 68))
                let dupEnd := dupBase
                let cPtr := claims.offset
                let cEnd := add(cPtr, mul(count, 96))

                for {} lt(cPtr, cEnd) {
                    cPtr := add(cPtr, 96)
                    dst := add(dst, 68)
                } {
                    let opHash := calldataload(add(cPtr, 64))
                    for { let dp := dupBase } lt(dp, dupEnd) { dp := add(dp, 32) } {
                        if eq(mload(dp), opHash) {
                            dup := 1
                            break
                        }
                    }
                    if dup { break }
                    mstore(dupEnd, opHash)
                    dupEnd := add(dupEnd, 32)

                    mstore(dst, calldataload(cPtr))
                    mstore(add(dst, 32), and(calldataload(add(cPtr, 32)), mask4))
                    mstore(add(dst, 36), opHash)
                }
                if iszero(dup) {
                    pubInput := mod(keccak256(ptr, add(32, mul(count, 68))), SNARK_SCALAR_FIELD)
                }
            }
            if (dup) revert DuplicateOperation();
            return pubInput;
        }

        // General O(N log N) duplicate check for 17..2048 claims.
        bytes32[] memory opHashes = new bytes32[](count);
        assembly ("memory-safe") {
            let mask4 := 0xffffffff00000000000000000000000000000000000000000000000000000000
            let ptr := mload(0x40)
            mstore(ptr, domain)
            let dst := add(ptr, 32)
            let hPtr := add(opHashes, 32)
            let cPtr := claims.offset
            let cEnd := add(cPtr, mul(count, 96))
            for {} lt(cPtr, cEnd) {
                cPtr := add(cPtr, 96)
                dst := add(dst, 68)
                hPtr := add(hPtr, 32)
            } {
                let opHash := calldataload(add(cPtr, 64))
                mstore(hPtr, opHash)
                mstore(dst, calldataload(cPtr))
                mstore(add(dst, 32), and(calldataload(add(cPtr, 32)), mask4))
                mstore(add(dst, 36), opHash)
            }
            pubInput := mod(keccak256(ptr, add(32, mul(count, 68))), SNARK_SCALAR_FIELD)
        }
        if (LibSort.hasDuplicate(opHashes)) revert DuplicateOperation();
    }

    /// @inheritdoc IClaimAggregator
    function validateClaims(AuthenticatedClaim[] calldata claims, bytes calldata proof) external view override {
        if (proof.length != 256) revert InvalidProof();
        uint256 pubInput = publicInputFor(claims);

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
                mstore(ptr, aX)
                mstore(add(ptr, 32), negAY)
                calldatacopy(add(ptr, 64), add(proof.offset, 64), 128)

                mstore(add(ptr, 192), alphaX)
                mstore(add(ptr, 224), alphaY)
                mstore(add(ptr, 256), betaX1)
                mstore(add(ptr, 288), betaX2)
                mstore(add(ptr, 320), betaY1)
                mstore(add(ptr, 352), betaY2)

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
}
