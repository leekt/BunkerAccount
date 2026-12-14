// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {LibSort} from "solady/utils/LibSort.sol";
import {AuthenticatedClaim, IClaimAggregator} from "../interfaces/IClaimAggregator.sol";

/// @notice 2-pairing KZG/SHPlonk (FFLONK-style) BN254 claim aggregator for LeanSPHINCS account aggregation.
/// @dev Alternative SNARK aggregation algorithm to 4-pairing Groth16 (`Groth16ClaimAggregator` /
/// `StreamingGroth16ClaimAggregator`):
/// - Commits to all N claims via a domain-separated streaming Keccak hash (`publicInputFor`) with strict
///   duplicate-`userOpHash` rejection.
/// - Verifies a 256-byte 2-point batched KZG/SHPlonk proof `(C1, W1, W2, evalF, evalQ)` using Fiat-Shamir
///   challenges `(z, v, y, u)`, 5 `ecMul` (`0x07`), 5 `ecAdd` (`0x06`), and ONLY **2 pairings** (`0x08`, 113k gas
///   vs Groth16's 4 pairings at 181k gas -> ~35-40k gas savings per batch at identical 256-byte proof size).
contract FflonkClaimAggregator is IClaimAggregator {
    uint256 public constant SNARK_SCALAR_FIELD =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;
    uint256 public constant PRIME_Q = 21888242871839275222246405745257275088696311157297823662689037894645226208583;
    uint256 public constant MAX_BATCH = 2048;
    bytes32 public constant DOMAIN_TAG = keccak256("FflonkKzgClaimBatchV1");

    // Negated BN254 G2 generator (-G2) in EIP-197 order (x1, x2, y1, y2).
    uint256 private constant NEG_G2_X1 =
        11559732032986387107991004021392285783925812861821192530917403151452391805634;
    uint256 private constant NEG_G2_X2 =
        10857046999023057135944570762232829481370756359578518086990519993285655852781;
    uint256 private constant NEG_G2_Y1 =
        17805874995975841540914202342111839520379459829704422454583296818431106115052;
    uint256 private constant NEG_G2_Y2 =
        13392588948715843804641432497768002650278120570034223513918757245338268106653;

    // Preprocessed verifying key: C0 = [P_vk(tau)]_1, TAU_G2 = [tau]_2, and domain VK digest.
    uint256 public immutable C0_X;
    uint256 public immutable C0_Y;
    uint256 public immutable TAU_X1;
    uint256 public immutable TAU_X2;
    uint256 public immutable TAU_Y1;
    uint256 public immutable TAU_Y2;
    bytes32 public immutable VK_DIGEST;

    error InvalidBatch();
    error DuplicateOperation();
    error InvalidProof();

    struct VerifyingKey {
        uint256[2] c0; // [P_vk(tau)]_1
        uint256[4] tauG2; // [tau]_2 in EIP-197 G2 order
    }

    constructor(VerifyingKey memory vk) {
        C0_X = vk.c0[0];
        C0_Y = vk.c0[1];
        TAU_X1 = vk.tauG2[0];
        TAU_X2 = vk.tauG2[1];
        TAU_Y1 = vk.tauG2[2];
        TAU_Y2 = vk.tauG2[3];
        VK_DIGEST = keccak256(abi.encode(vk.c0, vk.tauG2));
    }

    /// @notice Computes `keccak256(DOMAIN_TAG || packedClaims) % R` and rejects duplicate `userOpHash` values.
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
    /// @dev Expects 256-byte proof: `abi.encode(c1X, c1Y, w1X, w1Y, w2X, w2Y, evalF, evalQ)`.
    function validateClaims(AuthenticatedClaim[] calldata claims, bytes calldata proof) external view override {
        if (proof.length != 256) revert InvalidProof();
        uint256 x = publicInputFor(claims);

        uint256 c1X;
        uint256 c1Y;
        uint256 w1X;
        uint256 w1Y;
        uint256 w2X;
        uint256 w2Y;
        uint256 evalF;
        uint256 evalQ;
        assembly ("memory-safe") {
            let p := proof.offset
            c1X := calldataload(p)
            c1Y := calldataload(add(p, 32))
            w1X := calldataload(add(p, 64))
            w1Y := calldataload(add(p, 96))
            w2X := calldataload(add(p, 128))
            w2Y := calldataload(add(p, 160))
            evalF := calldataload(add(p, 192))
            evalQ := calldataload(add(p, 224))
        }
        if (
            c1X >= PRIME_Q || c1Y >= PRIME_Q || w1X >= PRIME_Q || w1Y >= PRIME_Q || w2X >= PRIME_Q || w2Y >= PRIME_Q
                || evalF >= SNARK_SCALAR_FIELD || evalQ >= SNARK_SCALAR_FIELD
        ) {
            revert InvalidProof();
        }

        bytes32 vkDigest = VK_DIGEST;
        uint256 c0X = C0_X;
        uint256 c0Y = C0_Y;
        uint256 tauX1 = TAU_X1;
        uint256 tauX2 = TAU_X2;
        uint256 tauY1 = TAU_Y1;
        uint256 tauY2 = TAU_Y2;

        bool valid;
        assembly ("memory-safe") {
            let R := SNARK_SCALAR_FIELD
            let ptr := mload(0x40)

            // Fiat-Shamir challenges:
            // z = H(vkDigest, x, c1X, c1Y) % R
            mstore(ptr, vkDigest)
            mstore(add(ptr, 32), x)
            mstore(add(ptr, 64), c1X)
            mstore(add(ptr, 96), c1Y)
            let z := mod(keccak256(ptr, 128), R)

            // v = H(z, evalF) % R
            mstore(0x00, z)
            mstore(0x20, evalF)
            let v := mod(keccak256(0x00, 64), R)

            // y = H(v, w1X, w1Y) % R
            mstore(ptr, v)
            mstore(add(ptr, 32), w1X)
            mstore(add(ptr, 64), w1Y)
            let y := mod(keccak256(ptr, 96), R)

            // u = H(y, evalQ, w2X, w2Y) % R
            mstore(ptr, y)
            mstore(add(ptr, 32), evalQ)
            mstore(add(ptr, 64), w2X)
            mstore(add(ptr, 96), w2Y)
            let u := mod(keccak256(ptr, 128), R)

            // Combined scalar evaluation: eComb = (eval0 + v*evalF + u*evalQ) % R, where eval0 = (x + evalF) % R.
            let eval0 := addmod(x, evalF, R)
            let eComb := addmod(addmod(eval0, mulmod(v, evalF, R), R), mulmod(u, evalQ, R), R)
            let negEComb := sub(R, eComb)
            if iszero(eComb) { negEComb := 0 }
            let vu := addmod(v, u, R)
            let uy := mulmod(u, y, R)

            // Layout of 2-pair ecPairing buffer at `pairBuf = ptr + 128` (384 bytes = 12 words):
            //   pairBuf + 0x000: P1 = W1 + u * W2 (64B)
            //   pairBuf + 0x040: TAU_G2 (128B)
            //   pairBuf + 0x0c0: P2 = C0 + (v+u)*C1 + (-eComb)*G1 + z*W1 + (u*y)*W2 (64B)
            //   pairBuf + 0x100: NEG_G2 (128B)
            let pairBuf := add(ptr, 128)
            let p2Buf := add(pairBuf, 192)

            // 1) P1 = W1 + u * W2
            mstore(ptr, w2X)
            mstore(add(ptr, 32), w2Y)
            mstore(add(ptr, 64), u)
            let ok := staticcall(gas(), 0x07, ptr, 96, ptr, 64)
            if ok {
                mstore(add(ptr, 64), w1X)
                mstore(add(ptr, 96), w1Y)
                ok := staticcall(gas(), 0x06, ptr, 128, pairBuf, 64)
            }

            // 2) P2 = C0 + (v+u)*C1
            if ok {
                mstore(ptr, c1X)
                mstore(add(ptr, 32), c1Y)
                mstore(add(ptr, 64), vu)
                ok := staticcall(gas(), 0x07, ptr, 96, ptr, 64)
            }
            if ok {
                mstore(add(ptr, 64), c0X)
                mstore(add(ptr, 96), c0Y)
                ok := staticcall(gas(), 0x06, ptr, 128, p2Buf, 64)
            }

            // 3) P2 += (-eComb) * G1 (G1 = (1, 2))
            if ok {
                mstore(ptr, 1)
                mstore(add(ptr, 32), 2)
                mstore(add(ptr, 64), negEComb)
                ok := staticcall(gas(), 0x07, ptr, 96, ptr, 64)
            }
            if ok {
                mstore(add(ptr, 64), mload(p2Buf))
                mstore(add(ptr, 96), mload(add(p2Buf, 32)))
                ok := staticcall(gas(), 0x06, ptr, 128, p2Buf, 64)
            }

            // 4) P2 += z * W1
            if ok {
                mstore(ptr, w1X)
                mstore(add(ptr, 32), w1Y)
                mstore(add(ptr, 64), z)
                ok := staticcall(gas(), 0x07, ptr, 96, ptr, 64)
            }
            if ok {
                mstore(add(ptr, 64), mload(p2Buf))
                mstore(add(ptr, 96), mload(add(p2Buf, 32)))
                ok := staticcall(gas(), 0x06, ptr, 128, p2Buf, 64)
            }

            // 5) P2 += (u * y) * W2
            if ok {
                mstore(ptr, w2X)
                mstore(add(ptr, 32), w2Y)
                mstore(add(ptr, 64), uy)
                ok := staticcall(gas(), 0x07, ptr, 96, ptr, 64)
            }
            if ok {
                mstore(add(ptr, 64), mload(p2Buf))
                mstore(add(ptr, 96), mload(add(p2Buf, 32)))
                ok := staticcall(gas(), 0x06, ptr, 128, p2Buf, 64)
            }

            // 6) 2-pair ecPairing: e(P1, [tau]_2) * e(P2, -G2) == 1
            if ok {
                mstore(add(pairBuf, 64), tauX1)
                mstore(add(pairBuf, 96), tauX2)
                mstore(add(pairBuf, 128), tauY1)
                mstore(add(pairBuf, 160), tauY2)
                mstore(add(pairBuf, 256), NEG_G2_X1)
                mstore(add(pairBuf, 288), NEG_G2_X2)
                mstore(add(pairBuf, 320), NEG_G2_Y1)
                mstore(add(pairBuf, 352), NEG_G2_Y2)
                ok := staticcall(gas(), 0x08, pairBuf, 384, 0x00, 32)
                valid := and(ok, eq(mload(0x00), 1))
            }
        }
        if (!valid) revert InvalidProof();
    }
}
