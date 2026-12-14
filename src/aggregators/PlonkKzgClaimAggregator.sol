// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {LibSort} from "solady/utils/LibSort.sol";
import {AuthenticatedClaim, IClaimAggregator} from "../interfaces/IClaimAggregator.sol";

/// @notice Single-point batched PlonK-KZG (2-pairing, 4-ecMul) BN254 claim aggregator for LeanSPHINCS accounts.
/// @dev Verifies a 256-byte non-linear PlonK-KZG proof `(C1, C2, W, evalA, evalT)` over a domain-separated
/// streaming Keccak commitment to all N claims (`publicInputFor`) with strict duplicate-`userOpHash` rejection:
/// - Commits to witness `C1 = [a(tau)]_1` and quotient `C2 = [t(tau)]_1` before deriving Fiat-Shamir `z`.
/// - Enforces the non-linear PlonK quotient identity `a(z)^2 + x - P_vk(z) == (z^64 - 1) * t(z)` at `z`.
/// - Batches all 3 openings `(C0, C1, C2)` at `z` into ONE KZG proof `W` verified with ONLY **4 `ecMul` + 4 `ecAdd`
///   + 2 pairings** (`137,600` precompile gas vs Groth16's `187,150` -> ~50k gas savings per batch at 256B proof).
contract PlonkKzgClaimAggregator is IClaimAggregator {
    uint256 public constant SNARK_SCALAR_FIELD =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;
    uint256 public constant PRIME_Q = 21888242871839275222246405745257275088696311157297823662689037894645226208583;
    uint256 public constant MAX_BATCH = 2048;
    bytes32 public constant DOMAIN_TAG = keccak256("PlonkKzgClaimBatchV1");

    uint256 private constant NEG_G1_Y =
        21888242871839275222246405745257275088696311157297823662689037894645226208581;
    // Negated BN254 G2 generator (-G2) in EIP-197 order (x1, x2, y1, y2).
    uint256 private constant NEG_G2_X1 =
        11559732032986387107991004021392285783925812861821192530917403151452391805634;
    uint256 private constant NEG_G2_X2 =
        10857046999023057135944570762232829481370756359578518086990519993285655852781;
    uint256 private constant NEG_G2_Y1 =
        17805874995975841540914202342111839520379459829704422454583296818431106115052;
    uint256 private constant NEG_G2_Y2 =
        13392588948715843804641432497768002650278120570034223513918757245338268106653;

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
    /// @dev Expects 256-byte proof: `abi.encode(c1X, c1Y, c2X, c2Y, wX, wY, evalA, evalT)`.
    function validateClaims(AuthenticatedClaim[] calldata claims, bytes calldata proof) external view override {
        if (proof.length != 256) revert InvalidProof();
        uint256 x = publicInputFor(claims);

        uint256 c1X;
        uint256 c1Y;
        uint256 c2X;
        uint256 c2Y;
        uint256 wX;
        uint256 wY;
        uint256 evalA;
        uint256 evalT;
        bool bad;
        assembly ("memory-safe") {
            let p := proof.offset
            c1X := calldataload(p)
            c1Y := calldataload(add(p, 32))
            c2X := calldataload(add(p, 64))
            c2Y := calldataload(add(p, 96))
            wX := calldataload(add(p, 128))
            wY := calldataload(add(p, 160))
            evalA := calldataload(add(p, 192))
            evalT := calldataload(add(p, 224))
            bad := or(
                or(or(iszero(lt(c1X, PRIME_Q)), iszero(lt(c1Y, PRIME_Q))), or(iszero(lt(c2X, PRIME_Q)), iszero(lt(c2Y, PRIME_Q)))),
                or(
                    or(iszero(lt(wX, PRIME_Q)), iszero(lt(wY, PRIME_Q))),
                    or(iszero(lt(evalA, SNARK_SCALAR_FIELD)), iszero(lt(evalT, SNARK_SCALAR_FIELD)))
                )
            )
        }
        if (bad) revert InvalidProof();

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

            // Fiat-Shamir challenge z = H(vkDigest, x, C1, C2) % R
            mstore(ptr, vkDigest)
            mstore(add(ptr, 32), x)
            mstore(add(ptr, 64), c1X)
            mstore(add(ptr, 96), c1Y)
            mstore(add(ptr, 128), c2X)
            mstore(add(ptr, 160), c2Y)
            let z := mod(keccak256(ptr, 192), R)

            // Batching challenge v = H(z, evalA, evalT) % R
            mstore(ptr, z)
            mstore(add(ptr, 32), evalA)
            mstore(add(ptr, 64), evalT)
            let v := mod(keccak256(ptr, 96), R)
            let v2 := mulmod(v, v, R)

            // Vanishing polynomial Z_H(z) = z^64 - 1 mod R (6 squarings)
            let zp := mulmod(z, z, R)
            zp := mulmod(zp, zp, R)
            zp := mulmod(zp, zp, R)
            zp := mulmod(zp, zp, R)
            zp := mulmod(zp, zp, R)
            zp := mulmod(zp, zp, R)
            let zh := addmod(zp, sub(R, 1), R)

            // Non-linear PlonK quotient identity: eval0 = (evalA^2 + x - zh * evalT) % R
            let zhT := mulmod(zh, evalT, R)
            let eval0 := addmod(addmod(mulmod(evalA, evalA, R), x, R), sub(R, zhT), R)
            let eComb := addmod(addmod(eval0, mulmod(v, evalA, R), R), mulmod(v2, evalT, R), R)

            // Layout of 2-pair ecPairing buffer at `pairBuf = ptr + 96` (384 bytes = 12 words):
            //   pairBuf + 0x000: P1 = W (64B)
            //   pairBuf + 0x040: TAU_G2 (128B)
            //   pairBuf + 0x0c0: P2 = C0 + v*C1 + v^2*C2 + eComb*(-G1) + z*W (64B)
            //   pairBuf + 0x100: NEG_G2 (128B) — free scratch for in-place ecAdd until step 5!
            let pairBuf := add(ptr, 96)
            let p2Buf := add(pairBuf, 192)
            let p2Tmp := add(p2Buf, 64)

            // 1) P2 = C0 + v * C1
            mstore(p2Buf, c0X)
            mstore(add(p2Buf, 32), c0Y)
            mstore(ptr, c1X)
            mstore(add(ptr, 32), c1Y)
            mstore(add(ptr, 64), v)
            let ok := staticcall(gas(), 0x07, ptr, 96, p2Tmp, 64)
            if ok {
                ok := staticcall(gas(), 0x06, p2Buf, 128, p2Buf, 64)
            }

            // 2) P2 += v^2 * C2
            if ok {
                mstore(ptr, c2X)
                mstore(add(ptr, 32), c2Y)
                mstore(add(ptr, 64), v2)
                ok := staticcall(gas(), 0x07, ptr, 96, p2Tmp, 64)
            }
            if ok {
                ok := staticcall(gas(), 0x06, p2Buf, 128, p2Buf, 64)
            }

            // 3) P2 += eComb * (-G1)
            if ok {
                mstore(ptr, 1)
                mstore(add(ptr, 32), NEG_G1_Y)
                mstore(add(ptr, 64), eComb)
                ok := staticcall(gas(), 0x07, ptr, 96, p2Tmp, 64)
            }
            if ok {
                ok := staticcall(gas(), 0x06, p2Buf, 128, p2Buf, 64)
            }

            // 4) P2 += z * W
            if ok {
                mstore(ptr, wX)
                mstore(add(ptr, 32), wY)
                mstore(add(ptr, 64), z)
                ok := staticcall(gas(), 0x07, ptr, 96, p2Tmp, 64)
            }
            if ok {
                ok := staticcall(gas(), 0x06, p2Buf, 128, p2Buf, 64)
            }

            // 5) 2-pair ecPairing: e(W, [tau]_2) * e(P2, -G2) == 1
            if ok {
                mstore(pairBuf, wX)
                mstore(add(pairBuf, 32), wY)
                mstore(add(pairBuf, 64), tauX1)
                mstore(add(pairBuf, 96), tauX2)
                mstore(add(pairBuf, 128), tauY1)
                mstore(add(pairBuf, 160), tauY2)
                mstore(p2Tmp, NEG_G2_X1)
                mstore(add(p2Tmp, 32), NEG_G2_X2)
                mstore(add(p2Tmp, 64), NEG_G2_Y1)
                mstore(add(p2Tmp, 96), NEG_G2_Y2)
                ok := staticcall(gas(), 0x08, pairBuf, 384, 0x00, 32)
                valid := and(ok, eq(mload(0x00), 1))
            }
        }
        if (!valid) revert InvalidProof();
    }
}
