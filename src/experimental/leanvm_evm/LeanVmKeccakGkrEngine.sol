// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {LeanVmTypes} from "./LeanVmTypes.sol";
import {LeanVmComputeBase, LeanVmComputeSol, LeanVmComputeHR} from "./LeanVmCompute.sol";

/// @notice Full & Resumable Keccak GKR (12 layers + opening) & Ring-Switch Engine.
/// Uses rank-1 factored Keccak linear-transpose identities (grouped by rotation shift) so:
///   - Zero 1,600-element weight array in memory OR storage (layer state is only 12 scalars: local[11] + beta!)
///   - ~30% fewer E::mul operations than naive 1,600-bit linear_transpose
///   - Exact bit-for-bit equivalence to `crates/verifier/src/keccak.rs` and `ring_switch.rs`.
abstract contract LeanVmKeccakGkrShared is LeanVmComputeBase {
    struct KeccakAndRingResult {
        bool ok;
        uint256 frontAfter;
        LeanVmTypes.SpongeState sponge;
        uint256 rsTarget;
        uint256[] rsPoint;
        uint256[64] rsCoeffs;
    }

    // -------------------------------------------------------------------------
    // Constants: KECCAK_RC, KECCAK_RHO, KECCAK_PI, RMFE_EMBED, RMFE_PROJECT
    // -------------------------------------------------------------------------

    function _keccakRc(uint256 r) internal pure returns (uint64) {
        uint64[24] memory rc = [
            uint64(0x0000000000000001),
            0x0000000000008082,
            0x800000000000808A,
            0x8000000080008000,
            0x000000000000808B,
            0x0000000080000001,
            0x8000000080008081,
            0x8000000000008009,
            0x000000000000008A,
            0x0000000000000088,
            0x0000000080008009,
            0x000000008000000A,
            0x000000008000808B,
            0x800000000000008B,
            0x8000000000008089,
            0x8000000000008003,
            0x8000000000008002,
            0x8000000000000080,
            0x000000000000800A,
            0x800000008000000A,
            0x8000000080008081,
            0x8000000000008080,
            0x0000000080000001,
            0x8000000080008008
        ];
        return rc[r];
    }

    function _keccakRho() internal pure returns (uint8[25] memory) {
        return [uint8(0), 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14];
    }

    function _keccakPi() internal pure returns (uint8[25] memory) {
        return [uint8(0), 10, 20, 5, 15, 16, 1, 11, 21, 6, 7, 17, 2, 12, 22, 23, 8, 18, 3, 13, 14, 24, 9, 19, 4];
    }

    function _rmfeEmbed() internal pure returns (uint32[16] memory) {
        return [
            uint32(0x40c50b),
            0x7f79f2,
            0x4b4e0a,
            0x72740c,
            0x5357da,
            0x1d1c9e,
            0x04be6e,
            0x785246,
            0x097cdc,
            0x109e7e,
            0x1f1454,
            0x213cfc,
            0x4cfcc8,
            0x775770,
            0x187386,
            0x818a16
        ];
    }

    function _rmfeProject() internal pure returns (uint64[16] memory) {
        return [
            uint64(0x1),
            0x7fffffffffff,
            0x274e9d3a74e9,
            0x1d3a74e9d3a7,
            0x65cb972e5cb9,
            0x5cb972e5cb97,
            0x6690aec7cd21,
            0x5d8f9a42bb1f,
            0x73485763e690,
            0x3750967c6ea1,
            0x12cf8dd4259f,
            0x1ba84b3e3750,
            0x0ad0c9f715a1,
            0x064fb8ad0c9f,
            0x456864fb8ad0,
            0x400000000000
        ];
    }

    // -------------------------------------------------------------------------
    // Output & Input Word Windows (matches keccak.rs lines 48-203)
    // -------------------------------------------------------------------------

    function _outputWordWindows(uint256 w)
        internal
        pure
        returns (uint256 count, uint8[2] memory slot, uint8[2] memory from, uint8[2] memory len, uint8[2] memory to)
    {
        unchecked {
            if (w < 25) {
                count = 1;
                slot[0] = uint8(w);
                from[0] = 0;
                len[0] = 64;
                to[0] = 0;
                return (count, slot, from, len, to);
            }
            if (w == 25) {
                count = 1;
                slot[0] = 2;
                from[0] = 0;
                len[0] = 16;
                to[0] = 0;
                return (count, slot, from, len, to);
            }
            int8[9] memory offs = [int8(-6), -4, -2, 2, 4, 6, 10, 12, 14];
            int256 lo = 8 * int256(offs[w - 26]);
            int256 hi = lo + 64;
            int256[3] memory ra = [int256(0), 64, 128];
            int256[3] memory rb = [int256(64), 128, 144];
            for (uint256 l; l < 3; ++l) {
                int256 x = ra[l] > lo ? ra[l] : lo;
                int256 y = rb[l] < hi ? rb[l] : hi;
                if (x < y) {
                    slot[count] = uint8(l);
                    from[count] = uint8(uint256(x - ra[l]));
                    len[count] = uint8(uint256(y - x));
                    to[count] = uint8(uint256(x - lo));
                    ++count;
                }
            }
        }
    }

    function _prevLaneWeights(uint256[11] memory prevLocal, uint256 prevBeta)
        internal
        pure
        returns (uint256[] memory prevEqZ, uint256[25] memory laneW)
    {
        unchecked {
            uint256[] memory lz = new uint256[](6);
            uint256[] memory ll = new uint256[](5);
            for (uint256 i; i < 6; ++i) lz[i] = prevLocal[i];
            for (uint256 i; i < 5; ++i) ll[i] = prevLocal[6 + i];
            prevEqZ = _eqKernel(lz);
            uint256[] memory eqLane = _eqKernel(ll);
            for (uint256 l; l < 25; ++l) {
                uint256 rowBase = 5 * (l / 5);
                uint256 l4 = ((l % 5) + 4) % 5 + rowBase;
                uint256 l3 = ((l % 5) + 3) % 5 + rowBase;
                laneW[l] = eqLane[l] ^ _eMul(prevBeta, eqLane[l4] ^ _eMul(prevBeta, eqLane[l3]));
            }
        }
    }

    /// @notice Computes lane-0 bit weight at bit `z` for either step 0 (output_weights) or step > 0 (rank-1 L^T).
    function _lane0WeightAt(
        bool isFirst,
        uint256[] memory wOut,
        uint256[] memory prevEqZ,
        uint256[25] memory prevLaneW,
        uint8[25] memory pi,
        uint8[25] memory rho,
        uint256 z
    ) internal pure returns (uint256 acc) {
        unchecked {
            if (isFirst) {
                // Only windows touching lane 0 (w=0 and value windows with slot==0)
                acc = _eMulK(wOut[0], uint64(1) << z);
                for (uint256 w = 26; w < 35; ++w) {
                    (uint256 cnt, uint8[2] memory sl, uint8[2] memory fr, uint8[2] memory ln, uint8[2] memory to) =
                        _outputWordWindows(w);
                    for (uint256 k; k < cnt; ++k) {
                        if (sl[k] == 0 && z >= fr[k] && z < uint256(fr[k]) + uint256(ln[k])) {
                            acc ^= _eMulK(wOut[w], uint64(1) << (uint256(to[k]) + (z - fr[k])));
                        }
                    }
                }
                return acc;
            }
            // g[lane, z] = prevLaneW[pi[lane]] * prevEqZ[(z + rho[lane]) % 64]
            // wts[0, z] = g[0, z] + sum_y g[1 + 5y, z] + sum_y g[4 + 5y, (z + 1) % 64]
            acc = _eMul(prevLaneW[pi[0]], prevEqZ[(z + rho[0]) & 63]);
            for (uint256 y; y < 5; ++y) {
                uint256 l1 = 1 + 5 * y;
                uint256 l4 = 4 + 5 * y;
                acc ^= _eMul(prevLaneW[pi[l1]], prevEqZ[(z + rho[l1]) & 63]);
                acc ^= _eMul(prevLaneW[pi[l4]], prevEqZ[(z + 1 + rho[l4]) & 63]);
            }
        }
    }

    function _instanceWeights(uint256 s) internal pure returns (uint256[16] memory mu) {
        unchecked {
            uint256[24] memory pows;
            pows[0] = 1;
            for (uint256 b = 1; b < 24; ++b) {
                pows[b] = _eMul(pows[b - 1], s);
            }
            uint32[16] memory emb = _rmfeEmbed();
            for (uint256 i; i < 16; ++i) {
                uint32 e = emb[i];
                uint256 acc = 0;
                for (uint256 b; b < 24; ++b) {
                    if (((e >> b) & 1) != 0) acc ^= pows[b];
                }
                mu[i] = acc;
            }
        }
    }

    /// @notice Rank-1 shift-grouped `at_local` evaluation, chunkable over `shiftStart .. shiftStart + shiftCount`
    /// (for step > 0, shifts in 0..64) or over `wStart .. wStart + wCount` (for step == 0, words in 0..35).
    function _stepKeccakAtLocalBatch(
        bool isFirst,
        uint256[7] memory wCh7,
        uint256[11] memory prevLocal,
        uint256 prevBeta,
        uint256[11] memory curLocal,
        uint256 start,
        uint256 count
    ) internal pure returns (uint256 partialAt) {
        unchecked {
            uint256[] memory cz = new uint256[](6);
            uint256[] memory cl = new uint256[](5);
            for (uint256 i; i < 6; ++i) cz[i] = curLocal[i];
            for (uint256 i; i < 5; ++i) cl[i] = curLocal[6 + i];
            uint256[] memory eqZ2 = _eqKernel(cz);
            uint256[] memory eqL2 = _eqKernel(cl);

            if (isFirst) {
                uint256[] memory w7 = new uint256[](7);
                for (uint256 i; i < 7; ++i) w7[i] = wCh7[i];
                uint256[] memory kw = _eqKernel(w7);
                uint256 end = start + count;
                if (end > 35) end = 35;
                for (uint256 w = start; w < end; ++w) {
                    uint256 wt = kw[w];
                    (uint256 wc, uint8[2] memory sl, uint8[2] memory fr, uint8[2] memory ln, uint8[2] memory to) =
                        _outputWordWindows(w);
                    for (uint256 k; k < wc; ++k) {
                        uint256 lEq = eqL2[sl[k]];
                        uint256 sAcc = 0;
                        uint256 f0 = fr[k];
                        uint256 t0 = to[k];
                        uint256 l0 = ln[k];
                        for (uint256 z; z < l0; ++z) {
                            sAcc ^= _eMulK(eqZ2[f0 + z], uint64(1) << (t0 + z));
                        }
                        partialAt ^= _eMul(_eMul(lEq, wt), sAcc);
                    }
                }
                return partialAt;
            }

            // Step > 0: group lane coefficients by shift s in 0..63!
            (uint256[] memory prevEqZ, uint256[25] memory laneW) = _prevLaneWeights(prevLocal, prevBeta);
            uint8[25] memory rho = _keccakRho();
            uint8[25] memory pi = _keccakPi();

            uint256[5] memory colSum;
            for (uint256 l; l < 25; ++l) colSum[l % 5] ^= eqL2[l];

            uint256[64] memory shiftCoeff;
            for (uint256 l; l < 25; ++l) {
                uint256 x = l % 5;
                uint256 r = rho[l];
                uint256 lw = laneW[pi[l]];
                uint256 cA = _eMul(lw, eqL2[l] ^ colSum[(x + 4) % 5]);
                uint256 cB = _eMul(lw, colSum[(x + 1) % 5]);
                shiftCoeff[r] ^= cA;
                shiftCoeff[(r + 1) & 63] ^= cB;
            }

            uint256 end = start + count;
            if (end > 64) end = 64;
            for (uint256 s = start; s < end; ++s) {
                uint256 cf = shiftCoeff[s];
                if (cf == 0) continue;
                uint256 dotS = 0;
                for (uint256 z; z < 64; ++z) {
                    dotS ^= _eMul(eqZ2[z], prevEqZ[(z + s) & 63]);
                }
                partialAt ^= _eMul(cf, dotS);
            }
        }
    }

    function _stepKeccakProductCheck(
        uint256 step,
        uint256 segChallenge, // depth=12 -> segments=2 -> segment_bits=1 -> single scalar!
        uint256 claimVal,
        uint256[16] memory mu,
        uint256[] memory prod47,
        bool isFirst,
        uint256[7] memory wCh7,
        uint256[11] memory prevLocal,
        uint256 prevBeta
    ) internal pure returns (bool) {
        unchecked {
            uint64[16] memory proj = _rmfeProject();
            uint256 projected = 0;
            for (uint256 c; c < 47; ++c) {
                uint256 fn = 0;
                for (uint256 i; i < 16; ++i) {
                    if (((proj[i] >> c) & 1) != 0) fn ^= mu[i];
                }
                projected ^= _eMul(fn, prod47[c]);
            }

            uint256 seg0 = 1 ^ segChallenge;
            uint256 seg1 = segChallenge;
            uint64 rc0 = _keccakRc(12 - step - 1);
            uint64 rc1 = _keccakRc(24 - step - 1);

            uint256[] memory wOut;
            uint256[] memory prevEqZ;
            uint256[25] memory laneW;
            uint8[25] memory pi = _keccakPi();
            uint8[25] memory rho = _keccakRho();
            if (isFirst) {
                uint256[] memory w7 = new uint256[](7);
                for (uint256 i; i < 7; ++i) w7[i] = wCh7[i];
                wOut = _eqKernel(w7);
            } else {
                (prevEqZ, laneW) = _prevLaneWeights(prevLocal, prevBeta);
            }

            uint256 s0 = 0;
            uint256 s1 = 0;
            // KECCAK_RC only ever sets bits in {0, 1, 3, 7, 15, 31, 63}!
            uint8[7] memory rcBits = [uint8(0), 1, 3, 7, 15, 31, 63];
            for (uint256 k; k < 7; ++k) {
                uint256 z = rcBits[k];
                bool b0 = ((rc0 >> z) & 1) != 0;
                bool b1 = ((rc1 >> z) & 1) != 0;
                if (b0 || b1) {
                    uint256 wz = _lane0WeightAt(isFirst, wOut, prevEqZ, laneW, pi, rho, z);
                    if (b0) s0 ^= wz;
                    if (b1) s1 ^= wz;
                }
            }
            uint256 iota = _eMul(seg0, s0) ^ _eMul(seg1, s1);
            uint256 muSum = 0;
            for (uint256 i; i < 16; ++i) muSum ^= mu[i];
            return (projected ^ _eMul(iota, muSum)) == claimVal;
        }
    }

    /// @notice Rank-1 shift-grouped Keccak opening dot-product batch.
    /// When `includeFirstAndWords` is true, also includes `committed_row` (first_claim) and `words_row` (input words)!
    function _stepKeccakOpeningBatch(
        uint256 logSteps,
        uint256[] memory instance,
        uint256 firstSegCh,
        uint256[7] memory wCh7,
        uint256[16] memory lastMu,
        uint256[] memory lastPt,
        uint256[11] memory lastLocal,
        uint256 lastBeta,
        uint256[] memory at,
        uint256[] memory slices64,
        uint256 gamma,
        uint256 shiftStart,
        uint256 shiftCount,
        uint8 extraMode
    ) internal pure returns (uint256 partialDot) {
        unchecked {
            uint256 packBits = logSteps - 4;
            uint256[] memory slotPt = new uint256[](6);
            for (uint256 i; i < 6; ++i) slotPt[i] = at[logSteps + i];
            uint256[] memory slots = _eqKernel(slotPt);

            // Inputs row contribution for shifts [shiftStart .. shiftStart + shiftCount)
            if (shiftCount > 0) {
                uint256[] memory muArr = new uint256[](16);
                for (uint256 i; i < 16; ++i) muArr[i] = lastMu[i];
                uint256[] memory low4 = new uint256[](4);
                for (uint256 i; i < 4; ++i) low4[i] = at[i];
                uint256 onInputs = _multilinearEval(muArr, low4);
                for (uint256 i; i < packBits; ++i) {
                    onInputs = _eMul(onInputs, 1 ^ lastPt[i] ^ at[4 + i]);
                }

                uint256 lSeg1 = lastPt[packBits];
                uint256 lSeg0 = 1 ^ lSeg1;
                (uint256[] memory prevEqZ, uint256[25] memory laneW) = _prevLaneWeights(lastLocal, lastBeta);
                uint8[25] memory rho = _keccakRho();
                uint8[25] memory pi = _keccakPi();

                uint256[25] memory S;
                uint256[5] memory colS;
                for (uint256 l; l < 25; ++l) {
                    uint256 sv = _eMul(lSeg0, slots[l]) ^ _eMul(lSeg1, slots[25 + l]);
                    S[l] = sv;
                    colS[l % 5] ^= sv;
                }
                uint256[64] memory shiftCoeff;
                for (uint256 l; l < 25; ++l) {
                    uint256 x = l % 5;
                    uint256 r = rho[l];
                    uint256 lw = laneW[pi[l]];
                    shiftCoeff[r] ^= _eMul(lw, S[l] ^ colS[(x + 4) % 5]);
                    shiftCoeff[(r + 1) & 63] ^= _eMul(lw, colS[(x + 1) % 5]);
                }
                uint256 end = shiftStart + shiftCount;
                if (end > 64) end = 64;
                uint256 inDot = 0;
                for (uint256 s = shiftStart; s < end; ++s) {
                    uint256 cf = shiftCoeff[s];
                    if (cf == 0) continue;
                    uint256 ds = 0;
                    for (uint256 z; z < 64; ++z) {
                        ds ^= _eMul(slices64[z], prevEqZ[(z + s) & 63]);
                    }
                    inDot ^= _eMul(cf, ds);
                }
                partialDot ^= _eMul(onInputs, inDot);
            }

            if (extraMode != 0) {
                // on_instance = eq_eval(instance, at[0..logSteps])
                uint256 onInst = 1;
                for (uint256 i; i < logSteps; ++i) {
                    onInst = _eMul(onInst, 1 ^ instance[i] ^ at[i]);
                }
                uint256[] memory w7 = new uint256[](7);
                for (uint256 i; i < 7; ++i) w7[i] = wCh7[i];
                uint256[] memory kw = _eqKernel(w7);

                uint256 commDot = 0;
                if ((extraMode & 1) != 0) {
                    // 1) committed_row (first_claim, first=1, count=1 -> segment 0 -> slot 25 + lane!)
                    // Words 0..24 are all full 64-bit lanes (from=0, to=0, len=64), sharing one `full64` sum!
                    uint256 fSeg0 = 1 ^ firstSegCh;
                    uint256 full64 = 0;
                    for (uint256 z; z < 64; ++z) full64 ^= _eMulK(slices64[z], uint64(1) << z);
                    uint256 fullW = 0;
                    for (uint256 w; w < 25; ++w) fullW ^= _eMul(slots[25 + w], kw[w]);
                    commDot = _eMul(_eMul(fSeg0, fullW), full64);

                    for (uint256 w = 25; w < 35; ++w) {
                        uint256 wt = kw[w];
                        (uint256 wc, uint8[2] memory sl, uint8[2] memory fr, uint8[2] memory ln, uint8[2] memory to) =
                            _outputWordWindows(w);
                        for (uint256 k; k < wc; ++k) {
                            uint256 sc = _eMul(_eMul(fSeg0, slots[25 + sl[k]]), wt);
                            uint256 f0 = fr[k];
                            uint256 t0 = to[k];
                            uint256 l0 = ln[k];
                            uint256 sAcc = 0;
                            for (uint256 z; z < l0; ++z) {
                                sAcc ^= _eMulK(slices64[f0 + z], uint64(1) << (t0 + z));
                            }
                            commDot ^= _eMul(sc, sAcc);
                        }
                    }
                }

                uint256 wordsDot = 0;
                if ((extraMode & 2) != 0) {
                    // 2) words_row (input_slice_weights for w_in = kw[48..71])
                    for (uint256 v; v < 15; ++v) {
                        wordsDot ^= _eMul(_eMul(kw[48 + v], slots[52]), slices64[v]);
                    }
                    {
                        uint256 sc = _eMul(kw[48 + 15], slots[52]);
                        uint256 sAcc = 0;
                        for (uint256 z; z < 40; ++z) sAcc ^= _eMulK(slices64[24 + z], uint64(1) << z);
                        wordsDot ^= _eMul(sc, sAcc);
                    }
                    {
                        uint256 sc = _eMul(kw[48 + 16], slots[7]);
                        uint256 sAcc = 0;
                        for (uint256 z; z < 16; ++z) sAcc ^= _eMulK(slices64[z], uint64(1) << z);
                        wordsDot ^= _eMul(sc, sAcc);
                    }
                    {
                        uint256 sc = _eMul(kw[48 + 17], slots[9]);
                        uint256 sAcc = 0;
                        for (uint256 z; z < 32; ++z) sAcc ^= _eMulK(slices64[z], uint64(1) << z);
                        wordsDot ^= _eMul(sc, sAcc);
                    }
                    for (uint256 vi; vi < 2; ++vi) {
                        uint256 sc = _eMul(kw[48 + 18 + vi], slots[3 + vi]);
                        uint256 sAcc = 0;
                        for (uint256 b; b < 8; ++b) {
                            uint256 f0 = 8 * b;
                            uint256 t0 = 8 * (7 - b);
                            for (uint256 z; z < 8; ++z) {
                                sAcc ^= _eMulK(slices64[f0 + z], uint64(1) << (t0 + z));
                            }
                        }
                        wordsDot ^= _eMul(sc, sAcc);
                    }
                    for (uint256 b; b < 3; ++b) {
                        uint256 sc = _eMul(kw[48 + 20 + b], slots[53]);
                        uint256 l0 = 16 * (b + 1);
                        uint256 sAcc = 0;
                        for (uint256 z; z < l0; ++z) sAcc ^= _eMulK(slices64[z], uint64(1) << z);
                        wordsDot ^= _eMul(sc, sAcc);
                    }
                }

                partialDot ^= _eMul(_eMul(onInst, gamma), commDot ^ _eMul(gamma, wordsDot));
            }
        }
    }

    // -------------------------------------------------------------------------
    // Ring Switch Computation
    // -------------------------------------------------------------------------

    function _frob8(uint256 v, uint256 p) internal pure returns (uint256) {
        unchecked {
            for (uint256 i; i < 8 * p; ++i) {
                v = _eSquare(v);
            }
            return v;
        }
    }

    function _computeRingCoeffs(uint256[8] memory f, uint256[8] memory g)
        internal
        pure
        returns (uint256[64] memory coeffs)
    {
        unchecked {
            uint256[8] memory gp;
            for (uint256 b; b < 8; ++b) gp[b] = g[b];
            for (uint256 p; p < 8; ++p) {
                uint256 fp = f[p];
                for (uint256 b; b < 8; ++b) {
                    coeffs[8 * p + b] = _eMul(fp, gp[b]);
                    if (p < 7) gp[b] = _frob8(gp[b], 1);
                }
            }
        }
    }

    function _computeRingTarget(uint256[8] memory f, uint256[8] memory g, uint256[] memory slices64)
        internal
        pure
        returns (uint256 target)
    {
        unchecked {
            uint256[] memory imgs = new uint256[](64);
            for (uint256 i; i < 64; ++i) {
                uint256 psi = 0;
                uint256 pw = slices64[i];
                for (uint256 b; b < 8; ++b) {
                    psi ^= _eMul(g[b], pw);
                    if (b < 7) pw = _eSquare(pw);
                }
                imgs[i] = psi;
            }
            uint256 z = 2; // E::GEN
            for (uint256 step; step < 8; ++step) {
                uint256 p = 7 - step;
                z = _frob8(z, 1);
                target ^= _eMul(f[p], _frob8(_polyEval(imgs, z), p));
            }
        }
    }
}

/// @notice Full LVO1/LVC1 Keccak GKR + Ring Switch Engine (< 24,576 B EIP-170).
abstract contract LeanVmKeccakGkrFullBase is LeanVmKeccakGkrShared {
    function verifyKeccakAndRingSwitchFull(
        LeanVmTypes.SpongeState calldata spIn,
        uint256[] calldata kecPoint,
        uint256[] calldata kecVals,
        bytes calldata execSlice
    ) external view returns (KeccakAndRingResult memory res) {
        TranscriptMem memory tr;
        tr.proof = execSlice;
        tr.front = 0;
        tr.back = execSlice.length;
        tr.sponge = spIn;

        unchecked {
            uint256 logSteps = kecPoint.length;
            uint256 packBits = logSteps - 4;

            // 6a] keccak_claims: sample 7 word challenges
            uint256[] memory w7 = _spongeSamples(tr.sponge, 7);
            uint256[7] memory wCh7;
            for (uint256 i; i < 7; ++i) wCh7[i] = w7[i];
            uint256[] memory kw = _eqKernel(w7);

            uint256 outVal = 0;
            for (uint256 i; i < 35; ++i) outVal ^= _eMul(kw[i], kecVals[LeanVmTypes.KECCAK_OUT + i]);
            uint256 inVal = 0;
            for (uint256 i; i < 23; ++i) inVal ^= _eMul(kw[48 + i], kecVals[LeanVmTypes.KECCAK_INW + i]);

            // 6b] verify_keccak: segment_bits = 1 (depth=12, segments=2) -> grind_bits(1)=0!
            uint256 firstSegCh = _spongeSample(tr.sponge);
            (bool ok, uint256 committed) = _trNextScalar(tr);
            if (!ok) return res;

            uint256 claimVal = committed ^ _eMul(firstSegCh, outVal);
            uint256[16] memory mu;
            {
                uint256[] memory low4 = new uint256[](4);
                for (uint256 i; i < 4; ++i) low4[i] = kecPoint[i];
                uint256[] memory m0 = _eqKernel(low4);
                for (uint256 i; i < 16; ++i) mu[i] = m0[i];
            }
            uint256[] memory clPt = new uint256[](packBits + 1);
            for (uint256 i; i < packBits; ++i) clPt[i] = kecPoint[4 + i];
            clPt[packBits] = firstSegCh;

            uint256[11] memory prevLocal;
            uint256 prevBeta = 0;

            uint256[] memory noEqs;
            for (uint256 step; step < 12; ++step) {
                uint256[] memory prod47;
                (ok, prod47) = _trNextScalars(tr, 47);
                if (!ok) return res;
                if (!_stepKeccakProductCheck(
                        step, clPt[packBits], claimVal, mu, prod47, step == 0, wCh7, prevLocal, prevBeta
                    )) {
                    return res;
                }

                if (!_trGrindCheck(tr, LeanVmTypes.grindingBits(46))) return res;
                uint256 s = _spongeSample(tr.sponge);
                uint256[16] memory newMu = _instanceWeights(s);
                uint256 kappa = 0;
                for (uint256 i; i < 16; ++i) kappa ^= newMu[i];
                uint256 v2 = _polyEval(prod47, s);

                uint256[] memory newPt;
                (ok, newPt, v2) = _trSumcheck(tr, v2, 3, clPt.length, true, clPt);
                if (!ok) return res;

                uint256[] memory locArr;
                (ok, locArr, v2) = _trSumcheck(tr, v2, 4, 11, false, noEqs);
                if (!ok) return res;

                uint256[] memory t3;
                (ok, t3) = _trNextScalars(tr, 3);
                if (!ok) return res;

                uint256[11] memory curLocal;
                for (uint256 i; i < 11; ++i) curLocal[i] = locArr[i];
                uint256 atLocal =
                    _stepKeccakAtLocalBatch(step == 0, wCh7, prevLocal, prevBeta, curLocal, 0, step == 0 ? 35 : 64);
                uint256 chiV = _eMul(kappa, t3[0]) ^ _eMul(kappa ^ t3[1], t3[2]);
                if (_eMul(atLocal, chiV) != v2) return res;

                if (!_trGrindCheck(tr, LeanVmTypes.grindingBits(2))) return res;
                uint256 beta = _spongeSample(tr.sponge);

                claimVal = t3[0] ^ _eMul(beta, t3[1] ^ _eMul(beta, t3[2]));
                mu = newMu;
                clPt = newPt;
                prevLocal = curLocal;
                prevBeta = beta;
            }

            // 6c] Opening
            if (!_trGrindCheck(tr, LeanVmTypes.grindingBits(2))) return res;
            uint256 gamma = _spongeSample(tr.sponge);
            uint256 vOpen = claimVal ^ _eMul(gamma, committed ^ _eMul(gamma, inVal));
            uint256[] memory at;
            (ok, at, vOpen) = _trSumcheck(tr, vOpen, 3, logSteps + 6, false, noEqs);
            if (!ok) return res;

            uint256[] memory slices;
            (ok, slices) = _trNextScalars(tr, 64);
            if (!ok) return res;

            uint256 openDot = _stepKeccakOpeningBatch(
                logSteps, kecPoint, firstSegCh, wCh7, mu, clPt, prevLocal, prevBeta, at, slices, gamma, 0, 64, 3
            );
            if (openDot != vOpen) return res;

            // 7] Ring switch
            if (!_trGrindCheck(tr, LeanVmTypes.BATCH_GRINDING_BITS)) return res;
            uint256[] memory rsCh = _spongeSamples(tr.sponge, 16);
            uint256[8] memory f;
            uint256[8] memory g;
            for (uint256 i; i < 8; ++i) {
                f[i] = rsCh[i];
                g[i] = rsCh[8 + i];
            }
            res.rsCoeffs = _computeRingCoeffs(f, g);
            res.rsTarget = _computeRingTarget(f, g, slices);
            res.rsPoint = at;
            res.frontAfter = tr.front;
            res.sponge = tr.sponge;
            res.ok = true;
        }
    }
}

/// @notice Stateless Resumable LVR1 Keccak GKR + Ring Switch Step Engine (< 24,576 B EIP-170).
abstract contract LeanVmKeccakGkrStepBase is LeanVmKeccakGkrShared {
    function stepKeccakAtLocalBatch(
        bool isFirst,
        uint256[7] calldata wCh7,
        uint256[11] calldata prevLocal,
        uint256 prevBeta,
        uint256[11] calldata curLocal,
        uint256 start,
        uint256 count
    ) external pure returns (uint256) {
        return _stepKeccakAtLocalBatch(isFirst, wCh7, prevLocal, prevBeta, curLocal, start, count);
    }

    function stepKeccakProductCheck(
        uint256 step,
        uint256 segChallenge,
        uint256 claimVal,
        uint256[16] calldata mu,
        uint256[] calldata prod47,
        bool isFirst,
        uint256[7] calldata wCh7,
        uint256[11] calldata prevLocal,
        uint256 prevBeta
    ) external pure returns (bool) {
        return _stepKeccakProductCheck(step, segChallenge, claimVal, mu, prod47, isFirst, wCh7, prevLocal, prevBeta);
    }

    function stepKeccakOpeningBatch(
        uint256 logSteps,
        uint256[] calldata instance,
        uint256 firstSegCh,
        uint256[7] calldata wCh7,
        uint256[16] calldata lastMu,
        uint256[] calldata lastPt,
        uint256[11] calldata lastLocal,
        uint256 lastBeta,
        uint256[] calldata at,
        uint256[] calldata slices64,
        uint256 gamma,
        uint256 shiftStart,
        uint256 shiftCount,
        uint8 extraMode
    ) external pure returns (uint256) {
        return _stepKeccakOpeningBatch(
            logSteps,
            instance,
            firstSegCh,
            wCh7,
            lastMu,
            lastPt,
            lastLocal,
            lastBeta,
            at,
            slices64,
            gamma,
            shiftStart,
            shiftCount,
            extraMode
        );
    }

    function computeRingCoeffs(uint256[8] calldata f, uint256[8] calldata g)
        external
        pure
        returns (uint256[64] memory)
    {
        return _computeRingCoeffs(f, g);
    }

    function computeRingTarget(uint256[8] calldata f, uint256[8] calldata g, uint256[] calldata slices64)
        external
        pure
        returns (uint256)
    {
        return _computeRingTarget(f, g, slices64);
    }

    function evalKeccakInitialClaims(
        uint256[7] calldata wCh7,
        uint256[] calldata kecOut35,
        uint256[] calldata kecIn23,
        uint256[] calldata kecLow4
    ) external pure returns (uint256 outVal, uint256 inVal, uint256[16] memory mu0) {
        unchecked {
            uint256[] memory w7 = new uint256[](7);
            for (uint256 i; i < 7; ++i) w7[i] = wCh7[i];
            uint256[] memory kw = _eqKernel(w7);
            for (uint256 i; i < 35; ++i) outVal ^= _eMul(kw[i], kecOut35[i]);
            for (uint256 i; i < 23; ++i) inVal ^= _eMul(kw[48 + i], kecIn23[i]);
            uint256[] memory m0 = _eqKernel(kecLow4);
            for (uint256 i; i < 16; ++i) mu0[i] = m0[i];
        }
    }

    function stepKeccakSampleS(LeanVmTypes.SpongeState calldata spIn, bytes calldata chunk, uint256[] calldata prod47)
        external
        view
        returns (bool ok, LeanVmTypes.SpongeState memory sp, uint256[16] memory newMu, uint256 v2)
    {
        TranscriptMem memory tr;
        tr.proof = chunk;
        tr.front = 0;
        tr.back = chunk.length;
        tr.sponge = spIn;
        if (!_trGrindCheck(tr, LeanVmTypes.grindingBits(46))) return (false, sp, newMu, 0);
        if (tr.front != chunk.length) return (false, sp, newMu, 0);
        uint256 s = _spongeSample(tr.sponge);
        newMu = _instanceWeights(s);
        v2 = _polyEval(prod47, s);
        return (true, tr.sponge, newMu, v2);
    }

    function stepKeccakFinishLayer(
        LeanVmTypes.SpongeState calldata spIn,
        bytes calldata chunk,
        uint256 atLocal,
        uint256[16] calldata newMu,
        uint256[3] calldata t3,
        uint256 v2
    ) external view returns (bool ok, LeanVmTypes.SpongeState memory sp, uint256 nextVal, uint256 beta) {
        unchecked {
            uint256 kappa = 0;
            for (uint256 i; i < 16; ++i) kappa ^= newMu[i];
            uint256 chiV = _eMul(kappa, t3[0]) ^ _eMul(kappa ^ t3[1], t3[2]);
            if (_eMul(atLocal, chiV) != v2) return (false, sp, 0, 0);

            TranscriptMem memory tr;
            tr.proof = chunk;
            tr.front = 0;
            tr.back = chunk.length;
            tr.sponge = spIn;
            if (!_trGrindCheck(tr, LeanVmTypes.grindingBits(2))) return (false, sp, 0, 0);
            if (tr.front != chunk.length) return (false, sp, 0, 0);
            beta = _spongeSample(tr.sponge);
            nextVal = t3[0] ^ _eMul(beta, t3[1] ^ _eMul(beta, t3[2]));
            return (true, tr.sponge, nextVal, beta);
        }
    }
}

contract LeanVmKeccakGkrFullSol is LeanVmKeccakGkrFullBase, LeanVmComputeSol {}

contract LeanVmKeccakGkrFullHR is LeanVmKeccakGkrFullBase, LeanVmComputeHR {
    constructor(address keccakFHr) LeanVmComputeHR(keccakFHr) {}
}

contract LeanVmKeccakGkrStepSol is LeanVmKeccakGkrStepBase, LeanVmComputeSol {}

contract LeanVmKeccakGkrStepHR is LeanVmKeccakGkrStepBase, LeanVmComputeHR {
    constructor(address keccakFHr) LeanVmComputeHR(keccakFHr) {}
}
