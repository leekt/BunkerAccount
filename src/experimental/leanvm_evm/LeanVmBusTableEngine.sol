// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {LeanVmTypes} from "./LeanVmTypes.sol";
import {LeanVmComputeBase, LeanVmComputeSol, LeanVmComputeHR} from "./LeanVmCompute.sol";

/// @notice Full & Resumable Layout, Bus GKR, and Table Sumcheck Engine.
/// Uses direct linear evaluation of all 6 instruction tables' bus forms (zero symbolic BTreeMap!),
/// cutting bus/table E::mul count by ~8x while matching `bus.rs` & `layout.rs` bit-for-bit.
abstract contract LeanVmBusTableShared is LeanVmComputeBase {
    struct LayoutSummary {
        uint8 logMemory;
        uint8 logBytecode;
        uint8 stackLog;
        uint16 stackLanes;
        uint8 pushDepth;
        uint8[6] tableLogHeights;
        uint8 qkVar;
        uint64 qkIndex;
    }

    struct BusAndTableFullResult {
        bool ok;
        uint256 frontAfter;
        LeanVmTypes.SpongeState sponge;
        LayoutSummary layout;
        uint8 logInvRate;
        bytes32 root;
        uint256[] oodZ;
        uint256 oodV;
        uint256[] gkrPoint;
        uint256[] tsPoint;
        uint256 pubChallenge;
        uint256[] keccakPoint;
        uint256[] keccakVals;
        // All committed column claims (excluding ring_switch and ood):
        uint256[] claimValues;
        uint8[] claimKind; // 0=gkrPrefix, 1=tsPrefix, 2=pubLine
        uint8[] claimVars;
        uint64[] claimIndices;
    }

    // -------------------------------------------------------------------------
    // 1. Layout Derivation (matches layout.rs & bus.rs bit-for-bit)
    // -------------------------------------------------------------------------

    function _computeLayout(uint8 logMemory, uint64[6] memory tableRows)
        internal
        pure
        returns (
            bool ok,
            LayoutSummary memory ly,
            uint8[] memory allVars,
            uint64[] memory allIndices,
            bool[] memory allPresent
        )
    {
        unchecked {
            if (logMemory < 1 || logMemory > 30) return (false, ly, allVars, allIndices, allPresent);
            for (uint256 t; t < 6; ++t) {
                if (tableRows[t] > (uint64(1) << 30)) return (false, ly, allVars, allIndices, allPresent);
                uint8 h = LeanVmTypes.log2Ceil(tableRows[t]);
                if (t == LeanVmTypes.OP_KECCAK && h < LeanVmTypes.KECCAK_MIN_STEPS_LOG) {
                    h = uint8(LeanVmTypes.KECCAK_MIN_STEPS_LOG);
                }
                ly.tableLogHeights[t] = h;
            }
            ly.logMemory = logMemory;
            ly.logBytecode = uint8(LeanVmTypes.LOG_GUEST_WORDS - LeanVmTypes.BUS_BITS); // 19

            // Global column kappas: 5 + 13 + 13 + 7 + 14 + 14 + 128 = 194
            uint256 nCols = 194;
            uint8[] memory kappas = new uint8[](nCols);
            kappas[0] = logMemory;
            kappas[1] = logMemory;
            kappas[2] = logMemory;
            kappas[3] = ly.logBytecode;
            kappas[4] = ly.tableLogHeights[5] + 6; // slot_bits(50) = 6
            uint256 cursor = 5;
            for (uint256 t; t < 6; ++t) {
                uint256 w = LeanVmTypes.tableWidth(t);
                uint8 h = ly.tableLogHeights[t];
                for (uint256 j; j < w; ++j) {
                    kappas[cursor++] = h;
                }
            }

            // Filter stacked blocks: exclude qkeccak_slot(c) and KECCAK_OUT..KECCAK_CNT
            uint256[] memory stackedCols = new uint256[](nCols);
            uint256 nStacked = 0;
            uint256 kecBase = LeanVmTypes.globalColumnBase(5);
            for (uint256 c; c < nCols; ++c) {
                (bool isQk,) = LeanVmTypes.qkeccakSlot(c);
                bool isOutOrInw = (c >= kecBase + LeanVmTypes.KECCAK_OUT && c < kecBase + LeanVmTypes.KECCAK_CNT);
                if (!isQk && !isOutOrInw) {
                    stackedCols[nStacked++] = c;
                }
            }

            uint8[] memory blkKappas = new uint8[](nStacked);
            uint64 placed = 0;
            for (uint256 i; i < nStacked; ++i) {
                uint8 k = kappas[stackedCols[i]];
                blkKappas[i] = k;
                placed += uint64(1) << k;
            }
            (uint64[] memory blkOffs, uint8 totalLog) = _stackOffsets(blkKappas);
            uint8 stackLog = totalLog < LeanVmTypes.MIN_STACKED_LOG ? uint8(LeanVmTypes.MIN_STACKED_LOG) : totalLog;
            if (stackLog > LeanVmTypes.MAX_STACKED_LOG) return (false, ly, allVars, allIndices, allPresent);

            uint64 laneWords = uint64(1) << (stackLog - LeanVmTypes.INITIAL_FOLDING_FACTOR);
            ly.stackLog = stackLog;
            ly.stackLanes = uint16((placed + laneWords - 1) / laneWords);

            allVars = new uint8[](nCols);
            allIndices = new uint64[](nCols);
            allPresent = new bool[](nCols);
            for (uint256 i; i < nStacked; ++i) {
                uint256 c = stackedCols[i];
                allVars[c] = kappas[c];
                allIndices[c] = blkOffs[i];
                allPresent[c] = true;
            }
            ly.qkVar = allVars[4];
            ly.qkIndex = allIndices[4];
            for (uint256 c = kecBase; c < nCols; ++c) {
                (bool isQk, uint256 slot) = LeanVmTypes.qkeccakSlot(c);
                if (isQk) {
                    uint8 kap = kappas[c];
                    allVars[c] = kap;
                    allIndices[c] = ly.qkIndex + (uint64(slot) << kap);
                    allPresent[c] = true;
                }
            }

            // Compute pushDepth = stack_offsets([0, logMemory, logBytecode, ...52 push blocks]).1
            (,,, uint8 pushDepth) = _computeBusLayout(logMemory, ly.logBytecode, ly.tableLogHeights, 0);
            if (pushDepth >= 64) return (false, ly, allVars, allIndices, allPresent);
            ly.pushDepth = pushDepth;
            return (true, ly, allVars, allIndices, allPresent);
        }
    }

    function _tableFlushCount(uint256 t) internal pure returns (uint256) {
        if (t == 0 || t == 1 || t == 3 || t == 4) return 5;
        if (t == 2) return 3;
        return 29; // KECCAK
    }

    function _tableCountColCount(uint256 t) internal pure returns (uint256) {
        if (t == 0 || t == 1 || t == 3 || t == 4) return 4;
        if (t == 2) return 2;
        return 28; // KECCAK
    }

    /// @notice Computes bus block placements for side 0 (push), 1 (pull), or 2 (count).
    function _computeBusLayout(uint8 logMemory, uint8 logBytecode, uint8[6] memory th, uint256 side)
        internal
        pure
        returns (uint8[] memory fwVars, uint64[] memory fwOffs, uint64[] memory tbOffs, uint8 depth)
    {
        unchecked {
            uint256 nFw = side < 2 ? 3 : 0;
            uint256 nTb = side < 2 ? 52 : 46;
            uint8[] memory sizes = new uint8[](nFw + nTb);
            if (nFw == 3) {
                sizes[0] = 0;
                sizes[1] = logMemory;
                sizes[2] = logBytecode;
            }
            uint256 k = nFw;
            for (uint256 t; t < 6; ++t) {
                uint256 cnt = side < 2 ? _tableFlushCount(t) : _tableCountColCount(t);
                uint8 h = th[t];
                for (uint256 i; i < cnt; ++i) {
                    sizes[k++] = h;
                }
            }
            uint64[] memory offs;
            (offs, depth) = _stackOffsets(sizes);
            fwVars = new uint8[](nFw);
            fwOffs = new uint64[](nFw);
            for (uint256 i; i < nFw; ++i) {
                fwVars[i] = sizes[i];
                fwOffs[i] = offs[i];
            }
            tbOffs = new uint64[](nTb);
            for (uint256 i; i < nTb; ++i) {
                tbOffs[i] = offs[nFw + i];
            }
        }
    }

    // -------------------------------------------------------------------------
    // 2. Direct Bus Block Evaluation (ALL 6 tables, zero symbolic Form map!)
    // -------------------------------------------------------------------------

    function _gpow(uint64 e) internal pure returns (uint256) {
        if (e == 0) return 1;
        if (e == 1) return 2;
        if (e == 2) return 4;
        if (e == 3) return 8;
        if (e == 4) return 16;
        if (e == 5) return 32;
        return _ePow(2, e);
    }

    function _keccakCellLane(bool odd, uint256 cell, bool high) internal pure returns (bool has, uint256 lane) {
        unchecked {
            if (!odd) {
                if (cell < 8) return (true, high ? 2 * cell + 1 : 2 * cell);
                if (cell == 8) return (!high, 16);
                return (true, high ? 2 * cell : 2 * cell - 1);
            } else {
                if (cell == 0) return (high, 0);
                return (true, high ? 2 * cell : 2 * cell - 1);
            }
        }
    }

    function _keccakWindowWord(int256 s) internal pure returns (uint256) {
        if (s == 0) return 0;
        if (s == 8) return 1;
        if (s == 16) return 25;
        if (s == -6) return 26;
        if (s == -4) return 27;
        if (s == -2) return 28;
        if (s == 2) return 29;
        if (s == 4) return 30;
        if (s == 6) return 31;
        if (s == 10) return 32;
        if (s == 12) return 33;
        return 34; // s == 14
    }

    /// @notice Evaluates the 52 push/pull block fingerprints of all 6 tables at a single row `ev`
    /// for table `t`, returning the exact array of `block_form(ev)` (of length `_tableFlushCount(t)`).
    function _evalTableFlushes(uint256 t, bool isPush, uint256[] memory w, uint256 beta, uint256[] memory ev)
        internal
        pure
        returns (uint256[] memory vals)
    {
        unchecked {
            uint256 n = _tableFlushCount(t);
            vals = new uint256[](n);
            uint256 g = 2;
            uint256 w0 = w[0];
            uint256 w1 = w[1];
            uint256 w2 = w[2];
            uint256 w3 = w[3];
            uint256 w4 = w[4];

            if (t == 0 || t == 1) {
                // XOR / MUL: pc=0,fp=1,oa=2,ob=3,oc=4,va0=5,va1=6,vb0=7,vb1=8,ca=9,cb=10,cc=11,cbc=12
                uint256 pc = ev[0];
                uint256 fp = ev[1];
                // 0: state_step
                vals[0] = beta ^ w0 ^ _eMul(w1, isPush ? _eMul(g, pc) : pc) ^ _eMul(w2, fp);
                // 1: bytecode
                uint256 cBc = isPush ? _eMul(g, ev[12]) : ev[12];
                vals[1] = beta ^ _eMul(w0, 4) ^ _eMul(w1, pc) ^ _eMul(w2, cBc) ^ _eMul(w3, _gpow(uint64(t)))
                    ^ _eMul(w4, ev[2]) ^ _eMul(w[5], ev[3]) ^ _eMul(w[6], ev[4]);
                // 2: mem a
                vals[2] =
                    _memFp(beta, w0, w1, w2, w3, w4, _eMul(fp, ev[2]), isPush ? _eMul(g, ev[9]) : ev[9], ev[5], ev[6]);
                // 3: mem b
                vals[3] = _memFp(
                    beta, w0, w1, w2, w3, w4, _eMul(fp, ev[3]), isPush ? _eMul(g, ev[10]) : ev[10], ev[7], ev[8]
                );
                // 4: mem c
                uint256 r0;
                uint256 r1;
                if (t == 1) {
                    r0 = _eMul(ev[5], ev[7]) ^ _eMul(ev[6], ev[8]);
                    r1 = _eMul(ev[5], ev[8]) ^ _eMul(ev[6], ev[7]) ^ _eMul(g, _eMul(ev[6], ev[8]));
                } else {
                    r0 = ev[5] ^ ev[7];
                    r1 = ev[6] ^ ev[8];
                }
                vals[4] = _memFp(beta, w0, w1, w2, w3, w4, _eMul(fp, ev[4]), isPush ? _eMul(g, ev[11]) : ev[11], r0, r1);
                return vals;
            }

            if (t == 2) {
                // SET: pc=0,fp=1,o=2,k0=3,k1=4,cnt=5,cnt_bc=6
                uint256 pc = ev[0];
                uint256 fp = ev[1];
                vals[0] = beta ^ w0 ^ _eMul(w1, isPush ? _eMul(g, pc) : pc) ^ _eMul(w2, fp);
                uint256 cBc = isPush ? _eMul(g, ev[6]) : ev[6];
                vals[1] = beta ^ _eMul(w0, 4) ^ _eMul(w1, pc) ^ _eMul(w2, cBc) ^ _eMul(w3, 4) ^ _eMul(w4, ev[2])
                    ^ _eMul(w[5], ev[3]) ^ _eMul(w[6], ev[4]);
                vals[2] =
                    _memFp(beta, w0, w1, w2, w3, w4, _eMul(fp, ev[2]), isPush ? _eMul(g, ev[5]) : ev[5], ev[3], ev[4]);
                return vals;
            }

            if (t == 3) {
                // DEREF: pc=0,fp=1,o1=2,o2=3,o3=4,fpc=5,ffp=6,ptr=7,v30=8,v31=9,cp=10,ct=11,cl=12,cbc=13
                uint256 pc = ev[0];
                uint256 fp = ev[1];
                vals[0] = beta ^ w0 ^ _eMul(w1, isPush ? _eMul(g, pc) : pc) ^ _eMul(w2, fp);
                uint256 cBc = isPush ? _eMul(g, ev[13]) : ev[13];
                vals[1] = beta ^ _eMul(w0, 4) ^ _eMul(w1, pc) ^ _eMul(w2, cBc) ^ _eMul(w3, 8) ^ _eMul(w4, ev[2])
                    ^ _eMul(w[5], ev[3]) ^ _eMul(w[6], ev[4]) ^ _eMul(w[7], ev[5]) ^ _eMul(w[8], ev[6]);
                vals[2] =
                    _memFp(beta, w0, w1, w2, w3, w4, _eMul(fp, ev[2]), isPush ? _eMul(g, ev[10]) : ev[10], ev[7], 0);
                uint256 gate = 1 ^ ev[5] ^ ev[6];
                uint256 s0 = _eMul(gate, ev[8]) ^ _eMul(ev[5], _eMul(4, pc)) ^ _eMul(ev[6], fp);
                uint256 s1 = _eMul(gate, ev[9]);
                vals[3] =
                    _memFp(beta, w0, w1, w2, w3, w4, _eMul(ev[7], ev[3]), isPush ? _eMul(g, ev[11]) : ev[11], s0, s1);
                vals[4] = _memFp(
                    beta, w0, w1, w2, w3, w4, _eMul(fp, ev[4]), isPush ? _eMul(g, ev[12]) : ev[12], ev[8], ev[9]
                );
                return vals;
            }

            if (t == 4) {
                // JUMP: pc=0,fp=1,oc=2,od=3,of=4,vc=5,vpc=6,vfp=7,cc=8,cd=9,cf=10,cbc=11,w=12,b=13
                uint256 pc = ev[0];
                uint256 fp = ev[1];
                uint256 b = ev[13];
                uint256 npc = isPush ? (_eMul(b, ev[6]) ^ _eMul(1 ^ b, _eMul(g, pc))) : pc;
                uint256 nfp = isPush ? (_eMul(b, ev[7]) ^ _eMul(1 ^ b, fp)) : fp;
                vals[0] = beta ^ w0 ^ _eMul(w1, npc) ^ _eMul(w2, nfp);
                uint256 cBc = isPush ? _eMul(g, ev[11]) : ev[11];
                vals[1] = beta ^ _eMul(w0, 4) ^ _eMul(w1, pc) ^ _eMul(w2, cBc) ^ _eMul(w3, 16) ^ _eMul(w4, ev[2])
                    ^ _eMul(w[5], ev[3]) ^ _eMul(w[6], ev[4]);
                vals[2] = _memFp(beta, w0, w1, w2, w3, w4, _eMul(fp, ev[2]), isPush ? _eMul(g, ev[8]) : ev[8], ev[5], 0);
                vals[3] = _memFp(beta, w0, w1, w2, w3, w4, _eMul(fp, ev[3]), isPush ? _eMul(g, ev[9]) : ev[9], ev[6], 0);
                vals[4] =
                    _memFp(beta, w0, w1, w2, w3, w4, _eMul(fp, ev[4]), isPush ? _eMul(g, ev[10]) : ev[10], ev[7], 0);
                return vals;
            }

            // Table 5: KECCAK (29 flushes)
            return _evalKeccakFlushes(isPush, w, beta, ev);
        }
    }

    function _memFp(
        uint256 beta,
        uint256 w0,
        uint256 w1,
        uint256 w2,
        uint256 w3,
        uint256 w4,
        uint256 addr,
        uint256 ctr,
        uint256 v0,
        uint256 v1
    ) private pure returns (uint256) {
        return beta ^ _eMul(w0, 2) ^ _eMul(w1, addr) ^ _eMul(w2, ctr) ^ _eMul(w3, v0) ^ _eMul(w4, v1);
    }

    function _evalKeccakFlushes(bool isPush, uint256[] memory w, uint256 beta, uint256[] memory ev)
        private
        pure
        returns (uint256[] memory vals)
    {
        unchecked {
            vals = new uint256[](29);
            uint256 pc = ev[0];
            uint256 fp = ev[1];
            uint256 w0 = w[0];
            uint256 w1 = w[1];
            uint256 w2 = w[2];
            uint256 w3 = w[3];
            uint256 w4 = w[4];

            // 0: state_step
            vals[0] = beta ^ w0 ^ _eMul(w1, isPush ? _eMul(2, pc) : pc) ^ _eMul(w2, fp);

            // 1: bytecode: offsets ev[4..14], F=ev[2], cnt_bc=ev[127], opcode=5 (g^5 = 32)
            uint256 bc =
                beta ^ _eMul(w0, 4) ^ _eMul(w1, pc) ^ _eMul(w2, isPush ? _eMul(2, ev[127]) : ev[127]) ^ _eMul(w3, 32);
            for (uint256 i; i < 11; ++i) {
                bc ^= _eMul(w[4 + i], ev[4 + i]);
            }
            bc ^= _eMul(w[15], ev[2]);
            vals[1] = bc;

            // 2..14: 13 read cells
            uint256 inOdd = ev[77]; // KECCAK_INW + 0
            uint256 fill = ev[15];
            uint256 beFlag = ev[81]; // KECCAK_INW + 4
            for (uint256 cell; cell < 13; ++cell) {
                uint256 addr;
                if (cell < 6) addr = _eMul(fp, ev[4 + cell]);
                else if (cell < 8) addr = _eMul(_gpow(uint64(cell - 6)), _eMul(fp, ev[10]));
                else if (cell == 8) addr = _eMul(fp, ev[11]);
                else addr = _eMul(_gpow(uint64(cell - 9)), _eMul(fp, ev[12]));

                uint256 l0 = _keccakReadLimb(cell, false, inOdd, fill, beFlag, ev);
                uint256 l1 = _keccakReadLimb(cell, true, inOdd, fill, beFlag, ev);
                uint256 cnt = ev[100 + cell];
                vals[2 + cell] = _memFp(beta, w0, w1, w2, w3, w4, addr, isPush ? _eMul(2, cnt) : cnt, l0, l1);
            }

            // 15: lo cell
            {
                uint256 loVal = _eMul(ev[90], ev[93]) ^ _eMul(ev[91], ev[94]); // split0*lo16_7 ^ split1*lo32_9
                uint256 cnt = ev[113];
                vals[15] = _memFp(beta, w0, w1, w2, w3, w4, _eMul(fp, ev[14]), isPush ? _eMul(2, cnt) : cnt, loVal, 0);
            }

            // 16..28: 13 write cells
            uint256 outOdd = ev[78]; // KECCAK_INW + 1
            uint256 outTwo = ev[79]; // KECCAK_INW + 2
            uint256 outAll = ev[80]; // KECCAK_INW + 3
            uint256 fpOut = _eMul(fp, ev[13]);
            for (uint256 cell; cell < 13; ++cell) {
                uint256 addr = _eMul(_gpow(uint64(cell)), fpOut);
                uint256 lo = _keccakLayoutLimbOut(cell, false, outOdd, ev);
                uint256 hi = _keccakLayoutLimbOut(cell, true, outOdd, ev);
                uint256 cnt = ev[114 + cell];
                uint256 ctr;
                if (cell == 0) {
                    lo = _keccakPlaced(lo, 0, ev);
                    hi = _keccakPlaced(hi, 1, ev);
                    ctr = isPush ? _eMul(2, cnt) : cnt;
                } else if (cell == 1) {
                    lo = _keccakPlaced(lo, 2, ev);
                    hi = _keccakPlaced(hi, 3, ev);
                    // push ctr = cnt * (1 + (outTwo + outAll)*(g + 1)) where g+1 = 3
                    ctr = isPush ? (cnt ^ _eMul(3, _eMul(outTwo ^ outAll, cnt))) : cnt;
                } else {
                    ctr = isPush ? (cnt ^ _eMul(3, _eMul(outAll, cnt))) : cnt;
                }
                vals[16 + cell] = _memFp(beta, w0, w1, w2, w3, w4, addr, ctr, lo, hi);
            }
        }
    }

    function _keccakReadLimb(uint256 cell, bool high, uint256 inOdd, uint256 fill, uint256 beFlag, uint256[] memory ev)
        private
        pure
        returns (uint256 val)
    {
        unchecked {
            (bool he, uint256 le) = _keccakCellLane(false, cell, high);
            (bool ho, uint256 lo) = _keccakCellLane(true, cell, high);
            uint256 a = he ? ev[17 + le] : fill;
            uint256 b = ho ? ev[17 + lo] : fill;
            val = a == b ? a : (a ^ _eMul(inOdd, a ^ b));
            // limb_terms:
            if (!high && cell == 4) val ^= _eMul(ev[90], ev[93]); // split0 * lo16_7
            if (!high && cell == 5) val ^= _eMul(ev[91], ev[94]); // split1 * lo32_9
            if (cell == 2 && !high) val ^= _eMul(beFlag, ev[20] ^ ev[95]); // be * (in_3 ^ bsw_3)
            if (cell == 2 && high) val ^= _eMul(beFlag, ev[21] ^ ev[96]) ^ ev[92]; // be * (in_4 ^ bsw_4) ^ imm
        }
    }

    function _keccakLayoutLimbOut(uint256 cell, bool high, uint256 outOdd, uint256[] memory ev)
        private
        pure
        returns (uint256)
    {
        unchecked {
            (bool he, uint256 le) = _keccakCellLane(false, cell, high);
            (bool ho, uint256 lo) = _keccakCellLane(true, cell, high);
            uint256 a = he ? ev[42 + le] : 0;
            uint256 b = ho ? ev[42 + lo] : 0;
            if (a == b) return a;
            return a ^ _eMul(outOdd, a ^ b);
        }
    }

    function _keccakPlaced(uint256 base, uint256 k, uint256[] memory ev) private pure returns (uint256 val) {
        unchecked {
            val = base;
            uint256 outK = ev[42 + k];
            for (uint256 c; c < 8; ++c) {
                uint256 fl = ev[82 + c]; // KECCAK_INW + 5 + c
                if (fl == 0) continue;
                uint256 pLimb = _keccakPlaceLimbEval(c, k, ev);
                val ^= _eMul(fl, outK ^ pLimb);
            }
        }
    }

    function _keccakPlaceLimbEval(uint256 c, uint256 k, uint256[] memory ev) private pure returns (uint256) {
        unchecked {
            if (c >= 4) {
                if (k == 0) return ev[16]; // fill0
                k = k - 1;
            }
            if (k == 3) return ev[16]; // fill0
            uint256 o = 2 * (c % 4);
            if (k == 0) {
                uint256 wv = ev[42 + _keccakWindowWord(-int256(o))];
                return o == 0 ? wv : (wv ^ ev[97 + (o / 2) - 1]); // IW_FILL_LO = 20 -> 77+20=97
            }
            if (k == 1) {
                return ev[42 + _keccakWindowWord(8 - int256(o))];
            }
            // k == 2: w(16 - o) ^ hi(o + 2)
            uint256 w2v = ev[42 + _keccakWindowWord(16 - int256(o))];
            uint256 b = o + 2;
            if (b == 8) return w2v;
            // hi(b) = fill1 ^ lo(b); fill1 = ev[3]
            return w2v ^ ev[3] ^ ev[97 + (b / 2) - 1];
        }
    }

    function _keccakPaddingRow() internal pure returns (uint256[] memory pad) {
        pad = new uint256[](128);
        // Constant output_words(keccak_f([0; 25]))
        pad[42] = 0xf1258f7940e1dde7;
        pad[43] = 0x84d5ccf933c0478a;
        pad[44] = 0xd598261ea65aa9ee;
        pad[45] = 0xbd1547306f80494d;
        pad[46] = 0x8b284e056253d057;
        pad[47] = 0xff97a42d7f8e6fd4;
        pad[48] = 0x90fee5a0a44647c4;
        pad[49] = 0x8c5bda0cd6192e76;
        pad[50] = 0xad30a6f71b19059c;
        pad[51] = 0x30935ab7d08ffc64;
        pad[52] = 0xeb5aa93f2317d635;
        pad[53] = 0xa9a6e6260d712103;
        pad[54] = 0x81a57c16dbcf555f;
        pad[55] = 0x43b831cd0347c826;
        pad[56] = 0x01f22f1a11a5569f;
        pad[57] = 0x05e5635a21d9ae61;
        pad[58] = 0x64befef28cc970f2;
        pad[59] = 0x613670957bc46611;
        pad[60] = 0xb87c5a554fd00ecb;
        pad[61] = 0x8c3ee88a1ccf32c8;
        pad[62] = 0x940c7922ae3a2614;
        pad[63] = 0x1841f924a2c509e4;
        pad[64] = 0x16f53526e70465c2;
        pad[65] = 0x75f644e97f30a13b;
        pad[66] = 0xeaf1ff7b5ceca249;
        pad[67] = 0x000000000000a9ee;
        pad[68] = 0xdde7000000000000;
        pad[69] = 0x40e1dde700000000;
        pad[70] = 0x8f7940e1dde70000;
        pad[71] = 0x478af1258f7940e1;
        pad[72] = 0x33c0478af1258f79;
        pad[73] = 0xccf933c0478af125;
        pad[74] = 0xa9ee84d5ccf933c0;
        pad[75] = 0x0000a9ee84d5ccf9;
        pad[76] = 0x00000000a9ee84d5;
    }

    function _countColIndex(uint256 t, uint256 i) internal pure returns (uint256) {
        if (t == 0 || t == 1) return 9 + i;
        if (t == 2) return 5 + i;
        if (t == 3) return 10 + i;
        if (t == 4) return 8 + i;
        return 100 + i;
    }

    // -------------------------------------------------------------------------
    // 3. Bus Totals & Table Sumcheck Terminal (per-side; shared by Full & LVR1!)
    // -------------------------------------------------------------------------

    function _evalBusSideExtra(
        uint8 logMemory,
        uint8 logBc,
        uint8[6] memory th,
        uint256[] memory gkrPoint,
        uint256[] memory weights,
        uint256 beta,
        uint256 side,
        uint256[3] memory fps,
        uint256[6] memory padWeights
    ) private pure returns (uint256) {
        unchecked {
            (uint8[] memory fwVars, uint64[] memory fwOffs, uint64[] memory tbOffs,) =
                _computeBusLayout(logMemory, logBc, th, side);
            uint256 known = 0;
            uint256 ones = 1;
            if (side < 2) {
                for (uint256 i; i < 3; ++i) {
                    uint256 sel = _eqAbove(fwVars[i], fwOffs[i], gkrPoint);
                    ones ^= sel;
                    known ^= _eMul(sel, beta ^ fps[i]);
                }
            }
            uint256 padRows = 0;
            uint256 bIdx = 0;
            uint256[] memory zeroPad = new uint256[](14);
            uint256[] memory kecPad = _keccakPaddingRow();
            for (uint256 t; t < 6; ++t) {
                uint256 pw = padWeights[t];
                if (side < 2) {
                    uint256[] memory padVals = _evalTableFlushes(t, side == 0, weights, beta, t == 5 ? kecPad : zeroPad);
                    uint256 cnt = padVals.length;
                    for (uint256 j; j < cnt; ++j) {
                        uint256 sel = _eqAbove(th[t], tbOffs[bIdx++], gkrPoint);
                        ones ^= sel;
                        padRows ^= _eMul(_eMul(sel, pw), padVals[j] ^ 1);
                    }
                } else {
                    uint256 cnt = _tableCountColCount(t);
                    for (uint256 j; j < cnt; ++j) {
                        uint256 sel = _eqAbove(th[t], tbOffs[bIdx++], gkrPoint);
                        ones ^= sel;
                        padRows ^= _eMul(sel, pw);
                    }
                }
            }
            return known ^ ones ^ padRows;
        }
    }

    function _evalBusTotalsOneSide(
        uint8 logMemory,
        uint64[6] memory tableRows,
        uint8[6] memory th,
        uint256[] memory gkrPoint,
        uint256 gkrValSide,
        uint256[] memory weights,
        uint256 beta,
        uint256 mem0,
        uint256 mem1,
        uint256 memFin,
        uint256 bcFin,
        uint256 bcShare,
        uint256 side
    ) internal pure returns (uint256) {
        unchecked {
            uint8 logBc = uint8(LeanVmTypes.LOG_GUEST_WORDS - LeanVmTypes.BUS_BITS);
            uint256[3] memory fps;
            if (side < 2) {
                uint256 memIdx = _indexMle(gkrPoint, logMemory);
                uint256 bcIdx = _indexMle(gkrPoint, logBc);
                if (side == 0) {
                    fps = [
                        weights[0] ^ weights[1] ^ weights[2],
                        _eMul(weights[0], 2) ^ _eMul(weights[1], memIdx) ^ weights[2] ^ _eMul(weights[3], mem0)
                            ^ _eMul(weights[4], mem1),
                        _eMul(weights[0], 4) ^ _eMul(weights[1], bcIdx) ^ weights[2] ^ bcShare
                    ];
                } else {
                    uint256 finalPc = _ePow(2, uint64((uint256(1) << logBc) - 1));
                    fps = [
                        weights[0] ^ _eMul(weights[1], finalPc) ^ weights[2],
                        _eMul(weights[0], 2) ^ _eMul(weights[1], memIdx) ^ _eMul(weights[2], memFin)
                            ^ _eMul(weights[3], mem0) ^ _eMul(weights[4], mem1),
                        _eMul(weights[0], 4) ^ _eMul(weights[1], bcIdx) ^ _eMul(weights[2], bcFin) ^ bcShare
                    ];
                }
            }
            uint256[6] memory padWeights;
            for (uint256 t; t < 6; ++t) {
                padWeights[t] = _paddingWeight(gkrPoint, th[t], tableRows[t]);
            }
            return gkrValSide ^ _evalBusSideExtra(logMemory, logBc, th, gkrPoint, weights, beta, side, fps, padWeights);
        }
    }

    function _evalTableFormSide(
        uint8 logMemory,
        uint8[6] memory th,
        uint256[] memory gkrPoint,
        uint256[] memory weights,
        uint256 beta,
        uint256[] memory allEvalsFlat,
        uint256 side
    ) internal pure returns (uint256[6] memory fSide) {
        unchecked {
            uint8 logBc = uint8(LeanVmTypes.LOG_GUEST_WORDS - LeanVmTypes.BUS_BITS);
            (,, uint64[] memory tbOffs,) = _computeBusLayout(logMemory, logBc, th, side);
            uint256 bIdx = 0;
            uint256 evCursor = 0;
            for (uint256 t; t < 6; ++t) {
                uint256 wLen = LeanVmTypes.tableWidth(t);
                uint256[] memory ev = new uint256[](wLen);
                for (uint256 j; j < wLen; ++j) ev[j] = allEvalsFlat[evCursor + j];
                evCursor += wLen;

                uint256 acc = 0;
                if (side < 2) {
                    uint256[] memory bVals = _evalTableFlushes(t, side == 0, weights, beta, ev);
                    for (uint256 j; j < bVals.length; ++j) {
                        uint256 sel = _eqAbove(th[t], tbOffs[bIdx++], gkrPoint);
                        acc ^= _eMul(sel, bVals[j]);
                    }
                } else {
                    uint256 cnt = _tableCountColCount(t);
                    for (uint256 j; j < cnt; ++j) {
                        uint256 sel = _eqAbove(th[t], tbOffs[bIdx++], gkrPoint);
                        acc ^= _eMul(sel, ev[_countColIndex(t, j)]);
                    }
                }
                fSide[t] = acc;
            }
        }
    }

    function _evalTableTerminalFromSides(
        uint8[6] memory th,
        uint256[] memory gkrPoint,
        uint256[] memory tsPoint,
        uint256 xi,
        uint256[] memory allEvalsFlat,
        uint256[6] memory f0,
        uint256[6] memory f1,
        uint256[6] memory f2
    ) internal pure returns (uint256 terminal) {
        unchecked {
            uint256[] memory xiP = _powers(xi, 5);
            uint256[6] memory tWts = [uint256(1), 1, 1, 1, 1, 1];
            uint256 nRounds = tsPoint.length;
            for (uint256 v; v < nRounds; ++v) {
                uint256 ch = tsPoint[v];
                uint256 eqV = 1 ^ gkrPoint[v] ^ ch;
                for (uint256 t; t < 6; ++t) {
                    tWts[t] = _eMul(tWts[t], th[t] > v ? eqV : ch);
                }
            }
            uint256 evOff = 0;
            for (uint256 t; t < 6; ++t) {
                uint256 summand = 0;
                if (t == 4) {
                    uint256 vc = allEvalsFlat[evOff + 5];
                    uint256 wc = allEvalsFlat[evOff + 12];
                    uint256 bc = allEvalsFlat[evOff + 13];
                    summand = _eMul(xiP[0], bc ^ _eMul(vc, wc)) ^ _eMul(xiP[1], _eMul(vc, bc ^ 1));
                }
                uint256 fDot = _eMul(xiP[2], f0[t]) ^ _eMul(xiP[3], f1[t]) ^ _eMul(xiP[4], f2[t]);
                terminal ^= _eMul(tWts[t], summand ^ fDot);
                evOff += LeanVmTypes.tableWidth(t);
            }
        }
    }
}

/// @notice Full LVO1/LVC1 Bus + Table Sumcheck Engine (< 24,576 B EIP-170).
/// Calls `BUS_STEP` for layout & direct 6-table form evaluation (3 warm STATICCALLs total -> < 1,000 gas overhead!).
abstract contract LeanVmBusTableFullBase is LeanVmComputeBase {
    LeanVmBusTableStepBase public immutable BUS_STEP;

    constructor(address busStepAddr) {
        BUS_STEP = LeanVmBusTableStepBase(busStepAddr);
    }

    function verifyBusAndTableFull(
        bytes32 statement,
        uint256[23] calldata expectedBusPoint,
        uint256 expectedBusValue,
        bytes calldata execution
    ) external view returns (LeanVmBusTableShared.BusAndTableFullResult memory res) {
        TranscriptMem memory tr = _trInit(execution, LeanVmTypes.GUEST_IV, statement);

        // 1] Announced sizes
        (bool ok, uint256[] memory ann) = _trNextScalars(tr, 8);
        if (!ok) return res;
        unchecked {
            for (uint256 i; i < 8; ++i) {
                if ((ann[i] >> 128) != 0) return res;
            }
            uint64 logMem64 = uint64(ann[0]);
            uint64[6] memory tableRows;
            for (uint256 i; i < 6; ++i) tableRows[i] = uint64(ann[1 + i]);
            uint64 logInvRate64 = uint64(ann[7]);
            if (logInvRate64 < LeanVmTypes.MIN_LOG_INV_RATE || logInvRate64 > LeanVmTypes.MAX_LOG_INV_RATE) return res;
            if (logMem64 > 30) return res;

            uint8[] memory allVars;
            uint64[] memory allIndices;
            bool[] memory allPresent;
            (ok, res.layout, allVars, allIndices, allPresent) = BUS_STEP.computeLayout(uint8(logMem64), tableRows);
            if (!ok) return res;
            res.logInvRate = uint8(logInvRate64);

            // 2] WHIR root & OOD
            uint256[] memory halves;
            (ok, halves) = _trNextScalars(tr, 2);
            if (!ok) return res;
            res.root = _digestFromHalves(halves[0], halves[1]);
            (ok, res.oodZ, res.oodV) = _trReadOod(tr, res.layout.stackLog, LeanVmTypes.OOD_GRINDING_BITS);
            if (!ok) return res;

            // 3] Bus GKR
            if (!_trGrindCheck(tr, LeanVmTypes.grindingBits(uint256(1) << res.layout.pushDepth))) return res;
            uint256[] memory weights = _spongeSamples(tr.sponge, 16);
            uint256 beta = _spongeSample(tr.sponge);

            (bool gkrOk, uint256[] memory gkrPt, uint256[3] memory gkrVals) =
                _verifyGkrGrandProducts(res.layout.pushDepth, tr);
            if (!gkrOk) return res;
            res.gkrPoint = gkrPt;

            // Framework committed columns
            uint256[] memory mem;
            (ok, mem) = _trNextScalars(tr, 2);
            if (!ok) return res;
            uint256 memFin;
            (ok, memFin) = _trNextScalar(tr);
            if (!ok) return res;
            uint256 bcFin;
            (ok, bcFin) = _trNextScalar(tr);
            if (!ok) return res;

            // Bytecode share & sumcheck
            uint256 bcShare;
            (ok, bcShare) = _trNextScalar(tr);
            if (!ok) return res;
            uint256[] memory slotPt;
            uint256 scCl;
            uint256[] memory noEqs;
            (ok, slotPt, scCl) = _trSumcheck(tr, bcShare, 3, 4, false, noEqs);
            if (!ok) return res;
            uint256 bcVal;
            (ok, bcVal) = _trNextScalar(tr);
            if (!ok) return res;
            if (scCl != _eMul(_dot(_eqKernel(slotPt), weights), bcVal)) return res;

            // Check bytecode point & value against authenticated busPoint/busValue!
            if (bcVal != expectedBusValue) return res;
            for (uint256 i; i < 19; ++i) {
                if (gkrPt[i] != expectedBusPoint[i]) return res;
            }
            for (uint256 i; i < 4; ++i) {
                if (slotPt[i] != expectedBusPoint[19 + i]) return res;
            }

            uint256[3] memory totals;
            for (uint256 side; side < 3; ++side) {
                totals[side] = BUS_STEP.evalBusTotalSide(
                    res.layout.logMemory,
                    tableRows,
                    res.layout.tableLogHeights,
                    gkrPt,
                    gkrVals[side],
                    weights,
                    beta,
                    mem[0],
                    mem[1],
                    memFin,
                    bcFin,
                    bcShare,
                    side
                );
            }

            // 4] Table sumcheck
            if (!_trGrindCheck(tr, LeanVmTypes.grindingBits(4))) return res; // n_powers - 1 = 4
            uint256 xi = _spongeSample(tr.sponge);
            uint256[] memory xiP = _powers(xi, 5);
            uint256 tsTarget = _eMul(xiP[2], totals[0]) ^ _eMul(xiP[3], totals[1]) ^ _eMul(xiP[4], totals[2]);
            uint256 nRounds = 0;
            for (uint256 t; t < 6; ++t) {
                if (res.layout.tableLogHeights[t] > nRounds) nRounds = res.layout.tableLogHeights[t];
            }
            uint256[] memory tsChs;
            uint256 tsCl;
            (ok, tsChs, tsCl) = _trSumcheck(tr, tsTarget, 4, nRounds, false, noEqs);
            if (!ok) return res;
            uint256[] memory tsPt = new uint256[](nRounds);
            for (uint256 i; i < nRounds; ++i) tsPt[i] = tsChs[nRounds - 1 - i];
            res.tsPoint = tsPt;

            uint256[] memory allEvalsFlat;
            (ok, allEvalsFlat) = _trNextScalars(tr, 189);
            if (!ok) return res;

            uint256[6] memory f0 = BUS_STEP.evalTableFormSide(
                res.layout.logMemory, res.layout.tableLogHeights, gkrPt, weights, beta, allEvalsFlat, 0
            );
            uint256[6] memory f1 = BUS_STEP.evalTableFormSide(
                res.layout.logMemory, res.layout.tableLogHeights, gkrPt, weights, beta, allEvalsFlat, 1
            );
            uint256[6] memory f2 = BUS_STEP.evalTableFormSide(
                res.layout.logMemory, res.layout.tableLogHeights, gkrPt, weights, beta, allEvalsFlat, 2
            );
            uint256 term = BUS_STEP.evalTableTerminalFromSides(
                res.layout.tableLogHeights, gkrPt, tsPt, xi, allEvalsFlat, f0, f1, f2
            );
            if (term != tsCl) return res;

            // 5] Public input binding
            uint256 pubCh = _spongeSample(tr.sponge);
            res.pubChallenge = pubCh;
            (uint64 w0, uint64 w1, uint64 w2, uint64 w3) = _digestWords(statement);
            uint256 pubVal0 = uint256(w0) ^ _eMul(uint256(w0) ^ uint256(w2), pubCh);
            uint256 pubVal1 = uint256(w1) ^ _eMul(uint256(w1) ^ uint256(w3), pubCh);

            // Pack KECCAK point & evals for Keccak GKR phase
            uint256 kecH = res.layout.tableLogHeights[5];
            res.keccakPoint = new uint256[](kecH);
            for (uint256 i; i < kecH; ++i) res.keccakPoint[i] = tsPt[i];
            res.keccakVals = new uint256[](128);
            for (uint256 i; i < 128; ++i) res.keccakVals[i] = allEvalsFlat[61 + i];

            // Build committed column claims list (exact order of walk() in lib.rs!)
            uint256 nCol = 137;
            res.claimValues = new uint256[](nCol);
            res.claimKind = new uint8[](nCol);
            res.claimVars = new uint8[](nCol);
            res.claimIndices = new uint64[](nCol);

            res.claimValues[0] = mem[0];
            res.claimKind[0] = 0;
            res.claimVars[0] = allVars[0];
            res.claimIndices[0] = allIndices[0];
            res.claimValues[1] = mem[1];
            res.claimKind[1] = 0;
            res.claimVars[1] = allVars[1];
            res.claimIndices[1] = allIndices[1];
            res.claimValues[2] = memFin;
            res.claimKind[2] = 0;
            res.claimVars[2] = allVars[2];
            res.claimIndices[2] = allIndices[2];
            res.claimValues[3] = bcFin;
            res.claimKind[3] = 0;
            res.claimVars[3] = allVars[3];
            res.claimIndices[3] = allIndices[3];

            uint256 cIdx = 4;
            uint256 evOff = 0;
            for (uint256 t; t < 6; ++t) {
                uint256 base = LeanVmTypes.globalColumnBase(t);
                uint256 wLen = LeanVmTypes.tableWidth(t);
                for (uint256 loc; loc < wLen; ++loc) {
                    uint256 col = base + loc;
                    if (allPresent[col]) {
                        res.claimValues[cIdx] = allEvalsFlat[evOff + loc];
                        res.claimKind[cIdx] = 1;
                        res.claimVars[cIdx] = allVars[col];
                        res.claimIndices[cIdx] = allIndices[col];
                        ++cIdx;
                    }
                }
                evOff += wLen;
            }
            res.claimValues[cIdx] = pubVal0;
            res.claimKind[cIdx] = 2;
            res.claimVars[cIdx] = allVars[0];
            res.claimIndices[cIdx] = allIndices[0];
            ++cIdx;
            res.claimValues[cIdx] = pubVal1;
            res.claimKind[cIdx] = 2;
            res.claimVars[cIdx] = allVars[1];
            res.claimIndices[cIdx] = allIndices[1];

            res.frontAfter = tr.front;
            res.sponge = tr.sponge;
            res.ok = true;
        }
    }

    function _verifyGkrGrandProducts(uint256 depth, TranscriptMem memory tr)
        private
        view
        returns (bool ok, uint256[] memory point, uint256[3] memory values)
    {
        uint256 shared;
        uint256 cntRoot;
        (ok, shared) = _trNextScalar(tr);
        if (!ok) return (false, point, values);
        (ok, cntRoot) = _trNextScalar(tr);
        if (!ok || cntRoot == 0) return (false, point, values);

        values[0] = shared;
        values[1] = shared;
        values[2] = cntRoot;
        point = new uint256[](0);

        uint256 layer = depth;
        unchecked {
            while (layer > 0) {
                uint256 step = (layer & 1) == 1 ? 1 : 2;
                if (!_trGrindCheck(tr, LeanVmTypes.grindingBits(2))) return (false, point, values);
                uint256 comb = _spongeSample(tr.sponge);
                uint256[] memory vArr = new uint256[](3);
                vArr[0] = values[0];
                vArr[1] = values[1];
                vArr[2] = values[2];
                uint256 claim = _polyEval(vArr, comb);

                uint256[] memory x;
                (ok, x, claim) = _trSumcheck(tr, claim, (1 << step) + 1, point.length, true, point);
                if (!ok) return (false, point, values);

                uint256 nCh = 1 << step;
                uint256[] memory ch0;
                uint256[] memory ch1;
                uint256[] memory ch2;
                (ok, ch0) = _trNextScalars(tr, nCh);
                if (!ok) return (false, point, values);
                (ok, ch1) = _trNextScalars(tr, nCh);
                if (!ok) return (false, point, values);
                (ok, ch2) = _trNextScalars(tr, nCh);
                if (!ok) return (false, point, values);

                uint256[] memory prods = new uint256[](3);
                prods[0] = 1;
                prods[1] = 1;
                prods[2] = 1;
                for (uint256 i; i < nCh; ++i) {
                    prods[0] = _eMul(prods[0], ch0[i]);
                    prods[1] = _eMul(prods[1], ch1[i]);
                    prods[2] = _eMul(prods[2], ch2[i]);
                }
                if (claim != _polyEval(prods, comb)) return (false, point, values);

                bool isLast = layer == step;
                if (!_trGrindCheck(tr, LeanVmTypes.grindingBits(step << (isLast ? 1 : 0)))) {
                    return (false, point, values);
                }
                uint256[] memory y = _spongeSamples(tr.sponge, step);
                values[0] = _multilinearEval(ch0, y);
                values[1] = _multilinearEval(ch1, y);
                values[2] = _multilinearEval(ch2, y);

                uint256[] memory nextPt = new uint256[](step + x.length);
                for (uint256 i; i < step; ++i) nextPt[i] = y[i];
                for (uint256 i; i < x.length; ++i) nextPt[step + i] = x[i];
                point = nextPt;
                layer -= step;
            }
            return (true, point, values);
        }
    }
}

/// @notice Stateless Resumable LVR1 Bus + Table Step Engine (< 24,576 B EIP-170).
abstract contract LeanVmBusTableStepBase is LeanVmBusTableShared {
    function computeLayout(uint8 logMemory, uint64[6] calldata tableRows)
        external
        pure
        returns (
            bool ok,
            LayoutSummary memory ly,
            uint8[] memory allVars,
            uint64[] memory allIndices,
            bool[] memory allPresent
        )
    {
        return _computeLayout(logMemory, tableRows);
    }

    function evalBusTotalSide(
        uint8 logMemory,
        uint64[6] calldata tableRows,
        uint8[6] calldata th,
        uint256[] calldata gkrPoint,
        uint256 gkrValSide,
        uint256[] calldata weights,
        uint256 beta,
        uint256 mem0,
        uint256 mem1,
        uint256 memFin,
        uint256 bcFin,
        uint256 bcShare,
        uint256 side
    ) external pure returns (uint256) {
        return _evalBusTotalsOneSide(
            logMemory, tableRows, th, gkrPoint, gkrValSide, weights, beta, mem0, mem1, memFin, bcFin, bcShare, side
        );
    }

    function evalTableFormSide(
        uint8 logMemory,
        uint8[6] calldata th,
        uint256[] calldata gkrPoint,
        uint256[] calldata weights,
        uint256 beta,
        uint256[] calldata allEvalsFlat,
        uint256 side
    ) external pure returns (uint256[6] memory) {
        return _evalTableFormSide(logMemory, th, gkrPoint, weights, beta, allEvalsFlat, side);
    }

    function evalTableTerminalFromSides(
        uint8[6] calldata th,
        uint256[] calldata gkrPoint,
        uint256[] calldata tsPoint,
        uint256 xi,
        uint256[] calldata allEvalsFlat,
        uint256[6] calldata f0,
        uint256[6] calldata f1,
        uint256[6] calldata f2
    ) external pure returns (uint256) {
        return _evalTableTerminalFromSides(th, gkrPoint, tsPoint, xi, allEvalsFlat, f0, f1, f2);
    }

    function stepGkrLayerChildren(
        LeanVmTypes.SpongeState calldata spIn,
        bytes calldata chunk,
        uint256 step,
        bool isLast,
        uint256 claim,
        uint256 comb
    )
        external
        view
        returns (bool ok, LeanVmTypes.SpongeState memory sp, uint256[] memory y, uint256[3] memory nextVals)
    {
        TranscriptMem memory tr;
        tr.proof = chunk;
        tr.front = 0;
        tr.back = chunk.length;
        tr.sponge = spIn;
        uint256 nCh = 1 << step;
        uint256[] memory ch0;
        uint256[] memory ch1;
        uint256[] memory ch2;
        (ok, ch0) = _trNextScalars(tr, nCh);
        if (!ok) return (false, sp, y, nextVals);
        (ok, ch1) = _trNextScalars(tr, nCh);
        if (!ok) return (false, sp, y, nextVals);
        (ok, ch2) = _trNextScalars(tr, nCh);
        if (!ok) return (false, sp, y, nextVals);
        unchecked {
            uint256[] memory prods = new uint256[](3);
            prods[0] = 1;
            prods[1] = 1;
            prods[2] = 1;
            for (uint256 i; i < nCh; ++i) {
                prods[0] = _eMul(prods[0], ch0[i]);
                prods[1] = _eMul(prods[1], ch1[i]);
                prods[2] = _eMul(prods[2], ch2[i]);
            }
            if (claim != _polyEval(prods, comb)) return (false, sp, y, nextVals);
            if (!_trGrindCheck(tr, LeanVmTypes.grindingBits(step << (isLast ? 1 : 0)))) {
                return (false, sp, y, nextVals);
            }
            if (tr.front != chunk.length) return (false, sp, y, nextVals);
            y = _spongeSamples(tr.sponge, step);
            nextVals[0] = _multilinearEval(ch0, y);
            nextVals[1] = _multilinearEval(ch1, y);
            nextVals[2] = _multilinearEval(ch2, y);
            return (true, tr.sponge, y, nextVals);
        }
    }

    function checkBytecodeShare(uint256[] calldata slotPt, uint256[] calldata weights, uint256 bcVal, uint256 scCl)
        external
        pure
        returns (bool)
    {
        return scCl == _eMul(_dot(_eqKernel(slotPt), weights), bcVal);
    }

    function evalPoly3(uint256[3] calldata vals, uint256 x) external pure returns (uint256) {
        uint256[] memory a = new uint256[](3);
        a[0] = vals[0];
        a[1] = vals[1];
        a[2] = vals[2];
        return _polyEval(a, x);
    }

    function evalPubLine(bytes32 statement, uint256 pubCh) external pure returns (uint256 v0, uint256 v1) {
        (uint64 w0, uint64 w1, uint64 w2, uint64 w3) = _digestWords(statement);
        v0 = uint256(w0) ^ _eMul(uint256(w0) ^ uint256(w2), pubCh);
        v1 = uint256(w1) ^ _eMul(uint256(w1) ^ uint256(w3), pubCh);
    }
}

contract LeanVmBusTableFullSol is LeanVmBusTableFullBase, LeanVmComputeSol {
    constructor(address busStepAddr) LeanVmBusTableFullBase(busStepAddr) {}
}

contract LeanVmBusTableFullHR is LeanVmBusTableFullBase, LeanVmComputeHR {
    constructor(address keccakFHr, address busStepAddr)
        LeanVmBusTableFullBase(busStepAddr)
        LeanVmComputeHR(keccakFHr)
    {}
}

contract LeanVmBusTableStepSol is LeanVmBusTableStepBase, LeanVmComputeSol {}

contract LeanVmBusTableStepHR is LeanVmBusTableStepBase, LeanVmComputeHR {
    constructor(address keccakFHr) LeanVmComputeHR(keccakFHr) {}
}
