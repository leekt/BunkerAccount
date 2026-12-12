// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {LeanVmTypes} from "./LeanVmTypes.sol";
import {LeanVmFieldHR} from "./LeanVmFieldHR.sol";
import {LeanVmFieldSol} from "./LeanVmFieldSol.sol";

/// @notice Abstract compute & protocol primitives base shared identically by Solidity and Handrolled EVM backends.
/// Solc `via_ir` devirtualizes every `internal virtual` override per concrete contract with zero dispatch overhead.
abstract contract LeanVmComputeBase {
    struct TranscriptMem {
        bytes proof;
        uint256 front;
        uint256 back;
        LeanVmTypes.SpongeState sponge;
    }

    struct SubspaceData {
        uint64[] roots;
        uint64[] invs;
    }

    // --- Backend compute hooks ---
    function _eMul(uint256 a, uint256 b) internal pure virtual returns (uint256);
    function _eMulK(uint256 a, uint64 k) internal pure virtual returns (uint256);
    function _kMul(uint64 a, uint64 b) internal pure virtual returns (uint64);
    function _eSquare(uint256 a) internal pure virtual returns (uint256);
    function _kSquare(uint64 a) internal pure virtual returns (uint64);
    function _kInv(uint64 a) internal pure virtual returns (uint64);
    function _ePow(uint256 base, uint64 exp) internal pure virtual returns (uint256);
    function _keccakF(uint64[25] memory st) internal view virtual;
    function _readLe64(bytes memory data, uint256 offset) internal pure virtual returns (uint64);
    function _readScalar(bytes memory data, uint256 offset) internal pure virtual returns (uint256);
    function _digestFromHalves(uint256 lo, uint256 hi) internal pure virtual returns (bytes32);
    function _digestWords(bytes32 d) internal pure virtual returns (uint64, uint64, uint64, uint64);

    function _eAdd(uint256 a, uint256 b) internal pure returns (uint256) {
        return a ^ b;
    }

    // --- Sponge (overwrite-mode duplex over raw keccak_f[1600]) ---
    function _spongeInit(bytes32 iv, bytes32 pub) internal view returns (LeanVmTypes.SpongeState memory sp) {
        (uint64 i0, uint64 i1, uint64 i2, uint64 i3) = _digestWords(iv);
        (uint64 p0, uint64 p1, uint64 p2, uint64 p3) = _digestWords(pub);
        sp.state[0] = i0;
        sp.state[1] = i1;
        sp.state[2] = i2;
        sp.state[3] = i3;
        sp.state[4] = p0;
        sp.state[5] = p1;
        sp.state[6] = p2;
        sp.state[7] = p3;
        _keccakF(sp.state);
    }

    function _spongeDuplex(LeanVmTypes.SpongeState memory sp) internal view {
        unchecked {
            for (uint256 i; i < 16; ++i) {
                sp.state[i] = 0;
            }
            uint256 n = sp.nPending;
            for (uint256 i; i < n; ++i) {
                uint256 v = sp.pendingVal[i];
                sp.state[4 * i] = uint64(v);
                sp.state[4 * i + 1] = uint64(v >> 128);
                sp.state[4 * i + 2] = 0;
                sp.state[4 * i + 3] = sp.pendingTag[i];
            }
            _keccakF(sp.state);
            sp.nPending = 0;
        }
    }

    function _spongeAbsorb(LeanVmTypes.SpongeState memory sp, uint256 value, uint64 tag) internal view {
        require(!sp.hasGround, "ground pending");
        if (sp.nPending == 4) {
            _spongeDuplex(sp);
        }
        uint256 idx = sp.nPending;
        sp.pendingVal[idx] = value;
        sp.pendingTag[idx] = tag;
        sp.nPending = uint8(idx + 1);
    }

    function _spongeObserve(LeanVmTypes.SpongeState memory sp, uint256 value) internal view {
        _spongeAbsorb(sp, value, LeanVmTypes.DS_OBSERVE);
    }

    function _spongeSample(LeanVmTypes.SpongeState memory sp) internal view returns (uint256) {
        if (sp.hasGround) {
            sp.hasGround = false;
            return sp.ground;
        }
        _spongeDuplex(sp);
        return uint256(sp.state[0]) | (uint256(sp.state[1]) << 128);
    }

    function _spongeSamples(LeanVmTypes.SpongeState memory sp, uint256 count)
        internal
        view
        returns (uint256[] memory out)
    {
        out = new uint256[](count);
        unchecked {
            for (uint256 i; i < count; ++i) {
                out[i] = _spongeSample(sp);
            }
        }
    }

    function _spongeAbsorbNonce(LeanVmTypes.SpongeState memory sp, uint256 nonce) internal view returns (uint64) {
        _spongeAbsorb(sp, nonce, LeanVmTypes.DS_POW_NONCE);
        _spongeDuplex(sp);
        sp.hasGround = true;
        sp.ground = uint256(sp.state[0]) | (uint256(sp.state[1]) << 128);
        return sp.state[2];
    }

    // --- Transcript operations ---
    function _trInit(bytes memory proof, bytes32 iv, bytes32 pub) internal view returns (TranscriptMem memory tr) {
        tr.proof = proof;
        tr.front = 0;
        tr.back = proof.length;
        tr.sponge = _spongeInit(iv, pub);
    }

    function _trNextRaw(TranscriptMem memory tr) internal pure returns (bool ok, uint256 val) {
        unchecked {
            if (tr.front + 16 > tr.back) return (false, 0);
            val = _readScalar(tr.proof, tr.front);
            tr.front += 16;
            return (true, val);
        }
    }

    function _trNextScalar(TranscriptMem memory tr) internal view returns (bool ok, uint256 val) {
        (ok, val) = _trNextRaw(tr);
        if (!ok) return (false, 0);
        _spongeObserve(tr.sponge, val);
    }

    function _trNextScalars(TranscriptMem memory tr, uint256 count)
        internal
        view
        returns (bool ok, uint256[] memory out)
    {
        out = new uint256[](count);
        unchecked {
            for (uint256 i; i < count; ++i) {
                uint256 v;
                (ok, v) = _trNextScalar(tr);
                if (!ok) return (false, out);
                out[i] = v;
            }
            return (true, out);
        }
    }

    function _trGrindCheck(TranscriptMem memory tr, uint32 bits) internal view returns (bool) {
        if (bits == 0) return true;
        (bool ok, uint256 nonce) = _trNextRaw(tr);
        if (!ok) return false;
        uint64 powLane = _spongeAbsorbNonce(tr.sponge, nonce);
        uint64 mask = bits >= 64 ? type(uint64).max : uint64((uint256(1) << bits) - 1);
        return (powLane & mask) == 0;
    }

    function _trReadOod(TranscriptMem memory tr, uint256 vars, uint32 bits)
        internal
        view
        returns (bool ok, uint256[] memory z, uint256 val)
    {
        if (!_trGrindCheck(tr, bits)) return (false, z, 0);
        z = _spongeSamples(tr.sponge, vars);
        (ok, val) = _trNextScalar(tr);
    }

    function _trSumcheckRound(TranscriptMem memory tr, uint256 count, uint256 claim, bool hasEq, uint256 eqFactor)
        internal
        view
        returns (bool ok, uint256[] memory poly)
    {
        poly = new uint256[](count);
        unchecked {
            if (!hasEq) {
                uint256 c0;
                (ok, c0) = _trNextScalar(tr);
                if (!ok) return (false, poly);
                poly[0] = c0;
                uint256 tailSum = 0;
                for (uint256 i = 2; i < count; ++i) {
                    uint256 t;
                    (ok, t) = _trNextScalar(tr);
                    if (!ok) return (false, poly);
                    poly[i] = t;
                    tailSum ^= t;
                }
                poly[1] = claim ^ tailSum;
            } else {
                uint256 tailSum = 0;
                for (uint256 i = 1; i < count; ++i) {
                    uint256 t;
                    (ok, t) = _trNextScalar(tr);
                    if (!ok) return (false, poly);
                    poly[i] = t;
                    tailSum ^= t;
                }
                poly[0] = claim ^ _eMul(eqFactor, tailSum);
            }
            uint32 bits = LeanVmTypes.grindingBits(count - 1 + (hasEq ? 1 : 0));
            ok = _trGrindCheck(tr, bits);
        }
    }

    function _trSumcheck(
        TranscriptMem memory tr,
        uint256 claim,
        uint256 count,
        uint256 nRounds,
        bool hasEq,
        uint256[] memory eqs
    ) internal view returns (bool ok, uint256[] memory point, uint256 finalClaim) {
        point = new uint256[](nRounds);
        finalClaim = claim;
        unchecked {
            for (uint256 r; r < nRounds; ++r) {
                uint256[] memory poly;
                (ok, poly) = _trSumcheckRound(tr, count, finalClaim, hasEq, hasEq ? eqs[r] : 0);
                if (!ok) return (false, point, 0);
                uint256 ch = _spongeSample(tr.sponge);
                point[r] = ch;
                finalClaim = _polyEval(poly, ch);
            }
            return (true, point, finalClaim);
        }
    }

    // --- Multilinear & Polynomial helpers ---
    function _powers(uint256 base, uint256 count) internal pure returns (uint256[] memory out) {
        out = new uint256[](count);
        if (count == 0) return out;
        uint256 cur = 1;
        unchecked {
            for (uint256 i; i < count; ++i) {
                out[i] = cur;
                if (i + 1 < count) cur = _eMul(cur, base);
            }
        }
    }

    function _eqKernel(uint256[] memory point) internal pure returns (uint256[] memory out) {
        unchecked {
            uint256 n = point.length;
            out = new uint256[](1 << n);
            out[0] = 1;
            for (uint256 k; k < n; ++k) {
                uint256 r = point[k];
                uint256 half = 1 << k;
                for (uint256 i; i < half; ++i) {
                    uint256 h = _eMul(out[i], r);
                    out[half + i] = h;
                    out[i] ^= h;
                }
            }
        }
    }

    function _eqEval(uint256[] memory left, uint256[] memory right) internal pure returns (uint256 res) {
        res = 1;
        uint256 n = left.length;
        unchecked {
            for (uint256 i; i < n; ++i) {
                res = _eMul(res, 1 ^ left[i] ^ right[i]);
            }
        }
    }

    function _dot(uint256[] memory left, uint256[] memory right) internal pure returns (uint256 res) {
        uint256 n = left.length;
        unchecked {
            for (uint256 i; i < n; ++i) {
                res ^= _eMul(left[i], right[i]);
            }
        }
    }

    function _polyEval(uint256[] memory coeffs, uint256 x) internal pure returns (uint256 acc) {
        unchecked {
            uint256 i = coeffs.length;
            while (i > 0) {
                --i;
                acc = _eMul(acc, x) ^ coeffs[i];
            }
        }
    }

    function _multilinearEval(uint256[] memory mle, uint256[] memory point) internal pure returns (uint256) {
        unchecked {
            uint256 len = mle.length;
            uint256[] memory cur = new uint256[](len);
            for (uint256 i; i < len; ++i) cur[i] = mle[i];
            for (uint256 p; p < point.length; ++p) {
                uint256 r = point[p];
                uint256 half = len >> 1;
                for (uint256 i; i < half; ++i) {
                    uint256 lo = cur[2 * i];
                    cur[i] = lo ^ _eMul(lo ^ cur[2 * i + 1], r);
                }
                len = half;
            }
            return cur[0];
        }
    }

    function _paddingWeight(uint256[] memory point, uint256 len, uint64 n) internal pure returns (uint256) {
        unchecked {
            uint256 pad = 1;
            for (uint256 k; k < len; ++k) {
                uint256 bit = (uint256(n) >> k) & 1;
                uint256 r = point[k];
                uint256 t1 = bit == 0 ? r : 0; // (1 ^ bit) * r
                uint256 t2 = _eMul(1 ^ bit ^ r, pad);
                pad = t1 ^ t2;
            }
            uint256 topBit = (uint256(n) >> len) & 1;
            return topBit == 0 ? pad : 0;
        }
    }

    function _indexMle(uint256[] memory point, uint256 len) internal pure returns (uint256 res) {
        unchecked {
            res = 1;
            uint256 gp = 2; // E::GEN
            for (uint256 i; i < len; ++i) {
                res = _eMul(res, 1 ^ _eMul(point[i], 1 ^ gp));
                gp = _eSquare(gp);
            }
        }
    }

    function _eqAbove(uint8 variables, uint64 index, uint256[] memory point) internal pure returns (uint256 res) {
        unchecked {
            res = 1;
            uint64 sel = index >> variables;
            uint256 len = point.length;
            for (uint256 i = variables; i < len; ++i) {
                uint256 bit = (uint256(sel) >> (i - variables)) & 1;
                res = _eMul(res, 1 ^ bit ^ point[i]);
            }
        }
    }

    function _stackPoint(uint8 variables, uint64 index, uint256[] memory point, uint256 stackLog)
        internal
        pure
        returns (uint256[] memory out)
    {
        unchecked {
            out = new uint256[](stackLog);
            for (uint256 i; i < variables; ++i) {
                out[i] = point[i];
            }
            uint64 sel = index >> variables;
            for (uint256 i = variables; i < stackLog; ++i) {
                out[i] = (uint256(sel) >> (i - variables)) & 1;
            }
        }
    }

    function _stackOffsets(uint8[] memory sizes) internal pure returns (uint64[] memory offsets, uint8 totalLog) {
        unchecked {
            uint256 n = sizes.length;
            uint256[] memory order = new uint256[](n);
            for (uint256 i; i < n; ++i) order[i] = i;
            // Stable insertion sort descending by sizes[idx], ties ascending by idx
            for (uint256 i = 1; i < n; ++i) {
                uint256 key = order[i];
                uint8 keySz = sizes[key];
                uint256 j = i;
                while (j > 0) {
                    uint256 prev = order[j - 1];
                    uint8 prevSz = sizes[prev];
                    if (prevSz < keySz || (prevSz == keySz && prev > key)) {
                        order[j] = prev;
                        --j;
                    } else {
                        break;
                    }
                }
                order[j] = key;
            }
            offsets = new uint64[](n);
            uint64 total = 0;
            for (uint256 i; i < n; ++i) {
                uint256 idx = order[i];
                offsets[idx] = total;
                total += uint64(1) << sizes[idx];
            }
            totalLog = LeanVmTypes.log2Ceil(total);
        }
    }

    // --- WHIR math helpers ---
    function _subspaceNew(uint256 mu) internal pure returns (SubspaceData memory sub) {
        unchecked {
            sub.roots = new uint64[](mu + 1);
            sub.invs = new uint64[](mu + 1);
            sub.roots[0] = 1;
            uint64[] memory layer = new uint64[](mu);
            for (uint256 i; i < mu; ++i) {
                layer[i] = uint64(1) << (i + 1);
            }
            for (uint256 step; step < mu; ++step) {
                uint64 r = sub.roots[step];
                uint256 rem = mu - step;
                for (uint256 j; j < rem; ++j) {
                    uint64 v = layer[j];
                    layer[j] = _kSquare(v) ^ _kMul(r, v);
                }
                sub.roots[step + 1] = layer[0];
                for (uint256 j = 1; j < rem; ++j) {
                    layer[j - 1] = layer[j];
                }
            }
            for (uint256 i; i <= mu; ++i) {
                sub.invs[i] = _kInv(sub.roots[i]);
            }
        }
    }

    function _subspaceAt(SubspaceData memory sub, uint64 x) internal pure returns (uint64[] memory vals) {
        unchecked {
            uint256 n = sub.roots.length;
            vals = new uint64[](n);
            uint64 basis = x;
            for (uint256 i; i < n; ++i) {
                vals[i] = _kMul(basis, sub.invs[i]);
                if (i + 1 < n) {
                    basis = _kSquare(basis) ^ _kMul(sub.roots[i], basis);
                }
            }
        }
    }

    function _novelEval(uint256[] memory coeffs, uint64[] memory what) internal pure returns (uint256 acc) {
        unchecked {
            uint256 count = coeffs.length;
            uint64[] memory basis = new uint64[](count);
            basis[0] = 1;
            uint256 len = 1;
            for (uint256 w; w < what.length && len < count; ++w) {
                uint64 wv = what[w];
                uint256 limit = len;
                for (uint256 i; i < limit && len < count; ++i) {
                    basis[len] = _kMul(basis[i], wv);
                    ++len;
                }
            }
            for (uint256 i; i < count; ++i) {
                acc ^= _eMulK(coeffs[i], basis[i]);
            }
        }
    }

    function _foldRow(uint256[] memory vals, uint64 x, uint256[] memory alphas, uint256[] memory betas, uint256 nRounds)
        internal
        pure
        returns (uint256)
    {
        unchecked {
            uint256 len = vals.length;
            for (uint256 r; r < nRounds; ++r) {
                uint256 aff = alphas[r] ^ _eMulK(betas[r], x);
                uint256 half = len >> 1;
                for (uint256 i; i < half; ++i) {
                    vals[i] = vals[2 * i + 1] ^ _eMul(aff, vals[2 * i]);
                }
                len = half;
            }
            return vals[0];
        }
    }

    function _sampleQueries(LeanVmTypes.SpongeState memory sp, uint256 depth, uint256 count)
        internal
        view
        returns (uint64[] memory res)
    {
        unchecked {
            res = new uint64[](count);
            uint256 perWord = 128 / depth;
            uint64 mask = uint64((uint256(1) << depth) - 1);
            uint256 outIdx = 0;
            while (outIdx < count) {
                uint256 s = _spongeSample(sp);
                // Reconstruct u128 = c0 | (c1 << 64)
                uint128 word = uint128(uint64(s)) | (uint128(uint64(s >> 128)) << 64);
                uint256 take = count - outIdx;
                if (take > perWord) take = perWord;
                for (uint256 c; c < take; ++c) {
                    res[outIdx] = uint64(word >> (c * depth)) & mask;
                    ++outIdx;
                }
            }
        }
    }

    /// @notice Pruned Merkle multi-proof verification using native EVM `keccak256`.
    /// Returns the byte offset inside `tr.proof` of each unique sorted position's raw row (`rowWords * 8` bytes),
    /// plus `posOfQuery[q]` mapping each query to its unique position index.
    function _trMerkle(
        TranscriptMem memory tr,
        bytes32 root,
        uint256 height,
        uint64[] memory queries,
        uint256 rowWords,
        uint256 leafWords
    ) internal pure returns (bool ok, uint256[] memory uniqueRowOffsets, uint16[] memory queryToUnique) {
        unchecked {
            uint256 qLen = queries.length;
            uint64[] memory sorted = new uint64[](qLen);
            for (uint256 i; i < qLen; ++i) sorted[i] = queries[i];
            // Insertion sort ascending
            for (uint256 i = 1; i < qLen; ++i) {
                uint64 key = sorted[i];
                uint256 j = i;
                while (j > 0 && sorted[j - 1] > key) {
                    sorted[j] = sorted[j - 1];
                    --j;
                }
                sorted[j] = key;
            }
            // Deduplicate
            uint256 uLen = 0;
            uint64[] memory positions = new uint64[](qLen);
            for (uint256 i; i < qLen; ++i) {
                if (uLen == 0 || sorted[i] != positions[uLen - 1]) {
                    positions[uLen] = sorted[i];
                    ++uLen;
                }
            }

            uniqueRowOffsets = new uint256[](uLen);
            uint256 rowBytes = 8 * rowWords;
            uint256 prefixBytes = 8 * (leafWords - rowWords);
            uint256 leafBytesLen = 8 * leafWords;
            bytes memory leafBuf = new bytes(leafBytesLen);
            uint64[] memory nodeIdx = new uint64[](uLen);
            bytes32[] memory nodeHash = new bytes32[](uLen);
            bytes memory proof = tr.proof;

            for (uint256 i; i < uLen; ++i) {
                if (tr.back < tr.front + rowBytes) return (false, uniqueRowOffsets, queryToUnique);
                tr.back -= rowBytes;
                uint256 rowOff = tr.back;
                uniqueRowOffsets[i] = rowOff;
                // Copy rowBytes into leafBuf[prefixBytes..] and keccak256
                bytes32 h;
                assembly ("memory-safe") {
                    mcopy(add(add(leafBuf, 0x20), prefixBytes), add(add(proof, 0x20), rowOff), rowBytes)
                    h := keccak256(add(leafBuf, 0x20), leafBytesLen)
                }
                nodeIdx[i] = positions[i];
                nodeHash[i] = h;
            }

            // Climb tree level by level
            uint256 curLen = uLen;
            for (uint256 lvl; lvl < height; ++lvl) {
                uint256 nextLen = 0;
                uint256 i = 0;
                while (i < curLen) {
                    uint64 idx = nodeIdx[i];
                    bytes32 h = nodeHash[i];
                    bytes32 sib;
                    if (i + 1 < curLen && nodeIdx[i + 1] == (idx ^ 1)) {
                        sib = nodeHash[i + 1];
                        i += 2;
                    } else {
                        if (tr.back < tr.front + 32) return (false, uniqueRowOffsets, queryToUnique);
                        tr.back -= 32;
                        uint256 sibOff = tr.back;
                        assembly ("memory-safe") {
                            sib := mload(add(add(proof, 0x20), sibOff))
                        }
                        ++i;
                    }
                    bytes32 parent;
                    if ((idx & 1) == 0) {
                        assembly ("memory-safe") {
                            mstore(0x00, h)
                            mstore(0x20, sib)
                            parent := keccak256(0x00, 0x40)
                        }
                    } else {
                        assembly ("memory-safe") {
                            mstore(0x00, sib)
                            mstore(0x20, h)
                            parent := keccak256(0x00, 0x40)
                        }
                    }
                    nodeIdx[nextLen] = idx >> 1;
                    nodeHash[nextLen] = parent;
                    ++nextLen;
                }
                curLen = nextLen;
            }

            if (curLen != 1 || nodeHash[0] != root) {
                return (false, uniqueRowOffsets, queryToUnique);
            }

            // Map each query to its unique index (binary search)
            queryToUnique = new uint16[](qLen);
            for (uint256 i; i < qLen; ++i) {
                uint64 q = queries[i];
                uint256 lo = 0;
                uint256 hi = uLen;
                while (lo < hi) {
                    uint256 mid = (lo + hi) >> 1;
                    if (positions[mid] < q) lo = mid + 1;
                    else hi = mid;
                }
                queryToUnique[i] = uint16(lo);
            }
            return (true, uniqueRowOffsets, queryToUnique);
        }
    }

    function _extractLanes(bytes memory proof, uint256 rowOff, uint256 level, uint256 rowWords, uint256 leafWords)
        internal
        pure
        returns (uint256[] memory vals)
    {
        unchecked {
            if (level == 0) {
                // Level 0 leaf is (leafWords - rowWords) zeros then rowWords u64s; lanes_of reverses the leaf!
                vals = new uint256[](leafWords);
                for (uint256 i; i < rowWords; ++i) {
                    // Position in leaf = (leafWords - rowWords) + i; reversed index = (rowWords - 1 - i)
                    vals[rowWords - 1 - i] = uint256(_readLe64(proof, rowOff + 8 * i));
                }
                // Remaining indices rowWords .. leafWords-1 are already 0
            } else {
                uint256 n = leafWords >> 1;
                vals = new uint256[](n);
                for (uint256 i; i < n; ++i) {
                    vals[i] = _readScalar(proof, rowOff + 16 * i);
                }
            }
        }
    }
}

/// @notice Pure Solidity backend implementation.
abstract contract LeanVmComputeSol is LeanVmComputeBase {
    function _eMul(uint256 a, uint256 b) internal pure override returns (uint256) {
        return LeanVmFieldSol.eMul(a, b);
    }

    function _eMulK(uint256 a, uint64 k) internal pure override returns (uint256) {
        return LeanVmFieldSol.eMulK(a, k);
    }

    function _kMul(uint64 a, uint64 b) internal pure override returns (uint64) {
        return LeanVmFieldSol.kMul(a, b);
    }

    function _eSquare(uint256 a) internal pure override returns (uint256) {
        return LeanVmFieldSol.eSquare(a);
    }

    function _kSquare(uint64 a) internal pure override returns (uint64) {
        return LeanVmFieldSol.kSquare(a);
    }

    function _kInv(uint64 a) internal pure override returns (uint64) {
        return LeanVmFieldSol.kInv(a);
    }

    function _ePow(uint256 base, uint64 exp) internal pure override returns (uint256) {
        return LeanVmFieldSol.ePow(base, exp);
    }

    function _keccakF(uint64[25] memory st) internal view override {
        LeanVmFieldSol.keccakF1600(st);
    }

    function _readLe64(bytes memory data, uint256 offset) internal pure override returns (uint64) {
        return LeanVmFieldSol.readLe64(data, offset);
    }

    function _readScalar(bytes memory data, uint256 offset) internal pure override returns (uint256) {
        return LeanVmFieldSol.readScalar(data, offset);
    }

    function _digestFromHalves(uint256 lo, uint256 hi) internal pure override returns (bytes32) {
        return LeanVmFieldSol.digestFromHalves(lo, hi);
    }

    function _digestWords(bytes32 d) internal pure override returns (uint64, uint64, uint64, uint64) {
        return LeanVmFieldSol.digestWords(d);
    }
}

/// @notice Ultra-optimized Handrolled EVM backend implementation.
abstract contract LeanVmComputeHR is LeanVmComputeBase {
    address public immutable KECCAK_F_HR;

    constructor(address keccakFHr) {
        KECCAK_F_HR = keccakFHr;
    }

    function _eMul(uint256 a, uint256 b) internal pure override returns (uint256) {
        return LeanVmFieldHR.eMul(a, b);
    }

    function _eMulK(uint256 a, uint64 k) internal pure override returns (uint256) {
        return LeanVmFieldHR.eMulK(a, k);
    }

    function _kMul(uint64 a, uint64 b) internal pure override returns (uint64) {
        return LeanVmFieldHR.kMul(a, b);
    }

    function _eSquare(uint256 a) internal pure override returns (uint256) {
        return LeanVmFieldHR.eSquare(a);
    }

    function _kSquare(uint64 a) internal pure override returns (uint64) {
        return LeanVmFieldHR.kSquare(a);
    }

    function _kInv(uint64 a) internal pure override returns (uint64) {
        return LeanVmFieldHR.kInv(a);
    }

    function _ePow(uint256 base, uint64 exp) internal pure override returns (uint256) {
        return LeanVmFieldHR.ePow(base, exp);
    }

    function _keccakF(uint64[25] memory st) internal view override {
        address target = KECCAK_F_HR;
        assembly ("memory-safe") {
            let ok := staticcall(gas(), target, st, 800, st, 800)
            if iszero(ok) { revert(0, 0) }
        }
    }

    function _readLe64(bytes memory data, uint256 offset) internal pure override returns (uint64) {
        return LeanVmFieldHR.readLe64(data, offset);
    }

    function _readScalar(bytes memory data, uint256 offset) internal pure override returns (uint256) {
        return LeanVmFieldHR.readScalar(data, offset);
    }

    function _digestFromHalves(uint256 lo, uint256 hi) internal pure override returns (bytes32) {
        return LeanVmFieldHR.digestFromHalves(lo, hi);
    }

    function _digestWords(bytes32 d) internal pure override returns (uint64, uint64, uint64, uint64) {
        return LeanVmFieldHR.digestWords(d);
    }
}
