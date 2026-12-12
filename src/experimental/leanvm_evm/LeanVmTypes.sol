// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice Shared constants, structs, statement hashing, LVC1 code-storage loader, and WHIR config
/// matching leanVM (144b-signatures commit 42a684c5) and ethereum/lean-sphincs commit 164608f bit-for-bit.
library LeanVmTypes {
    uint256 internal constant LOG_GUEST_WORDS = 23;
    uint256 internal constant LOG_INVERSE_RATE = 4;
    uint256 internal constant MAX_USER_OPERATIONS = 1024;
    uint256 internal constant MAX_PROOF_BYTES = 1024 * 1024;
    uint256 internal constant CLAIM_BYTES = 68; // pk(36) || digest(32)
    uint256 internal constant SCALAR_SIZE = 16;
    uint256 internal constant LVC1_CHUNK_BYTES = 24_575;

    bytes4 internal constant ENVELOPE_LVO1 = 0x4c564f31; // "LVO1"
    bytes4 internal constant ENVELOPE_LVC1 = 0x4c564331; // "LVC1"
    bytes4 internal constant ENVELOPE_LVR1 = 0x4c565231; // "LVR1"

    bytes32 internal constant GUEST_IV = 0x0bf8f9853fea1691fbfa0625feeef17cdf9cdd8fcb9d71f3fea920c810f39a5c;
    bytes32 internal constant GUEST_WHIR_ROOT = 0xcd5a4113d227970e941da2549ceee2e5bbdcfd11fb2f217f00aa466ef1ac26ad;
    bytes32 internal constant EMPTY_KECCAK = 0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470;
    bytes32 internal constant BYTECODE_OPENING_IV_HASH = keccak256("bunker-account/leanvm-144b/bytecode-openings/v1");

    // FIPS 205 pure framing for finalized ethereum/lean-sphincs@164608f: 0x00 || 0x28 || CONTEXT(40)
    bytes internal constant FRAME = "\x00\x28leanSPHINCS:n18:h5.5.18:k16a10w16v36T340";

    // Protocol constants
    uint256 internal constant BUS_BITS = 4;
    uint256 internal constant N_TREES = 3;
    uint256 internal constant N_TABLES = 6;
    uint256 internal constant NUM_GLOBAL_COLUMNS = 5;
    uint256 internal constant MEMORY_0 = 0;
    uint256 internal constant MEMORY_1 = 1;
    uint256 internal constant MEMORY_FINAL_COUNTERS = 2;
    uint256 internal constant BYTECODE_FINAL_COUNTERS = 3;
    uint256 internal constant QKECCAK = 4;

    uint256 internal constant OP_XOR = 0;
    uint256 internal constant OP_MUL = 1;
    uint256 internal constant OP_SET = 2;
    uint256 internal constant OP_DEREF = 3;
    uint256 internal constant OP_JUMP = 4;
    uint256 internal constant OP_KECCAK = 5;

    uint256 internal constant KECCAK_DEPTH = 12;
    uint256 internal constant KECCAK_SEGMENTS = 2;
    uint256 internal constant KECCAK_MIN_STEPS_LOG = 9;
    uint256 internal constant KECCAK_HEAD_LEN = 17;
    uint256 internal constant KECCAK_IN = 17;
    uint256 internal constant KECCAK_OUT = 42;
    uint256 internal constant KECCAK_INW = 77;
    uint256 internal constant KECCAK_CNT = 100;
    uint256 internal constant KECCAK_COUNTS = 27;
    uint256 internal constant KECCAK_CNT_BC = 127;
    uint256 internal constant KECCAK_WIDTH = 128;
    uint256 internal constant OUTPUT_WORDS = 35;
    uint256 internal constant INPUT_WORDS = 23;
    uint256 internal constant QKECCAK_SLOTS = 50;
    uint256 internal constant QKECCAK_SPARE = 14;
    uint256 internal constant FLAG_SLOT = 52;
    uint256 internal constant FILL_SLOT = 53;

    uint256 internal constant MIN_LOG_INV_RATE = 1;
    uint256 internal constant MAX_LOG_INV_RATE = 4;
    uint256 internal constant MIN_STACKED_LOG = 16;
    uint256 internal constant MAX_STACKED_LOG = 30;
    uint256 internal constant INITIAL_FOLDING_FACTOR = 6;
    uint256 internal constant SUBSEQUENT_FOLDING_FACTOR = 4;
    uint256 internal constant RS_DOMAIN_INITIAL_REDUCTION = 3;
    uint256 internal constant RS_DOMAIN_SUBSEQUENT_REDUCTION = 1;
    uint256 internal constant RESIDUAL_MAX_LOG = 5;
    uint256 internal constant MAX_STACKED_CLAIMS = 512;

    uint32 internal constant QUERY_GRINDING_BITS = 17;
    uint32 internal constant FOLD_GRINDING_BITS = 7;
    uint32 internal constant BATCH_GRINDING_BITS = 13;
    uint32 internal constant OOD_GRINDING_BITS = 15;
    uint32 internal constant SECURITY_BITS = 125;

    uint64 internal constant DS_OBSERVE = 1;
    uint64 internal constant DS_POW_NONCE = 4;

    struct SpongeState {
        uint64[25] state;
        uint256[4] pendingVal;
        uint64[4] pendingTag;
        uint8 nPending;
        bool hasGround;
        uint256 ground;
    }

    struct Placement {
        uint8 variables;
        uint64 index;
        bool present;
    }

    struct WhirConfig {
        uint8 nLevels;
        uint8[6] folds;
        uint8[6] logInvRates;
        uint16[6] queries;
    }

    struct StackClaimData {
        uint256 value;
        uint256[] point; // length == stackLog (for eq_eval claims)
    }

    function grindingBits(uint256 numerator) internal pure returns (uint32) {
        unchecked {
            if (numerator <= 1) return 0;
            uint256 x = numerator - 1;
            uint32 log = 0;
            while (x != 0) {
                x >>= 1;
                ++log;
            }
            uint32 slack = 128 - SECURITY_BITS; // 3
            return log > slack ? log - slack : 0;
        }
    }

    function log2Ceil(uint64 v) internal pure returns (uint8) {
        unchecked {
            if (v <= 1) return 0;
            uint64 x = v - 1;
            uint8 b = 0;
            while (x != 0) {
                x >>= 1;
                ++b;
            }
            return b;
        }
    }

    function tableWidth(uint256 t) internal pure returns (uint256) {
        if (t == 0 || t == 1) return 13;
        if (t == 2) return 7;
        if (t == 3 || t == 4) return 14;
        return 128;
    }

    function globalColumnBase(uint256 t) internal pure returns (uint256) {
        if (t == 0) return 5;
        if (t == 1) return 18;
        if (t == 2) return 31;
        if (t == 3) return 38;
        if (t == 4) return 52;
        return 66;
    }

    function qkeccakSlot(uint256 column) internal pure returns (bool ok, uint256 slot) {
        if (column < 66) return (false, 0);
        uint256 loc = column - 66;
        if (loc < QKECCAK_SPARE) return (true, QKECCAK_SLOTS + loc);
        if (loc >= KECCAK_IN && loc < KECCAK_OUT) return (true, loc - KECCAK_IN);
        return (false, 0);
    }

    /// @notice Exact WHIR_QUERIES table from `crates/verifier/src/whir.rs`.
    function deriveWhirConfig(uint256 logN, uint256 logInvRate) internal pure returns (bool ok, WhirConfig memory cfg) {
        if (
            logN < MIN_STACKED_LOG || logN > MAX_STACKED_LOG || logInvRate < MIN_LOG_INV_RATE
                || logInvRate > MAX_LOG_INV_RATE
        ) {
            return (false, cfg);
        }
        unchecked {
            uint256 n = 1;
            cfg.folds[0] = uint8(INITIAL_FOLDING_FACTOR);
            cfg.logInvRates[0] = uint8(logInvRate);
            uint256 rem = logN - INITIAL_FOLDING_FACTOR;
            while (rem > RESIDUAL_MAX_LOG) {
                uint256 red = n == 1 ? RS_DOMAIN_INITIAL_REDUCTION : RS_DOMAIN_SUBSEQUENT_REDUCTION;
                cfg.logInvRates[n] = uint8(uint256(cfg.logInvRates[n - 1]) + uint256(cfg.folds[n - 1]) - red);
                uint256 f = SUBSEQUENT_FOLDING_FACTOR < rem ? SUBSEQUENT_FOLDING_FACTOR : rem;
                rem -= f;
                cfg.folds[n] = uint8(f);
                ++n;
            }
            cfg.nLevels = uint8(n);
            uint256 idx = logN - MIN_STACKED_LOG;
            // Pack each rate's 15 entries (up to 6 levels, 1 byte per query count since all <= 230)
            // Rate 1..4 exact lookup matching whir.rs lines 44-47
            uint64 packed = _whirQueryPacked(logInvRate, idx);
            for (uint256 i; i < n; ++i) {
                cfg.queries[i] = uint16((packed >> (8 * i)) & 0xff);
            }
            return (true, cfg);
        }
    }

    function _whirQueryPacked(uint256 rate, uint256 idx) private pure returns (uint64) {
        // Each uint64 stores q0 | (q1 << 8) | (q2 << 16) | (q3 << 24) | (q4 << 32) | (q5 << 40)
        if (rate == 4) {
            uint64[15] memory r4 = [
                uint64(56) | (uint64(33) << 8) | (uint64(27) << 16),
                uint64(55) | (uint64(32) << 8) | (uint64(25) << 16),
                uint64(55) | (uint64(32) << 8) | (uint64(24) << 16),
                uint64(55) | (uint64(32) << 8) | (uint64(23) << 16),
                uint64(55) | (uint64(32) << 8) | (uint64(23) << 16) | (uint64(20) << 24),
                uint64(55) | (uint64(32) << 8) | (uint64(23) << 16) | (uint64(19) << 24),
                uint64(55) | (uint64(32) << 8) | (uint64(23) << 16) | (uint64(18) << 24),
                uint64(55) | (uint64(32) << 8) | (uint64(23) << 16) | (uint64(18) << 24),
                uint64(55) | (uint64(32) << 8) | (uint64(23) << 16) | (uint64(18) << 24) | (uint64(16) << 32),
                uint64(55) | (uint64(32) << 8) | (uint64(23) << 16) | (uint64(18) << 24) | (uint64(15) << 32),
                uint64(55) | (uint64(32) << 8) | (uint64(23) << 16) | (uint64(18) << 24) | (uint64(15) << 32),
                uint64(55) | (uint64(32) << 8) | (uint64(23) << 16) | (uint64(18) << 24) | (uint64(15) << 32),
                uint64(55) | (uint64(32) << 8) | (uint64(23) << 16) | (uint64(18) << 24) | (uint64(15) << 32)
                    | (uint64(14) << 40),
                uint64(55) | (uint64(32) << 8) | (uint64(23) << 16) | (uint64(18) << 24) | (uint64(16) << 32)
                    | (uint64(14) << 40),
                uint64(55) | (uint64(32) << 8) | (uint64(23) << 16) | (uint64(18) << 24) | (uint64(16) << 32)
                    | (uint64(14) << 40)
            ];
            return r4[idx];
        } else if (rate == 3) {
            uint64[15] memory r3 = [
                uint64(74) | (uint64(39) << 8) | (uint64(30) << 16),
                uint64(74) | (uint64(38) << 8) | (uint64(28) << 16),
                uint64(73) | (uint64(37) << 8) | (uint64(27) << 16),
                uint64(73) | (uint64(37) << 8) | (uint64(26) << 16),
                uint64(73) | (uint64(37) << 8) | (uint64(25) << 16) | (uint64(22) << 24),
                uint64(73) | (uint64(37) << 8) | (uint64(25) << 16) | (uint64(20) << 24),
                uint64(73) | (uint64(37) << 8) | (uint64(25) << 16) | (uint64(20) << 24),
                uint64(73) | (uint64(37) << 8) | (uint64(25) << 16) | (uint64(19) << 24),
                uint64(73) | (uint64(37) << 8) | (uint64(25) << 16) | (uint64(19) << 24) | (uint64(17) << 32),
                uint64(73) | (uint64(37) << 8) | (uint64(25) << 16) | (uint64(19) << 24) | (uint64(16) << 32),
                uint64(73) | (uint64(37) << 8) | (uint64(25) << 16) | (uint64(19) << 24) | (uint64(16) << 32),
                uint64(73) | (uint64(37) << 8) | (uint64(25) << 16) | (uint64(19) << 24) | (uint64(16) << 32),
                uint64(73) | (uint64(37) << 8) | (uint64(25) << 16) | (uint64(19) << 24) | (uint64(16) << 32)
                    | (uint64(15) << 40),
                uint64(73) | (uint64(37) << 8) | (uint64(25) << 16) | (uint64(19) << 24) | (uint64(16) << 32)
                    | (uint64(14) << 40),
                uint64(73) | (uint64(37) << 8) | (uint64(25) << 16) | (uint64(19) << 24) | (uint64(16) << 32)
                    | (uint64(15) << 40)
            ];
            return r3[idx];
        } else if (rate == 2) {
            uint64[15] memory r2 = [
                uint64(112) | (uint64(47) << 8) | (uint64(35) << 16),
                uint64(111) | (uint64(46) << 8) | (uint64(32) << 16),
                uint64(110) | (uint64(45) << 8) | (uint64(31) << 16),
                uint64(110) | (uint64(45) << 8) | (uint64(29) << 16),
                uint64(109) | (uint64(44) << 8) | (uint64(29) << 16) | (uint64(24) << 24),
                uint64(109) | (uint64(44) << 8) | (uint64(28) << 16) | (uint64(23) << 24),
                uint64(109) | (uint64(44) << 8) | (uint64(28) << 16) | (uint64(22) << 24),
                uint64(109) | (uint64(44) << 8) | (uint64(28) << 16) | (uint64(21) << 24),
                uint64(109) | (uint64(44) << 8) | (uint64(28) << 16) | (uint64(21) << 24) | (uint64(18) << 32),
                uint64(109) | (uint64(44) << 8) | (uint64(28) << 16) | (uint64(21) << 24) | (uint64(17) << 32),
                uint64(109) | (uint64(44) << 8) | (uint64(28) << 16) | (uint64(21) << 24) | (uint64(17) << 32),
                uint64(109) | (uint64(44) << 8) | (uint64(28) << 16) | (uint64(21) << 24) | (uint64(17) << 32),
                uint64(109) | (uint64(44) << 8) | (uint64(28) << 16) | (uint64(21) << 24) | (uint64(17) << 32)
                    | (uint64(15) << 40),
                uint64(109) | (uint64(44) << 8) | (uint64(28) << 16) | (uint64(21) << 24) | (uint64(17) << 32)
                    | (uint64(15) << 40),
                uint64(109) | (uint64(44) << 8) | (uint64(28) << 16) | (uint64(21) << 24) | (uint64(17) << 32)
                    | (uint64(15) << 40)
            ];
            return r2[idx];
        } else {
            uint64[15] memory r1 = [
                uint64(230) | (uint64(60) << 8) | (uint64(42) << 16),
                uint64(225) | (uint64(58) << 8) | (uint64(38) << 16),
                uint64(222) | (uint64(57) << 8) | (uint64(35) << 16),
                uint64(220) | (uint64(56) << 8) | (uint64(34) << 16),
                uint64(219) | (uint64(55) << 8) | (uint64(33) << 16) | (uint64(27) << 24),
                uint64(218) | (uint64(55) << 8) | (uint64(32) << 16) | (uint64(25) << 24),
                uint64(218) | (uint64(55) << 8) | (uint64(32) << 16) | (uint64(24) << 24),
                uint64(218) | (uint64(55) << 8) | (uint64(32) << 16) | (uint64(23) << 24),
                uint64(218) | (uint64(55) << 8) | (uint64(32) << 16) | (uint64(23) << 24) | (uint64(20) << 32),
                uint64(218) | (uint64(55) << 8) | (uint64(32) << 16) | (uint64(23) << 24) | (uint64(19) << 32),
                uint64(218) | (uint64(55) << 8) | (uint64(32) << 16) | (uint64(23) << 24) | (uint64(18) << 32),
                uint64(218) | (uint64(55) << 8) | (uint64(32) << 16) | (uint64(23) << 24) | (uint64(18) << 32),
                uint64(218) | (uint64(55) << 8) | (uint64(32) << 16) | (uint64(23) << 24) | (uint64(18) << 32)
                    | (uint64(16) << 40),
                uint64(218) | (uint64(55) << 8) | (uint64(32) << 16) | (uint64(23) << 24) | (uint64(18) << 32)
                    | (uint64(15) << 40),
                uint64(218) | (uint64(55) << 8) | (uint64(32) << 16) | (uint64(23) << 24) | (uint64(18) << 32)
                    | (uint64(15) << 40)
            ];
            return r1[idx];
        }
    }

    // -------------------------------------------------------------------------
    // Canonical claim validation & statement hashing (matches statement.rs!)
    // -------------------------------------------------------------------------

    function validClaims(bytes memory claims) internal pure returns (bool) {
        unchecked {
            uint256 len = claims.length;
            if (len == 0 || (len % CLAIM_BYTES) != 0) return false;
            uint256 n = len / CLAIM_BYTES;
            if (n > MAX_USER_OPERATIONS) return false;
            for (uint256 i = 1; i < n; ++i) {
                uint256 offA = (i - 1) * CLAIM_BYTES;
                uint256 offB = i * CLAIM_BYTES;
                int256 cmp = 0;
                for (uint256 j; j < CLAIM_BYTES; ++j) {
                    uint8 a = uint8(claims[offA + j]);
                    uint8 b = uint8(claims[offB + j]);
                    if (a != b) {
                        cmp = a < b ? int256(-1) : int256(1);
                        break;
                    }
                }
                if (cmp >= 0) return false;
            }
            return true;
        }
    }

    function _writeScalarLe(bytes memory dst, uint256 offset, uint256 e) internal pure {
        unchecked {
            uint64 c0 = uint64(e);
            uint64 c1 = uint64(e >> 128);
            for (uint256 i; i < 8; ++i) {
                dst[offset + i] = bytes1(uint8(c0 >> (8 * i)));
                dst[offset + 8 + i] = bytes1(uint8(c1 >> (8 * i)));
            }
        }
    }

    function _claimCellsHash(bytes memory claims, uint256 off) private pure returns (bytes32) {
        unchecked {
            bytes memory padded = new bytes(144);
            // padded[18..54] = P(18) || root(18) = claims[off .. off+36]
            for (uint256 i; i < 36; ++i) {
                padded[18 + i] = claims[off + i];
            }
            bytes memory frame = FRAME;
            for (uint256 i; i < 42; ++i) {
                padded[54 + i] = frame[i];
            }
            for (uint256 i; i < 32; ++i) {
                padded[96 + i] = claims[off + 36 + i];
            }
            padded[132] = 0x01;
            padded[135] = 0x80;

            bytes memory pre = new bytes(128);
            for (uint256 i; i < 8; ++i) pre[8 + i] = claims[off + i];
            for (uint256 i; i < 8; ++i) pre[16 + i] = claims[off + 8 + i];
            pre[24] = claims[off + 16];
            pre[25] = claims[off + 17];
            for (uint256 i; i < 16; ++i) {
                pre[32 + i] = padded[16 + i];
                pre[48 + i] = padded[32 + i];
                pre[64 + i] = padded[48 + i];
                pre[80 + i] = padded[96 + i];
                pre[96 + i] = padded[112 + i];
                pre[112 + i] = padded[128 + i];
            }
            return keccak256(pre);
        }
    }

    function aggregateStatement(bytes memory claims, uint256[23] memory deferredPoint, uint256 deferredValue)
        internal
        pure
        returns (bytes32)
    {
        unchecked {
            uint256 n = claims.length / CLAIM_BYTES;
            bytes memory cellList = new bytes(n * 32);
            for (uint256 i; i < n; ++i) {
                bytes32 h = _claimCellsHash(claims, i * CLAIM_BYTES);
                assembly ("memory-safe") {
                    mstore(add(add(cellList, 0x20), mul(i, 32)), h)
                }
            }
            bytes32 sphincsDigest = keccak256(cellList);

            bytes memory pub = new bytes(128 + (LOG_GUEST_WORDS + 1) * SCALAR_SIZE);
            bytes32 iv = GUEST_IV;
            bytes32 ek = EMPTY_KECCAK;
            assembly ("memory-safe") {
                mstore(add(pub, 0x20), iv)
                mstore(add(pub, 0x40), ek)
                mstore(add(pub, 0x60), sphincsDigest)
                mstore(add(pub, 0x80), 0)
            }
            for (uint256 i; i < LOG_GUEST_WORDS; ++i) {
                _writeScalarLe(pub, 128 + i * 16, deferredPoint[i]);
            }
            _writeScalarLe(pub, 128 + LOG_GUEST_WORDS * 16, deferredValue);
            return keccak256(pub);
        }
    }

    function openingStatement(
        uint256[23] memory busPoint,
        uint256 busValue,
        uint256[23] memory defPoint,
        uint256 defValue,
        bool hasDef
    ) internal pure returns (bytes32) {
        unchecked {
            uint256 count = hasDef ? 2 : 1;
            bytes memory pub = new bytes(33 + count * 24 * 16);
            bytes32 iv = GUEST_IV;
            assembly ("memory-safe") {
                mstore(add(pub, 0x20), iv)
            }
            pub[32] = bytes1(uint8(count));
            uint256 off = 33;
            for (uint256 i; i < 23; ++i) {
                _writeScalarLe(pub, off, busPoint[i]);
                off += 16;
            }
            _writeScalarLe(pub, off, busValue);
            off += 16;
            if (hasDef) {
                for (uint256 i; i < 23; ++i) {
                    _writeScalarLe(pub, off, defPoint[i]);
                    off += 16;
                }
                _writeScalarLe(pub, off, defValue);
            }
            return keccak256(pub);
        }
    }

    /// @notice Exact LVC1 code-storage proof loader (matches `stylus/aggregate-verifier-144b/src/transport.rs`).
    /// Format: "LVC1"(4) || uint32_le(length)(4) || expectedHash(32) || addr_0(20) ... addr_{k-1}(20).
    /// Each chunk contract must have leading 0x00 STOP byte and exact expected code size.
    function readProofFromLVC1(bytes calldata locator) internal view returns (bool ok, bytes memory proof) {
        unchecked {
            if (locator.length < 40) return (false, proof);
            if (bytes4(locator[0:4]) != ENVELOPE_LVC1) return (false, proof);
            uint32 length = uint32(uint8(locator[4])) | (uint32(uint8(locator[5])) << 8)
                | (uint32(uint8(locator[6])) << 16) | (uint32(uint8(locator[7])) << 24);
            if (length == 0 || length > MAX_PROOF_BYTES) return (false, proof);
            bytes32 expectedHash = bytes32(locator[8:40]);
            uint256 addrBytes = locator.length - 40;
            uint256 nChunks = (uint256(length) + LVC1_CHUNK_BYTES - 1) / LVC1_CHUNK_BYTES;
            if (addrBytes != nChunks * 20) return (false, proof);

            proof = new bytes(length);
            uint256 written = 0;
            bytes memory headByte = new bytes(1);
            for (uint256 i; i < nChunks; ++i) {
                address chunkAddr = address(bytes20(locator[40 + i * 20:40 + (i + 1) * 20]));
                uint256 remaining = uint256(length) - written;
                uint256 payloadLen = remaining < LVC1_CHUNK_BYTES ? remaining : LVC1_CHUNK_BYTES;
                uint256 expectedCodeSize = payloadLen + 1;
                uint256 actualCodeSize;
                uint8 firstByte;
                assembly ("memory-safe") {
                    actualCodeSize := extcodesize(chunkAddr)
                }
                if (actualCodeSize != expectedCodeSize) return (false, proof);
                assembly ("memory-safe") {
                    extcodecopy(chunkAddr, add(headByte, 0x20), 0, 1)
                    firstByte := byte(0, mload(add(headByte, 0x20)))
                }
                if (firstByte != 0) return (false, proof);
                assembly ("memory-safe") {
                    extcodecopy(chunkAddr, add(add(proof, 0x20), written), 1, payloadLen)
                }
                written += payloadLen;
            }
            if (keccak256(proof) != expectedHash) return (false, proof);
            return (true, proof);
        }
    }
}
