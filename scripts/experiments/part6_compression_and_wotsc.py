"""Part 6: Compression benchmarks, cached hypertree derivation, and Merkle-WOTS+C reference + Anvil harness.

Usage:
  python3 scripts/experiments/part6_compression_and_wotsc.py --generate-vectors
  python3 scripts/experiments/part6_compression_and_wotsc.py --run-all --out reports/part6_results.json
"""
from __future__ import annotations

import argparse
import bz2
import json
import lzma
import math
import shutil
import subprocess
import sys
import zlib
from collections import Counter
from dataclasses import astuple, dataclass, field, replace
from pathlib import Path
from typing import Any

import zstandard as zstd
from eth_abi import decode, encode
from eth_utils import keccak

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from anvil_lab import EP, GWEI, OP, RECIPIENT, UserOp, args, bundle, fixture_op, hx, node, packed, raw

ROOT = Path(__file__).resolve().parents[2]
FIXTURE_OPS = ROOT / "test/fixtures/lean_sphincs_entrypoint_ops.bin"
FIXTURE_KAT = ROOT / "test/fixtures/lean_sphincs_known_answer.hex"
VECTORS_PATH = ROOT / "test/fixtures/part6_merkle_wotsc_vectors.json"

# =============================================================================
# 1. Independent Python Reference Implementation: Merkle-WOTS+C (L=32, w=16, h=10)
# =============================================================================

DOMAIN_ENC = 1
DOMAIN_CHAIN = 2
DOMAIN_LEAF = 3
DOMAIN_NODE = 4

MW_N = 16
MW_CHAINS = 32
MW_RADIX = 16
MW_HEIGHT = 10
MW_MAX_LEAVES = 1 << MW_HEIGHT
MW_DEFAULT_TARGET_SUM = 240
MW_SIG_BYTES = 4 + 16 + 4 + MW_CHAINS * MW_N + MW_HEIGHT * MW_N  # 696 bytes


def u32(v: int) -> bytes:
    return v.to_bytes(4, "big")


def mw_h_enc(pk_seed: bytes, leaf_index: int, randomizer: bytes, digest: bytes, ctr: int) -> bytes:
    assert len(pk_seed) == 16 and len(randomizer) == 16 and len(digest) == 32
    preimage = pk_seed + u32(DOMAIN_ENC) + u32(leaf_index) + randomizer + digest + u32(ctr)
    assert len(preimage) == 76
    return keccak(preimage)[:16]


def mw_nibbles(digest16: bytes) -> list[int]:
    out: list[int] = []
    for b in digest16:
        out.append((b >> 4) & 0xF)
        out.append(b & 0xF)
    return out


def mw_f_chain(pk_seed: bytes, leaf_index: int, chain: int, step: int, val: bytes) -> bytes:
    preimage = pk_seed + u32(DOMAIN_CHAIN) + u32(leaf_index) + u32(chain) + u32(step) + val
    return keccak(preimage)[:16]


def mw_t_leaf(pk_seed: bytes, leaf_index: int, endpoints: list[bytes]) -> bytes:
    preimage = pk_seed + u32(DOMAIN_LEAF) + u32(leaf_index) + b"".join(endpoints)
    assert len(preimage) == 536
    return keccak(preimage)[:16]


def mw_h_node(pk_seed: bytes, height: int, parent: int, left: bytes, right: bytes) -> bytes:
    preimage = pk_seed + u32(DOMAIN_NODE) + u32(height) + u32(parent) + u32(0) + left + right
    assert len(preimage) == 64
    return keccak(preimage)[:16]


class MerkleWotsCTree:
    """Full 1,024-leaf (depth-10) 32-chain w=16 randomized Merkle-WOTS+C tree."""

    def __init__(self, sk_seed: bytes, pk_seed: bytes):
        assert len(sk_seed) == 32 and len(pk_seed) == 16
        self.sk_seed = sk_seed
        self.pk_seed = pk_seed
        self.levels: list[list[bytes]] = []
        self._build_tree()

    def _sk_element(self, leaf_index: int, chain: int) -> bytes:
        return keccak(self.sk_seed + u32(leaf_index) + u32(chain))[:16]

    def _build_tree(self) -> None:
        leaves: list[bytes] = []
        pk_seed = self.pk_seed
        domain_chain = u32(DOMAIN_CHAIN)
        domain_leaf = u32(DOMAIN_LEAF)
        sk_seed = self.sk_seed
        for leaf in range(MW_MAX_LEAVES):
            leaf_b = u32(leaf)
            prefix_chain = pk_seed + domain_chain + leaf_b
            endpoints: list[bytes] = []
            for chain in range(MW_CHAINS):
                chain_b = u32(chain)
                val = keccak(sk_seed + leaf_b + chain_b)[:16]
                adrs = prefix_chain + chain_b
                for step in range(MW_RADIX - 1):
                    val = keccak(adrs + u32(step) + val)[:16]
                endpoints.append(val)
            leaves.append(keccak(pk_seed + domain_leaf + leaf_b + b"".join(endpoints))[:16])

        self.levels = [leaves]
        cur = leaves
        for h in range(1, MW_HEIGHT + 1):
            nxt: list[bytes] = []
            for parent in range(len(cur) // 2):
                nxt.append(mw_h_node(pk_seed, h, parent, cur[2 * parent], cur[2 * parent + 1]))
            self.levels.append(nxt)
            cur = nxt
        assert len(self.levels[-1]) == 1

    @property
    def merkle_root(self) -> bytes:
        return self.levels[-1][0]

    @property
    def public_key(self) -> bytes:
        return self.pk_seed + self.merkle_root

    def auth_path(self, leaf_index: int) -> list[bytes]:
        assert 0 <= leaf_index < MW_MAX_LEAVES
        path: list[bytes] = []
        idx = leaf_index
        for h in range(MW_HEIGHT):
            path.append(self.levels[h][idx ^ 1])
            idx >>= 1
        return path

    def sign(
        self,
        leaf_index: int,
        digest: bytes,
        randomizer: bytes | None = None,
        target_sum: int = MW_DEFAULT_TARGET_SUM,
    ) -> tuple[bytes, int, list[int]]:
        assert 0 <= leaf_index < MW_MAX_LEAVES
        assert len(digest) == 32
        if randomizer is None:
            randomizer = keccak(b"mw-rand" + self.sk_seed + u32(leaf_index) + digest)[:16]
        assert len(randomizer) == 16

        ctr = 0
        while True:
            d16 = mw_h_enc(self.pk_seed, leaf_index, randomizer, digest, ctr)
            digits = mw_nibbles(d16)
            if sum(digits) == target_sum:
                break
            ctr += 1

        chains: list[bytes] = []
        for chain, digit in enumerate(digits):
            val = self._sk_element(leaf_index, chain)
            for step in range(digit):
                val = mw_f_chain(self.pk_seed, leaf_index, chain, step, val)
            chains.append(val)

        sig = u32(leaf_index) + randomizer + u32(ctr) + b"".join(chains) + b"".join(self.auth_path(leaf_index))
        assert len(sig) == MW_SIG_BYTES
        return sig, ctr, digits


def mw_verify(public_key: bytes, digest: bytes, signature: bytes, target_sum: int = MW_DEFAULT_TARGET_SUM) -> bool:
    """Independent Python verifier for 696-byte 32-chain depth-10 Merkle-WOTS+C."""
    if len(public_key) != 32 or len(digest) != 32 or len(signature) != MW_SIG_BYTES:
        return False
    pk_seed = public_key[:16]
    expected_root = public_key[16:]
    leaf_index = int.from_bytes(signature[0:4], "big")
    if leaf_index >= MW_MAX_LEAVES:
        return False
    randomizer = signature[4:20]
    ctr = int.from_bytes(signature[20:24], "big")
    d16 = mw_h_enc(pk_seed, leaf_index, randomizer, digest, ctr)
    digits = mw_nibbles(d16)
    if sum(digits) != target_sum:
        return False

    endpoints: list[bytes] = []
    off = 24
    for chain, digit in enumerate(digits):
        val = signature[off : off + 16]
        off += 16
        for step in range(digit, MW_RADIX - 1):
            val = mw_f_chain(pk_seed, leaf_index, chain, step, val)
        endpoints.append(val)

    node = mw_t_leaf(pk_seed, leaf_index, endpoints)
    idx = leaf_index
    for h in range(1, MW_HEIGHT + 1):
        sibling = signature[off : off + 16]
        off += 16
        parent = idx >> 1
        if idx & 1:
            node = mw_h_node(pk_seed, h, parent, sibling, node)
        else:
            node = mw_h_node(pk_seed, h, parent, node, sibling)
        idx = parent

    return node == expected_root


# =============================================================================
# 2. Alternative Profile Single-Leaf Vector Builders (for Empirical EVM Gas Audit)
# =============================================================================


def build_single_leaf_64x4_vector(sk_seed: bytes, pk_seed: bytes, digest: bytes, leaf_index: int = 0) -> dict[str, Any]:
    """L=64, w=4 (2-bit radix), T=128, h=10, randomized (1,208 B) single-leaf vector."""
    randomizer = keccak(b"mw64-rand" + sk_seed + u32(leaf_index) + digest)[:16]
    ctr = 0
    while True:
        d16 = keccak(pk_seed + u32(1) + u32(leaf_index) + randomizer + digest + u32(ctr))[:16]
        digits: list[int] = []
        for b in d16:
            digits.extend([(b >> 6) & 3, (b >> 4) & 3, (b >> 2) & 3, b & 3])
        if sum(digits) == 128:
            break
        ctr += 1

    sig_chains: list[bytes] = []
    endpoints: list[bytes] = []
    for chain, digit in enumerate(digits):
        val = keccak(sk_seed + u32(leaf_index) + u32(chain))[:16]
        for step in range(digit):
            val = keccak(pk_seed + u32(2) + u32(leaf_index) + u32(chain) + u32(step) + val)[:16]
        sig_chains.append(val)
        end = val
        for step in range(digit, 3):
            end = keccak(pk_seed + u32(2) + u32(leaf_index) + u32(chain) + u32(step) + end)[:16]
        endpoints.append(end)

    leaf_node = keccak(pk_seed + u32(3) + u32(leaf_index) + b"".join(endpoints))[:16]
    auth_path = [keccak(b"auth64" + u32(h))[:16] for h in range(10)]
    node = leaf_node
    idx = leaf_index
    for h in range(1, 11):
        sib = auth_path[h - 1]
        parent = idx >> 1
        left, right = (sib, node) if (idx & 1) else (node, sib)
        node = keccak(pk_seed + u32(4) + u32(h) + u32(parent) + u32(0) + left + right)[:16]
        idx = parent

    pk = pk_seed + node
    sig = u32(leaf_index) + randomizer + u32(ctr) + b"".join(sig_chains) + b"".join(auth_path)
    assert len(sig) == 1208
    return {"publicKey": hx(pk), "digest": hx(digest), "signature": hx(sig), "ctr": ctr, "sigBytes": len(sig)}


def build_single_leaf_32x256_vector(sk_seed: bytes, pk_seed: bytes, digest: bytes, leaf_index: int = 0) -> dict[str, Any]:
    """L=32, w=256 (8-bit radix), T=4064, h=10, full 256-bit digest, unrandomized (680 B) single-leaf vector."""
    ctr = 0
    while True:
        d32 = keccak(pk_seed + u32(1) + u32(leaf_index) + digest + u32(ctr))
        digits = list(d32)
        if sum(digits) == 4064:
            break
        ctr += 1

    sig_chains: list[bytes] = []
    endpoints: list[bytes] = []
    for chain, digit in enumerate(digits):
        val = keccak(sk_seed + u32(leaf_index) + u32(chain))[:16]
        for step in range(digit):
            val = keccak(pk_seed + u32(2) + u32(leaf_index) + u32(chain) + u32(step) + val)[:16]
        sig_chains.append(val)
        end = val
        for step in range(digit, 255):
            end = keccak(pk_seed + u32(2) + u32(leaf_index) + u32(chain) + u32(step) + end)[:16]
        endpoints.append(end)

    leaf_node = keccak(pk_seed + u32(3) + u32(leaf_index) + b"".join(endpoints))[:16]
    auth_path = [keccak(b"auth256" + u32(h))[:16] for h in range(10)]
    node = leaf_node
    idx = leaf_index
    for h in range(1, 11):
        sib = auth_path[h - 1]
        parent = idx >> 1
        left, right = (sib, node) if (idx & 1) else (node, sib)
        node = keccak(pk_seed + u32(4) + u32(h) + u32(parent) + u32(0) + left + right)[:16]
        idx = parent

    pk = pk_seed + node
    sig = u32(leaf_index) + u32(ctr) + b"".join(sig_chains) + b"".join(auth_path)
    assert len(sig) == 680
    return {"publicKey": hx(pk), "digest": hx(digest), "signature": hx(sig), "ctr": ctr, "sigBytes": len(sig)}


# =============================================================================
# 3. Exact DP Distribution & Calldata Floor Calculations
# =============================================================================


def exact_sum_distribution(chains: int, radix: int) -> tuple[list[int], int]:
    max_sum = chains * (radix - 1)
    dp = [0] * (max_sum + 1)
    dp[0] = 1
    for _ in range(chains):
        ndp = [0] * (max_sum + 1)
        window = 0
        for s in range(max_sum + 1):
            window += dp[s]
            if s >= radix:
                window -= dp[s - radix]
            ndp[s] = window
        dp = ndp
    return dp, radix**chains


def byte_stats(data: bytes) -> dict[str, Any]:
    n = len(data)
    zeros = data.count(0)
    nonzeros = n - zeros
    counts = Counter(data)
    entropy = -sum((c / n) * math.log2(c / n) for c in counts.values()) if n else 0.0
    # Chi-squared uniformity statistic across 256 byte values (df=255)
    expected = n / 256.0
    chi2 = sum(((counts.get(b, 0) - expected) ** 2) / expected for b in range(256)) if n else 0.0
    return {
        "bytes": n,
        "zeroBytes": zeros,
        "nonzeroBytes": nonzeros,
        "zeroPct": round(100.0 * zeros / n, 3) if n else 0.0,
        "shannonEntropyBitsPerByte": round(entropy, 6),
        "theoreticalMinBytesFromEntropy": round(n * entropy / 8.0, 2),
        "chiSquared256": round(chi2, 2),
    }


def eip7623_floor(data: bytes) -> int:
    zeros = data.count(0)
    nonzeros = len(data) - zeros
    return 21_000 + 10 * zeros + 40 * nonzeros


def eip7976_floor(data: bytes) -> int:
    """Empirical Anvil 1.9.0 --hardfork amsterdam calldata floor: 15,000 + 64 * len(data)."""
    return 15_000 + 64 * len(data)


def eip7976_delta_bytes(num_bytes: int) -> int:
    return 64 * num_bytes


def zero_rle_compress(data: bytes) -> bytes:
    """Simple lossless zero-run encoder: 0x00 <len:1..255> for zero runs; nonzero bytes literal."""
    out = bytearray()
    i = 0
    n = len(data)
    while i < n:
        if data[i] == 0:
            run = 1
            while i + run < n and data[i + run] == 0 and run < 255:
                run += 1
            out.append(0)
            out.append(run)
            i += run
        else:
            out.append(data[i])
            i += 1
    return bytes(out)


def zero_rle_decompress(data: bytes) -> bytes:
    out = bytearray()
    i = 0
    n = len(data)
    while i < n:
        if data[i] == 0:
            out.extend(b"\x00" * data[i + 1])
            i += 2
        else:
            out.append(data[i])
            i += 1
    return bytes(out)


def brotli_compress(data: bytes) -> bytes | None:
    exe = shutil.which("brotli")
    if not exe:
        return None
    res = subprocess.run([exe, "-q", "11", "-c"], input=data, capture_output=True, check=True)
    return res.stdout


def compress_suite(data: bytes, cd_bytes: bytes | None = None, flz_bytes: bytes | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {}
    z_out = zlib.compress(data, level=9)
    assert zlib.decompress(z_out) == data
    lz_out = lzma.compress(data, preset=9)
    assert lzma.decompress(lz_out) == data
    bz_out = bz2.compress(data, compresslevel=9)
    assert bz2.decompress(bz_out) == data
    zs_out = zstd.ZstdCompressor(level=19).compress(data)
    assert zstd.ZstdDecompressor().decompress(zs_out) == data
    rle_out = zero_rle_compress(data)
    assert zero_rle_decompress(rle_out) == data
    br_out = brotli_compress(data)

    items: list[tuple[str, bytes | None]] = [
        ("zlib_lvl9", z_out),
        ("lzma_preset9", lz_out),
        ("bz2_lvl9", bz_out),
        ("zstd_lvl19", zs_out),
        ("brotli_q11", br_out),
        ("zero_rle", rle_out),
        ("solady_cdCompress", cd_bytes),
        ("solady_flzCompress", flz_bytes),
    ]
    raw_len = len(data)
    raw_7623 = eip7623_floor(data)
    raw_7976 = eip7976_floor(data)
    for name, comp in items:
        if comp is None:
            continue
        z = comp.count(0)
        nz = len(comp) - z
        f7623 = eip7623_floor(comp)
        f7976 = eip7976_floor(comp)
        out[name] = {
            "compressedBytes": len(comp),
            "deltaBytes": len(comp) - raw_len,
            "ratio": round(len(comp) / raw_len, 5),
            "zeroBytes": z,
            "nonzeroBytes": nz,
            "eip7623Floor": f7623,
            "eip7623FloorDelta": f7623 - raw_7623,
            "eip7976Floor": f7976,
            "eip7976FloorDelta": f7976 - raw_7976,
        }
    return out


# =============================================================================
# 4. Deterministic Vector Generation (Epoch 0 + Epoch 1 + Lifecycle Vectors)
# =============================================================================


TEST_ACCOUNT = "0x57a7E00000000000000000000000000000000001"
EIP712_DOMAIN_TYPEHASH = keccak(text="EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)")
PACKED_USEROP_TYPEHASH = keccak(
    text=(
        "PackedUserOperation(address sender,uint256 nonce,bytes initCode,bytes callData,"
        "bytes32 accountGasLimits,uint256 preVerificationGas,bytes32 gasFees,bytes paymasterAndData)"
    )
)


def erc4337_v09_userop_hash(op: UserOp, chain_id: int = 31337, entry_point: str = EP) -> bytes:
    domain_sep = keccak(
        encode(
            ["bytes32", "bytes32", "bytes32", "uint256", "address"],
            [EIP712_DOMAIN_TYPEHASH, keccak(text="ERC4337"), keccak(text="1"), chain_id, entry_point],
        )
    )
    struct_hash = keccak(
        encode(
            ["bytes32", "address", "uint256", "bytes32", "bytes32", "bytes32", "uint256", "bytes32", "bytes32"],
            [
                PACKED_USEROP_TYPEHASH,
                op.sender,
                op.nonce,
                keccak(op.init),
                keccak(op.calldata),
                op.limits,
                op.pvg,
                op.fees,
                keccak(op.paymaster),
            ],
        )
    )
    return keccak(b"\x19\x01" + domain_sep + struct_hash)


def generate_vectors() -> dict[str, Any]:
    sk0 = keccak(b"bunker-part6-epoch0-sk")
    pk0_seed = keccak(b"bunker-part6-epoch0-pkseed")[:16]
    sk1 = keccak(b"bunker-part6-epoch1-sk")
    pk1_seed = keccak(b"bunker-part6-epoch1-pkseed")[:16]

    tree0 = MerkleWotsCTree(sk0, pk0_seed)
    tree1 = MerkleWotsCTree(sk1, pk1_seed)

    # Parity vectors: T=240 on leaves 0, 1, 256, 1023 + T=320 on leaf 7 + epoch 1 leaf 0
    parity_specs = [
        ("epoch0_leaf0_T240", tree0, 0, keccak(b"part6-msg-0"), 240),
        ("epoch0_leaf1_T240", tree0, 1, keccak(b"part6-msg-1"), 240),
        ("epoch0_leaf256_T240", tree0, 256, keccak(b"part6-msg-256"), 240),
        ("epoch0_leaf1023_T240", tree0, 1023, keccak(b"part6-msg-1023"), 240),
        ("epoch0_leaf7_T320", tree0, 7, keccak(b"part6-msg-T320"), 320),
        ("epoch1_leaf0_T240", tree1, 0, keccak(b"part6-epoch1-msg-0"), 240),
    ]
    parity_vectors: list[dict[str, Any]] = []
    for label, tree, leaf, digest, tsum in parity_specs:
        sig, ctr, digits = tree.sign(leaf, digest, target_sum=tsum)
        assert mw_verify(tree.public_key, digest, sig, target_sum=tsum)
        assert not mw_verify(tree.public_key, keccak(digest), sig, target_sum=tsum)
        parity_vectors.append(
            {
                "label": label,
                "publicKey": hx(tree.public_key),
                "digest": hx(digest),
                "leafIndex": leaf,
                "targetSum": tsum,
                "ctr": ctr,
                "sigBytes": len(sig),
                "signature": hx(sig),
            }
        )

    alt_64x4 = build_single_leaf_64x4_vector(keccak(b"alt64-sk"), keccak(b"alt64-pk")[:16], keccak(b"alt64-msg"), 0)
    alt_32x256 = build_single_leaf_32x256_vector(
        keccak(b"alt256-sk"), keccak(b"alt256-pk")[:16], keccak(b"alt256-msg"), 0
    )

    # Deterministic EntryPoint v0.9 UserOp signatures for Foundry on-chain lifecycle & bitmap tests
    xfer1 = args("execute", ["address", "uint256", "bytes"], [RECIPIENT, 1, b""])
    xfer2 = args("execute", ["address", "uint256", "bytes"], [RECIPIENT, 2, b""])
    renew_cd = args("renewRoot", ["bytes32"], [tree1.public_key])

    def ep_vec(tree: MerkleWotsCTree, leaf: int, nonce: int, cd: bytes, prio: int = GWEI, maxf: int = 2 * GWEI) -> dict[str, Any]:
        op = make_mw_op(TEST_ACCOUNT, nonce, cd, max_priority=prio, max_fee=maxf)
        d = erc4337_v09_userop_hash(op)
        sig, ctr, _ = tree.sign(leaf, d)
        return {
            "leafIndex": leaf,
            "nonce": nonce,
            "digest": hx(d),
            "ctr": ctr,
            "signature": hx(sig),
        }

    ep_vectors = {
        "testAccount": TEST_ACCOUNT,
        "recipient": RECIPIENT,
        "leaf0_nonce0_xfer1": ep_vec(tree0, 0, 0, xfer1),
        "leaf1_nonce1_xfer1": ep_vec(tree0, 1, 1, xfer1),
        "leaf2_nonce2_xfer1": ep_vec(tree0, 2, 2, xfer1),
        "leaf3_nonce3_xfer1": ep_vec(tree0, 3, 3, xfer1),
        "leaf256_nonce2_xfer1": ep_vec(tree0, 256, 2, xfer1),
        "leaf0_nonce3_stale_xfer1": ep_vec(tree0, 0, 3, xfer1),
        "leaf0_nonce1_collide_xfer2": ep_vec(tree0, 0, 1, xfer2),
        "leaf512_nonceLane1_xfer1": ep_vec(tree0, 512, 1 << 64, xfer1),
        "leaf1_nonce0_xfer1_crash": ep_vec(tree0, 1, 0, xfer1),
        "leaf1_nonce0_xfer2_retry": ep_vec(tree0, 1, 0, xfer2),
        "leaf1_nonce0_xfer1_highfee": ep_vec(tree0, 1, 0, xfer1, prio=2 * GWEI, maxf=4 * GWEI),
        "leaf1023_nonce0_renew": ep_vec(tree0, 1023, 0, renew_cd),
        "e0_leaf500_nonce1_replay": ep_vec(tree0, 500, 1, xfer1),
        "e1_leaf0_nonce1_xfer1": ep_vec(tree1, 0, 1, xfer1),
    }

    payload = {
        "profile": {
            "name": "Merkle-WOTS+C-32x16-h10-randomized",
            "nBytes": MW_N,
            "chains": MW_CHAINS,
            "radix": MW_RADIX,
            "treeHeight": MW_HEIGHT,
            "maxLeaves": MW_MAX_LEAVES,
            "defaultTargetSum": MW_DEFAULT_TARGET_SUM,
            "signatureBytes": MW_SIG_BYTES,
        },
        "epoch0": {
            "skSeed": hx(sk0),
            "pkSeed": hx(pk0_seed),
            "publicKey": hx(tree0.public_key),
        },
        "epoch1": {
            "skSeed": hx(sk1),
            "pkSeed": hx(pk1_seed),
            "publicKey": hx(tree1.public_key),
        },
        "parityVectors": parity_vectors,
        "comparisonVectors": {
            "chains64_w4_T128_h10_randomized": alt_64x4,
            "chains32_w256_T4064_h10_unrandomized": alt_32x256,
        },
        "entryPointVectors": ep_vectors,
    }
    return payload


# =============================================================================
# 5. Stateful Wallet Simulator (7 Lifecycle Scenarios)
# =============================================================================


@dataclass
class DurableWalletState:
    epoch: int = 0
    next_leaf: int = 0
    range_start: int = 0
    range_end: int = MW_MAX_LEAVES
    reserved_leaves: set[int] = field(default_factory=set)
    released_sigs: dict[int, tuple[bytes, bytes]] = field(default_factory=dict)  # leaf -> (digest, sig)

    def clone(self) -> DurableWalletState:
        return DurableWalletState(
            epoch=self.epoch,
            next_leaf=self.next_leaf,
            range_start=self.range_start,
            range_end=self.range_end,
            reserved_leaves=set(self.reserved_leaves),
            released_sigs=dict(self.released_sigs),
        )


class StatefulWallet:
    def __init__(self, tree: MerkleWotsCTree, state: DurableWalletState):
        self.tree = tree
        self.state = state

    def reserve_leaf_durably(self) -> int:
        while self.state.next_leaf in self.state.reserved_leaves:
            self.state.next_leaf += 1
        leaf = self.state.next_leaf
        assert self.state.range_start <= leaf < self.state.range_end, "leaf range exhausted"
        # Durable write BEFORE any signature is computed or released.
        self.state.reserved_leaves.add(leaf)
        self.state.next_leaf = leaf + 1
        return leaf

    def sign_with_reserved_leaf(self, leaf: int, digest: bytes) -> bytes:
        assert leaf in self.state.reserved_leaves
        if leaf in self.state.released_sigs:
            prev_digest, prev_sig = self.state.released_sigs[leaf]
            if prev_digest == digest:
                return prev_sig
            raise RuntimeError(f"Refusing WOTS leaf reuse on leaf {leaf} for different digest!")
        sig, _, _ = self.tree.sign(leaf, digest)
        self.state.released_sigs[leaf] = (digest, sig)
        return sig

    def resync_from_onchain_bitmap(self, bitmap_words: list[int]) -> int:
        highest_used = -1
        for w_idx, word in enumerate(bitmap_words):
            if word:
                bit = word.bit_length() - 1
                highest_used = max(highest_used, w_idx * 256 + bit)
                for b in range(256):
                    if (word >> b) & 1:
                        self.state.reserved_leaves.add(w_idx * 256 + b)
        if highest_used >= self.state.next_leaf:
            self.state.next_leaf = highest_used + 1
        return self.state.next_leaf


def deploy_from_artifact(lab, artifact_rel: str, suffix: bytes = b"") -> str:
    art = json.loads((ROOT / "out" / artifact_rel).read_text())
    gas = 90_000_000 if lab.fork == "amsterdam" else lab.large
    return lab.tx(None, raw(art["bytecode"]["object"]) + suffix, gas=gas)["contractAddress"]


def make_mw_op(account: str, nonce: int, calldata: bytes, max_priority: int = GWEI, max_fee: int = 2 * GWEI) -> UserOp:
    return UserOp(
        sender=account,
        nonce=nonce,
        calldata=calldata,
        limits=packed(400_000, 200_000),
        pvg=50_000,
        fees=packed(max_priority, max_fee),
    )


def run_lifecycle_on_anvil(tree0: MerkleWotsCTree, tree1: MerkleWotsCTree) -> dict[str, Any]:
    """Runs all 7 stateful wallet lifecycle scenarios against real EntryPoint v0.9 on Anvil Osaka."""
    results: dict[str, Any] = {}
    with node("osaka") as lab:
        lab.install_ep("EntryPoint")
        verifier = deploy_from_artifact(lab, "MerkleWotsCVerifier.sol/MerkleWotsCVerifier.json")
        account = deploy_from_artifact(
            lab,
            "StatefulMerkleWotsCAccount.sol/StatefulMerkleWotsCAccount.json",
            encode(["address", "bytes32"], [verifier, tree0.public_key]),
        )
        lab.rpc("anvil_setBalance", account, hex(5 * 10**18))
        lab.rpc("anvil_setBalance", RECIPIENT, "0x1")
        lab.deposit(account)

        xfer_cd = args("execute", ["address", "uint256", "bytes"], [RECIPIENT, 1, b""])

        def get_bitmap() -> list[int]:
            return list(lab.call(account, args("getUsedLeavesBitmap"), ["uint256[4]"])[0])

        def send_op(op: UserOp, expect_ok: bool = True) -> dict[str, Any]:
            return lab.tx(EP, bundle([op], lab.beneficiary), expect=expect_ok)

        def op_digest(op: UserOp) -> bytes:
            return lab.digest(op)

        # 1. Durable leaf reservation BEFORE signature release (crash between reserve & sign)
        snap = lab.rpc("evm_snapshot")
        w = StatefulWallet(tree0, DurableWalletState())
        crashed_leaf = w.reserve_leaf_durably()  # leaf 0 reserved durably -> process crashes before signing
        next_leaf = w.reserve_leaf_durably()  # leaf 1 after restart
        op = make_mw_op(account, lab.nonce(account, 0), xfer_cd)
        op = replace(op, signature=w.sign_with_reserved_leaf(next_leaf, op_digest(op)))
        rcpt = send_op(op, True)
        used0 = lab.call(account, args("isLeafUsed", ["uint32"], [crashed_leaf]), ["bool"])[0]
        used1 = lab.call(account, args("isLeafUsed", ["uint32"], [next_leaf]), ["bool"])[0]
        assert not used0 and used1
        results["1_durable_reservation_crash"] = {
            "passed": True,
            "burnedLeaf": crashed_leaf,
            "usedLeaf": next_leaf,
            "burnedLeafOnchainUsed": used0,
            "executedLeafOnchainUsed": used1,
            "receiptGasUsed": int(rcpt["gasUsed"], 16),
        }
        assert lab.rpc("evm_revert", snap)

        # 2. Concurrent devices: (a) uncoordinated collision + WOTS leakage, (b) partitioned ranges
        snap = lab.rpc("evm_snapshot")
        dev_a = StatefulWallet(tree0, DurableWalletState(next_leaf=0))
        dev_b = StatefulWallet(tree0, DurableWalletState(next_leaf=0))
        leaf_a = dev_a.reserve_leaf_durably()
        leaf_b = dev_b.reserve_leaf_durably()
        assert leaf_a == leaf_b == 0
        op_a = make_mw_op(account, lab.nonce(account, 0), xfer_cd)
        op_b = make_mw_op(account, lab.nonce(account, 1), args("execute", ["address", "uint256", "bytes"], [RECIPIENT, 2, b""]))
        sig_a, _, digits_a = tree0.sign(leaf_a, op_digest(op_a))
        sig_b, _, digits_b = tree0.sign(leaf_b, op_digest(op_b))
        # Count how many chains expose strictly deeper preimages when two digests share a WOTS+C leaf
        leaked_chains = sum(1 for da, db in zip(digits_a, digits_b) if da != db)
        rcpt_a = send_op(replace(op_a, signature=sig_a), True)
        rcpt_b = send_op(replace(op_b, signature=sig_b), False)  # AA24 rejected by bitmap
        # Partitioned ranges: Device A [0..511], Device B [512..1023]
        part_a = StatefulWallet(tree0, DurableWalletState(next_leaf=1, range_start=0, range_end=512))
        part_b = StatefulWallet(tree0, DurableWalletState(next_leaf=512, range_start=512, range_end=1024))
        p_op_a = make_mw_op(account, lab.nonce(account, 0), xfer_cd)
        p_op_b = make_mw_op(account, lab.nonce(account, 1), xfer_cd)
        p_leaf_a = part_a.reserve_leaf_durably()
        p_leaf_b = part_b.reserve_leaf_durably()
        p_rcpt = lab.tx(
            EP,
            bundle(
                [
                    replace(p_op_a, signature=part_a.sign_with_reserved_leaf(p_leaf_a, op_digest(p_op_a))),
                    replace(p_op_b, signature=part_b.sign_with_reserved_leaf(p_leaf_b, op_digest(p_op_b))),
                ],
                lab.beneficiary,
            ),
            expect=True,
        )
        results["2_concurrent_devices"] = {
            "passed": True,
            "uncoordinatedCollisionLeaf": 0,
            "deviceASucceeded": int(rcpt_a["status"], 16) == 1,
            "deviceBRejectedOnchain": int(rcpt_b["status"], 16) == 0,
            "wotsChainsLeakingDeeperPreimage": leaked_chains,
            "partitionedDeviceALeaf": p_leaf_a,
            "partitionedDeviceBLeaf": p_leaf_b,
            "partitionedBundleSucceeded": int(p_rcpt["status"], 16) == 1,
        }
        assert lab.rpc("evm_revert", snap)

        # 3. Restart / backup restore from stale state
        snap = lab.rpc("evm_snapshot")
        w_live = StatefulWallet(tree0, DurableWalletState())
        stale_backup = w_live.state.clone()  # next_leaf = 0
        for _ in range(3):
            lf = w_live.reserve_leaf_durably()
            op_i = make_mw_op(account, lab.nonce(account, 0), xfer_cd)
            send_op(replace(op_i, signature=w_live.sign_with_reserved_leaf(lf, op_digest(op_i))), True)
        # Restore stale backup WITHOUT resync -> attempts leaf 0 again -> fails on-chain
        w_stale = StatefulWallet(tree0, stale_backup.clone())
        stale_leaf = w_stale.reserve_leaf_durably()
        op_stale = make_mw_op(account, lab.nonce(account, 0), xfer_cd)
        stale_sig = w_stale.sign_with_reserved_leaf(stale_leaf, op_digest(op_stale))
        rcpt_stale = send_op(replace(op_stale, signature=stale_sig), False)
        # Restore stale backup WITH on-chain bitmap resync -> jumps to leaf 3 -> succeeds
        w_synced = StatefulWallet(tree0, stale_backup.clone())
        synced_next = w_synced.resync_from_onchain_bitmap(get_bitmap())
        assert synced_next == 3
        safe_leaf = w_synced.reserve_leaf_durably()
        op_safe = make_mw_op(account, lab.nonce(account, 0), xfer_cd)
        rcpt_safe = send_op(replace(op_safe, signature=w_synced.sign_with_reserved_leaf(safe_leaf, op_digest(op_safe))), True)
        results["3_backup_restore_stale_state"] = {
            "passed": True,
            "onchainSpentLeaves": [0, 1, 2],
            "staleAttemptLeaf": stale_leaf,
            "staleRejectedOnchain": int(rcpt_stale["status"], 16) == 0,
            "resyncedNextLeaf": synced_next,
            "resyncedExecutedLeaf": safe_leaf,
            "resyncedSucceeded": int(rcpt_safe["status"], 16) == 1,
        }
        assert lab.rpc("evm_revert", snap)

        # 4. Dropped operation: leaf burned off-chain, wallet advances to leaf+1 on same nonce
        snap = lab.rpc("evm_snapshot")
        w_drop = StatefulWallet(tree0, DurableWalletState())
        nonce0 = lab.nonce(account, 0)
        dropped_leaf = w_drop.reserve_leaf_durably()
        op_dropped = make_mw_op(account, nonce0, xfer_cd)
        _ = w_drop.sign_with_reserved_leaf(dropped_leaf, op_digest(op_dropped))  # never submitted / dropped
        # Wallet never reuses dropped_leaf; allocates leaf 1 with same EntryPoint nonce 0
        next_leaf = w_drop.reserve_leaf_durably()
        op_retry = make_mw_op(account, nonce0, args("execute", ["address", "uint256", "bytes"], [RECIPIENT, 2, b""]))
        rcpt_retry = send_op(replace(op_retry, signature=w_drop.sign_with_reserved_leaf(next_leaf, op_digest(op_retry))), True)
        results["4_dropped_operation"] = {
            "passed": True,
            "droppedLeaf": dropped_leaf,
            "retryLeaf": next_leaf,
            "reusedEntryPointNonce": nonce0,
            "droppedLeafNeverReused": dropped_leaf not in {next_leaf},
            "retrySucceeded": int(rcpt_retry["status"], 16) == 1,
        }
        assert lab.rpc("evm_revert", snap)

        # 5. Fee replacement: higher maxFee changes userOpHash -> MUST use a fresh leaf
        snap = lab.rpc("evm_snapshot")
        w_fee = StatefulWallet(tree0, DurableWalletState())
        nonce0 = lab.nonce(account, 0)
        low_leaf = w_fee.reserve_leaf_durably()
        op_low = make_mw_op(account, nonce0, xfer_cd, max_priority=GWEI, max_fee=2 * GWEI)
        d_low = op_digest(op_low)
        sig_low = w_fee.sign_with_reserved_leaf(low_leaf, d_low)
        op_high = make_mw_op(account, nonce0, xfer_cd, max_priority=2 * GWEI, max_fee=4 * GWEI)
        d_high = op_digest(op_high)
        assert d_low != d_high
        # Confirm wallet refuses reusing low_leaf for d_high
        refused_reuse = False
        try:
            w_fee.sign_with_reserved_leaf(low_leaf, d_high)
        except RuntimeError:
            refused_reuse = True
        assert refused_reuse
        high_leaf = w_fee.reserve_leaf_durably()
        sig_high = w_fee.sign_with_reserved_leaf(high_leaf, d_high)
        rcpt_high = send_op(replace(op_high, signature=sig_high), True)
        # Old low-fee op can no longer execute because EntryPoint nonce 0 is consumed (AA25)
        rcpt_old_after = send_op(replace(op_low, signature=sig_low), False)
        results["5_fee_replacement"] = {
            "passed": True,
            "lowFeeLeaf": low_leaf,
            "highFeeLeaf": high_leaf,
            "userOpHashChanged": d_low != d_high,
            "walletRefusedLeafReuse": refused_reuse,
            "highFeeSucceeded": int(rcpt_high["status"], 16) == 1,
            "oldLowFeeInvalidatedByNonce": int(rcpt_old_after["status"], 16) == 0,
        }
        assert lab.rpc("evm_revert", snap)

        # 6. Reorg recovery: chain reverts after leaf k was included -> wallet NEVER reuses leaf k
        snap = lab.rpc("evm_snapshot")
        w_reorg = StatefulWallet(tree0, DurableWalletState())
        pre_reorg_snap = lab.rpc("evm_snapshot")
        leaf_k = w_reorg.reserve_leaf_durably()
        op_k = make_mw_op(account, lab.nonce(account, 0), xfer_cd)
        rcpt_k = send_op(replace(op_k, signature=w_reorg.sign_with_reserved_leaf(leaf_k, op_digest(op_k))), True)
        assert lab.call(account, args("isLeafUsed", ["uint32"], [leaf_k]), ["bool"])[0]
        # Reorg reverts chain to before op_k
        assert lab.rpc("evm_revert", pre_reorg_snap)
        assert not lab.call(account, args("isLeafUsed", ["uint32"], [leaf_k]), ["bool"])[0]
        # Wallet durable state still holds leaf_k as reserved -> advances to leaf_k + 1
        leaf_next = w_reorg.reserve_leaf_durably()
        assert leaf_next == leaf_k + 1
        op_post_reorg = make_mw_op(account, lab.nonce(account, 0), args("execute", ["address", "uint256", "bytes"], [RECIPIENT, 3, b""]))
        rcpt_post = send_op(replace(op_post_reorg, signature=w_reorg.sign_with_reserved_leaf(leaf_next, op_digest(op_post_reorg))), True)
        results["6_reorg_recovery"] = {
            "passed": True,
            "reorgedOutLeaf": leaf_k,
            "postReorgLeaf": leaf_next,
            "preReorgReceiptGas": int(rcpt_k["gasUsed"], 16),
            "postReorgSucceeded": int(rcpt_post["status"], 16) == 1,
            "reorgedLeafRemainsUnusedOnchain": not lab.call(account, args("isLeafUsed", ["uint32"], [leaf_k]), ["bool"])[0],
        }
        assert lab.rpc("evm_revert", snap)

        # 7. Root renewal at the 1,024-leaf boundary (leaf 1,023 switches to epoch 1 root)
        snap = lab.rpc("evm_snapshot")
        renew_cd = args("renewRoot", ["bytes32"], [tree1.public_key])
        op_renew = make_mw_op(account, lab.nonce(account, 0), renew_cd)
        sig_1023, _, _ = tree0.sign(1023, op_digest(op_renew))
        rcpt_renew = send_op(replace(op_renew, signature=sig_1023), True)
        new_epoch = lab.call(account, args("epoch"), ["uint64"])[0]
        new_pk = lab.call(account, args("publicKey"), ["bytes32"])[0]
        bitmap_after = get_bitmap()
        assert new_epoch == 1 and new_pk == tree1.public_key and bitmap_after == [0, 0, 0, 0]
        # Epoch 0 unused leaf 500 cannot replay in epoch 1
        op_old_epoch = make_mw_op(account, lab.nonce(account, 0), xfer_cd)
        sig_e0_500, _, _ = tree0.sign(500, op_digest(op_old_epoch))
        rcpt_old_e0 = send_op(replace(op_old_epoch, signature=sig_e0_500), False)
        # Epoch 1 leaf 0 succeeds
        op_e1 = make_mw_op(account, lab.nonce(account, 0), xfer_cd)
        sig_e1_0, _, _ = tree1.sign(0, op_digest(op_e1))
        rcpt_e1 = send_op(replace(op_e1, signature=sig_e1_0), True)
        results["7_root_renewal_1024_boundary"] = {
            "passed": True,
            "renewalLeaf": 1023,
            "renewalReceiptGas": int(rcpt_renew["gasUsed"], 16),
            "newEpoch": new_epoch,
            "bitmapResetToZero": bitmap_after == [0, 0, 0, 0],
            "epoch0LeafRejectedInEpoch1": int(rcpt_old_e0["status"], 16) == 0,
            "epoch1Leaf0Succeeded": int(rcpt_e1["status"], 16) == 1,
            "epoch1Leaf0ReceiptGas": int(rcpt_e1["gasUsed"], 16),
        }
        assert lab.rpc("evm_revert", snap)

    return results


# =============================================================================
# 6. Full Benchmark Suite Runner (Compression + Hypertree + WOTS+C on Osaka & Amsterdam)
# =============================================================================


def inspect_lean_sphincs_fixtures() -> tuple[list[bytes], bytes, dict[str, Any]]:
    blob = FIXTURE_OPS.read_bytes()
    assert len(blob) == 9 * 7740
    ops_sigs = [blob[i * 7740 : (i + 1) * 7740] for i in range(9)]
    kat_lines = FIXTURE_KAT.read_text().strip().splitlines()
    kat_sig = bytes.fromhex(kat_lines[1])
    assert len(kat_sig) == 7740

    all_sigs = ops_sigs + [kat_sig]
    sig1 = ops_sigs[1]  # steady-state benchmark op1

    regions = [
        ("randomizer_R", 0, 16),
        ("fors_24x176", 16, 4240),
        ("layer0_h8_total", 4240, 5396),
        ("layer0_ctr", 4240, 4244),
        ("layer0_wotsc_64x16", 4244, 5268),
        ("layer0_auth_8x16", 5268, 5396),
        ("layer1_h8_total", 5396, 6552),
        ("layer1_ctr", 5396, 5400),
        ("layer1_wotsc_64x16", 5400, 6424),
        ("layer1_auth_8x16", 6424, 6552),
        ("layer2_h10_total", 6552, 7740),
        ("layer2_ctr", 6552, 6556),
        ("layer2_wotsc_64x16", 6556, 7580),
        ("layer2_auth_10x16", 7580, 7740),
    ]
    region_breakdown = {}
    for name, a, b in regions:
        st = byte_stats(sig1[a:b])
        mean_z = sum(s[a:b].count(0) for s in all_sigs) / len(all_sigs)
        st["meanZeroBytesAcross10Sigs"] = round(mean_z, 2)
        region_breakdown[name] = st

    summary = {
        "fixtureOpsCount": len(ops_sigs),
        "knownAnswerSigBytes": len(kat_sig),
        "signatureBytes": 7740,
        "op1Stats": byte_stats(sig1),
        "knownAnswerStats": byte_stats(kat_sig),
        "meanAcross10Sigs": {
            "meanZeroBytes": round(sum(s.count(0) for s in all_sigs) / len(all_sigs), 2),
            "meanNonzeroBytes": round(sum(len(s) - s.count(0) for s in all_sigs) / len(all_sigs), 2),
            "meanEntropyBitsPerByte": round(
                sum(byte_stats(s)["shannonEntropyBitsPerByte"] for s in all_sigs) / len(all_sigs), 6
            ),
        },
        "regionsOp1": region_breakdown,
    }
    return all_sigs, sig1, summary


def run_compression_on_anvil(sig1: bytes, all_sigs: list[bytes]) -> dict[str, Any]:
    """Benchmarks lossless compression + CompressedEntryPoint (cd) & FlzCompressedEntryPoint (flz) on Osaka & Amsterdam."""
    op1 = fixture_op(1)
    packed_op_abi = encode([OP], [astuple(op1)])

    out: dict[str, Any] = {
        "onchainBenchmarks": {},
    }

    cd_sig1 = flz_sig1 = cd_outer = flz_outer = cd_packed = flz_packed = None

    for fork in ("osaka", "amsterdam"):
        with node(fork) as lab:
            outer_calldata = bundle([op1], lab.beneficiary)

            # 1. Baseline uncompressed EntryPoint.handleOps([op1], beneficiary)
            lab.install_ep("EntryPoint")
            lab.pq()
            snap = lab.rpc("evm_snapshot")
            base_rcpt = lab.tx(EP, outer_calldata)
            base_gas = int(base_rcpt["gasUsed"], 16)
            assert lab.rpc("evm_revert", snap)

            # 2. Solady LibZip.cdCompress via CompressedEntryPoint
            lab.install_ep("CompressedEntryPoint")
            cd_outer_cur = lab.call(EP, args("compress", ["bytes"], [outer_calldata]), ["bytes"])[0]
            cd_dec_digest, cd_dec_gas = lab.call(EP, args("measureDecoder", ["bytes"], [cd_outer_cur]), ["bytes32", "uint256"])
            assert cd_dec_digest == keccak(outer_calldata)
            snap = lab.rpc("evm_snapshot")
            cd_rcpt = lab.tx(EP, cd_outer_cur)
            cd_gas = int(cd_rcpt["gasUsed"], 16)
            assert lab.nonce(op1.sender, 0) == 2
            assert lab.rpc("evm_revert", snap)

            # 3. Solady LibZip.flzCompress via FlzCompressedEntryPoint
            flz_ep_addr = deploy_from_artifact(lab, "Part6CompressionAndWotsC.t.sol/FlzCompressedEntryPoint.json")
            lab.rpc("anvil_setCode", EP, lab.rpc("eth_getCode", flz_ep_addr, "latest"))
            flz_outer_cur = lab.call(EP, args("compress", ["bytes"], [outer_calldata]), ["bytes"])[0]
            flz_dec_digest, flz_dec_gas = lab.call(EP, args("measureDecoder", ["bytes"], [flz_outer_cur]), ["bytes32", "uint256"])
            assert flz_dec_digest == keccak(outer_calldata)
            snap = lab.rpc("evm_snapshot")
            flz_rcpt = lab.tx(EP, flz_outer_cur)
            flz_gas = int(flz_rcpt["gasUsed"], 16)
            assert lab.nonce(op1.sender, 0) == 2
            assert lab.rpc("evm_revert", snap)

            if fork == "osaka":
                # Also get Solady cd/flz outputs on raw sig1 and packed_op_abi
                lab.install_ep("CompressedEntryPoint")
                cd_sig1 = lab.call(EP, args("compress", ["bytes"], [sig1]), ["bytes"])[0]
                cd_packed = lab.call(EP, args("compress", ["bytes"], [packed_op_abi]), ["bytes"])[0]
                cd_outer = cd_outer_cur
                lab.rpc("anvil_setCode", EP, lab.rpc("eth_getCode", flz_ep_addr, "latest"))
                flz_sig1 = lab.call(EP, args("compress", ["bytes"], [sig1]), ["bytes"])[0]
                flz_packed = lab.call(EP, args("compress", ["bytes"], [packed_op_abi]), ["bytes"])[0]
                flz_outer = flz_outer_cur
                out["outerCalldataStats"] = byte_stats(outer_calldata)
                out["packedUserOpAbiStats"] = byte_stats(packed_op_abi)

            out["onchainBenchmarks"][fork] = {
                "baselineUncompressed": {
                    "signatureBytes": len(op1.signature),
                    "outerCalldataBytes": len(outer_calldata),
                    "zeroBytes": outer_calldata.count(0),
                    "nonzeroBytes": len(outer_calldata) - outer_calldata.count(0),
                    "eip7623Floor": eip7623_floor(outer_calldata),
                    "eip7976Floor": eip7976_floor(outer_calldata),
                    "receiptGasUsed": base_gas,
                },
                "soladyCdCompress": {
                    "compressedOuterBytes": len(cd_outer_cur),
                    "deltaBytes": len(cd_outer_cur) - len(outer_calldata),
                    "zeroBytes": cd_outer_cur.count(0),
                    "nonzeroBytes": len(cd_outer_cur) - cd_outer_cur.count(0),
                    "decoderExecutionGas": cd_dec_gas,
                    "eip7623Floor": eip7623_floor(cd_outer_cur),
                    "eip7623FloorDelta": eip7623_floor(cd_outer_cur) - eip7623_floor(outer_calldata),
                    "eip7976Floor": eip7976_floor(cd_outer_cur),
                    "eip7976FloorDelta": eip7976_floor(cd_outer_cur) - eip7976_floor(outer_calldata),
                    "receiptGasUsed": cd_gas,
                    "netReceiptGasDelta": cd_gas - base_gas,
                },
                "soladyFlzCompress": {
                    "compressedOuterBytes": len(flz_outer_cur),
                    "deltaBytes": len(flz_outer_cur) - len(outer_calldata),
                    "zeroBytes": flz_outer_cur.count(0),
                    "nonzeroBytes": len(flz_outer_cur) - flz_outer_cur.count(0),
                    "decoderExecutionGas": flz_dec_gas,
                    "eip7623Floor": eip7623_floor(flz_outer_cur),
                    "eip7623FloorDelta": eip7623_floor(flz_outer_cur) - eip7623_floor(outer_calldata),
                    "eip7976Floor": eip7976_floor(flz_outer_cur),
                    "eip7976FloorDelta": eip7976_floor(flz_outer_cur) - eip7976_floor(outer_calldata),
                    "receiptGasUsed": flz_gas,
                    "netReceiptGasDelta": flz_gas - base_gas,
                },
            }

    # Run full Python + Solady lossless compression suite
    out["rawSignatureOp1Compression"] = compress_suite(sig1, cd_sig1, flz_sig1)
    # Also report min/mean/max across all 10 raw signatures for standard compressors
    multi_stats: dict[str, Any] = {}
    for name, fn in [
        ("zlib_lvl9", lambda d: zlib.compress(d, 9)),
        ("lzma_preset9", lambda d: lzma.compress(d, preset=9)),
        ("bz2_lvl9", lambda d: bz2.compress(d, 9)),
        ("zstd_lvl19", lambda d: zstd.ZstdCompressor(level=19).compress(d)),
        ("zero_rle", zero_rle_compress),
    ]:
        lens = [len(fn(s)) for s in all_sigs]
        multi_stats[name] = {
            "minBytes": min(lens),
            "meanBytes": round(sum(lens) / len(lens), 2),
            "maxBytes": max(lens),
            "meanRatio": round((sum(lens) / len(lens)) / 7740.0, 5),
        }
    out["rawSignatureAll10Summary"] = multi_stats
    out["packedUserOpAbiCompression"] = compress_suite(packed_op_abi, cd_packed, flz_packed)
    out["outerHandleOpsCalldataCompression"] = compress_suite(
        bundle([op1], "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"), cd_outer, flz_outer
    )
    return out


def run_wotsc_anvil_benchmarks(tree0: MerkleWotsCTree, tree1: MerkleWotsCTree, vectors: dict[str, Any]) -> dict[str, Any]:
    """Benchmarks bare verifier gas (all 4 profiles) + StatefulMerkleWotsCAccount handleOps on Osaka & Amsterdam."""
    out: dict[str, Any] = {"bareVerifierGas": {}, "statefulAccountHandleOps": {}}

    for fork in ("osaka", "amsterdam"):
        with node(fork) as lab:
            lab.install_ep("EntryPoint")
            v32 = deploy_from_artifact(lab, "MerkleWotsCVerifier.sol/MerkleWotsCVerifier.json")
            bench_addr = deploy_from_artifact(lab, "Part6CompressionAndWotsC.t.sol/Part6VerifierBench.json")

            if fork == "osaka":
                # Measure exact bare verifier gas via Part6VerifierBench (staticcall wrapper returning gas used)
                vec_t240 = next(v for v in vectors["parityVectors"] if v["label"] == "epoch0_leaf0_T240")
                vec_t320 = next(v for v in vectors["parityVectors"] if v["label"] == "epoch0_leaf7_T320")
                vec_64x4 = vectors["comparisonVectors"]["chains64_w4_T128_h10_randomized"]
                vec_32x256 = vectors["comparisonVectors"]["chains32_w256_T4064_h10_unrandomized"]

                ok240, g240 = lab.call(
                    bench_addr,
                    args("bench32x16", ["address", "bytes32", "bytes32", "bytes", "uint256"], [v32, raw(vec_t240["publicKey"]), raw(vec_t240["digest"]), raw(vec_t240["signature"]), 240]),
                    ["bool", "uint256"],
                )
                assert ok240
                ok320, g320 = lab.call(
                    bench_addr,
                    args("bench32x16", ["address", "bytes32", "bytes32", "bytes", "uint256"], [v32, raw(vec_t320["publicKey"]), raw(vec_t320["digest"]), raw(vec_t320["signature"]), 320]),
                    ["bool", "uint256"],
                )
                assert ok320
                ok64, g64 = lab.call(
                    bench_addr,
                    args("bench64x4", ["bytes32", "bytes32", "bytes"], [raw(vec_64x4["publicKey"]), raw(vec_64x4["digest"]), raw(vec_64x4["signature"])]),
                    ["bool", "uint256"],
                )
                assert ok64
                ok256, g256 = lab.call(
                    bench_addr,
                    args("bench32x256", ["bytes32", "bytes32", "bytes"], [raw(vec_32x256["publicKey"]), raw(vec_32x256["digest"]), raw(vec_32x256["signature"])]),
                    ["bool", "uint256"],
                )
                assert ok256
                out["bareVerifierGas"] = {
                    "chains32_w16_T240_696B": {"valid": ok240, "gas": g240, "chainHashes": 240, "totalKeccaks": 252},
                    "chains32_w16_T320_696B": {"valid": ok320, "gas": g320, "chainHashes": 160, "totalKeccaks": 172},
                    "chains64_w4_T128_1208B": {"valid": ok64, "gas": g64, "chainHashes": 64, "totalKeccaks": 76},
                    "chains32_w256_T4064_680B": {"valid": ok256, "gas": g256, "chainHashes": 4096, "totalKeccaks": 4108},
                }

            account = deploy_from_artifact(
                lab,
                "StatefulMerkleWotsCAccount.sol/StatefulMerkleWotsCAccount.json",
                encode(["address", "bytes32"], [v32, tree0.public_key]),
            )
            lab.rpc("anvil_setBalance", account, hex(5 * 10**18))
            lab.rpc("anvil_setBalance", RECIPIENT, "0x1")
            lab.deposit(account)

            xfer_cd = args("execute", ["address", "uint256", "bytes"], [RECIPIENT, 1, b""])
            renew_cd = args("renewRoot", ["bytes32"], [tree1.public_key])

            sequence = [
                ("leaf0_fresh_word0_fresh_nonce", tree0, 0, xfer_cd),
                ("leaf1_warm_word0_warm_nonce", tree0, 1, xfer_cd),
                ("leaf256_fresh_word1_warm_nonce", tree0, 256, xfer_cd),
                ("leaf257_warm_word1_warm_nonce", tree0, 257, xfer_cd),
                ("leaf1023_root_renewal_epoch0_to_1", tree0, 1023, renew_cd),
                ("epoch1_leaf0_fresh_word0_post_renewal", tree1, 0, xfer_cd),
            ]
            fork_rows: dict[str, Any] = {}
            for label, tree, leaf_idx, cd in sequence:
                nonce = lab.nonce(account, 0)
                op = make_mw_op(account, nonce, cd)
                digest = lab.digest(op)
                sig, ctr, _ = tree.sign(leaf_idx, digest)
                signed_op = replace(op, signature=sig)
                tx_input = bundle([signed_op], lab.beneficiary)
                rcpt = lab.tx(EP, tx_input)
                trace = lab.trace(rcpt)
                steps = trace["structLogs"]
                sstore_events = []
                for i, s in enumerate(steps):
                    if s["op"] == "SSTORE" and i + 1 < len(steps):
                        sstore_events.append(
                            {
                                "depth": s["depth"],
                                "gasCost": s["gasCost"],
                                "gasBefore": s["gas"],
                                "gasAfter": steps[i + 1]["gas"],
                                "reservoirBefore": s.get("stateGasReservoir"),
                                "reservoirAfter": steps[i + 1].get("stateGasReservoir"),
                                "reservoirDelta": (
                                    (s.get("stateGasReservoir") or 0) - (steps[i + 1].get("stateGasReservoir") or 0)
                                )
                                if "stateGasReservoir" in s
                                else None,
                            }
                        )
                # Parse UserOperationEvent actualGasUsed
                actual_gas_used = None
                uoe_topic = hx(keccak(text="UserOperationEvent(bytes32,address,address,uint256,bool,uint256,uint256)"))
                for log in rcpt["logs"]:
                    if log["topics"][0] == uoe_topic:
                        _, success, _, actual_gas_used = decode(["uint256", "bool", "uint256", "uint256"], raw(log["data"]))
                        assert success
                fork_rows[label] = {
                    "leafIndex": leaf_idx,
                    "ctr": ctr,
                    "signatureBytes": len(sig),
                    "outerTxInputBytes": len(tx_input),
                    "zeroBytes": tx_input.count(0),
                    "nonzeroBytes": len(tx_input) - tx_input.count(0),
                    "eip7623Floor": eip7623_floor(tx_input),
                    "eip7976Floor": eip7976_floor(tx_input),
                    "receiptGasUsed": int(rcpt["gasUsed"], 16),
                    "userOpActualGasUsed": actual_gas_used,
                    "sstoreTrace": sstore_events,
                }
            # Cleanly isolated bitmap fresh-slot SSTORE delta: leaf256 (fresh word 1, warm nonce) - leaf1 (warm word 0, warm nonce)
            delta_fresh_vs_warm = (
                fork_rows["leaf256_fresh_word1_warm_nonce"]["receiptGasUsed"]
                - fork_rows["leaf1_warm_word0_warm_nonce"]["receiptGasUsed"]
            )
            out["statefulAccountHandleOps"][fork] = {
                "transactions": fork_rows,
                "isolatedBitmapFreshVsWarmSlotDelta": delta_fresh_vs_warm,
            }
    return out


def derive_cached_hypertree(sig1: bytes, all_sigs: list[bytes], wotsc_anvil: dict[str, Any]) -> dict[str, Any]:
    """Exact byte and gas derivation for caching upper leanSPHINCS hypertree layers (d=3, h0=8, h1=8, h2=10)."""
    # Extract actual measured fresh-vs-warm SSTORE deltas from Anvil Osaka & Amsterdam traces!
    osaka_txs = wotsc_anvil["statefulAccountHandleOps"]["osaka"]["transactions"]
    amst_txs = wotsc_anvil["statefulAccountHandleOps"]["amsterdam"]["transactions"]

    # Find account-depth SSTORE (depth == 2 inside validateUserOp) for leaf256 (fresh) vs leaf1 (warm)
    def pick_account_bitmap_sstore(tx_entry: dict[str, Any]) -> dict[str, Any]:
        # Account validateUserOp runs at depth 2 in handleOps; pick the last depth-2 SSTORE in validation
        depth2 = [s for s in tx_entry["sstoreTrace"] if s["depth"] == 2]
        return depth2[0] if depth2 else tx_entry["sstoreTrace"][-1]

    osaka_fresh = pick_account_bitmap_sstore(osaka_txs["leaf256_fresh_word1_warm_nonce"])
    osaka_warm = pick_account_bitmap_sstore(osaka_txs["leaf1_warm_word0_warm_nonce"])
    amst_fresh = pick_account_bitmap_sstore(amst_txs["leaf256_fresh_word1_warm_nonce"])
    amst_warm = pick_account_bitmap_sstore(amst_txs["leaf1_warm_word0_warm_nonce"])

    l2_bytes = 1188  # 4 ctr + 64*16 wots + 10*16 auth
    l1_bytes = 1156  # 4 ctr + 64*16 wots + 8*16 auth
    l12_bytes = l1_bytes + l2_bytes  # 2344

    op1_l2 = sig1[6552:7740]
    op1_l12 = sig1[5396:7740]

    def layer_calc(name: str, removed_bytes: int, op1_slice: bytes, subtree_leaves: int, mean_z: float) -> dict[str, Any]:
        rem_bytes = 7740 - removed_bytes
        z = op1_slice.count(0)
        nz = len(op1_slice) - z
        return {
            "mode": name,
            "removedBytes": removed_bytes,
            "remainingSignatureBytes": rem_bytes,
            "reductionPct": round(100.0 * removed_bytes / 7740.0, 2),
            "subtreeLifetimeLeaves": subtree_leaves,
            "eip7623FloorDeltaAllNonzero": -(40 * removed_bytes),
            "eip7623FloorDeltaOp1Exact": -(10 * z + 40 * nz),
            "eip7623FloorDeltaMean10Sigs": round(-(10 * mean_z + 40 * (removed_bytes - mean_z)), 1),
            "eip7976FloorDeltaExact": -(64 * removed_bytes),
            "cacheWriteCostsOnSubtreeBoundary": {
                "osakaFreshSlotSstoreGas": osaka_fresh["gasCost"],
                "osakaWarmExistingSlotSstoreGas": osaka_warm["gasCost"],
                "osakaIsolatedReceiptDeltaFreshVsWarm": wotsc_anvil["statefulAccountHandleOps"]["osaka"][
                    "isolatedBitmapFreshVsWarmSlotDelta"
                ],
                "amsterdamFreshSlotExecutionGas": amst_fresh["gasCost"],
                "amsterdamFreshSlotStateGasReservoirDelta": amst_fresh["reservoirDelta"],
                "amsterdamFreshSlotTotalGas": (amst_fresh["gasCost"] or 0) + (amst_fresh["reservoirDelta"] or 0),
                "amsterdamWarmExistingSlotExecutionGas": amst_warm["gasCost"],
                "amsterdamWarmExistingSlotStateGasReservoirDelta": amst_warm["reservoirDelta"],
                "amsterdamIsolatedReceiptDeltaFreshVsWarm": wotsc_anvil["statefulAccountHandleOps"]["amsterdam"][
                    "isolatedBitmapFreshVsWarmSlotDelta"
                ],
                "amortizedPerLeafOsakaFresh": round(osaka_fresh["gasCost"] / subtree_leaves, 2),
                "amortizedPerLeafOsakaWarm": round(osaka_warm["gasCost"] / subtree_leaves, 2),
                "amortizedPerLeafAmsterdamFreshTotal": round(
                    ((amst_fresh["gasCost"] or 0) + (amst_fresh["reservoirDelta"] or 0)) / subtree_leaves, 2
                ),
            },
        }

    mean_z_l2 = sum(s[6552:7740].count(0) for s in all_sigs) / len(all_sigs)
    mean_z_l12 = sum(s[5396:7740].count(0) for s in all_sigs) / len(all_sigs)

    return {
        "profile": {
            "d": 3,
            "heights": [8, 8, 10],
            "totalHeight": 26,
            "nBytes": 16,
            "wotscBytes": 1028,
            "layoutBytes": {
                "randomizer": 16,
                "fors": 4224,
                "layer0": 1156,
                "layer1": 1156,
                "layer2": 1188,
                "total": 7740,
            },
        },
        "cacheLayer2Only": layer_calc("cache_L2_top_subtree", l2_bytes, op1_l2, 1 << 16, mean_z_l2),
        "cacheLayers1And2": layer_calc("cache_L1_and_L2_subtrees", l12_bytes, op1_l12, 1 << 8, mean_z_l12),
        "statelessIndexingCaveat": {
            "l2SubtreeCount": 1 << 10,
            "l1SubtreeCount": 1 << 18,
            "singleSlotRandomHitRateL2": "1 / 1,024 (0.098%)",
            "singleSlotRandomHitRateL1AndL2": "1 / 262,144 (0.00038%)",
            "analysis": (
                "In stateless leanSPHINCS, the 26-bit hypertree index is derived pseudorandomly from H_msg(R, PK, M). "
                "A single cached L2 slot hits only 1/1,024 of random signatures; caching L1+L2 hits 1/262,144. "
                "Forcing hits via R-grinding collapses the 2^26 FORS space into a single 2^16 or 2^8 subtree and weakens "
                "FORS few-time security. Making leaf selection sequential restores 100% hit rate between boundaries, "
                "but then the 4,224 B FORS layer (54.6% of the signature) is redundant and a stateful Merkle-WOTS+C tree "
                "(696 B) strictly dominates 5,396 B cached-hypertree leanSPHINCS."
            ),
        },
    }


def build_hypothesis_audit(wotsc_anvil: dict[str, Any]) -> dict[str, Any]:
    """Rigorous audit of the (~680 B sig, ~15-20k verifier, ~48k floor) Merkle-WOTS+C hypothesis."""
    dp64_4, tot64_4 = exact_sum_distribution(64, 4)
    dp32_16, tot32_16 = exact_sum_distribution(32, 16)
    dp32_256, tot32_256 = exact_sum_distribution(32, 256)

    def dp_row(dp: list[int], tot: int, chains: int, radix: int, target: int) -> dict[str, Any]:
        p = dp[target] / tot
        steps = chains * (radix - 1) - target
        return {
            "targetSum": target,
            "verifyChainHashes": steps,
            "totalKeccaksWithEncLeafAnd10Merkle": steps + 12,
            "bareKeccakOpcodeGas": steps * 42 + 48 + 132 + 10 * 42,
            "exactProbability": p,
            "expectedGrindingTrials": round(1.0 / p, 2),
        }

    bare = wotsc_anvil["bareVerifierGas"]
    osaka_l1 = wotsc_anvil["statefulAccountHandleOps"]["osaka"]["transactions"]["leaf1_warm_word0_warm_nonce"]
    amst_l1 = wotsc_anvil["statefulAccountHandleOps"]["amsterdam"]["transactions"]["leaf1_warm_word0_warm_nonce"]

    return {
        "claimedHypothesis": {
            "signatureBytes": "~680 B",
            "verifierGas": "~15-20k gas",
            "calldataFloor": "~48k gas",
        },
        "auditOf64ChainDepth10": {
            "chains": 64,
            "nBytes": 16,
            "treeHeight": 10,
            "rawWotsPlusAuthPlusCtrBytes": 64 * 16 + 10 * 16 + 4,
            "withLeafIndex4B": 64 * 16 + 10 * 16 + 4 + 4,
            "withLeafIndex4BAndRandomizer16B": 64 * 16 + 10 * 16 + 4 + 4 + 16,
            "measuredBareVerifierGas_w4_T128": bare["chains64_w4_T128_1208B"]["gas"],
            "verdict": (
                "REFUTED for ~680 B: 64 chains of 16 bytes alone are 1,024 B, yielding 1,188 B (ctr+chains+auth), "
                "1,192 B (+leafIndex), or 1,208 B (+leafIndex+16B randomizer). For compute, 64-chain w=4 T=128 needs only "
                f"64 chain hashes (3,288 bare KECCAK256 opcode gas; {bare['chains64_w4_T128_1208B']['gas']} gas measured in looped Yul, "
                "where unrolling can approach ~15-20k)."
            ),
        },
        "optionA_32Chain_w256_full256bitDigest": {
            "chains": 32,
            "radix": 256,
            "digestBits": 256,
            "signatureBytesUnrandomized": 4 + 4 + 32 * 16 + 10 * 16,
            "signatureBytesRandomized": 4 + 16 + 4 + 32 * 16 + 10 * 16,
            "grindingCurve": [dp_row(dp32_256, tot32_256, 32, 256, t) for t in (4064, 4080, 4500, 5000, 5500)],
            "measuredBareVerifierGas_T4064": bare["chains32_w256_T4064_680B"]["gas"],
            "verdict": (
                "REFUTED for ~15-20k verifier gas: w=256 requires 4,096 chain hashes at T=4064 "
                f"(measured {bare['chains32_w256_T4064_680B']['gas']} gas, >18x over the 15-20k claim; "
                "even bare KECCAK256 opcode cost is 172,032 gas)."
            ),
        },
        "optionB_32Chain_w16_128bitDigest": {
            "chains": 32,
            "radix": 16,
            "digestBits": 128,
            "signatureBytesUnrandomized": 4 + 4 + 32 * 16 + 10 * 16,
            "signatureBytesRandomized": 4 + 16 + 4 + 32 * 16 + 10 * 16,
            "securityTradeoff": (
                "Without a 16-byte randomizer R (680 B exact: leafIndex 4 + ctr 4 + 32*16 + 10*16), a 128-bit digest "
                "suffers 64-bit offline birthday collision risk. Adding a 16-byte randomizer R (696 B exact) restores "
                "128-bit eTCR / second-preimage resistance (matching leanSPHINCS n=16 NIST Level 1)."
            ),
            "grindingCurve": [dp_row(dp32_16, tot32_16, 32, 16, t) for t in (224, 240, 272, 288, 304, 320, 336)],
            "measuredBareVerifierGas_T240": bare["chains32_w16_T240_696B"]["gas"],
            "measuredBareVerifierGas_T320": bare["chains32_w16_T320_696B"]["gas"],
            "verdict": (
                f"PARTIALLY CONFIRMED WITH CAVEATS: 680 B matches unrandomized 32-chain w=16 (696 B with 16B randomizer). "
                f"At T=240 (66 trials), bare verifier is {bare['chains32_w16_T240_696B']['gas']} gas; "
                f"grinding to T=320 (7,667 trials) lowers bare verifier to {bare['chains32_w16_T320_696B']['gas']} gas. "
                f"The ~48k floor claim (21,000 + 40*680 = 48,200) omits the ERC-4337 handleOps ABI envelope: "
                f"actual outer tx EIP-7623 floor is {osaka_l1['eip7623Floor']} gas (Osaka receipt {osaka_l1['receiptGasUsed']} gas, "
                f"execution-bound) and EIP-7976 floor is {amst_l1['eip7976Floor']} gas (Amsterdam receipt {amst_l1['receiptGasUsed']} gas)."
            ),
        },
        "chains64_w4_grindingCurve": [dp_row(dp64_4, tot64_4, 64, 4, t) for t in (96, 112, 128)],
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--generate-vectors", action="store_true")
    parser.add_argument("--run-all", action="store_true")
    parser.add_argument("--out", type=Path, default=ROOT / "reports/part6_results.json")
    ns = parser.parse_args()

    vectors = generate_vectors()
    VECTORS_PATH.write_text(json.dumps(vectors, indent=2) + "\n")
    print(f"Wrote deterministic vectors to {VECTORS_PATH}")

    if ns.generate_vectors and not ns.run_all:
        return

    sk0 = raw(vectors["epoch0"]["skSeed"])
    pk0_seed = raw(vectors["epoch0"]["pkSeed"])
    sk1 = raw(vectors["epoch1"]["skSeed"])
    pk1_seed = raw(vectors["epoch1"]["pkSeed"])
    tree0 = MerkleWotsCTree(sk0, pk0_seed)
    tree1 = MerkleWotsCTree(sk1, pk1_seed)

    all_sigs, sig1, fixture_info = inspect_lean_sphincs_fixtures()
    compression = run_compression_on_anvil(sig1, all_sigs)
    wotsc_anvil = run_wotsc_anvil_benchmarks(tree0, tree1, vectors)
    hypertree = derive_cached_hypertree(sig1, all_sigs, wotsc_anvil)
    audit = build_hypothesis_audit(wotsc_anvil)
    lifecycle = run_lifecycle_on_anvil(tree0, tree1)

    report = {
        "leanSphincsFixtures": fixture_info,
        "compressionBenchmark": compression,
        "cachedUpperHypertree": hypertree,
        "merkleWotsCHypothesisAudit": audit,
        "merkleWotsCAnvilBenchmarks": wotsc_anvil,
        "statefulWalletLifecycle": lifecycle,
    }
    ns.out.parent.mkdir(parents=True, exist_ok=True)
    ns.out.write_text(json.dumps(report, indent=2) + "\n")
    print(f"Wrote Part 6 results to {ns.out}")


if __name__ == "__main__":
    main()
