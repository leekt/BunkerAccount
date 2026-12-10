#!/usr/bin/env python3
"""Full Symmetric A/B/C/D × 3-Column (Solidity, Handrolled EVM, Stylus) × 3-Delivery-Mode
(Inline LVO1, Code Storage LVC1, Resumable Chunked-Calldata LVR1) Benchmark on Live
Arbitrum Nitro v3.12.2-5f02f3f (ArbOS 61) for finalized `ethereum/lean-sphincs@164608f` (36 B PK, 5,646 B sig).

Answers both core questions symmetrically with ZERO extrapolation (real mined receipts up to N=512):
  1. Path A (Stock EP Direct): Solidity (ValidatorFast), Handrolled (v5 Inlined), Stylus (ValidatorFast)
  2. Path C (Symmetric Compact EP Direct): Solidity, Handrolled, Stylus on `EntryPointCompactChunkAgg.handleCompactBatch(..., mode=1)`
  3. Path B (Stock EP Agg): Stylus across Inline (rejected >95KB), LVC1 (code storage), LVR1 (resumable chunked-calldata)
  4. Minimal Claim-Only Fork (`EntryPointClaimAgg`): Stylus LVR1 & LVC1 vs Stock B
  5. Path D (Symmetric Compact EP Agg): Stylus across Inline (rejected >95KB), LVC1, LVR1 (1-tx <=128, Layer 4 2-phase 160..512 in 1 proof)
  6. Narrow integer-N break-even sweeps + second independent key/signature batch (`seed_tag=2`) verification at break-even boundaries!
  7. Separates L2 execution gas (`receipt.gasUsed - gasUsedForL1`) and L1 posting gas (`NodeInterface.gasEstimateL1Component`),
     one-time setup costs, recurring batch costs, and off-chain prover latency + peak RSS memory.
"""

from __future__ import annotations

import json
import os
import resource
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from eth_abi import decode, encode
from eth_utils import keccak, to_checksum_address

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bench_3x3_nitro as bn
import bench_abcd_l1 as l1
import test_stylus_lvr1_nitro as lvr

ROOT = Path(__file__).resolve().parents[2]
PROVER_BIN = ROOT / "tools/leanvm-144b-prover/target/release/leanvm-144b-prover"
STYLUS_AGG_WASM = ROOT / "stylus/aggregate-verifier-144b/target/wasm32-unknown-unknown/release/lean_sphincs_aggregate_verifier_144b.wasm"
STYLUS_DIRECT_WASM = Path("/Users/leekt/workspace/worktrees/kernel-7579-plugins/ethereum-lean-sphincs/stylus/direct-verifier/target/wasm32-unknown-unknown/release/lean_sphincs_verifier_stylus.wasm")
KEYS_512 = Path("/tmp/keys512.json")
KEYS_BATCH2 = Path("/tmp/keys160_seed2.json")

# Nitro 95 KB tx calldata limit:
# - Stock Direct A (~6.4 KB/op ABI): max 13 ops/tx (~84 KB)
# - Compact Direct C (~5.78 KB/op packed): max 15 ops/tx (~87 KB)
# - Stock Agg B (~650 B/op ABI): max 96 ops/tx (~63 KB) -> multi-proof above 96
# - Compact Agg D 1-tx (~127 B/op binary): max 128 ops/tx (with LVR1 68B locator or LVC1 240B locator);
#   Layer 4 two-phase executes 64 ops/chunk with ONE single proof up to N=512!
MAX_A_PER_TX = 13
MAX_C_PER_TX = 14
MAX_B_PER_TX = 96
COMPACT_1TX_MAX = 128
LAYER4_CHUNK_SIZE = 64

CORE_NS = [1, 2, 3, 4, 5, 6, 7, 8, 16, 32, 64, 128, 256, 512]
# Extra intermediate Ns focused squarely on L1+L2 break-even (48..80), pure-L2 break-even (126..128),
# Layer 4 2-phase re-inversion (129..156), and large-N scaling (96, 192, 384)!
EXTRA_NS = [48, 52, 56, 60, 72, 80, 96, 126, 127, 129, 148, 152, 154, 155, 156, 192, 384]

COMPACT_HDR_TYPE = "(uint64,uint64,uint32,uint32,uint8)"
CLAIM_STRUCT_TYPE = "(bytes32,bytes4,bytes32)"
DEFAULT_CALL_GAS = 120_000
DEFAULT_PVG = 21_000
MAX_PRIO = 100_000_000
MAX_FEE = 1_000_000_000


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def prove_lvo1_with_rss(signed_items: list[dict[str, str]], rate: int = 4) -> dict[str, Any]:
    """Runs `prove-lvo1` and captures wall time + peak RSS (via macOS `/usr/bin/time -l`)."""
    t0 = time.perf_counter()
    p = subprocess.run(
        ["/usr/bin/time", "-l", str(PROVER_BIN), "prove-lvo1", str(rate)],
        input=json.dumps(signed_items).encode(),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=True,
    )
    wall_ms = int((time.perf_counter() - t0) * 1000)
    res = json.loads(p.stdout)
    peak_rss_bytes = 0
    for line in p.stderr.decode(errors="ignore").splitlines():
        if "maximum resident set size" in line:
            try:
                peak_rss_bytes = int(line.strip().split()[0])
            except Exception:
                pass
    res["wallMs"] = wall_ms
    res["peakRssMiB"] = round(peak_rss_bytes / (1024 * 1024), 1)
    return res


def split_lvr1(claims_hex: str, proof_hex: str, max_chunk: int = 68_000) -> dict[str, Any]:
    out = subprocess.check_output(
        [str(PROVER_BIN), "split-lvr1", str(max_chunk)],
        input=json.dumps({"claims": claims_hex, "proof": proof_hex}).encode(),
    )
    return json.loads(out)


def tx_metrics(rpc: bn.NitroRpc, to: str | None, data: bytes, rcpt: dict[str, Any]) -> dict[str, Any]:
    gu = int(rcpt["gasUsed"], 16)
    gu_l1 = int(rcpt.get("gasUsedForL1", "0x0"), 16)
    l2 = gu - gu_l1
    return {
        "txHash": rcpt["transactionHash"],
        "l2Gas": l2,
        "l1GasEst": 0,  # populated by enrich_nitro_l1_gas after ArbOwner.setL1PricePerUnit(l2_base_fee)
        "gasUsed": gu,
        "inputBytes": len(data),
    }


def enrich_nitro_l1_gas(rpc: bn.NitroRpc, out: dict[str, Any]) -> None:
    """Sets ArbOwner.setL1PricePerUnit = l2BaseFee (1:1 ratio -> exact Nitro Brotli-0 L1 calldata gas units)
    and queries NodeInterface.gasEstimateL1Component for every recorded tx, updating all summaries."""
    prices = decode(
        ["uint256", "uint256", "uint256", "uint256", "uint256", "uint256"],
        rpc.eth_call(bn.ARB_GAS_INFO, bn.selector("getPricesInWei()")),
    )
    l2_base_fee = max(int(prices[5]), 10**8)
    rpc.send_tx(
        bn.ARB_OWNER,
        bn.selector("setL1PricePerUnit(uint256)") + encode(["uint256"], [l2_base_fee]),
        gas=500_000,
    )
    l1_cache: dict[str, int] = {}
    for txh, meta in rpc.recorded_txs.items():
        est = rpc.estimate_l1_component(meta["to"], meta["isCreate"], meta["data"])
        l1_cache[txh] = est["gasEstimateForL1"]

    def patch_entry(entry: dict[str, Any]) -> None:
        if not isinstance(entry, dict) or "txs" not in entry:
            return
        n = int(entry["n"])
        tot_l1, stage_l1, exec_l1 = 0, 0, 0
        for t in entry["txs"]:
            g = l1_cache.get(t["txHash"], 0)
            t["l1GasEst"] = g
            tot_l1 += g
            k = t.get("kind", "")
            if k.startswith("lvc1_") or k.startswith("lvr1_"):
                stage_l1 += g
            else:
                exec_l1 += g
        entry["totalL1Gas"] = tot_l1
        entry["l1GasPerOp"] = round(tot_l1 / n, 1)
        if "stageL1Gas" in entry:
            entry["stageL1Gas"] = stage_l1
            entry["execL1Gas"] = exec_l1
        tot_l2 = int(entry["totalL2Gas"])
        entry["total1x"] = tot_l2 + tot_l1
        entry["total20x"] = tot_l2 + 20 * tot_l1

    for sec in [
        "pathA_solidity", "pathA_handrolled_v5", "pathA_stylus",
        "pathC_solidity", "pathC_handrolled", "pathC_stylus",
        "pathB_stylus_lvc1", "pathB_stylus_lvr1",
        "pathD_stylus_lvc1", "pathD_stylus_lvr1",
        "claimOnly_stylus_lvc1", "claimOnly_stylus_lvr1",
    ]:
        for entry in out.get(sec, {}).values():
            patch_entry(entry)
    for rep in out.get("boundaryReplication_seed2", {}).values():
        for entry in rep.values():
            patch_entry(entry)

    out["l1PricingReference"] = {
        "l2BaseFeeWei": l2_base_fee,
        "l1PricePerUnitSetWei": l2_base_fee,
        "note": "Exact Nitro NodeInterface.gasEstimateL1Component at 1:1 L1/L2 ratio (Go Brotli-0 L1 calldata gas units). total20x models mainnet ~20x L1/L2 gas price ratio.",
    }


def deploy_stock_batch(rpc: bn.NitroRpc, deployer: str, ep: str, k_impl: str, validator: str, keys: list[dict[str, str]], count: int) -> list[str]:
    sel = bn.selector("deployStockBatch(address,address,address,bytes[],uint256,uint256)")
    accs: list[str] = []
    for start in range(0, count, 16):
        pks = [bytes.fromhex(keys[i]["pk"][2:]) for i in range(start, min(start + 16, count))]
        n_b = len(pks)
        val = n_b * (10**15 + 5 * 10**16)
        cd = sel + encode(["address", "address", "address", "bytes[]", "uint256", "uint256"], [ep, k_impl, validator, pks, 10**15, 5 * 10**16])
        sim = rpc.call("eth_call", [{"from": rpc.addr, "to": deployer, "data": "0x" + cd.hex(), "value": hex(val)}, "latest"])
        batch = [to_checksum_address(a) for a in decode(["address[]"], bytes.fromhex(sim[2:]))[0]]
        rpc.send_tx(deployer, cd, value=val, record=False)
        accs.extend(batch)
    return accs


def deploy_compact_batch(
    rpc: bn.NitroRpc,
    deployer: str,
    forked_ep: str,
    k_impl: str,
    val_addr: str,
    leg_exec: str,
    authorities: list[str],
    keys: list[dict[str, str]],
    count: int,
) -> list[str]:
    sel = bn.selector("deployForkedBatch(address,address,address,address,address,bytes[],uint256,uint256,uint256)")
    reg_sel = bn.selector("registerFastAuthorityBatch(address,address,address,address[],bytes[])")
    accs: list[str] = []
    for start in range(0, count, 12):
        pks = [bytes.fromhex(keys[i]["pk"][2:]) for i in range(start, min(start + 12, count))]
        n_b = len(pks)
        val = n_b * (10**15 + 5 * 10**16)
        cd = sel + encode(
            ["address", "address", "address", "address", "address", "bytes[]", "uint256", "uint256", "uint256"],
            [forked_ep, k_impl, val_addr, authorities[0], leg_exec, pks, 10**15, 0, 5 * 10**16],
        )
        sim = rpc.call("eth_call", [{"from": rpc.addr, "to": deployer, "data": "0x" + cd.hex(), "value": hex(val)}, "latest"])
        batch = [to_checksum_address(a) for a in decode(["address[]"], bytes.fromhex(sim[2:]))[0]]
        rpc.send_tx(deployer, cd, value=val, record=False)
        for auth in authorities[1:]:
            rcd = reg_sel + encode(["address", "address", "address", "address[]", "bytes[]"], [forked_ep, leg_exec, auth, batch, pks])
            rpc.send_tx(deployer, rcd, record=False)
        accs.extend(batch)
    return accs


def run_nitro_path_a(rpc: bn.NitroRpc, ep: str, accounts: list[str], keys: list[dict[str, str]], n: int) -> dict[str, Any]:
    exec_cd = bn.single_transfer_cd(bn.RECIPIENT, 1)
    nonces_before = [bn.get_nonce(rpc, ep, accounts[i]) for i in range(n)]
    recip_before = rpc.balance(bn.RECIPIENT)

    ops_d, reqs = [], []
    for i in range(n):
        op_d = (
            accounts[i], nonces_before[i], b"", exec_cd,
            bn.pack_u128_pair(300_000, DEFAULT_CALL_GAS), DEFAULT_PVG,
            bn.pack_u128_pair(MAX_PRIO, MAX_FEE), b"", b"",
        )
        uoh = bn.get_userop_hash(rpc, ep, op_d)
        reqs.append({"sk": keys[i]["sk"], "digest": "0x" + keccak(bn.USER_OP_TYPEHASH + uoh).hex()})
        ops_d.append(op_d)
    signed = bn.sign_batch(reqs)
    ops_r = [
        (*ops_d[i][:8], bn.PROFILE + bn.MODE_DIRECT + bytes.fromhex(keys[i]["pk"][2:]) + bytes.fromhex(signed[i]["sig"][2:]))
        for i in range(n)
    ]

    sel = bn.selector(f"handleOps({bn.PACKED_OP_TYPE}[],address)")
    tot_l2, tot_l1, txs = 0, 0, []
    for start in range(0, n, MAX_A_PER_TX):
        chunk = ops_r[start : start + MAX_A_PER_TX]
        cd = sel + encode([f"{bn.PACKED_OP_TYPE}[]", "address"], [chunk, bn.BENEFICIARY])
        rcpt = rpc.send_tx(ep, cd, record=True)
        m = tx_metrics(rpc, ep, cd, rcpt)
        tot_l2 += m["l2Gas"]
        tot_l1 += m["l1GasEst"]
        txs.append({"ops": len(chunk), **m})

    assert rpc.balance(bn.RECIPIENT) == recip_before + n
    for i in range(n):
        assert bn.get_nonce(rpc, ep, accounts[i]) == nonces_before[i] + 1
    return {
        "n": n,
        "txCount": len(txs),
        "totalL2Gas": tot_l2,
        "l2GasPerOp": round(tot_l2 / n, 1),
        "totalL1Gas": tot_l1,
        "l1GasPerOp": round(tot_l1 / n, 1),
        "total1x": tot_l2 + tot_l1,
        "total20x": tot_l2 + 20 * tot_l1,
        "txs": txs,
    }


def run_nitro_path_c(rpc: bn.NitroRpc, forked_ep: str, direct_ver: str, accounts: list[str], keys: list[dict[str, str]], n: int) -> dict[str, Any]:
    exec_cd = bn.single_transfer_cd(bn.RECIPIENT, 1)
    seqs_before = [bn.get_fast_seq(rpc, forked_ep, accounts[i]) for i in range(n)]
    recip_before = rpc.balance(bn.RECIPIENT)

    exec_cd_hash = keccak(exec_cd)
    reqs = []
    for i in range(n):
        ch = bn.get_compact_hash(rpc, forked_ep, accounts[i], seqs_before[i], exec_cd_hash, DEFAULT_CALL_GAS, DEFAULT_PVG, MAX_PRIO, MAX_FEE)
        reqs.append({"sk": keys[i]["sk"], "digest": "0x" + keccak(bn.USER_OP_TYPEHASH + ch).hex()})
    sigs = [bytes.fromhex(s["sig"][2:]) for s in bn.sign_batch(reqs)]

    hdr = (MAX_PRIO, MAX_FEE, DEFAULT_CALL_GAS, DEFAULT_PVG, 0)
    sel = bn.selector(f"handleCompactBatch({COMPACT_HDR_TYPE},address,bytes,bytes,address,uint8)")
    tot_l2, tot_l1, txs = 0, 0, []
    for start in range(0, n, MAX_C_PER_TX):
        end = min(start + MAX_C_PER_TX, n)
        compact_b = bn.encode_compact_ops(accounts[start:end], [exec_cd] * (end - start))
        packed_s = b"".join(sigs[start:end])
        cd = sel + encode([COMPACT_HDR_TYPE, "address", "bytes", "bytes", "address", "uint8"], [hdr, direct_ver, compact_b, packed_s, bn.BENEFICIARY, 1])
        rcpt = rpc.send_tx(forked_ep, cd, record=True)
        m = tx_metrics(rpc, forked_ep, cd, rcpt)
        tot_l2 += m["l2Gas"]
        tot_l1 += m["l1GasEst"]
        txs.append({"ops": end - start, **m})

    assert rpc.balance(bn.RECIPIENT) == recip_before + n
    for i in range(n):
        assert bn.get_fast_seq(rpc, forked_ep, accounts[i]) == seqs_before[i] + 1
    return {
        "n": n,
        "txCount": len(txs),
        "totalL2Gas": tot_l2,
        "l2GasPerOp": round(tot_l2 / n, 1),
        "totalL1Gas": tot_l1,
        "l1GasPerOp": round(tot_l1 / n, 1),
        "total1x": tot_l2 + tot_l1,
        "total20x": tot_l2 + 20 * tot_l1,
        "txs": txs,
    }


def stage_lvc1_with_l1(rpc: bn.NitroRpc, proof_bytes: bytes) -> tuple[bytes, int, int, list[dict[str, Any]]]:
    chunks = [proof_bytes[i : i + bn.CHUNK_BYTES] for i in range(0, len(proof_bytes), bn.CHUNK_BYTES)]
    addrs, recs = [], []
    tot_l2, tot_l1 = 0, 0
    for idx, ch in enumerate(chunks):
        init = bn.lvc1_chunk_initcode(ch)
        rcpt = rpc.send_tx(None, init, record=True)
        m = tx_metrics(rpc, None, init, rcpt)
        tot_l2 += m["l2Gas"]
        tot_l1 += m["l1GasEst"]
        addr = to_checksum_address(rcpt["contractAddress"])
        addrs.append(bytes.fromhex(addr[2:]))
        recs.append({"kind": "lvc1_stage", "chunkIndex": idx, "chunkBytes": len(ch), **m})
    loc = b"LVC1" + len(proof_bytes).to_bytes(4, "little") + keccak(proof_bytes) + b"".join(addrs)
    return loc, tot_l2, tot_l1, recs


def run_lvr1_with_l1(rpc: bn.NitroRpc, verifier: str, batch_id: bytes, claims_hex: str, proof_hex: str) -> tuple[bytes, int, int, list[dict[str, Any]]]:
    sp = split_lvr1(claims_hex, proof_hex, max_chunk=68_000)
    claims_b = bytes.fromhex(claims_hex[2:])
    claims_hash = bytes.fromhex(sp["claimsHash"][2:])
    commitment = bytes.fromhex(sp["expectedCommitment"][2:])
    hdr = bytes.fromhex(sp["headerAndPoints"][2:])
    total_len = int(sp["totalProofLen"])
    native_len = int(sp["nativeLen"])
    sid = lvr.compute_session_id(verifier, rpc.chain_id, batch_id, claims_hash, commitment)

    recs = []
    tot_l2, tot_l1 = 0, 0
    for st in sp["steps"]:
        kind = st["kind"]
        idx = int(st["stepIdx"])
        nl = int(st["nLevels"])
        front = bytes.fromhex(st["frontSlice"][2:])
        back = bytes.fromhex(st["backSlice"][2:])
        if kind == "init_open":
            cd = lvr.SEL_INIT_OPEN + encode(
                ["bytes32", "bytes32", "uint32", "uint32", "bytes32", "bytes", "uint8", "bytes", "bytes"],
                [batch_id, claims_hash, total_len, native_len, commitment, hdr, nl, front, back],
            )
        elif kind == "step_open":
            cd = lvr.SEL_STEP_OPEN + encode(["bytes32", "uint8", "uint8", "bytes", "bytes"], [sid, idx, nl, front, back])
        elif kind == "exec_front":
            cd = lvr.SEL_EXEC_FRONT + encode(["bytes32", "uint8", "bytes", "bytes"], [sid, idx, claims_b, front])
        elif kind == "step_exec":
            cd = lvr.SEL_STEP_EXEC + encode(["bytes32", "uint8", "uint8", "bytes", "bytes"], [sid, idx, nl, front, back])
        else:
            raise RuntimeError(kind)
        rcpt = rpc.send_tx(verifier, cd, record=True)
        m = tx_metrics(rpc, verifier, cd, rcpt)
        tot_l2 += m["l2Gas"]
        tot_l1 += m["l1GasEst"]
        recs.append({"kind": f"lvr1_{kind}", "stepIdx": idx, "nLevels": nl, **m})
    return b"LVR1" + batch_id + commitment, tot_l2, tot_l1, recs


def run_nitro_path_b(
    rpc: bn.NitroRpc,
    ep: str,
    stock_agg: str,
    stylus_agg_ver: str,
    accounts: list[str],
    keys: list[dict[str, str]],
    n: int,
    delivery_mode: str,  # "lvc1" or "lvr1"
    tag: str,
) -> dict[str, Any]:
    exec_cd = bn.single_transfer_cd(bn.RECIPIENT, 1)
    nonces_before = [bn.get_nonce(rpc, ep, accounts[i]) for i in range(n)]
    recip_before = rpc.balance(bn.RECIPIENT)

    sel = bn.selector(f"handleAggregatedOps({bn.USER_OPS_PER_AGG_TYPE}[],address)")
    tot_stage_l2, tot_stage_l1 = 0, 0
    tot_exec_l2, tot_exec_l1 = 0, 0
    tot_proof_bytes = 0
    tot_prove_ms = 0
    max_rss = 0.0
    proof_count = 0
    all_txs = []

    for b_idx, start in enumerate(range(0, n, MAX_B_PER_TX)):
        end = min(start + MAX_B_PER_TX, n)
        ops_compact, reqs = [], []
        for i in range(start, end):
            pk_b = bytes.fromhex(keys[i]["pk"][2:])
            op = (
                accounts[i], nonces_before[i], b"", exec_cd,
                bn.pack_u128_pair(150_000, DEFAULT_CALL_GAS), DEFAULT_PVG,
                bn.pack_u128_pair(MAX_PRIO, MAX_FEE), b"",
                bn.PROFILE + bn.MODE_COMPACT + pk_b,
            )
            uoh = bn.get_userop_hash(rpc, ep, op)
            reqs.append({"sk": keys[i]["sk"], "digest": "0x" + keccak(bn.USER_OP_TYPEHASH + uoh).hex()})
            ops_compact.append(op)

        signed = bn.sign_batch(reqs)
        pr = prove_lvo1_with_rss(signed, rate=4)
        proof_b = bytes.fromhex(pr["proof"][2:])
        tot_proof_bytes += len(proof_b)
        tot_prove_ms += pr["proveMs"] + pr["augmentMs"]
        max_rss = max(max_rss, pr["peakRssMiB"])
        proof_count += 1

        if delivery_mode == "lvc1":
            loc, s_l2, s_l1, s_recs = stage_lvc1_with_l1(rpc, proof_b)
        else:
            bid = keccak(f"B-{tag}-{n}-{b_idx}-{time.time_ns()}".encode())
            loc, s_l2, s_l1, s_recs = run_lvr1_with_l1(rpc, stylus_agg_ver, bid, pr["claims"], pr["proof"])

        tot_stage_l2 += s_l2
        tot_stage_l1 += s_l1
        all_txs.extend(s_recs)

        cd = sel + encode([f"{bn.USER_OPS_PER_AGG_TYPE}[]", "address"], [[(ops_compact, stock_agg, loc)], bn.BENEFICIARY])
        rcpt = rpc.send_tx(ep, cd, record=True)
        m = tx_metrics(rpc, ep, cd, rcpt)
        tot_exec_l2 += m["l2Gas"]
        tot_exec_l1 += m["l1GasEst"]
        all_txs.append({"kind": "handleAggregatedOps", "ops": end - start, **m})

    assert rpc.balance(bn.RECIPIENT) == recip_before + n
    for i in range(n):
        assert bn.get_nonce(rpc, ep, accounts[i]) == nonces_before[i] + 1

    tot_l2 = tot_stage_l2 + tot_exec_l2
    tot_l1 = tot_stage_l1 + tot_exec_l1
    return {
        "n": n,
        "deliveryMode": delivery_mode,
        "proofCount": proof_count,
        "proofBytes": tot_proof_bytes,
        "proveAndAugMs": tot_prove_ms,
        "peakRssMiB": max_rss,
        "txCount": len(all_txs),
        "stageL2Gas": tot_stage_l2,
        "stageL1Gas": tot_stage_l1,
        "execL2Gas": tot_exec_l2,
        "execL1Gas": tot_exec_l1,
        "totalL2Gas": tot_l2,
        "l2GasPerOp": round(tot_l2 / n, 1),
        "totalL1Gas": tot_l1,
        "l1GasPerOp": round(tot_l1 / n, 1),
        "total1x": tot_l2 + tot_l1,
        "total20x": tot_l2 + 20 * tot_l1,
        "txs": all_txs,
    }


def run_nitro_path_d(
    rpc: bn.NitroRpc,
    forked_ep: str,
    claim_agg: str,
    stylus_agg_ver: str,
    accounts: list[str],
    keys: list[dict[str, str]],
    n: int,
    delivery_mode: str,  # "lvc1" or "lvr1"
    tag: str,
) -> dict[str, Any]:
    exec_cd = bn.single_transfer_cd(bn.RECIPIENT, 1)
    seqs_before = [bn.get_fast_seq(rpc, forked_ep, accounts[i]) for i in range(n)]
    recip_before = rpc.balance(bn.RECIPIENT)

    exec_cd_hash = keccak(exec_cd)
    reqs, claims_structs = [], []
    for i in range(n):
        pk_b = bytes.fromhex(keys[i]["pk"][2:])
        ch = bn.get_compact_hash(rpc, forked_ep, accounts[i], seqs_before[i], exec_cd_hash, DEFAULT_CALL_GAS, DEFAULT_PVG, MAX_PRIO, MAX_FEE)
        reqs.append({"sk": keys[i]["sk"], "digest": "0x" + keccak(bn.USER_OP_TYPEHASH + ch).hex()})
        claims_structs.append((pk_b[:32], pk_b[32:36], ch))

    signed = bn.sign_batch(reqs)
    pr = prove_lvo1_with_rss(signed, rate=4)
    proof_b = bytes.fromhex(pr["proof"][2:])

    if delivery_mode == "lvc1":
        loc, s_l2, s_l1, all_txs = stage_lvc1_with_l1(rpc, proof_b)
    else:
        bid = keccak(f"D-{tag}-{n}-{time.time_ns()}".encode())
        loc, s_l2, s_l1, all_txs = run_lvr1_with_l1(rpc, stylus_agg_ver, bid, pr["claims"], pr["proof"])

    hdr = (MAX_PRIO, MAX_FEE, DEFAULT_CALL_GAS, DEFAULT_PVG, 0)
    exec_l2, exec_l1 = 0, 0
    uses_layer4 = n > COMPACT_1TX_MAX
    sel_batch = bn.selector(f"handleCompactBatch({COMPACT_HDR_TYPE},address,bytes,bytes,address,uint8)")

    if not uses_layer4:
        compact_b = bn.encode_compact_ops(accounts[:n], [exec_cd] * n)
        cd = sel_batch + encode([COMPACT_HDR_TYPE, "address", "bytes", "bytes", "address", "uint8"], [hdr, claim_agg, compact_b, loc, bn.BENEFICIARY, 0])
        rcpt = rpc.send_tx(forked_ep, cd, record=True)
        m = tx_metrics(rpc, forked_ep, cd, rcpt)
        exec_l2 += m["l2Gas"]
        exec_l1 += m["l1GasEst"]
        all_txs.append({"kind": "handleCompactBatch_agg", "ops": n, **m})
    else:
        # Layer 4 Two-Phase: 1 proof verification tx (`verifyAndCommitClaimChunks`) + ceil(N/64) execution txs (`handleCompactBatch(..., mode=2)`)
        sel_p1 = bn.selector(f"verifyAndCommitClaimChunks(address,{CLAIM_STRUCT_TYPE}[],uint32,uint48,bytes)")
        valid_until = int(time.time()) + 3600
        cd_p1 = sel_p1 + encode(
            ["address", f"{CLAIM_STRUCT_TYPE}[]", "uint32", "uint48", "bytes"],
            [claim_agg, claims_structs, LAYER4_CHUNK_SIZE, valid_until, loc],
        )
        rcpt_p1 = rpc.send_tx(forked_ep, cd_p1, record=True)
        m1 = tx_metrics(rpc, forked_ep, cd_p1, rcpt_p1)
        exec_l2 += m1["l2Gas"]
        exec_l1 += m1["l1GasEst"]
        all_txs.append({"kind": "verifyAndCommitClaimChunks", "ops": n, **m1})

        for c_start in range(0, n, LAYER4_CHUNK_SIZE):
            c_end = min(c_start + LAYER4_CHUNK_SIZE, n)
            compact_c = bn.encode_compact_ops(accounts[c_start:c_end], [exec_cd] * (c_end - c_start))
            cd_c = sel_batch + encode([COMPACT_HDR_TYPE, "address", "bytes", "bytes", "address", "uint8"], [hdr, claim_agg, compact_c, b"", bn.BENEFICIARY, 2])
            rcpt_c = rpc.send_tx(forked_ep, cd_c, record=True)
            mc = tx_metrics(rpc, forked_ep, cd_c, rcpt_c)
            exec_l2 += mc["l2Gas"]
            exec_l1 += mc["l1GasEst"]
            all_txs.append({"kind": "handleCompactBatch_chunkExec", "ops": c_end - c_start, **mc})

    assert rpc.balance(bn.RECIPIENT) == recip_before + n
    for i in range(n):
        assert bn.get_fast_seq(rpc, forked_ep, accounts[i]) == seqs_before[i] + 1

    tot_l2 = s_l2 + exec_l2
    tot_l1 = s_l1 + exec_l1
    return {
        "n": n,
        "deliveryMode": delivery_mode,
        "usesLayer4TwoPhase": uses_layer4,
        "proofCount": 1,
        "proofBytes": len(proof_b),
        "proveAndAugMs": pr["proveMs"] + pr["augmentMs"],
        "peakRssMiB": pr["peakRssMiB"],
        "txCount": len(all_txs),
        "stageL2Gas": s_l2,
        "stageL1Gas": s_l1,
        "execL2Gas": exec_l2,
        "execL1Gas": exec_l1,
        "totalL2Gas": tot_l2,
        "l2GasPerOp": round(tot_l2 / n, 1),
        "totalL1Gas": tot_l1,
        "l1GasPerOp": round(tot_l1 / n, 1),
        "total1x": tot_l2 + tot_l1,
        "total20x": tot_l2 + 20 * tot_l1,
        "txs": all_txs,
    }


def run_nitro_claim_only(
    rpc: bn.NitroRpc,
    claim_ep: str,
    claim_agg: str,
    stylus_agg_ver: str,
    accounts: list[str],
    keys: list[dict[str, str]],
    n: int,
    delivery_mode: str,
) -> dict[str, Any]:
    exec_cd = bn.single_transfer_cd(bn.RECIPIENT, 1)
    nonces_before = [bn.get_nonce(rpc, claim_ep, accounts[i]) for i in range(n)]
    recip_before = rpc.balance(bn.RECIPIENT)

    ops, reqs = [], []
    for i in range(n):
        op = (
            accounts[i], nonces_before[i], b"", exec_cd,
            bn.pack_u128_pair(150_000, DEFAULT_CALL_GAS), DEFAULT_PVG,
            bn.pack_u128_pair(MAX_PRIO, MAX_FEE), b"", b"",
        )
        uoh = bn.get_userop_hash(rpc, claim_ep, op)
        reqs.append({"sk": keys[i]["sk"], "digest": "0x" + keccak(bn.USER_OP_TYPEHASH + uoh).hex()})
        ops.append(op)
    pr = prove_lvo1_with_rss(bn.sign_batch(reqs), rate=4)
    proof_b = bytes.fromhex(pr["proof"][2:])

    if delivery_mode == "lvc1":
        loc, s_l2, s_l1, all_txs = stage_lvc1_with_l1(rpc, proof_b)
    else:
        bid = keccak(f"CLAIM-{n}-{time.time_ns()}".encode())
        loc, s_l2, s_l1, all_txs = run_lvr1_with_l1(rpc, stylus_agg_ver, bid, pr["claims"], pr["proof"])

    sel = bn.selector(f"handleClaimAggregatedOps({bn.CLAIM_BATCH_TYPE}[],address)")
    cd = sel + encode([f"{bn.CLAIM_BATCH_TYPE}[]", "address"], [[(ops, claim_agg, loc)], bn.BENEFICIARY])
    rcpt = rpc.send_tx(claim_ep, cd, record=True)
    m = tx_metrics(rpc, claim_ep, cd, rcpt)
    all_txs.append({"kind": "handleClaimAggregatedOps", "ops": n, **m})

    assert rpc.balance(bn.RECIPIENT) == recip_before + n
    for i in range(n):
        assert bn.get_nonce(rpc, claim_ep, accounts[i]) == nonces_before[i] + 1
    tot_l2 = s_l2 + m["l2Gas"]
    tot_l1 = s_l1 + m["l1GasEst"]
    return {
        "n": n,
        "deliveryMode": delivery_mode,
        "proofBytes": len(proof_b),
        "stageL2Gas": s_l2,
        "stageL1Gas": s_l1,
        "execL2Gas": m["l2Gas"],
        "execL1Gas": m["l1GasEst"],
        "totalL2Gas": tot_l2,
        "totalL1Gas": tot_l1,
        "total1x": tot_l2 + tot_l1,
        "total20x": tot_l2 + 20 * tot_l1,
        "txCount": len(all_txs),
        "txs": all_txs,
    }


def main() -> None:
    keys = json.loads(KEYS_512.read_text())
    if not KEYS_BATCH2.exists():
        KEYS_BATCH2.write_bytes(subprocess.check_output([str(PROVER_BIN), "keygen", "160", "2"]))
    keys2 = json.loads(KEYS_BATCH2.read_text())

    container = "sphincs-nitro-abcd-full"
    port = free_port()
    rpc_url = bn.start_nitro(container, port)
    try:
        rpc = bn.NitroRpc(rpc_url, bn.NITRO_DEV_PK)
        stylus_dir = bn.deploy_stylus_wasm(rpc_url, STYLUS_DIRECT_WASM)
        stylus_agg = bn.deploy_stylus_wasm(rpc_url, STYLUS_AGG_WASM)
        rpc.sync_nonce()
        print(f"Deployed Stylus Direct={stylus_dir} Agg(LVO1+LVC1+LVR1)={stylus_agg}")

        sol_path = ROOT / "dependencies/lean-sphincs-0.1.0-164608f/evm/out/LeanSphincs.sol/LeanSphincs.json"
        sol_ver = rpc.deploy(sol_path)
        hr_ver = rpc.deploy("LeanSphincsVerifierHandrolled.sol/LeanSphincsVerifierHandrolled.json")
        stock_ep = rpc.deploy("EntryPoint.sol/EntryPoint.json")
        claim_ep = rpc.deploy("EntryPointClaimAgg.sol/EntryPointClaimAgg.json")
        compact_ep = rpc.deploy("EntryPointCompactChunkAgg.sol/EntryPointCompactChunkAgg.json")

        stock_agg = rpc.deploy("LeanSphincsAggregator.sol/LeanSphincsAggregator.json", ["address", "address", "address"], [stock_ep, stylus_dir, stylus_agg])
        claim_agg_min = rpc.deploy("LeanSphincsClaimAggregator.sol/LeanSphincsClaimAggregator.json", ["address"], [stylus_agg])
        claim_agg_cmp = rpc.deploy("LeanSphincsClaimAggregator.sol/LeanSphincsClaimAggregator.json", ["address"], [stylus_agg])

        val_a_sol = rpc.deploy("LeanSphincsValidatorFast.sol/LeanSphincsValidatorFast.json", ["address", "address"], [sol_ver, stock_agg])
        val_a_hr = rpc.deploy("LeanSphincsValidatorHandrolled.sol/LeanSphincsValidatorHandrolled.json", ["address"], [stock_agg])
        val_a_sty = rpc.deploy("LeanSphincsValidatorFast.sol/LeanSphincsValidatorFast.json", ["address", "address"], [stylus_dir, stock_agg])
        val_claim_min = rpc.deploy("LeanSphincsClaimValidator.sol/LeanSphincsClaimValidator.json", ["address", "address", "address"], [claim_ep, stylus_dir, claim_agg_min])

        k_stock = rpc.deploy("KernelUUPS.sol/KernelUUPS.json", ["address"], [stock_ep])
        k_claim = rpc.deploy("KernelUUPS.sol/KernelUUPS.json", ["address"], [claim_ep])
        k_compact = rpc.deploy("KernelUUPS.sol/KernelUUPS.json", ["address"], [compact_ep])
        deployer = rpc.deploy("BatchKernelDeployer.sol/BatchKernelDeployer.json")
        leg_exec = rpc.deploy("MigrationTestHelpers.sol/LegacyExecutor.json")

        # Deploy 512 accounts for each path (fast 16/tx batch deploy -> ~20s total!)
        print("Deploying 512 Kernel v4 accounts for A_sol, A_hr5, A_sty/B_sty, C/D, and 64 for Claim-Only + Batch2...")
        accs_a_sol = deploy_stock_batch(rpc, deployer, stock_ep, k_stock, val_a_sol, keys, 512)
        accs_a_hr = deploy_stock_batch(rpc, deployer, stock_ep, k_stock, val_a_hr, keys, 512)
        accs_a_sty = deploy_stock_batch(rpc, deployer, stock_ep, k_stock, val_a_sty, keys, 512)
        accs_claim = deploy_stock_batch(rpc, deployer, claim_ep, k_claim, val_claim_min, keys, 64)
        accs_cd = deploy_compact_batch(
            rpc, deployer, compact_ep, k_compact, val_a_sty, leg_exec, [claim_agg_cmp, sol_ver, hr_ver, stylus_dir], keys, 512
        )
        # Second independent key batch (160 accounts, seed_tag=2) for break-even & re-inversion replication!
        accs_a_sty_b2 = deploy_stock_batch(rpc, deployer, stock_ep, k_stock, val_a_sty, keys2, 160)
        accs_cd_b2 = deploy_compact_batch(
            rpc, deployer, compact_ep, k_compact, val_a_sty, leg_exec, [claim_agg_cmp, stylus_dir], keys2, 160
        )

        # Warm up nonce 0 -> 1 on all 512 accounts
        print("Warming up accounts (nonce 0 -> 1)...")
        run_nitro_path_a(rpc, stock_ep, accs_a_sol, keys, 512)
        run_nitro_path_a(rpc, stock_ep, accs_a_hr, keys, 512)
        run_nitro_path_a(rpc, stock_ep, accs_a_sty, keys, 512)
        run_nitro_path_a(rpc, claim_ep, accs_claim, keys, 64)
        run_nitro_path_c(rpc, compact_ep, stylus_dir, accs_cd, keys, 512)
        run_nitro_path_a(rpc, stock_ep, accs_a_sty_b2, keys2, 160)
        run_nitro_path_c(rpc, compact_ep, stylus_dir, accs_cd_b2, keys2, 160)

        all_ns = sorted(set(CORE_NS + EXTRA_NS))
        out: dict[str, Any] = {
            "client": "offchainlabs/nitro-node:v3.12.2-5f02f3f (ArbOS 61)",
            "txCalldataCapBytes": 95_000,
            "maxOpsPerTx": {"pathA": MAX_A_PER_TX, "pathC": MAX_C_PER_TX, "pathB": MAX_B_PER_TX, "pathD_1tx": COMPACT_1TX_MAX, "pathD_layer4Chunk": LAYER4_CHUNK_SIZE},
            "inlineLvo1Rejection": "REJECTED: oversized data (LVO1 230–271 KB > 95 KB Nitro cap)",
            "pathA_solidity": {},
            "pathA_handrolled_v5": {},
            "pathA_stylus": {},
            "pathC_solidity": {},
            "pathC_handrolled": {},
            "pathC_stylus": {},
            "pathB_stylus_lvc1": {},
            "pathB_stylus_lvr1": {},
            "pathD_stylus_lvc1": {},
            "pathD_stylus_lvr1": {},
            "claimOnly_stylus_lvc1": {},
            "claimOnly_stylus_lvr1": {},
            "boundaryReplication_seed2": {},
        }

        for n in all_ns:
            # Core grid runs all 3 direct columns; extra intermediate Ns focus on Stylus & Handrolled + Agg break-even precision!
            is_core = n in CORE_NS
            if is_core or n <= 64:
                out["pathA_solidity"][str(n)] = run_nitro_path_a(rpc, stock_ep, accs_a_sol, keys, n)
                out["pathC_solidity"][str(n)] = run_nitro_path_c(rpc, compact_ep, sol_ver, accs_cd, keys, n)
            out["pathA_handrolled_v5"][str(n)] = run_nitro_path_a(rpc, stock_ep, accs_a_hr, keys, n)
            out["pathA_stylus"][str(n)] = run_nitro_path_a(rpc, stock_ep, accs_a_sty, keys, n)
            out["pathC_handrolled"][str(n)] = run_nitro_path_c(rpc, compact_ep, hr_ver, accs_cd, keys, n)
            out["pathC_stylus"][str(n)] = run_nitro_path_c(rpc, compact_ep, stylus_dir, accs_cd, keys, n)

            out["pathB_stylus_lvr1"][str(n)] = run_nitro_path_b(rpc, stock_ep, stock_agg, stylus_agg, accs_a_sty, keys, n, "lvr1", "main")
            out["pathD_stylus_lvr1"][str(n)] = run_nitro_path_d(rpc, compact_ep, claim_agg_cmp, stylus_agg, accs_cd, keys, n, "lvr1", "main")
            if is_core or n in (24, 30, 48, 96, 160):
                out["pathB_stylus_lvc1"][str(n)] = run_nitro_path_b(rpc, stock_ep, stock_agg, stylus_agg, accs_a_sty, keys, n, "lvc1", "main")
                out["pathD_stylus_lvc1"][str(n)] = run_nitro_path_d(rpc, compact_ep, claim_agg_cmp, stylus_agg, accs_cd, keys, n, "lvc1", "main")

            a_s = out["pathA_stylus"][str(n)]
            c_s = out["pathC_stylus"][str(n)]
            b_r = out["pathB_stylus_lvr1"][str(n)]
            d_r = out["pathD_stylus_lvr1"][str(n)]
            print(
                f"[NITRO] N={n:3d} | L2: A_sty={a_s['totalL2Gas']:10,} C_sty={c_s['totalL2Gas']:10,} B_lvr1={b_r['totalL2Gas']:10,} D_lvr1={d_r['totalL2Gas']:10,} "
                f"| L1: C_sty={c_s['totalL1Gas']:9,} D_lvr1={d_r['totalL1Gas']:9,} "
                f"| 1x: C_sty={c_s['total1x']:10,} D_lvr1={d_r['total1x']:10,}"
            )

        # Minimal Claim-Only fork comparison at N=8, 64
        for n in (8, 64):
            out["claimOnly_stylus_lvr1"][str(n)] = run_nitro_claim_only(rpc, claim_ep, claim_agg_min, stylus_agg, accs_claim, keys, n, "lvr1")
            out["claimOnly_stylus_lvc1"][str(n)] = run_nitro_claim_only(rpc, claim_ep, claim_agg_min, stylus_agg, accs_claim, keys, n, "lvc1")

        # Repeat key break-even & Layer 4 re-inversion boundary Ns with independent seed_tag=2 keys & signatures!
        for bn_n in (56, 60, 64, 127, 128, 129, 155, 156):
            out["boundaryReplication_seed2"][str(bn_n)] = {
                "pathA_stylus": run_nitro_path_a(rpc, stock_ep, accs_a_sty_b2, keys2, bn_n),
                "pathC_stylus": run_nitro_path_c(rpc, compact_ep, stylus_dir, accs_cd_b2, keys2, bn_n),
                "pathB_stylus_lvr1": run_nitro_path_b(rpc, stock_ep, stock_agg, stylus_agg, accs_a_sty_b2, keys2, bn_n, "lvr1", "seed2"),
                "pathD_stylus_lvr1": run_nitro_path_d(rpc, compact_ep, claim_agg_cmp, stylus_agg, accs_cd_b2, keys2, bn_n, "lvr1", "seed2"),
            }
            print(f"[NITRO SEED2] N={bn_n} replicated cleanly")

        # Real live Inline LVO1 submission probe (expected RPC rejection: oversized data > 95 KB)
        inline_probe: dict[str, Any] = {}
        try:
            pr1 = prove_lvo1_with_rss(
                bn.sign_batch([{"sk": keys[0]["sk"], "digest": "0x" + ("11" * 32)}]), rate=4
            )
            p1_b = bytes.fromhex(pr1["proof"][2:])
            cd_inl = bn.selector(f"handleCompactBatch({COMPACT_HDR_TYPE},address,bytes,bytes,address,uint8)") + encode(
                [COMPACT_HDR_TYPE, "address", "bytes", "bytes", "address", "uint8"],
                [(MAX_PRIO, MAX_FEE, DEFAULT_CALL_GAS, DEFAULT_PVG, 0), claim_agg_cmp, bn.encode_compact_ops([accs_cd[0]], [bn.single_transfer_cd(bn.RECIPIENT, 1)]), p1_b, bn.BENEFICIARY, 0],
            )
            inline_probe["proofBytes"] = len(p1_b)
            inline_probe["txInputBytes"] = len(cd_inl)
            rpc.send_tx(compact_ep, cd_inl, gas=20_000_000)
            inline_probe["status"] = "unexpectedly_accepted"
        except Exception as e:
            inline_probe["status"] = "rejected"
            inline_probe["rpcError"] = str(e)
            rpc.sync_nonce()
        out["inlineLvo1Probe"] = inline_probe

        # Enrich all recorded txs with real live Nitro Brotli-0 L1 posting gas!
        print("Querying Nitro NodeInterface.gasEstimateL1Component for all recorded txs...")
        enrich_nitro_l1_gas(rpc, out)

        p = ROOT / "reports/bench_abcd_nitro.json"
        p.write_text(json.dumps(out, indent=2))
        print(f"\nSaved full Nitro 4x3x3 benchmark to {p}")
    finally:
        subprocess.run(["docker", "rm", "-f", container], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


if __name__ == "__main__":
    main()
