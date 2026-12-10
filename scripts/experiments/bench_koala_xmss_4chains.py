#!/usr/bin/env python3
"""End-to-End 4-Chain Real Mined Receipt Benchmark for EIP-170-Split & Yul-Optimized
KoalaBear + Keccak240 + WHIR GroupedLogUp Multi-Message PQ XMSS Aggregation.

Chains tested (100% real mined receipts, zero mocks, zero extrapolation):
  1. Ethereum L1 Osaka     (anvil --hardfork osaka, strict EIP-170 <24KB, EIP-7623 40/10, EIP-7825 16.78M cap)
  2. Ethereum L1 Amsterdam (anvil --hardfork amsterdam, strict EIP-170 <24KB, EIP-7976 60/15, EIP-8037, EIP-7825 16.78M cap)
  3. OP Stack op-geth      (v1.101503.4, Fjord+Granite, 128 KiB txMaxSize, L2 gas + Fjord FastLZ L1+L2 fee)
  4. Arbitrum Nitro        (v3.12.2-5f02f3f, ArbOS 61, 95 KB tx cap, L2 gas + NodeInterface Brotli-0 L1 gas)

Compares directly against previously measured `ethereum/lean-sphincs@164608f` Direct (`A_hr5`, `C_hr`, `C_sty`)
and binary-field `leanVM@42a684c5` (`LVR1` EVM & Stylus) from `reports/bench_abcd_*.json`.
"""

from __future__ import annotations

import json
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import requests
from eth_abi import decode, encode
from eth_account import Account
from eth_utils import keccak, to_checksum_address

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bench_3x3_nitro as bn
import bench_abcd_l1 as l1
import bench_abcd_opstack as op

ROOT = Path(__file__).resolve().parents[2]
KOALA_PROVER = ROOT / "tools/koala-xmss-prover/target/release/koala-xmss-prover"
KEYS_PATH = Path("/tmp/koala_xmss_fixtures/keys_256.json")
OUT_REPORT = ROOT / "reports/bench_koala_xmss_4chains.json"

EIP7825_CAP = 16_777_216
CHUNK_BYTES = 24_575
CLAIM_STRUCT_TYPE = "(bytes32,bytes4,bytes32)"


def load_keys() -> list[dict[str, Any]]:
    if not KEYS_PATH.exists():
        KEYS_PATH.parent.mkdir(parents=True, exist_ok=True)
        KEYS_PATH.write_bytes(subprocess.check_output([str(KOALA_PROVER), "keygen", "256", "1"]))
    raw = json.loads(KEYS_PATH.read_text())
    # Add 36-byte `pk` (pk32 || 0x00000000) compatible with BatchKernelDeployer & EntryPointCompactChunkAgg
    for k in raw:
        k["pk"] = k["pkHex"] + "00000000"
    return raw


def prove_koala_batch(items: list[dict[str, str]], slot: int) -> tuple[bytes, dict[str, Any]]:
    """Sorts claims lexicographically by `pk36 || digest32` (matching LeanSphincsClaimAggregator.statementFor)
    and invokes the real KoalaBear LeanVM Keccak240 WHIR prover."""
    n = len(items)
    if n <= 64:
        profile_id, rate, target_vars = 0, 6, 22
    elif n <= 128:
        profile_id, rate, target_vars = 1, 6, 23
    else:
        profile_id, rate, target_vars = 2, 5, 24

    sorted_items = sorted(
        items,
        key=lambda it: (bytes.fromhex(it["pk"][2:]), bytes.fromhex(it["digest"][2:])),
    )
    req = {
        "slot": slot,
        "targetVars": target_vars,
        "items": [{"skHex": it["skHex"], "digest": it["digest"]} for it in sorted_items],
    }
    t0 = time.perf_counter()
    out = json.loads(
        subprocess.check_output(
            [str(KOALA_PROVER), "prove", "28", str(rate)],
            input=json.dumps(req).encode(),
        )
    )
    wall_ms = int((time.perf_counter() - t0) * 1000)
    tr = bytes.fromhex(out["transcriptHex"][2:])
    op_b = bytes.fromhex(out["openingsHex"][2:])
    fbv = bytes.fromhex(out["fixedBytecodeValue"][2:])[:20]
    proof = struct.pack(">BI20sI", profile_id, slot, fbv, len(tr)) + tr + op_b
    meta = {
        "profileId": profile_id,
        "nVars": out["nVars"],
        "rate": rate,
        "regionLen": out["regionLen"],
        "transcriptBytes": len(tr),
        "openingsBytes": len(op_b),
        "proofBytes": len(proof),
        "proveMs": out["proveMs"],
        "wallMs": wall_ms,
        "verifyMs": out["verifyMs"],
    }
    return proof, meta


def deploy_estimated(rpc: l1.Rpc, art: dict[str, Any], ctor_args: bytes = b"", extra_gas: int = 300_000) -> tuple[str, int]:
    init = bytes.fromhex(art["bytecode"]["object"][2:]) + ctor_args
    est = int(rpc.call("eth_estimateGas", [{"from": rpc.addr, "data": "0x" + init.hex()}]), 16)
    rcpt = rpc.send_tx(None, init, gas=est + extra_gas)
    return to_checksum_address(rcpt["contractAddress"]), int(rcpt["gasUsed"], 16)


def deploy_koala_stack(rpc: l1.Rpc, hardfork: str = "osaka") -> dict[str, Any]:
    """Deploys the EIP-170 KoalaBear WHIR stack + Compact EP + Stock EP + Kernel v4 infra."""
    m_art = l1.load_artifact("KoalaWhirMerkleEngine.sol/KoalaWhirMerkleEngine.json")
    a_art = l1.load_artifact("KoalaGroupedAirEngine.sol/KoalaGroupedAirEngine.json")
    w_art = l1.load_artifact("KoalaWhirEngine.sol/KoalaWhirEngine.json")
    v_art = l1.load_artifact("KoalaXmssBatchVerifier.sol/KoalaXmssBatchVerifier.json")
    lvc_art = l1.load_artifact("KoalaXmssLvc1Adapter.sol/KoalaXmssLvc1Adapter.json")
    cagg_art = l1.load_artifact("LeanSphincsClaimAggregator.sol/LeanSphincsClaimAggregator.json")
    sagg_art = l1.load_artifact("LeanSphincsAggregator.sol/LeanSphincsAggregator.json")
    sval_art = l1.load_artifact("LeanSphincsValidator.sol/LeanSphincsValidator.json")
    sep_art = l1.load_artifact("EntryPoint.sol/EntryPoint.json")
    cep_art = l1.load_artifact("EntryPointCompactChunkAgg.sol/EntryPointCompactChunkAgg.json")
    k_art = l1.load_artifact("KernelUUPS.sol/KernelUUPS.json")
    dep_art = l1.load_artifact("BatchKernelDeployer.sol/BatchKernelDeployer.json")
    leg_art = l1.load_artifact("MigrationTestHelpers.sol/LegacyExecutor.json")
    hr_art = l1.load_artifact("LeanSphincsVerifierHandrolled.sol/LeanSphincsVerifierHandrolled.json")

    merkle, g_m = deploy_estimated(rpc, m_art)
    air, g_a = deploy_estimated(rpc, a_art)
    whir, g_w = deploy_estimated(rpc, w_art, encode(["address"], [merkle]))
    koala_ver, g_v = deploy_estimated(rpc, v_art, encode(["address", "address"], [air, whir]))
    lvc_ver, g_lvc = deploy_estimated(rpc, lvc_art, encode(["address"], [koala_ver]))

    hr_ver, _ = deploy_estimated(rpc, hr_art)
    stock_ep, _ = deploy_estimated(rpc, sep_art)
    compact_ep, _ = deploy_estimated(rpc, cep_art)

    claim_agg, g_ca = deploy_estimated(rpc, cagg_art, encode(["address"], [koala_ver]))
    claim_agg_lvc, _ = deploy_estimated(rpc, cagg_art, encode(["address"], [lvc_ver]))
    stock_agg, g_sa = deploy_estimated(rpc, sagg_art, encode(["address", "address", "address"], [stock_ep, hr_ver, koala_ver]))
    stock_val, _ = deploy_estimated(rpc, sval_art, encode(["address", "address"], [hr_ver, stock_agg]))

    k_stock, _ = deploy_estimated(rpc, k_art, encode(["address"], [stock_ep]))
    k_compact, _ = deploy_estimated(rpc, k_art, encode(["address"], [compact_ep]))
    deployer, _ = deploy_estimated(rpc, dep_art)
    leg_exec, _ = deploy_estimated(rpc, leg_art)

    return {
        "merkle": merkle,
        "air": air,
        "whir": whir,
        "koalaVer": koala_ver,
        "lvcVer": lvc_ver,
        "claimAgg": claim_agg,
        "claimAggLvc": claim_agg_lvc,
        "stockAgg": stock_agg,
        "stockVal": stock_val,
        "stockEp": stock_ep,
        "compactEp": compact_ep,
        "kStock": k_stock,
        "kCompact": k_compact,
        "deployer": deployer,
        "legExec": leg_exec,
        "deployGas": {
            "KoalaWhirMerkleEngine": g_m,
            "KoalaGroupedAirEngine": g_a,
            "KoalaWhirEngine": g_w,
            "KoalaXmssBatchVerifier": g_v,
            "KoalaXmssLvc1Adapter": g_lvc,
            "LeanSphincsClaimAggregator": g_ca,
            "LeanSphincsAggregator": g_sa,
            "verifierStackTotal": g_m + g_a + g_w + g_v,
        },
    }


def run_compact_d_inline(
    rpc: l1.Rpc,
    compact_ep: str,
    claim_agg: str,
    accounts: list[str],
    keys: list[dict[str, Any]],
    n: int,
    slot: int,
    hardfork: str,
    gas_limit: int = EIP7825_CAP - 10_000,
    is_op: bool = False,
) -> dict[str, Any]:
    exec_cd = l1.single_transfer_cd(l1.RECIPIENT, 1)
    seqs_before = [l1.get_fast_seq(rpc, compact_ep, accounts[i]) for i in range(n)]
    recip_before = rpc.balance(l1.RECIPIENT)

    items = []
    for i in range(n):
        ch = l1.get_compact_hash(rpc, compact_ep, accounts[i], seqs_before[i], exec_cd)
        digest = keccak(l1.USER_OP_TYPEHASH + ch)
        items.append({"pk": keys[i]["pk"], "skHex": keys[i]["skHex"], "digest": "0x" + digest.hex()})

    proof, pmeta = prove_koala_batch(items, slot)

    hdr = (l1.MAX_PRIO, l1.MAX_FEE, l1.DEFAULT_CALL_GAS, l1.DEFAULT_PVG, 0)
    compact_b = l1.encode_compact_ops(accounts[:n], [exec_cd] * n)
    sel = l1.selector(f"handleCompactBatch({l1.COMPACT_HDR_TYPE},address,bytes,bytes,address,uint8)")
    cd = sel + encode(
        [l1.COMPACT_HDR_TYPE, "address", "bytes", "bytes", "address", "uint8"],
        [hdr, claim_agg, compact_b, proof, l1.BENEFICIARY, 0],
    )
    fg = l1.floor_gas(cd, hardfork)
    rcpt = rpc.send_tx(compact_ep, cd, gas=gas_limit)
    gu = int(rcpt["gasUsed"], 16)

    assert rpc.balance(l1.RECIPIENT) == recip_before + n, f"recipient mismatch N={n}"
    for i in range(n):
        assert l1.get_fast_seq(rpc, compact_ep, accounts[i]) == seqs_before[i] + 1, f"seq mismatch {i}"

    res: dict[str, Any] = {
        "n": n,
        "mode": "Compact-D-Inline-1tx",
        "txCount": 1,
        "totalGas": gu,
        "gasPerOp": round(gu / n, 1),
        "floorGas": fg,
        "floorBound": gu == fg,
        "calldataBytes": len(cd),
        "txHash": rcpt["transactionHash"],
        **pmeta,
    }
    if is_op:
        m = op.op_fjord_l1_metrics(rpc.last_raw_tx)
        res["totalL2Gas"] = gu
        res["l2GasPerOp"] = round(gu / n, 1)
        res["totalL1GasEquiv"] = m["l1GasEquiv"]
        res["totalL1FeeWeiMainnet"] = m["l1FeeWeiMainnet"]
        res["totalFeeWeiMainnet"] = gu * op.OP_L2_GAS_PRICE_MAINNET + m["l1FeeWeiMainnet"]
        res["totalEquivL2GasMainnet"] = gu + m["l1FeeInL2GasMainnet"]
        res["fjord"] = m
    return res


def run_compact_d_layer4_2phase(
    rpc: l1.Rpc,
    compact_ep: str,
    claim_agg: str,
    accounts: list[str],
    keys: list[dict[str, Any]],
    n: int,
    chunk_size: int,
    slot: int,
    hardfork: str,
    gas_limit: int = EIP7825_CAP - 10_000,
) -> dict[str, Any]:
    """Layer 4 two-phase: 1 tx `verifyAndCommitClaimChunks` + ceil(N/chunk_size) `handleCompactBatch(..., mode=2)` txs.
    Keeps every individual tx strictly <= EIP-7825 16,777,216 gas even for N=256!"""
    exec_cd = l1.single_transfer_cd(l1.RECIPIENT, 1)
    seqs_before = [l1.get_fast_seq(rpc, compact_ep, accounts[i]) for i in range(n)]
    recip_before = rpc.balance(l1.RECIPIENT)

    items = []
    claims = []
    for i in range(n):
        ch = l1.get_compact_hash(rpc, compact_ep, accounts[i], seqs_before[i], exec_cd)
        digest = keccak(l1.USER_OP_TYPEHASH + ch)
        pk_b = bytes.fromhex(keys[i]["pk"][2:])
        claims.append((pk_b[:32], pk_b[32:36], ch))
        items.append({"pk": keys[i]["pk"], "skHex": keys[i]["skHex"], "digest": "0x" + digest.hex()})

    proof, pmeta = prove_koala_batch(items, slot)

    # Phase 1: verifyAndCommitClaimChunks
    blk = rpc.call("eth_getBlockByNumber", ["latest", False])
    valid_until = int(blk["timestamp"], 16) + 3600
    sel_p1 = l1.selector(f"verifyAndCommitClaimChunks(address,{CLAIM_STRUCT_TYPE}[],uint32,uint48,bytes)")
    cd_p1 = sel_p1 + encode(
        ["address", f"{CLAIM_STRUCT_TYPE}[]", "uint32", "uint48", "bytes"],
        [claim_agg, claims, chunk_size, valid_until, proof],
    )
    rcpt_p1 = rpc.send_tx(compact_ep, cd_p1, gas=gas_limit)
    g_p1 = int(rcpt_p1["gasUsed"], 16)
    txs = [{"phase": "verifyAndCommit", "ops": n, "gasUsed": g_p1, "floorGas": l1.floor_gas(cd_p1, hardfork), "calldataBytes": len(cd_p1), "txHash": rcpt_p1["transactionHash"]}]

    # Phase 2: execute chunks via mode=2
    hdr = (l1.MAX_PRIO, l1.MAX_FEE, l1.DEFAULT_CALL_GAS, l1.DEFAULT_PVG, 0)
    sel_p2 = l1.selector(f"handleCompactBatch({l1.COMPACT_HDR_TYPE},address,bytes,bytes,address,uint8)")
    tot_gas = g_p1
    tot_cd = len(cd_p1)
    for start in range(0, n, chunk_size):
        end = min(start + chunk_size, n)
        compact_b = l1.encode_compact_ops(accounts[start:end], [exec_cd] * (end - start))
        exp_creds = b"".join(bytes.fromhex(keys[i]["pk"][2:]) for i in range(start, end))
        cd_p2 = sel_p2 + encode(
            [l1.COMPACT_HDR_TYPE, "address", "bytes", "bytes", "address", "uint8"],
            [hdr, claim_agg, compact_b, exp_creds, l1.BENEFICIARY, 2],
        )
        rcpt_p2 = rpc.send_tx(compact_ep, cd_p2, gas=gas_limit)
        g_p2 = int(rcpt_p2["gasUsed"], 16)
        tot_gas += g_p2
        tot_cd += len(cd_p2)
        txs.append({"phase": "executeChunk", "ops": end - start, "gasUsed": g_p2, "floorGas": l1.floor_gas(cd_p2, hardfork), "calldataBytes": len(cd_p2), "txHash": rcpt_p2["transactionHash"]})

    assert rpc.balance(l1.RECIPIENT) == recip_before + n, f"recipient mismatch N={n}"
    for i in range(n):
        assert l1.get_fast_seq(rpc, compact_ep, accounts[i]) == seqs_before[i] + 1, f"seq mismatch {i}"

    return {
        "n": n,
        "mode": f"Compact-D-Layer4-{chunk_size}",
        "txCount": len(txs),
        "totalGas": tot_gas,
        "gasPerOp": round(tot_gas / n, 1),
        "verifyTxGas": g_p1,
        "execTxsGas": tot_gas - g_p1,
        "totalCalldataBytes": tot_cd,
        "txs": txs,
        **pmeta,
    }


def run_stock_b_inline(
    rpc: l1.Rpc,
    stock_ep: str,
    stock_agg: str,
    accounts: list[str],
    keys: list[dict[str, Any]],
    n: int,
    slot: int,
    hardfork: str,
    gas_limit: int = EIP7825_CAP - 10_000,
    is_op: bool = False,
) -> dict[str, Any]:
    exec_cd = l1.single_transfer_cd(l1.RECIPIENT, 1)
    nonces_before = [l1.get_nonce(rpc, stock_ep, accounts[i]) for i in range(n)]
    recip_before = rpc.balance(l1.RECIPIENT)

    ops = []
    items = []
    for i in range(n):
        pk_b = bytes.fromhex(keys[i]["pk"][2:])
        op_t = (
            accounts[i],
            nonces_before[i],
            b"",
            exec_cd,
            l1.pack_u128_pair(300_000, l1.DEFAULT_CALL_GAS),
            l1.DEFAULT_PVG,
            l1.pack_u128_pair(l1.MAX_PRIO, l1.MAX_FEE),
            b"",
            l1.PROFILE + l1.MODE_COMPACT + pk_b,
        )
        uoh = l1.get_userop_hash(rpc, stock_ep, op_t)
        digest = keccak(l1.USER_OP_TYPEHASH + uoh)
        ops.append(op_t)
        items.append({"pk": keys[i]["pk"], "skHex": keys[i]["skHex"], "digest": "0x" + digest.hex()})

    proof, pmeta = prove_koala_batch(items, slot)

    sel = l1.selector(f"handleAggregatedOps({l1.USER_OPS_PER_AGG_TYPE}[],address)")
    cd = sel + encode([f"{l1.USER_OPS_PER_AGG_TYPE}[]", "address"], [[(ops, stock_agg, proof)], l1.BENEFICIARY])
    fg = l1.floor_gas(cd, hardfork)
    rcpt = rpc.send_tx(stock_ep, cd, gas=gas_limit)
    gu = int(rcpt["gasUsed"], 16)

    assert rpc.balance(l1.RECIPIENT) == recip_before + n, f"stock B recipient mismatch N={n}"
    for i in range(n):
        assert l1.get_nonce(rpc, stock_ep, accounts[i]) == nonces_before[i] + 1, f"stock B nonce mismatch {i}"

    res: dict[str, Any] = {
        "n": n,
        "mode": "Stock-B-Inline-1tx",
        "txCount": 1,
        "totalGas": gu,
        "gasPerOp": round(gu / n, 1),
        "floorGas": fg,
        "floorBound": gu == fg,
        "calldataBytes": len(cd),
        "txHash": rcpt["transactionHash"],
        **pmeta,
    }
    if is_op:
        m = op.op_fjord_l1_metrics(rpc.last_raw_tx)
        res["totalL2Gas"] = gu
        res["l2GasPerOp"] = round(gu / n, 1)
        res["totalL1GasEquiv"] = m["l1GasEquiv"]
        res["totalL1FeeWeiMainnet"] = m["l1FeeWeiMainnet"]
        res["totalFeeWeiMainnet"] = gu * op.OP_L2_GAS_PRICE_MAINNET + m["l1FeeWeiMainnet"]
        res["totalEquivL2GasMainnet"] = gu + m["l1FeeInL2GasMainnet"]
        res["fjord"] = m
    return res


def bench_l1_fork(hardfork: str, keys: list[dict[str, Any]]) -> dict[str, Any]:
    port = l1.free_port()
    cmd = [
        "anvil",
        "--port", str(port),
        "--hardfork", hardfork,
        "--gas-limit", "60000000",
        "--base-fee", "1000000000",
        "--silent",
    ]
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(1.5)
    url = f"http://127.0.0.1:{port}"
    try:
        rpc = l1.Rpc(url, l1.ANVIL_DEV_PK, default_deploy_gas=50_000_000 if hardfork == "amsterdam" else 20_000_000)
        # Pre-fund RECIPIENT with 1 wei so Amsterdam EIP-8037 new-account creation (>80k callGas) is excluded from steady-state transfer ops
        rpc.send_tx(l1.RECIPIENT, b"", value=1, gas=500_000)
        stack = deploy_koala_stack(rpc, hardfork)
        print(f"\n=== [L1 {hardfork.upper()}] Deployed KoalaBear WHIR stack (verifierStack={stack['deployGas']['verifierStackTotal']:,} gas) ===")

        # Deploy 256 Compact accounts + 64 Stock accounts
        accs_d = l1.deploy_compact_accounts(
            rpc, stack["deployer"], stack["compactEp"], stack["kCompact"],
            stack["stockVal"], stack["legExec"], [stack["claimAgg"]], keys, 256, hardfork,
        )
        accs_b = l1.deploy_stock_accounts(
            rpc, stack["deployer"], stack["stockEp"], stack["kStock"], stack["stockVal"], keys, 64, hardfork,
        )

        # Warm up all 256 Compact accounts (slot=0 on disjoint slices; 64/tx works once RECIPIENT exists)
        print(f"[L1 {hardfork.upper()}] Warming up 256 Compact + 64 Stock accounts (slot=0)...")
        w_chunk = 32 if hardfork == "amsterdam" else 64
        for s0 in range(0, 256, w_chunk):
            run_compact_d_inline(rpc, stack["compactEp"], stack["claimAgg"], accs_d[s0:s0+w_chunk], keys[s0:s0+w_chunk], w_chunk, 0, hardfork)
        w_stock = 16 if hardfork == "amsterdam" else 32
        for s0 in range(0, 64, w_stock):
            run_stock_b_inline(rpc, stack["stockEp"], stack["stockAgg"], accs_b[s0:s0+w_stock], keys[s0:s0+w_stock], w_stock, 0, hardfork)

        if hardfork == "osaka":
            d_ns = [1, 8, 16, 32, 36, 40, 44, 48, 52, 64]
        else:
            d_ns = [1, 8, 16, 24, 28, 30, 32, 36, 48, 64]
        b_ns = [8, 32, 48]

        res_d: dict[str, Any] = {}
        slot = 1
        for n in d_ns:
            r = run_compact_d_inline(rpc, stack["compactEp"], stack["claimAgg"], accs_d, keys, n, slot, hardfork)
            res_d[str(n)] = r
            slot += 1
            print(f"[L1 {hardfork.upper()} D-1tx] N={n:3d} | totalGas={r['totalGas']:10,} ({r['gasPerOp']:8,.1f}/op) | floor={r['floorGas']:9,} | proof={r['proofBytes']:,}B | prove={r['proveMs']}ms")

        # N=128 via Layer 4 2-phase (1 single p23 proof: verify tx ~13.5M + 1 exec tx ~4.4M -> EVERY tx <= EIP-7825 16.78M!)
        r128 = run_compact_d_layer4_2phase(rpc, stack["compactEp"], stack["claimAgg"], accs_d, keys, 128, 128, slot, hardfork)
        res_d["128"] = r128
        slot += 1
        print(f"[L1 {hardfork.upper()} D-L4 ] N=128 | totalGas={r128['totalGas']:10,} ({r128['gasPerOp']:8,.1f}/op) | verifyTx={r128['verifyTxGas']:,} | execTx={r128['execTxsGas']:,} | txs={r128['txCount']}")

        # N=256 on L1 under EIP-7825 16.78M: single p24 proof is 18.96M (>16.78M), so execute 2 x N=128 p23 Layer 4 batches (4 txs, all <=16.78M)!
        r256_a = run_compact_d_layer4_2phase(rpc, stack["compactEp"], stack["claimAgg"], accs_d[:128], keys[:128], 128, 128, slot, hardfork)
        r256_b = run_compact_d_layer4_2phase(rpc, stack["compactEp"], stack["claimAgg"], accs_d[128:256], keys[128:256], 128, 128, slot, hardfork)
        tot256 = r256_a["totalGas"] + r256_b["totalGas"]
        res_d["256"] = {
            "n": 256,
            "mode": "Compact-D-2x128-Layer4 (EIP-7825<=16.78M)",
            "txCount": r256_a["txCount"] + r256_b["txCount"],
            "totalGas": tot256,
            "gasPerOp": round(tot256 / 256, 1),
            "proofCount": 2,
            "proofBytesPerProof": r256_a["proofBytes"],
            "singleP24Note": "Single p24 proof standalone verifyAggregate=18,960,408 gas > EIP-7825 16,777,216 cap on L1",
            "batches": [r256_a, r256_b],
        }
        slot += 1
        print(f"[L1 {hardfork.upper()} D-2xL4] N=256 | totalGas={tot256:10,} ({tot256/256:8,.1f}/op) | txs={res_d['256']['txCount']} (2x p23 proofs)")

        res_b: dict[str, Any] = {}
        b_slot = 1
        for n in b_ns:
            r = run_stock_b_inline(rpc, stack["stockEp"], stack["stockAgg"], accs_b, keys, n, b_slot, hardfork)
            res_b[str(n)] = r
            b_slot += 1
            print(f"[L1 {hardfork.upper()} B-1tx] N={n:3d} | totalGas={r['totalGas']:10,} ({r['gasPerOp']:8,.1f}/op) | floor={r['floorGas']:9,} | proof={r['proofBytes']:,}B")
        # Also try Stock B N=64 under strict EIP-7825
        try:
            r64b = run_stock_b_inline(rpc, stack["stockEp"], stack["stockAgg"], accs_b, keys, 64, b_slot, hardfork)
            res_b["64"] = r64b
            print(f"[L1 {hardfork.upper()} B-1tx] N= 64 | totalGas={r64b['totalGas']:10,} ({r64b['gasPerOp']:8,.1f}/op) | floor={r64b['floorGas']:9,}")
        except Exception as e:
            res_b["64"] = {"rejected": True, "reason": str(e)}
            print(f"[L1 {hardfork.upper()} B-1tx] N= 64 exceeded EIP-7825 16.78M cap: {e}")

        return {"hardfork": hardfork, "deployGas": stack["deployGas"], "compactD": res_d, "stockB": res_b}
    finally:
        proc.terminate()
        proc.wait(timeout=5)


def bench_opstack(keys: list[dict[str, Any]]) -> dict[str, Any]:
    container = "sphincs-opgeth-koala"
    port = l1.free_port()
    subprocess.run(["docker", "rm", "-f", container], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.check_call([
        "docker", "run", "-d", "--name", container, "-p", f"{port}:8545",
        op.OPGETH_IMAGE,
        "--dev", "--dev.gaslimit", "60000000", "--miner.gaslimit", "60000000",
        "--http", "--http.addr", "0.0.0.0", "--http.port", "8545",
        "--http.api", "eth,net,web3,debug", "--http.vhosts=*",
        "--override.fjord", "0", "--override.granite", "0",
    ], stdout=subprocess.DEVNULL)
    url = f"http://127.0.0.1:{port}"
    sess = requests.Session()
    dev_acct = None
    for _ in range(40):
        try:
            r = sess.post(url, json={"jsonrpc": "2.0", "id": 1, "method": "eth_accounts", "params": []}, timeout=5).json()
            if r.get("result"):
                dev_acct = r["result"][0]
                break
        except Exception:
            pass
        time.sleep(0.5)
    assert dev_acct is not None, "op-geth did not become ready"
    try:
        target_addr = Account.from_key(l1.ANVIL_DEV_PK).address
        txh = sess.post(url, json={
            "jsonrpc": "2.0", "id": 2, "method": "eth_sendTransaction",
            "params": [{"from": dev_acct, "to": target_addr, "value": hex(5000 * 10**18), "gas": hex(21_000)}],
        }).json()["result"]
        for _ in range(100):
            if sess.post(url, json={"jsonrpc": "2.0", "id": 3, "method": "eth_getTransactionReceipt", "params": [txh]}).json().get("result") is not None:
                break
            time.sleep(0.05)

        rpc = op.OpRpc(url, l1.ANVIL_DEV_PK)
        rpc.default_deploy_gas = 25_000_000
        stack = deploy_koala_stack(rpc, "osaka")
        print(f"\n=== [OP STACK op-geth v1.101503.4] Deployed KoalaBear WHIR stack ({stack['deployGas']['verifierStackTotal']:,} gas) ===")

        accs_d = l1.deploy_compact_accounts(
            rpc, stack["deployer"], stack["compactEp"], stack["kCompact"],
            stack["stockVal"], stack["legExec"], [stack["claimAgg"]], keys, 256, "osaka",
        )
        accs_b = l1.deploy_stock_accounts(
            rpc, stack["deployer"], stack["stockEp"], stack["kStock"], stack["stockVal"], keys, 64, "osaka",
        )

        # Warm up (slot=0 on disjoint slices so all txs stay well under op-geth 128 KiB cap!)
        print("[OP STACK] Warming up 256 Compact + 64 Stock accounts (slot=0)...")
        for s0 in range(0, 256, 64):
            run_compact_d_inline(rpc, stack["compactEp"], stack["claimAgg"], accs_d[s0:s0+64], keys[s0:s0+64], 64, 0, "osaka", gas_limit=25_000_000, is_op=True)
        run_stock_b_inline(rpc, stack["stockEp"], stack["stockAgg"], accs_b[:32], keys[:32], 32, 0, "osaka", gas_limit=25_000_000, is_op=True)
        run_stock_b_inline(rpc, stack["stockEp"], stack["stockAgg"], accs_b[32:64], keys[32:64], 32, 0, "osaka", gas_limit=25_000_000, is_op=True)

        # Note: N=256 Compact D proof is ~115KB + 256*127B = 147KB > 128KB op-geth txpool cap!
        # So N=1..128 run 1-tx Inline (<128 KiB!), and N=256 runs Layer 4 2-phase (verify tx ~132KB -> check if 1-tx or LVC1!).
        # Actually for N=256: `proof` = 115KB, `claims` = 17.4KB -> verifyAndCommit = 132.4KB > 128KB, so N=256 uses LVC1 (5 chunks) + 1 exec tx!
        d_ns = [1, 8, 16, 24, 32, 48, 64, 96, 128]
        b_ns = [8, 32, 64]

        res_d: dict[str, Any] = {}
        slot = 1
        for n in d_ns:
            r = run_compact_d_inline(rpc, stack["compactEp"], stack["claimAgg"], accs_d, keys, n, slot, "osaka", gas_limit=25_000_000, is_op=True)
            res_d[str(n)] = r
            slot += 1
            print(
                f"[OP STACK D-1tx] N={n:3d} | L2={r['totalL2Gas']:10,} ({r['l2GasPerOp']:7,.1f}/op) "
                f"| L1Eq={r['totalL1GasEquiv']:9,} | TotEqL2={r['totalEquivL2GasMainnet']:10,} | rawTx={r['fjord']['rawTxBytes']:,}B"
            )

        # N=256 on OP Stack via LVC1 (5 code chunks <=24.5KB + 1 exec tx ~33KB — all strictly < 128 KiB!)
        exec_cd = l1.single_transfer_cd(l1.RECIPIENT, 1)
        seqs_before = [l1.get_fast_seq(rpc, stack["compactEp"], accs_d[i]) for i in range(256)]
        recip_before = rpc.balance(l1.RECIPIENT)
        items256 = []
        for i in range(256):
            ch = l1.get_compact_hash(rpc, stack["compactEp"], accs_d[i], seqs_before[i], exec_cd)
            items256.append({"pk": keys[i]["pk"], "skHex": keys[i]["skHex"], "digest": "0x" + keccak(l1.USER_OP_TYPEHASH + ch).hex()})
        proof256, pmeta256 = prove_koala_batch(items256, slot)
        # Register claimAggLvc on all 256 accounts
        reg_sel = l1.selector("registerFastAuthorityBatch(address,address,address,address[],bytes[])")
        for s0 in range(0, 256, 32):
            pks = [bytes.fromhex(keys[i]["pk"][2:]) for i in range(s0, min(s0 + 32, 256))]
            rcd = reg_sel + encode(["address", "address", "address", "address[]", "bytes[]"], [stack["compactEp"], stack["legExec"], stack["claimAggLvc"], accs_d[s0:s0+len(pks)], pks])
            rpc.send_tx(stack["deployer"], rcd, gas=25_000_000)

        chunks_addrs = []
        tot_l2, tot_l1_eq, tot_l1_wei, tot_l1_in_l2, tot_raw = 0, 0, 0, 0, 0
        for off in range(0, len(proof256), CHUNK_BYTES):
            ic = l1.lvc1_chunk_initcode(proof256[off : off + CHUNK_BYTES])
            rc = rpc.send_tx(None, ic, gas=25_000_000)
            chunks_addrs.append(to_checksum_address(rc["contractAddress"]))
            m = op.op_fjord_l1_metrics(rpc.last_raw_tx)
            tot_l2 += int(rc["gasUsed"], 16)
            tot_l1_eq += m["l1GasEquiv"]
            tot_l1_wei += m["l1FeeWeiMainnet"]
            tot_l1_in_l2 += m["l1FeeInL2GasMainnet"]
            tot_raw += m["rawTxBytes"]
        locator = struct.pack(">IB", len(proof256), len(chunks_addrs)) + b"".join(bytes.fromhex(a[2:]) for a in chunks_addrs)
        hdr = (l1.MAX_PRIO, l1.MAX_FEE, l1.DEFAULT_CALL_GAS, l1.DEFAULT_PVG, 0)
        compact_b = l1.encode_compact_ops(accs_d[:256], [exec_cd] * 256)
        sel = l1.selector(f"handleCompactBatch({l1.COMPACT_HDR_TYPE},address,bytes,bytes,address,uint8)")
        cd256 = sel + encode([l1.COMPACT_HDR_TYPE, "address", "bytes", "bytes", "address", "uint8"], [hdr, stack["claimAggLvc"], compact_b, locator, l1.BENEFICIARY, 0])
        rc_ex = rpc.send_tx(stack["compactEp"], cd256, gas=35_000_000)
        m_ex = op.op_fjord_l1_metrics(rpc.last_raw_tx)
        g_ex = int(rc_ex["gasUsed"], 16)
        tot_l2 += g_ex
        tot_l1_eq += m_ex["l1GasEquiv"]
        tot_l1_wei += m_ex["l1FeeWeiMainnet"]
        tot_l1_in_l2 += m_ex["l1FeeInL2GasMainnet"]
        tot_raw += m_ex["rawTxBytes"]
        assert rpc.balance(l1.RECIPIENT) == recip_before + 256
        for i in range(256):
            assert l1.get_fast_seq(rpc, stack["compactEp"], accs_d[i]) == seqs_before[i] + 1
        res_d["256"] = {
            "n": 256, "mode": "Compact-D-LVC1", "txCount": len(chunks_addrs) + 1,
            "totalL2Gas": tot_l2, "l2GasPerOp": round(tot_l2 / 256, 1),
            "execTxL2Gas": g_ex, "stageL2Gas": tot_l2 - g_ex,
            "totalL1GasEquiv": tot_l1_eq, "totalL1FeeWeiMainnet": tot_l1_wei,
            "totalFeeWeiMainnet": tot_l2 * op.OP_L2_GAS_PRICE_MAINNET + tot_l1_wei,
            "totalEquivL2GasMainnet": tot_l2 + tot_l1_in_l2, "totalRawTxBytes": tot_raw,
            **pmeta256,
        }
        print(f"[OP STACK D-LVC1] N=256 | L2={tot_l2:10,} ({tot_l2/256:7,.1f}/op) | L1Eq={tot_l1_eq:9,} | TotEqL2={tot_l2+tot_l1_in_l2:10,} | txs={len(chunks_addrs)+1}")

        res_b: dict[str, Any] = {}
        b_slot = 1
        for n in [8, 32, 48, 64]:
            try:
                r = run_stock_b_inline(rpc, stack["stockEp"], stack["stockAgg"], accs_b, keys, n, b_slot, "osaka", gas_limit=25_000_000, is_op=True)
                res_b[str(n)] = r
                print(f"[OP STACK B-1tx] N={n:3d} | L2={r['totalL2Gas']:10,} ({r['l2GasPerOp']:7,.1f}/op) | L1Eq={r['totalL1GasEquiv']:9,} | TotEqL2={r['totalEquivL2GasMainnet']:10,}")
            except Exception as e:
                res_b[str(n)] = {"rejected": True, "reason": str(e)}
                print(f"[OP STACK B-1tx] N={n:3d} REJECTED: {e}")
            b_slot += 1

        return {"client": "op-geth:v1.101503.4", "deployGas": stack["deployGas"], "compactD": res_d, "stockB": res_b}
    finally:
        subprocess.run(["docker", "rm", "-f", container], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def bench_nitro(keys: list[dict[str, Any]]) -> dict[str, Any]:
    container = "sphincs-nitro-koala"
    port = l1.free_port()
    rpc_url = bn.start_nitro(container, port)
    try:
        rpc = bn.NitroRpc(rpc_url, bn.NITRO_DEV_PK)
        merkle = rpc.deploy("KoalaWhirMerkleEngine.sol/KoalaWhirMerkleEngine.json")
        air = rpc.deploy("KoalaGroupedAirEngine.sol/KoalaGroupedAirEngine.json")
        whir = rpc.deploy("KoalaWhirEngine.sol/KoalaWhirEngine.json", ["address"], [merkle])
        koala_ver = rpc.deploy("KoalaXmssBatchVerifier.sol/KoalaXmssBatchVerifier.json", ["address", "address"], [air, whir])
        lvc_ver = rpc.deploy("KoalaXmssLvc1Adapter.sol/KoalaXmssLvc1Adapter.json", ["address"], [koala_ver])

        compact_ep = rpc.deploy("EntryPointCompactChunkAgg.sol/EntryPointCompactChunkAgg.json")
        claim_agg = rpc.deploy("LeanSphincsClaimAggregator.sol/LeanSphincsClaimAggregator.json", ["address"], [koala_ver])
        claim_agg_lvc = rpc.deploy("LeanSphincsClaimAggregator.sol/LeanSphincsClaimAggregator.json", ["address"], [lvc_ver])
        hr_ver = rpc.deploy("LeanSphincsVerifierHandrolled.sol/LeanSphincsVerifierHandrolled.json")
        val_dummy = rpc.deploy("LeanSphincsValidator.sol/LeanSphincsValidator.json", ["address", "address"], [hr_ver, claim_agg])
        k_compact = rpc.deploy("KernelUUPS.sol/KernelUUPS.json", ["address"], [compact_ep])
        deployer = rpc.deploy("BatchKernelDeployer.sol/BatchKernelDeployer.json")
        leg_exec = rpc.deploy("MigrationTestHelpers.sol/LegacyExecutor.json")
        print(f"\n=== [ARBITRUM NITRO v3.12.2] Deployed KoalaBear WHIR EVM stack ===")

        # Deploy 256 Compact accounts registered for both claimAgg (Inline) & claimAggLvc (LVC1)
        sel_dep = l1.selector("deployForkedBatch(address,address,address,address,address,bytes[],uint256,uint256,uint256)")
        sel_reg = l1.selector("registerFastAuthorityBatch(address,address,address,address[],bytes[])")
        accs_d: list[str] = []
        for s0 in range(0, 256, 16):
            pks = [bytes.fromhex(keys[i]["pk"][2:]) for i in range(s0, min(s0 + 16, 256))]
            n_b = len(pks)
            val_eth = n_b * (10**16 + 5 * 10**17)
            cd = sel_dep + encode(
                ["address", "address", "address", "address", "address", "bytes[]", "uint256", "uint256", "uint256"],
                [compact_ep, k_compact, val_dummy, claim_agg, leg_exec, pks, 10**16, 0, 5 * 10**17],
            )
            sim = rpc.call("eth_call", [{"from": rpc.addr, "to": deployer, "data": "0x" + cd.hex(), "value": hex(val_eth)}, "latest"])
            batch_a = [to_checksum_address(a) for a in decode(["address[]"], bytes.fromhex(sim[2:]))[0]]
            rpc.send_tx(deployer, cd, value=val_eth, gas=25_000_000)
            rcd = sel_reg + encode(["address", "address", "address", "address[]", "bytes[]"], [compact_ep, leg_exec, claim_agg_lvc, batch_a, pks])
            rpc.send_tx(deployer, rcd, gas=25_000_000)
            accs_d.extend(batch_a)

        # Configure ArbOwner L1 price = l2BaseFee so NodeInterface returns exact Brotli-0 L1 calldata gas!
        prices = decode(
            ["uint256", "uint256", "uint256", "uint256", "uint256", "uint256"],
            rpc.eth_call(bn.ARB_GAS_INFO, bn.selector("getPricesInWei()")),
        )
        l2_base_fee = max(int(prices[5]), 10**8)
        rpc.send_tx(bn.ARB_OWNER, bn.selector("setL1PricePerUnit(uint256)") + encode(["uint256"], [l2_base_fee]), gas=2_000_000)

        def est_l1(to_addr: str | None, data: bytes) -> int:
            if to_addr is None:
                res = rpc.eth_call(bn.NODE_INTERFACE, bn.selector("gasEstimateL1Component(address,bool,bytes)") + encode(["address", "bool", "bytes"], ["0x" + "00" * 20, True, data]))
            else:
                res = rpc.eth_call(bn.NODE_INTERFACE, bn.selector("gasEstimateL1Component(address,bool,bytes)") + encode(["address", "bool", "bytes"], [to_addr, False, data]))
            return int(decode(["uint64", "uint256", "uint256"], res)[0])

        exec_cd = l1.single_transfer_cd(l1.RECIPIENT, 1)
        hdr = (100_000_000, 1_000_000_000, 120_000, 21_000, 0)
        sel_batch = l1.selector(f"handleCompactBatch({l1.COMPACT_HDR_TYPE},address,bytes,bytes,address,uint8)")

        def get_seq(acc: str) -> int:
            raw = rpc.eth_call(compact_ep, l1.selector("getFastAccount(address)") + encode(["address"], [acc]))
            return int(decode(["uint192", "uint64"], raw)[1])

        def get_ch(acc: str, seq: int) -> bytes:
            raw = rpc.eth_call(
                compact_ep,
                l1.selector("getCompactUserOpHash(address,uint256,bytes32,uint32,uint32,uint64,uint64)")
                + encode(["address", "uint256", "bytes32", "uint32", "uint32", "uint64", "uint64"], [acc, seq, keccak(exec_cd), 120_000, 21_000, 100_000_000, 1_000_000_000]),
            )
            return raw[:32]

        def run_nitro_lvc1(n: int, slot: int) -> dict[str, Any]:
            seqs = [get_seq(accs_d[i]) for i in range(n)]
            rb = int(rpc.call("eth_getBalance", [l1.RECIPIENT, "latest"]), 16)
            items = [{"pk": keys[i]["pk"], "skHex": keys[i]["skHex"], "digest": "0x" + keccak(l1.USER_OP_TYPEHASH + get_ch(accs_d[i], seqs[i])).hex()} for i in range(n)]
            proof, pmeta = prove_koala_batch(items, slot)

            chunks = []
            tot_l2, tot_l1 = 0, 0
            for off in range(0, len(proof), CHUNK_BYTES):
                ic = l1.lvc1_chunk_initcode(proof[off : off + CHUNK_BYTES])
                l1_g = est_l1(None, ic)
                rc = rpc.send_tx(None, ic, gas=25_000_000)
                chunks.append(to_checksum_address(rc["contractAddress"]))
                gu = int(rc["gasUsed"], 16)
                gu_l1 = int(rc.get("gasUsedForL1", "0x0"), 16)
                tot_l2 += gu - gu_l1
                tot_l1 += l1_g

            locator = struct.pack(">IB", len(proof), len(chunks)) + b"".join(bytes.fromhex(a[2:]) for a in chunks)
            compact_b = l1.encode_compact_ops(accs_d[:n], [exec_cd] * n)
            cd = sel_batch + encode([l1.COMPACT_HDR_TYPE, "address", "bytes", "bytes", "address", "uint8"], [hdr, claim_agg_lvc, compact_b, locator, l1.BENEFICIARY, 0])
            l1_ex = est_l1(compact_ep, cd)
            rc_ex = rpc.send_tx(compact_ep, cd, gas=30_000_000)
            gu_ex = int(rc_ex["gasUsed"], 16)
            gu_l1_ex = int(rc_ex.get("gasUsedForL1", "0x0"), 16)
            l2_ex = gu_ex - gu_l1_ex
            tot_l2 += l2_ex
            tot_l1 += l1_ex

            assert int(rpc.call("eth_getBalance", [l1.RECIPIENT, "latest"]), 16) == rb + n
            for i in range(n):
                assert get_seq(accs_d[i]) == seqs[i] + 1
            return {
                "n": n, "mode": "Compact-D-LVC1", "txCount": len(chunks) + 1,
                "l2Gas": tot_l2, "l2GasPerOp": round(tot_l2 / n, 1),
                "execL2Gas": l2_ex, "stageL2Gas": tot_l2 - l2_ex,
                "l1Gas": tot_l1, "l1GasPerOp": round(tot_l1 / n, 1),
                "total1x": tot_l2 + tot_l1, "total20x": tot_l2 + 20 * tot_l1,
                **pmeta,
            }

        def run_nitro_inline(n: int, slot: int) -> dict[str, Any]:
            seqs = [get_seq(accs_d[i]) for i in range(n)]
            rb = int(rpc.call("eth_getBalance", [l1.RECIPIENT, "latest"]), 16)
            items = [{"pk": keys[i]["pk"], "skHex": keys[i]["skHex"], "digest": "0x" + keccak(l1.USER_OP_TYPEHASH + get_ch(accs_d[i], seqs[i])).hex()} for i in range(n)]
            proof, pmeta = prove_koala_batch(items, slot)
            compact_b = l1.encode_compact_ops(accs_d[:n], [exec_cd] * n)
            cd = sel_batch + encode([l1.COMPACT_HDR_TYPE, "address", "bytes", "bytes", "address", "uint8"], [hdr, claim_agg, compact_b, proof, l1.BENEFICIARY, 0])
            l1_g = est_l1(compact_ep, cd)
            rc = rpc.send_tx(compact_ep, cd, gas=25_000_000)
            gu = int(rc["gasUsed"], 16)
            gu_l1 = int(rc.get("gasUsedForL1", "0x0"), 16)
            l2_g = gu - gu_l1
            assert int(rpc.call("eth_getBalance", [l1.RECIPIENT, "latest"]), 16) == rb + n
            for i in range(n):
                assert get_seq(accs_d[i]) == seqs[i] + 1
            return {
                "n": n, "mode": "Compact-D-Inline-1tx", "txCount": 1,
                "l2Gas": l2_g, "l2GasPerOp": round(l2_g / n, 1),
                "l1Gas": l1_g, "l1GasPerOp": round(l1_g / n, 1),
                "total1x": l2_g + l1_g, "total20x": l2_g + 20 * l1_g,
                "calldataBytes": len(cd), **pmeta,
            }

        # Warm up all 256 accounts via slot=0
        print("[NITRO] Warming up 256 accounts (slot=0)...")
        run_nitro_lvc1(256, 0)

        res_inline: dict[str, Any] = {}
        res_lvc1: dict[str, Any] = {}
        slot = 1
        for n in [1, 8, 16]:
            try:
                r = run_nitro_inline(n, slot)
                res_inline[str(n)] = r
                print(f"[NITRO Inline] N={n:3d} | L2={r['l2Gas']:10,} | L1={r['l1Gas']:9,} | 1x={r['total1x']:10,} | 20x={r['total20x']:11,} | cd={r['calldataBytes']:,}B")
            except Exception as e:
                rpc.sync_nonce()
                res_inline[str(n)] = {"rejected": True, "error": str(e)}
                print(f"[NITRO Inline] N={n:3d} REJECTED: {e}")
            slot += 1

        for n in [16, 24, 32, 48, 64, 96, 128, 256]:
            r = run_nitro_lvc1(n, slot)
            res_lvc1[str(n)] = r
            slot += 1
            print(f"[NITRO LVC1  ] N={n:3d} | L2={r['l2Gas']:10,} ({r['l2GasPerOp']:7,.1f}/op) | L1={r['l1Gas']:9,} | 1x={r['total1x']:10,} | 20x={r['total20x']:11,}")

        return {"client": "nitro-node:v3.12.2-5f02f3f", "compactD_inline": res_inline, "compactD_lvc1": res_lvc1}
    finally:
        subprocess.run(["docker", "rm", "-f", container], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def main() -> None:
    keys = load_keys()
    if OUT_REPORT.exists():
        report: dict[str, Any] = json.loads(OUT_REPORT.read_text())
    else:
        report = {
            "scheme": "KoalaBear LeanVM + Keccak240 + WHIR GroupedLogUp (100-bit PQ, Pow28, EIP-170 <24KB, leanXMSS LOG_LIFETIME=32)",
            "chains": {},
        }
    if "osaka" not in report["chains"]:
        report["chains"]["osaka"] = bench_l1_fork("osaka", keys)
        OUT_REPORT.write_text(json.dumps(report, indent=2))
    if "amsterdam" not in report["chains"]:
        report["chains"]["amsterdam"] = bench_l1_fork("amsterdam", keys)
        OUT_REPORT.write_text(json.dumps(report, indent=2))
    if "opstack" not in report["chains"]:
        report["chains"]["opstack"] = bench_opstack(keys)
        OUT_REPORT.write_text(json.dumps(report, indent=2))
    if "nitro" not in report["chains"]:
        report["chains"]["nitro"] = bench_nitro(keys)
        OUT_REPORT.write_text(json.dumps(report, indent=2))
    print(f"\nSaved complete 4-chain real receipt report to {OUT_REPORT}")


if __name__ == "__main__":
    main()
