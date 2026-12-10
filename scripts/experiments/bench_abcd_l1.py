#!/usr/bin/env python3
"""Full Symmetric A/B/C/D Benchmark on Ethereum L1 (Anvil Osaka & Anvil Amsterdam)
for finalized `ethereum/lean-sphincs@164608f` (36 B PK, 5,646 B sig).

Executes ZERO-extrapolation real mined transactions for N = 1..8, 16, 32, 64, 128, 256:
  - Path A (Stock EP v0.9 Direct):
      * Solidity (upstream `LeanSphincs.sol` + stock `LeanSphincsValidator` vs optimized `LeanSphincsValidatorFast`)
      * Handrolled EVM (`LeanSphincsVerifierHandrolled` v4 + stock validator vs v5 inlined `LeanSphincsValidatorHandrolled`)
  - Path C (Symmetric Compact EP Fork Direct — `EntryPointCompactChunkAgg.handleCompactBatch(..., mode=1)`):
      * Solidity (`LeanSphincs.sol`)
      * Handrolled EVM (`LeanSphincsVerifierHandrolled`)
  - EP Fork Overhead Decomposition (B vs Minimal Claim-Only vs Compact D, clearly labeled as EP-only decomposition)
  - Real `LVO1` Proof Delivery Costs (Inline calldata floor + EIP-7825 cap check; Code Storage `LVC1` real `CREATE` deployments)
  - One-time setup costs (verifier/EP deploy, `setFastCredential`, `depositFast`)
"""

from __future__ import annotations

import json
import socket
import subprocess
import time
from pathlib import Path
from typing import Any

import requests
from eth_abi import decode, encode
from eth_account import Account
from eth_utils import keccak, to_checksum_address

ROOT = Path(__file__).resolve().parents[2]
PROVER_BIN = ROOT / "tools/leanvm-144b-prover/target/release/leanvm-144b-prover"
KEYS_CACHE = Path("/tmp/keys512.json")

ANVIL_DEV_PK = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
RECIPIENT = "0x000000000000000000000000000000000000dEaD"
BENEFICIARY = "0x000000000000000000000000000000000000bEEF"
SINGLE_MODE = b"\x00" * 32
PROFILE = bytes.fromhex("4c0201")
MODE_DIRECT = b"\x00"
MODE_COMPACT = b"\x02"
USER_OP_TYPEHASH = keccak(text="LeanSphincsUserOperationV2(bytes32 userOpHash)")
PACKED_OP_TYPE = "(address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes)"
COMPACT_HDR_TYPE = "(uint64,uint64,uint32,uint32,uint8)"
USER_OPS_PER_AGG_TYPE = f"({PACKED_OP_TYPE}[],address,bytes)"
CLAIM_BATCH_TYPE = f"({PACKED_OP_TYPE}[],address,bytes)"

EIP7825_TX_GAS_CAP = 16_777_216
NS = [1, 2, 3, 4, 5, 6, 7, 8, 16, 32, 64, 128, 256]
CHUNK_BYTES = 24_575

DEFAULT_CALL_GAS = 80_000
DEFAULT_PVG = 21_000
MAX_PRIO = 1_000_000_000
MAX_FEE = 100_000_000_000


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def load_artifact(rel: str) -> dict[str, Any]:
    p = Path(rel)
    if p.is_absolute():
        return json.loads(p.read_text())
    return json.loads((ROOT / "out" / rel).read_text())


def selector(sig: str) -> bytes:
    return keccak(text=sig)[:4]


def pack_u128_pair(hi: int, lo: int) -> bytes:
    return ((hi << 128) | lo).to_bytes(32, "big")


def single_transfer_cd(to: str, value: int) -> bytes:
    exec_data = bytes.fromhex(to[2:]) + value.to_bytes(32, "big")
    return selector("execute(bytes32,bytes)") + encode(["bytes32", "bytes"], [SINGLE_MODE, exec_data])


def count_bytes(data: bytes) -> tuple[int, int]:
    z = data.count(0)
    return z, len(data) - z


def floor_gas(data: bytes, hardfork: str) -> int:
    z, nz = count_bytes(data)
    if hardfork == "amsterdam":
        return 21_000 + 15 * z + 60 * nz
    return 21_000 + 10 * z + 40 * nz


def lvc1_chunk_initcode(payload: bytes) -> bytes:
    runtime = b"\x00" + payload
    n = len(runtime)
    return bytes([0x61, (n >> 8) & 0xFF, n & 0xFF, 0x80, 0x60, 0x0B, 0x5F, 0x39, 0x5F, 0xF3, 0x00]) + runtime


def encode_compact_ops(senders: list[str], calldatas: list[bytes]) -> bytes:
    out = bytearray(len(senders).to_bytes(2, "big"))
    for s, cd in zip(senders, calldatas):
        out.append(0x01)  # OP_FLAG_FAST_REGISTRY
        out.extend(bytes.fromhex(s[2:]))
        out.extend(len(cd).to_bytes(2, "big"))
        out.extend(cd)
    return bytes(out)


def sign_batch(items: list[dict[str, str]]) -> list[dict[str, str]]:
    out = subprocess.check_output([str(PROVER_BIN), "sign"], input=json.dumps(items).encode())
    return json.loads(out)


class Rpc:
    def __init__(self, url: str, pk: str, default_deploy_gas: int = 16_000_000):
        self.url = url
        self.acct = Account.from_key(pk)
        self.addr = self.acct.address
        self.sess = requests.Session()
        self.id = 0
        self.chain_id = int(self.call("eth_chainId", []), 16)
        self.nonce = int(self.call("eth_getTransactionCount", [self.addr, "pending"]), 16)
        self.default_deploy_gas = default_deploy_gas

    def call(self, method: str, params: list[Any]) -> Any:
        self.id += 1
        r = self.sess.post(
            self.url,
            json={"jsonrpc": "2.0", "id": self.id, "method": method, "params": params},
            timeout=120,
        ).json()
        if "error" in r:
            raise RuntimeError(f"RPC {method} error: {r['error']}")
        return r["result"]

    def sync_nonce(self) -> None:
        self.nonce = int(self.call("eth_getTransactionCount", [self.addr, "latest"]), 16)

    def eth_call(self, to: str, data: bytes) -> bytes:
        res = self.call("eth_call", [{"to": to, "data": "0x" + data.hex()}, "latest"])
        return bytes.fromhex(res[2:])

    def balance(self, addr: str) -> int:
        return int(self.call("eth_getBalance", [addr, "latest"]), 16)

    def send_tx(self, to: str | None, data: bytes, value: int = 0, gas: int = 16_500_000, allow_revert: bool = False) -> dict[str, Any]:
        tx: dict[str, Any] = {
            "chainId": self.chain_id,
            "nonce": self.nonce,
            "gas": gas,
            "maxFeePerGas": MAX_FEE,
            "maxPriorityFeePerGas": MAX_PRIO,
            "value": value,
            "data": data,
            "type": 2,
        }
        if to is not None:
            tx["to"] = to_checksum_address(to)
        signed = self.acct.sign_transaction(tx)
        tx_hash = self.call("eth_sendRawTransaction", ["0x" + signed.raw_transaction.hex()])
        self.nonce += 1
        for _ in range(400):
            rcpt = self.call("eth_getTransactionReceipt", [tx_hash])
            if rcpt is not None:
                if not allow_revert and int(rcpt["status"], 16) != 1:
                    raise RuntimeError(f"tx reverted: {tx_hash} gasUsed={int(rcpt['gasUsed'],16)}")
                return rcpt
            time.sleep(0.025)
        raise RuntimeError(f"timeout waiting for {tx_hash}")

    def deploy(self, artifact: dict[str, Any], ctor_args: bytes = b"", gas: int | None = None) -> tuple[str, int]:
        bc = bytes.fromhex(artifact["bytecode"]["object"].removeprefix("0x")) + ctor_args
        rcpt = self.send_tx(None, bc, gas=gas if gas is not None else self.default_deploy_gas)
        return to_checksum_address(rcpt["contractAddress"]), int(rcpt["gasUsed"], 16)


def get_nonce(rpc: Rpc, ep: str, acc: str) -> int:
    data = selector("getNonce(address,uint192)") + encode(["address", "uint192"], [acc, 0])
    return int.from_bytes(rpc.eth_call(ep, data), "big")


def get_fast_seq(rpc: Rpc, ep: str, acc: str) -> int:
    data = selector("getFastAccount(address)") + encode(["address"], [acc])
    res = rpc.eth_call(ep, data)
    _, seq0 = decode(["uint192", "uint64"], res)
    return int(seq0)


def get_userop_hash(rpc: Rpc, ep: str, op: tuple) -> bytes:
    data = selector(f"getUserOpHash({PACKED_OP_TYPE})") + encode([PACKED_OP_TYPE], [op])
    return rpc.eth_call(ep, data)


def get_compact_hash(rpc: Rpc, ep: str, sender: str, nonce: int, cd: bytes) -> bytes:
    data = selector("getCompactUserOpHash(address,uint256,bytes32,uint32,uint32,uint64,uint64)") + encode(
        ["address", "uint256", "bytes32", "uint32", "uint32", "uint64", "uint64"],
        [sender, nonce, keccak(cd), DEFAULT_CALL_GAS, DEFAULT_PVG, MAX_PRIO, MAX_FEE],
    )
    return rpc.eth_call(ep, data)


def deploy_stock_accounts(rpc: Rpc, deployer: str, ep: str, k_impl: str, validator: str, keys: list[dict[str, str]], count: int, hardfork: str) -> list[str]:
    sel = selector("deployStockBatch(address,address,address,bytes[],uint256,uint256)")
    accs: list[str] = []
    # Amsterdam EIP-8037 cold account creation costs ~1.5M/acc -> use batch size 6 on amsterdam, 16 on osaka
    bsz = 6 if hardfork == "amsterdam" else 16
    for start in range(0, count, bsz):
        pks = [bytes.fromhex(keys[i]["pk"][2:]) for i in range(start, min(start + bsz, count))]
        n_b = len(pks)
        cd = sel + encode(["address", "address", "address", "bytes[]", "uint256", "uint256"], [ep, k_impl, validator, pks, 10**16, 5 * 10**17])
        # Simulate first with eth_call (with value!) or derive from CREATE2? No — call eth_call from self.addr with exact value to read returned addresses, then send_tx!
        sim_hex = rpc.call(
            "eth_call",
            [{"from": rpc.addr, "to": deployer, "data": "0x" + cd.hex(), "value": hex(n_b * (10**16 + 5 * 10**17))}, "latest"],
        )
        batch_accs = [to_checksum_address(a) for a in decode(["address[]"], bytes.fromhex(sim_hex[2:]))[0]]
        rpc.send_tx(deployer, cd, value=n_b * (10**16 + 5 * 10**17), gas=rpc.default_deploy_gas)
        accs.extend(batch_accs)
    return accs


def deploy_compact_accounts(
    rpc: Rpc,
    deployer: str,
    forked_ep: str,
    k_impl: str,
    val_addr: str,
    leg_exec: str,
    authorities: list[str],
    keys: list[dict[str, str]],
    count: int,
    hardfork: str,
) -> list[str]:
    sel = selector("deployForkedBatch(address,address,address,address,address,bytes[],uint256,uint256,uint256)")
    reg_sel = selector("registerFastAuthorityBatch(address,address,address,address[],bytes[])")
    accs: list[str] = []
    bsz = 4 if hardfork == "amsterdam" else 12
    for start in range(0, count, bsz):
        pks = [bytes.fromhex(keys[i]["pk"][2:]) for i in range(start, min(start + bsz, count))]
        n_b = len(pks)
        val_eth = n_b * (10**16 + 5 * 10**17)
        cd = sel + encode(
            ["address", "address", "address", "address", "address", "bytes[]", "uint256", "uint256", "uint256"],
            [forked_ep, k_impl, val_addr, authorities[0], leg_exec, pks, 10**16, 0, 5 * 10**17],
        )
        sim_hex = rpc.call("eth_call", [{"from": rpc.addr, "to": deployer, "data": "0x" + cd.hex(), "value": hex(val_eth)}, "latest"])
        batch_accs = [to_checksum_address(a) for a in decode(["address[]"], bytes.fromhex(sim_hex[2:]))[0]]
        rpc.send_tx(deployer, cd, value=val_eth, gas=rpc.default_deploy_gas)
        for extra_auth in authorities[1:]:
            rcd = reg_sel + encode(["address", "address", "address", "address[]", "bytes[]"], [forked_ep, leg_exec, extra_auth, batch_accs, pks])
            rpc.send_tx(deployer, rcd, gas=rpc.default_deploy_gas)
        accs.extend(batch_accs)
    return accs


def run_path_a(
    rpc: Rpc,
    ep: str,
    accounts: list[str],
    keys: list[dict[str, str]],
    n: int,
    max_per_tx: int,
    hardfork: str,
) -> dict[str, Any]:
    exec_cd = single_transfer_cd(RECIPIENT, 1)
    nonces_before = [get_nonce(rpc, ep, accounts[i]) for i in range(n)]
    recip_before = rpc.balance(RECIPIENT)

    ops_dummy = []
    sign_reqs = []
    for i in range(n):
        op_d = (
            accounts[i],
            nonces_before[i],
            b"",
            exec_cd,
            pack_u128_pair(300_000, DEFAULT_CALL_GAS),
            DEFAULT_PVG,
            pack_u128_pair(MAX_PRIO, MAX_FEE),
            b"",
            b"",
        )
        uoh = get_userop_hash(rpc, ep, op_d)
        digest = keccak(USER_OP_TYPEHASH + uoh)
        ops_dummy.append(op_d)
        sign_reqs.append({"sk": keys[i]["sk"], "digest": "0x" + digest.hex()})

    signed = sign_batch(sign_reqs)
    ops_real = []
    for i in range(n):
        pk_b = bytes.fromhex(keys[i]["pk"][2:])
        sig_b = bytes.fromhex(signed[i]["sig"][2:])
        ops_real.append((*ops_dummy[i][:8], PROFILE + MODE_DIRECT + pk_b + sig_b))

    sel = selector(f"handleOps({PACKED_OP_TYPE}[],address)")
    total_gas = 0
    total_floor = 0
    total_cd = 0
    tx_recs = []
    for start in range(0, n, max_per_tx):
        chunk = ops_real[start : start + max_per_tx]
        cd = sel + encode([f"{PACKED_OP_TYPE}[]", "address"], [chunk, BENEFICIARY])
        fg = floor_gas(cd, hardfork)
        rcpt = rpc.send_tx(ep, cd, gas=EIP7825_TX_GAS_CAP - 10_000)
        gu = int(rcpt["gasUsed"], 16)
        total_gas += gu
        total_floor += fg
        total_cd += len(cd)
        tx_recs.append({
            "ops": len(chunk),
            "txHash": rcpt["transactionHash"],
            "gasUsed": gu,
            "floorGas": fg,
            "floorBound": gu == fg,
            "calldataBytes": len(cd),
        })

    assert rpc.balance(RECIPIENT) == recip_before + n, "recipient mismatch"
    for i in range(n):
        assert get_nonce(rpc, ep, accounts[i]) == nonces_before[i] + 1, f"nonce mismatch {i}"

    return {
        "n": n,
        "txCount": len(tx_recs),
        "totalGas": total_gas,
        "gasPerOp": round(total_gas / n, 1),
        "totalFloorGas": total_floor,
        "floorBoundAllTxs": all(t["floorBound"] for t in tx_recs),
        "totalCalldataBytes": total_cd,
        "txs": tx_recs,
    }


def run_path_c(
    rpc: Rpc,
    forked_ep: str,
    direct_verifier: str,
    accounts: list[str],
    keys: list[dict[str, str]],
    n: int,
    max_per_tx: int,
    hardfork: str,
) -> dict[str, Any]:
    exec_cd = single_transfer_cd(RECIPIENT, 1)
    seqs_before = [get_fast_seq(rpc, forked_ep, accounts[i]) for i in range(n)]
    recip_before = rpc.balance(RECIPIENT)

    sign_reqs = []
    for i in range(n):
        ch = get_compact_hash(rpc, forked_ep, accounts[i], seqs_before[i], exec_cd)
        digest = keccak(USER_OP_TYPEHASH + ch)
        sign_reqs.append({"sk": keys[i]["sk"], "digest": "0x" + digest.hex()})
    signed = sign_batch(sign_reqs)
    sigs = [bytes.fromhex(s["sig"][2:]) for s in signed]

    hdr = (MAX_PRIO, MAX_FEE, DEFAULT_CALL_GAS, DEFAULT_PVG, 0)
    sel = selector(f"handleCompactBatch({COMPACT_HDR_TYPE},address,bytes,bytes,address,uint8)")
    total_gas = 0
    total_floor = 0
    total_cd = 0
    tx_recs = []
    for start in range(0, n, max_per_tx):
        end = min(start + max_per_tx, n)
        sub_accs = accounts[start:end]
        sub_cds = [exec_cd] * (end - start)
        compact_bytes = encode_compact_ops(sub_accs, sub_cds)
        packed_sigs = b"".join(sigs[start:end])
        cd = sel + encode(
            [COMPACT_HDR_TYPE, "address", "bytes", "bytes", "address", "uint8"],
            [hdr, direct_verifier, compact_bytes, packed_sigs, BENEFICIARY, 1],
        )
        fg = floor_gas(cd, hardfork)
        rcpt = rpc.send_tx(forked_ep, cd, gas=EIP7825_TX_GAS_CAP - 10_000)
        gu = int(rcpt["gasUsed"], 16)
        total_gas += gu
        total_floor += fg
        total_cd += len(cd)
        tx_recs.append({
            "ops": end - start,
            "txHash": rcpt["transactionHash"],
            "gasUsed": gu,
            "floorGas": fg,
            "floorBound": gu == fg,
            "calldataBytes": len(cd),
        })

    assert rpc.balance(RECIPIENT) == recip_before + n, "recipient mismatch"
    for i in range(n):
        assert get_fast_seq(rpc, forked_ep, accounts[i]) == seqs_before[i] + 1, f"seq mismatch {i}"

    return {
        "n": n,
        "txCount": len(tx_recs),
        "totalGas": total_gas,
        "gasPerOp": round(total_gas / n, 1),
        "totalFloorGas": total_floor,
        "floorBoundAllTxs": all(t["floorBound"] for t in tx_recs),
        "totalCalldataBytes": total_cd,
        "txs": tx_recs,
    }


def run_fork_decomposition(
    rpc: Rpc,
    stock_ep: str,
    claim_ep: str,
    compact_ep: str,
    k_impl_stock: str,
    k_impl_claim: str,
    k_impl_compact: str,
    deployer: str,
    leg_exec: str,
    hr_addr: str,
    keys: list[dict[str, str]],
    hardfork: str,
) -> dict[str, Any]:
    """EP-only overhead waterfall (neutral zero-cost mock aggregate verifier) at N = 1, 8, 64:
       Stock B (`handleAggregatedOps`) -> Minimal Claim-Only (`handleClaimAggregatedOps`) ->
       Compact D (per-op events=1) -> Compact D (batch event=0).
       Strictly labeled as EP-overhead decomposition (NOT a real proof break-even!).
    """
    # Deploy a minimal always-true ILeanSphincsAggregateVerifier (8 bytes runtime: PUSH1 1; PUSH0; MSTORE; PUSH1 32; PUSH0; RETURN)
    always_true_rt = bytes.fromhex("60015f5260205ff3")
    n_rt = len(always_true_rt)
    init = bytes([0x60, n_rt, 0x80, 0x60, 0x0A, 0x5F, 0x39, 0x5F, 0xF3, 0x00]) + always_true_rt
    rcpt = rpc.send_tx(None, init, gas=500_000)
    noop_ver = to_checksum_address(rcpt["contractAddress"])

    stock_agg_art = load_artifact("LeanSphincsAggregator.sol/LeanSphincsAggregator.json")
    claim_agg_art = load_artifact("LeanSphincsClaimAggregator.sol/LeanSphincsClaimAggregator.json")
    val_art = load_artifact("LeanSphincsValidator.sol/LeanSphincsValidator.json")
    claim_val_art = load_artifact("LeanSphincsClaimValidator.sol/LeanSphincsClaimValidator.json")

    stock_agg, _ = rpc.deploy(stock_agg_art, encode(["address", "address", "address"], [stock_ep, hr_addr, noop_ver]))
    claim_agg_min, _ = rpc.deploy(claim_agg_art, encode(["address"], [noop_ver]))
    claim_agg_cmp, _ = rpc.deploy(claim_agg_art, encode(["address"], [noop_ver]))

    stock_val, _ = rpc.deploy(val_art, encode(["address", "address"], [hr_addr, stock_agg]))
    claim_val_min, _ = rpc.deploy(claim_val_art, encode(["address", "address", "address"], [claim_ep, hr_addr, claim_agg_min]))
    claim_val_cmp, _ = rpc.deploy(claim_val_art, encode(["address", "address", "address"], [compact_ep, hr_addr, claim_agg_cmp]))

    # Deploy 64 accounts per EP
    accs_b = deploy_stock_accounts(rpc, deployer, stock_ep, k_impl_stock, stock_val, keys, 64, hardfork)
    accs_min = deploy_stock_accounts(rpc, deployer, claim_ep, k_impl_claim, claim_val_min, keys, 64, hardfork)
    accs_cmp = deploy_compact_accounts(rpc, deployer, compact_ep, k_impl_compact, claim_val_cmp, leg_exec, [claim_agg_cmp], keys, 64, hardfork)

    exec_cd = single_transfer_cd(RECIPIENT, 1)
    # Warm up nonce 0 -> 1 on all 64 accounts so measurements are pure steady-state!
    def run_b(n: int) -> dict[str, Any]:
        ops = []
        for i in range(n):
            pk_b = bytes.fromhex(keys[i]["pk"][2:])
            nonce = get_nonce(rpc, stock_ep, accs_b[i])
            ops.append((
                accs_b[i], nonce, b"", exec_cd,
                pack_u128_pair(300_000, DEFAULT_CALL_GAS), DEFAULT_PVG,
                pack_u128_pair(MAX_PRIO, MAX_FEE), b"",
                PROFILE + MODE_COMPACT + pk_b,
            ))
        sel = selector(f"handleAggregatedOps({USER_OPS_PER_AGG_TYPE}[],address)")
        cd = sel + encode([f"{USER_OPS_PER_AGG_TYPE}[]", "address"], [[(ops, stock_agg, b"\x01")], BENEFICIARY])
        r = rpc.send_tx(stock_ep, cd, gas=EIP7825_TX_GAS_CAP - 10_000)
        return {"gasUsed": int(r["gasUsed"], 16), "floorGas": floor_gas(cd, hardfork), "calldataBytes": len(cd)}

    def run_min_claim(n: int) -> dict[str, Any]:
        ops = []
        for i in range(n):
            nonce = get_nonce(rpc, claim_ep, accs_min[i])
            ops.append((
                accs_min[i], nonce, b"", exec_cd,
                pack_u128_pair(300_000, DEFAULT_CALL_GAS), DEFAULT_PVG,
                pack_u128_pair(MAX_PRIO, MAX_FEE), b"",
                b"",
            ))
        sel = selector(f"handleClaimAggregatedOps({CLAIM_BATCH_TYPE}[],address)")
        cd = sel + encode([f"{CLAIM_BATCH_TYPE}[]", "address"], [[(ops, claim_agg_min, b"\x01")], BENEFICIARY])
        r = rpc.send_tx(claim_ep, cd, gas=EIP7825_TX_GAS_CAP - 10_000)
        return {"gasUsed": int(r["gasUsed"], 16), "floorGas": floor_gas(cd, hardfork), "calldataBytes": len(cd)}

    def run_compact_d(n: int, batch_flags: int) -> dict[str, Any]:
        hdr = (MAX_PRIO, MAX_FEE, DEFAULT_CALL_GAS, DEFAULT_PVG, batch_flags)
        compact_b = encode_compact_ops(accs_cmp[:n], [exec_cd] * n)
        sel = selector(f"handleCompactBatch({COMPACT_HDR_TYPE},address,bytes,bytes,address,uint8)")
        cd = sel + encode(
            [COMPACT_HDR_TYPE, "address", "bytes", "bytes", "address", "uint8"],
            [hdr, claim_agg_cmp, compact_b, b"\x01", BENEFICIARY, 0],
        )
        r = rpc.send_tx(compact_ep, cd, gas=EIP7825_TX_GAS_CAP - 10_000)
        return {"gasUsed": int(r["gasUsed"], 16), "floorGas": floor_gas(cd, hardfork), "calldataBytes": len(cd)}

    # Warm-up pass (nonce 0 -> 1)
    run_b(64)
    run_min_claim(64)
    run_compact_d(64, 0)

    out: dict[str, Any] = {}
    for n in (1, 8, 64):
        rb = run_b(n)
        rm = run_min_claim(n)
        rc_ev1 = run_compact_d(n, 1)
        rc_ev0 = run_compact_d(n, 0)
        out[str(n)] = {
            "stockB_epOnly": rb,
            "minimalClaimOnly_epOnly": rm,
            "compactD_perOpEvents_epOnly": rc_ev1,
            "compactD_batchEvent_epOnly": rc_ev0,
            "delta_claimOnly_vs_stockB": rm["gasUsed"] - rb["gasUsed"],
            "delta_compactPerOp_vs_claimOnly": rc_ev1["gasUsed"] - rm["gasUsed"],
            "delta_batchEvent_vs_perOpEvent": rc_ev0["gasUsed"] - rc_ev1["gasUsed"],
            "delta_compactD_vs_stockB_total": rc_ev0["gasUsed"] - rb["gasUsed"],
        }
    return out


def measure_l1_proof_delivery(rpc: Rpc, keys: list[dict[str, str]], hardfork: str) -> dict[str, Any]:
    """Measures real `LVO1` proof delivery costs on L1 (Osaka / Amsterdam) for N=8 and N=256:
       - Inline calldata: real signed tx sent with full `LVO1` proof bytes (calldata floor + acceptance under 16.78M)
       - Code storage (`LVC1`): all real `CREATE` chunk deployment txs summed
    """
    out: dict[str, Any] = {}
    # Deploy minimal sink contract (STOP) to verify real signed tx acceptance & exact floor gas on L1
    sink_rcpt = rpc.send_tx(None, bytes.fromhex("60018060095f395ff300"), gas=rpc.default_deploy_gas)
    sink = to_checksum_address(sink_rcpt["contractAddress"])

    for n in (8, 256):
        items = [{"sk": keys[i]["sk"], "digest": "0x" + (i + 1).to_bytes(32, "big").hex()} for i in range(n)]
        sigs = sign_batch(items)
        pr = json.loads(subprocess.check_output([str(PROVER_BIN), "prove-lvo1", "4"], input=json.dumps(sigs).encode()))
        proof = bytes.fromhex(pr["proof"][2:])
        z, nz = count_bytes(proof)

        # 1) Inline calldata: send full real LVO1 proof in a single signed tx on L1!
        inline_fg = floor_gas(proof, hardfork)
        inline_status: dict[str, Any]
        try:
            rcpt = rpc.send_tx(sink, proof, gas=EIP7825_TX_GAS_CAP - 10_000)
            inline_status = {
                "submitted": True,
                "txHash": rcpt["transactionHash"],
                "txInputBytes": len(proof),
                "zeros": z,
                "nonzeros": nz,
                "calldataFloorGas": inline_fg,
                "sinkReceiptGas": int(rcpt["gasUsed"], 16),
                "remainingUnderEIP7825": EIP7825_TX_GAS_CAP - int(rcpt["gasUsed"], 16),
            }
        except Exception as e:
            rpc.sync_nonce()
            inline_status = {
                "submitted": False,
                "error": str(e),
                "txInputBytes": len(proof),
                "zeros": z,
                "nonzeros": nz,
                "calldataFloorGas": inline_fg,
            }

        # 2) Code storage (LVC1): deploy real 24,575B chunks on Osaka, or 9,500B chunks on Amsterdam (EIP-8037 state gas ~1,550/B -> 9,500B ~15.1M < 16.78M EIP-7825)
        ch_sz = 9_500 if hardfork == "amsterdam" else CHUNK_BYTES
        chunks = [proof[i : i + ch_sz] for i in range(0, len(proof), ch_sz)]
        lvc1_gas = 0
        lvc1_txs = []
        for idx, ch in enumerate(chunks):
            init = lvc1_chunk_initcode(ch)
            rcpt = rpc.send_tx(None, init, gas=rpc.default_deploy_gas)
            gu = int(rcpt["gasUsed"], 16)
            lvc1_gas += gu
            lvc1_txs.append({"chunkIndex": idx, "bytes": len(ch), "gasUsed": gu, "txHash": rcpt["transactionHash"]})

        out[str(n)] = {
            "proofBytes": len(proof),
            "proveMs": pr["proveMs"],
            "augmentMs": pr["augmentMs"],
            "inlineDelivery": inline_status,
            "lvc1CodeStorage": {
                "chunkSizeBytes": ch_sz,
                "chunkCount": len(chunks),
                "totalDeployGas": lvc1_gas,
                "txs": lvc1_txs,
            },
        }
    return out


def bench_fork(hardfork: str, keys: list[dict[str, str]]) -> dict[str, Any]:
    port = free_port()
    proc = subprocess.Popen(
        ["anvil", "--port", str(port), "--hardfork", hardfork, "--gas-limit", "60000000", "--silent"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    time.sleep(1.0)
    try:
        rpc = Rpc(f"http://127.0.0.1:{port}", ANVIL_DEV_PK, default_deploy_gas=50_000_000 if hardfork == "amsterdam" else 16_000_000)
        # Pre-fund RECIPIENT so steady-state 1-wei transfers don't hit EIP-8037 NEWACCOUNT (~131k state gas) on op 0
        rpc.send_tx(RECIPIENT, b"", value=1, gas=500_000)
        sol_art = load_artifact(str(ROOT / "dependencies/lean-sphincs-0.1.0-164608f/evm/out/LeanSphincs.sol/LeanSphincs.json"))
        hr_art = load_artifact("LeanSphincsVerifierHandrolled.sol/LeanSphincsVerifierHandrolled.json")
        val_art = load_artifact("LeanSphincsValidator.sol/LeanSphincsValidator.json")
        val_fast_art = load_artifact("LeanSphincsValidatorFast.sol/LeanSphincsValidatorFast.json")
        val_hr_art = load_artifact("LeanSphincsValidatorHandrolled.sol/LeanSphincsValidatorHandrolled.json")
        ep_art = load_artifact("EntryPoint.sol/EntryPoint.json")
        claim_ep_art = load_artifact("EntryPointClaimAgg.sol/EntryPointClaimAgg.json")
        compact_ep_art = load_artifact("EntryPointCompactChunkAgg.sol/EntryPointCompactChunkAgg.json")
        k_art = load_artifact("KernelUUPS.sol/KernelUUPS.json")
        batch_art = load_artifact("BatchKernelDeployer.sol/BatchKernelDeployer.json")
        leg_art = load_artifact("MigrationTestHelpers.sol/LegacyExecutor.json")

        sol_ver, g_sol = rpc.deploy(sol_art)
        hr_ver, g_hr = rpc.deploy(hr_art)
        stock_ep, g_ep = rpc.deploy(ep_art)
        claim_ep, g_cep = rpc.deploy(claim_ep_art)
        compact_ep, g_fep = rpc.deploy(compact_ep_art)

        k_impl_stock, _ = rpc.deploy(k_art, encode(["address"], [stock_ep]))
        k_impl_claim, _ = rpc.deploy(k_art, encode(["address"], [claim_ep]))
        k_impl_compact, _ = rpc.deploy(k_art, encode(["address"], [compact_ep]))
        deployer, _ = rpc.deploy(batch_art)
        leg_exec, _ = rpc.deploy(leg_art)

        val_sol_orig, g_vso = rpc.deploy(val_art, encode(["address", "address"], [sol_ver, "0x" + "00" * 20]))
        val_sol_fast, g_vsf = rpc.deploy(val_fast_art, encode(["address", "address"], [sol_ver, "0x" + "00" * 20]))
        val_hr_v4, g_vh4 = rpc.deploy(val_art, encode(["address", "address"], [hr_ver, "0x" + "00" * 20]))
        val_hr_v5, g_vh5 = rpc.deploy(val_hr_art, encode(["address"], ["0x" + "00" * 20]))

        # Measure single-account one-time compact setup (`setFastCredential` + `depositFast`)
        pk0 = bytes.fromhex(keys[0]["pk"][2:])
        r_dep = rpc.send_tx(compact_ep, selector("depositFast(address)") + encode(["address"], [rpc.addr]), value=10**16, gas=500_000)
        r_cred = rpc.send_tx(
            compact_ep,
            selector("setFastCredential(address,bytes32,bytes4)") + encode(["address", "bytes32", "bytes4"], [hr_ver, pk0[:32], pk0[32:36]]),
            gas=500_000,
        )

        setup_costs = {
            "deploy_LeanSphincs_sol": g_sol,
            "deploy_LeanSphincsVerifierHandrolled_v4": g_hr,
            "deploy_LeanSphincsValidator_stock": g_vso,
            "deploy_LeanSphincsValidatorFast": g_vsf,
            "deploy_LeanSphincsValidatorHandrolled_v5_inlined": g_vh5,
            "deploy_EntryPoint_v09": g_ep,
            "deploy_EntryPointClaimAgg": g_cep,
            "deploy_EntryPointCompactChunkAgg": g_fep,
            "account_depositFast_cold": int(r_dep["gasUsed"], 16),
            "account_setFastCredential_36B_cold": int(r_cred["gasUsed"], 16),
        }

        # Max ops per single tx under EIP-7825 (16,777,216 gas/tx):
        # Osaka: A ~235k-242k/op -> 68/tx; C ~226k/op -> 72/tx
        # Amsterdam (EIP-7976 64 gas/byte): A ~405.5k/op -> 41/tx (16.65M); C ~374.6k/op -> 44/tx (16.50M)
        max_a = 41 if hardfork == "amsterdam" else 68
        max_c = 44 if hardfork == "amsterdam" else 72

        print(f"\n=== [{hardfork.upper()}] Deploying 256 accounts for Path A (Solidity opt & Handrolled v5) + Path C ===")
        accs_a_sol = deploy_stock_accounts(rpc, deployer, stock_ep, k_impl_stock, val_sol_fast, keys, 256, hardfork)
        accs_a_hr = deploy_stock_accounts(rpc, deployer, stock_ep, k_impl_stock, val_hr_v5, keys, 256, hardfork)
        # Also deploy 8 accounts for before-optimization comparison (A_sol_before, A_hr_v4_before)
        accs_a_sol_bef = deploy_stock_accounts(rpc, deployer, stock_ep, k_impl_stock, val_sol_orig, keys, 8, hardfork)
        accs_a_hr_bef = deploy_stock_accounts(rpc, deployer, stock_ep, k_impl_stock, val_hr_v4, keys, 8, hardfork)

        # Deploy 256 compact accounts registered for BOTH sol_ver and hr_ver (Path C)
        accs_c = deploy_compact_accounts(
            rpc, deployer, compact_ep, k_impl_compact, val_hr_v5, leg_exec, [sol_ver, hr_ver], keys, 256, hardfork
        )

        # Warm up nonce 0 -> 1 on all 256 accounts (cold SSTORE needs smaller chunk under EIP-7825)
        warm_max = 30 if hardfork == "amsterdam" else 50
        print(f"[{hardfork.upper()}] Warming up accounts (nonce 0 -> 1)...")
        run_path_a(rpc, stock_ep, accs_a_sol, keys, 256, warm_max, hardfork)
        run_path_a(rpc, stock_ep, accs_a_hr, keys, 256, warm_max, hardfork)
        run_path_a(rpc, stock_ep, accs_a_sol_bef, keys, 8, warm_max, hardfork)
        run_path_a(rpc, stock_ep, accs_a_hr_bef, keys, 8, warm_max, hardfork)
        run_path_c(rpc, compact_ep, hr_ver, accs_c, keys, 256, warm_max, hardfork)

        res_a_sol: dict[str, Any] = {}
        res_a_hr: dict[str, Any] = {}
        res_a_sol_bef: dict[str, Any] = {}
        res_a_hr_bef: dict[str, Any] = {}
        res_c_sol: dict[str, Any] = {}
        res_c_hr: dict[str, Any] = {}

        for n in NS:
            res_a_sol[str(n)] = run_path_a(rpc, stock_ep, accs_a_sol, keys, n, max_a, hardfork)
            res_a_hr[str(n)] = run_path_a(rpc, stock_ep, accs_a_hr, keys, n, max_a, hardfork)
            res_c_sol[str(n)] = run_path_c(rpc, compact_ep, sol_ver, accs_c, keys, n, max_c, hardfork)
            res_c_hr[str(n)] = run_path_c(rpc, compact_ep, hr_ver, accs_c, keys, n, max_c, hardfork)
            if n <= 8:
                res_a_sol_bef[str(n)] = run_path_a(rpc, stock_ep, accs_a_sol_bef, keys, n, max_a, hardfork)
                res_a_hr_bef[str(n)] = run_path_a(rpc, stock_ep, accs_a_hr_bef, keys, n, max_a, hardfork)
            print(
                f"[{hardfork.upper()}] N={n:3d} | A_sol={res_a_sol[str(n)]['totalGas']:10,} A_hr5={res_a_hr[str(n)]['totalGas']:10,} "
                f"| C_sol={res_c_sol[str(n)]['totalGas']:10,} C_hr={res_c_hr[str(n)]['totalGas']:10,} "
                f"| C_hr vs A_hr5: {res_c_hr[str(n)]['totalGas'] - res_a_hr[str(n)]['totalGas']:+,} "
                f"({100*(res_c_hr[str(n)]['totalGas'] - res_a_hr[str(n)]['totalGas'])/res_a_hr[str(n)]['totalGas']:+.2f}%)"
            )

        print(f"[{hardfork.upper()}] Running EP fork overhead decomposition (N=1, 8, 64)...")
        decomp = run_fork_decomposition(
            rpc, stock_ep, claim_ep, compact_ep, k_impl_stock, k_impl_claim, k_impl_compact, deployer, leg_exec, hr_ver, keys, hardfork
        )

        print(f"[{hardfork.upper()}] Measuring real LVO1 proof delivery (Inline & LVC1) at N=8 and N=256...")
        delivery = measure_l1_proof_delivery(rpc, keys, hardfork)

        return {
            "hardfork": hardfork,
            "eip7825TxGasCap": EIP7825_TX_GAS_CAP,
            "maxOpsPerTx": {"pathA": max_a, "pathC": max_c},
            "setupCosts": setup_costs,
            "pathA_solidity_before": res_a_sol_bef,
            "pathA_solidity_after": res_a_sol,
            "pathA_handrolled_v4_before": res_a_hr_bef,
            "pathA_handrolled_v5_after": res_a_hr,
            "pathC_compact_direct_solidity": res_c_sol,
            "pathC_compact_direct_handrolled": res_c_hr,
            "forkOverheadDecomposition_epOnly": decomp,
            "realLvo1Delivery": delivery,
        }
    finally:
        proc.terminate()
        proc.wait()


def main() -> None:
    keys = json.loads(KEYS_CACHE.read_text())
    out = {
        "osaka": bench_fork("osaka", keys),
        "amsterdam": bench_fork("amsterdam", keys),
    }
    p = ROOT / "reports/bench_abcd_l1.json"
    p.write_text(json.dumps(out, indent=2))
    print(f"\nSaved full L1 A/B/C/D benchmark to {p}")


if __name__ == "__main__":
    main()
