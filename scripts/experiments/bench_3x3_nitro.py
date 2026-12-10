#!/usr/bin/env python3
"""Real 3x3 Arbitrum Nitro v3.12.2 (ArbOS 61) benchmark for finalized
`ethereum/lean-sphincs@164608f` (36 B PK, 5,646 B sig) across ALL runnable cells:
  - Direct · stock EP v0.9 · Solidity (`LeanSphincs.sol` @ 164608f, runs=1M)
  - Direct · stock EP v0.9 · Handrolled EVM (`LeanSphincsVerifierHandrolled.sol` v4)
  - Direct · stock EP v0.9 · Arbitrum Stylus (`stylus/direct-verifier` WASM)
  - Aggregation · stock EP v0.9 · Arbitrum Stylus (`LeanSphincsAggregator` + `stylus/aggregate-verifier-144b` WASM)
  - Aggregation · forked EP v0.9 (Compact representative) · Arbitrum Stylus (`EntryPointCompactChunkAgg` + EXACT SAME `stylus/aggregate-verifier-144b` WASM)
  - Auxiliary breakdown: Aggregation · forked EP v0.9 (Claim-Only) · Arbitrum Stylus (`EntryPointClaimAgg` + EXACT SAME `stylus/aggregate-verifier-144b` WASM)
  - Aggregation · Solidity / Handrolled EVM: measured pure-EVM `leanVM@42a684c5` lower bounds (zero dummy proofs).

Zero extrapolation: executes N = 1..8, 16, 32, 64, 128, 256 (plus automatic break-even intermediate N search!)
with real Kernel v4 accounts, distinct keys, real 5,646 B signatures, real leanVM@42a684c5 LVO1 proofs,
real LVC1 chunk staging, and exact Nitro L2 execution gas vs L1 posting gas separation.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import requests
from eth_abi import decode, encode
from eth_account import Account
from eth_utils import keccak, to_checksum_address

ROOT = Path(__file__).resolve().parents[2]
PROJECT_SPHINCS = Path("/Users/leekt/workspace/project-sphincs")
PLUGINS_WT = Path("/Users/leekt/workspace/worktrees/kernel-7579-plugins/ethereum-lean-sphincs")

PROVER_BIN = ROOT / "tools/leanvm-144b-prover/target/release/leanvm-144b-prover"
DIRECT_STYLUS_WASM = PLUGINS_WT / "stylus/direct-verifier/target/wasm32-unknown-unknown/release/lean_sphincs_verifier_stylus.wasm"
AGG_STYLUS_WASM = ROOT / "stylus/aggregate-verifier-144b/target/wasm32-unknown-unknown/release/lean_sphincs_aggregate_verifier_144b.wasm"
UPSTREAM_SOL_ARTIFACT = ROOT / "dependencies/lean-sphincs-0.1.0-164608f/evm/out/LeanSphincs.sol/LeanSphincs.json"
KEYS_CACHE = Path("/tmp/keys256.json")

NITRO_DEV_PK = "0x" + "03".zfill(64)
NITRO_DEV_PK_NO0X = "03".zfill(64)
RECIPIENT = "0x000000000000000000000000000000000000dEaD"
BENEFICIARY = "0x000000000000000000000000000000000000bEEF"
ARB_OWNER = "0x0000000000000000000000000000000000000070"
ARB_GAS_INFO = "0x000000000000000000000000000000000000006C"
NODE_INTERFACE = "0x00000000000000000000000000000000000000C8"

SINGLE_MODE = b"\x00" * 32
PROFILE = bytes.fromhex("4c0201")
MODE_DIRECT = b"\x00"
MODE_COMPACT = b"\x02"
USER_OP_TYPEHASH = keccak(text="LeanSphincsUserOperationV2(bytes32 userOpHash)")
PACKED_OP_TYPE = "(address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes)"
USER_OPS_PER_AGG_TYPE = f"({PACKED_OP_TYPE}[],address,bytes)"
CLAIM_BATCH_TYPE = f"({PACKED_OP_TYPE}[],address,bytes)"
COMPACT_HEADER_TYPE = "(uint64,uint64,uint32,uint32,uint8)"
AUTH_CLAIM_TYPE = "(bytes32,bytes4,bytes32)"

CHUNK_BYTES = 24_575
NITRO_MAX_TX_DATA = 92_000  # conservative margin below Nitro v3.12.2 default 95,000 B tx calldata cap
NITRO_MAX_TX_GAS = 31_000_000  # conservative margin below Nitro 32M gas limit
NS = [1, 2, 3, 4, 5, 6, 7, 8, 16, 32, 64, 128, 256]
CLAIM_ONLY_NS = [1, 8, 32, 64, 128, 256]


def load_artifact(rel: str | Path) -> dict[str, Any]:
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


def lvc1_chunk_initcode(payload: bytes) -> bytes:
    runtime = b"\x00" + payload
    size = len(runtime)
    init = bytes([0x61]) + size.to_bytes(2, "big") + bytes([0x80, 0x60, 0x0A, 0x5F, 0x39, 0x5F, 0xF3])
    assert len(init) == 10
    return init + runtime


class NitroRpc:
    def __init__(self, url: str, pk: str):
        self.url = url
        self.acct = Account.from_key(pk)
        self.addr = self.acct.address
        self.sess = requests.Session()
        self.id = 0
        self.chain_id = int(self.call("eth_chainId", []), 16)
        self.client_version = self.call("web3_clientVersion", [])
        self.nonce = int(self.call("eth_getTransactionCount", [self.addr, "pending"]), 16)
        self.recorded_txs: dict[str, dict[str, Any]] = {}

    def call(self, method: str, params: list[Any]) -> Any:
        self.id += 1
        r = self.sess.post(
            self.url,
            json={"jsonrpc": "2.0", "id": self.id, "method": method, "params": params},
            timeout=300,
        ).json()
        if "error" in r:
            raise RuntimeError(f"RPC {method} error: {r['error']}")
        return r["result"]

    def sync_nonce(self) -> None:
        self.nonce = int(self.call("eth_getTransactionCount", [self.addr, "latest"]), 16)

    def eth_call(self, to: str, data: bytes) -> bytes:
        res = self.call("eth_call", [{"from": self.addr, "to": to, "data": "0x" + data.hex()}, "latest"])
        return bytes.fromhex(res[2:])

    def balance(self, addr: str) -> int:
        return int(self.call("eth_getBalance", [addr, "latest"]), 16)

    def estimate_gas(self, to: str | None, data: bytes, value: int = 0) -> int:
        tx: dict[str, Any] = {"from": self.addr, "data": "0x" + data.hex(), "value": hex(value)}
        if to is not None:
            tx["to"] = to_checksum_address(to)
        return int(self.call("eth_estimateGas", [tx]), 16)

    def send_tx(
        self,
        to: str | None,
        data: bytes,
        value: int = 0,
        gas: int | None = None,
        record: bool = False,
    ) -> dict[str, Any]:
        gas_price = max(int(self.call("eth_gasPrice", []), 16), 10**8)
        if gas is None:
            est = self.estimate_gas(to, data, value)
            gas = min(int(est * 1.25) + 100_000, 31_800_000)
        tx: dict[str, Any] = {
            "chainId": self.chain_id,
            "nonce": self.nonce,
            "gas": gas,
            "gasPrice": gas_price * 2,
            "value": value,
            "data": data,
        }
        if to is not None:
            tx["to"] = to_checksum_address(to)
        signed = self.acct.sign_transaction(tx)
        self.nonce += 1
        txh = self.call("eth_sendRawTransaction", ["0x" + signed.raw_transaction.hex()])
        rec = None
        for _ in range(300):
            rec = self.call("eth_getTransactionReceipt", [txh])
            if rec is not None:
                break
            time.sleep(0.05)
        if rec is None:
            raise RuntimeError(f"missing receipt for {txh}")
        if int(rec["status"], 16) != 1:
            raise RuntimeError(f"tx reverted {txh}: {rec}")
        if record:
            self.recorded_txs[txh] = {
                "to": to_checksum_address(to) if to is not None else "0x0000000000000000000000000000000000000000",
                "isCreate": to is None,
                "data": data,
                "inputBytes": len(data),
            }
        return rec

    def deploy(
        self,
        rel: str | Path,
        ctor_types: list[str] | None = None,
        ctor_args: list[Any] | None = None,
        gas: int | None = None,
    ) -> str:
        art = load_artifact(rel)
        bc = bytes.fromhex(art["bytecode"]["object"][2:])
        if ctor_types and ctor_args is not None:
            bc += encode(ctor_types, ctor_args)
        rec = self.send_tx(None, bc, gas=gas)
        return to_checksum_address(rec["contractAddress"])

    def estimate_l1_component(self, to: str, is_create: bool, data: bytes) -> dict[str, int]:
        """Calls Nitro NodeInterface.gasEstimateL1Component(address,bool,bytes) -> (uint64,uint256,uint256)."""
        cd = selector("gasEstimateL1Component(address,bool,bytes)") + encode(
            ["address", "bool", "bytes"], [to_checksum_address(to), is_create, data]
        )
        raw = self.eth_call(NODE_INTERFACE, cd)
        gas_l1, base_fee, l1_base_fee_est = decode(["uint64", "uint256", "uint256"], raw)
        return {
            "gasEstimateForL1": int(gas_l1),
            "baseFee": int(base_fee),
            "l1BaseFeeEstimate": int(l1_base_fee_est),
        }


def load_keys_256() -> list[dict[str, str]]:
    if KEYS_CACHE.exists():
        keys = json.loads(KEYS_CACHE.read_text())
        if len(keys) >= 256:
            return keys[:256]
    out = subprocess.check_output([str(PROVER_BIN), "keygen", "256", "1"], text=True)
    KEYS_CACHE.write_text(out)
    return json.loads(out)


def sign_batch(items: list[dict[str, str]]) -> list[dict[str, str]]:
    out = subprocess.check_output([str(PROVER_BIN), "sign"], input=json.dumps(items), text=True)
    return json.loads(out)


def prove_lvo1(signed_items: list[dict[str, str]], rate: int = 4) -> dict[str, Any]:
    out = subprocess.check_output(
        [str(PROVER_BIN), "prove-lvo1", str(rate)],
        input=json.dumps(signed_items),
        text=True,
    )
    return json.loads(out)


def start_nitro(container: str, port: int) -> str:
    subprocess.run(["docker", "rm", "-f", container], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    env = os.environ.copy()
    env["NITRO_CONTAINER"] = container
    env["NITRO_PORT"] = str(port)
    rpc_url = subprocess.check_output(
        [str(PROJECT_SPHINCS / "scripts/stylus/nitro-local.sh")],
        env=env,
        text=True,
    ).strip()
    env["NITRO_RPC_URL"] = rpc_url
    subprocess.check_call(
        [str(PROJECT_SPHINCS / "scripts/stylus/setup-aggregate-local.sh")],
        env=env,
        stdout=subprocess.DEVNULL,
    )
    return rpc_url


def deploy_stylus_wasm(rpc_url: str, wasm_path: Path) -> str:
    crate_dir = wasm_path.parents[3]
    cmd = [
        "cargo", "stylus", "deploy",
        "--no-verify",
        "--endpoint", rpc_url,
        "--private-key", NITRO_DEV_PK_NO0X,
        "--wasm-file", str(wasm_path),
    ]
    res = subprocess.run(cmd, cwd=str(crate_dir), text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if res.returncode != 0:
        raise RuntimeError(f"cargo stylus deploy failed ({res.returncode}):\n{res.stdout}")
    out = res.stdout
    m = re.search(r"deployed code at address:.*?(0x[0-9a-fA-F]{40})", out)
    if not m:
        raise RuntimeError(f"failed to parse stylus deploy address:\n{out}")
    return to_checksum_address(m.group(1))


def stage_lvc1(rpc: NitroRpc, proof_bytes: bytes) -> tuple[bytes, int, list[dict[str, Any]]]:
    chunks = [proof_bytes[i : i + CHUNK_BYTES] for i in range(0, len(proof_bytes), CHUNK_BYTES)]
    addrs = []
    receipts = []
    total_l2 = 0
    for idx, ch in enumerate(chunks):
        init = lvc1_chunk_initcode(ch)
        rec = rpc.send_tx(None, init, record=True)
        gu = int(rec["gasUsed"], 16)
        gu_l1 = int(rec.get("gasUsedForL1", "0x0"), 16)
        l2 = gu - gu_l1
        total_l2 += l2
        addr = to_checksum_address(rec["contractAddress"])
        addrs.append(bytes.fromhex(addr[2:]))
        receipts.append({
            "kind": "lvc1_stage",
            "chunkIndex": idx,
            "chunkBytes": len(ch),
            "txHash": rec["transactionHash"],
            "l2Gas": l2,
            "gasUsed": gu,
            "gasUsedForL1": gu_l1,
            "inputBytes": len(init),
        })
    locator = b"LVC1" + len(proof_bytes).to_bytes(4, "little") + keccak(proof_bytes) + b"".join(addrs)
    return locator, total_l2, receipts


def get_nonce(rpc: NitroRpc, ep: str, acc: str) -> int:
    cd = selector("getNonce(address,uint192)") + encode(["address", "uint192"], [acc, 0])
    return decode(["uint256"], rpc.eth_call(ep, cd))[0]


def get_fast_seq(rpc: NitroRpc, ep: str, acc: str) -> int:
    cd = selector("getFastAccount(address)") + encode(["address"], [acc])
    _, seq0 = decode(["uint192", "uint64"], rpc.eth_call(ep, cd))
    return int(seq0)


def get_userop_hash(rpc: NitroRpc, ep: str, op: tuple) -> bytes:
    cd = selector(f"getUserOpHash({PACKED_OP_TYPE})") + encode([PACKED_OP_TYPE], [op])
    return decode(["bytes32"], rpc.eth_call(ep, cd))[0]


def get_compact_hash(
    rpc: NitroRpc,
    ep: str,
    sender: str,
    nonce: int,
    cd_hash: bytes,
    call_gas: int,
    pvg: int,
    max_prio: int,
    max_fee: int,
) -> bytes:
    cd = selector("getCompactUserOpHash(address,uint256,bytes32,uint32,uint32,uint64,uint64)") + encode(
        ["address", "uint256", "bytes32", "uint32", "uint32", "uint64", "uint64"],
        [sender, nonce, cd_hash, call_gas, pvg, max_prio, max_fee],
    )
    return decode(["bytes32"], rpc.eth_call(ep, cd))[0]


def encode_compact_ops(senders: list[str], calldatas: list[bytes]) -> bytes:
    parts = [len(senders).to_bytes(2, "big")]
    for s, cd in zip(senders, calldatas):
        parts.append(b"\x01" + bytes.fromhex(s[2:]) + len(cd).to_bytes(2, "big") + cd)
    return b"".join(parts)


def deploy_stock_kernels(
    rpc: NitroRpc,
    deployer: str,
    ep: str,
    kernel_impl: str,
    validator: str,
    keys: list[dict[str, str]],
    count: int,
) -> list[str]:
    accounts: list[str] = []
    sel = selector("deployStockBatch(address,address,address,bytes[],uint256,uint256)")
    eth_per = 10**16
    dep_per = 2 * 10**17
    batch_sz = 16
    for start in range(0, count, batch_sz):
        end = min(start + batch_sz, count)
        pks = [bytes.fromhex(keys[i]["pk"][2:]) for i in range(start, end)]
        cd = sel + encode(
            ["address", "address", "address", "bytes[]", "uint256", "uint256"],
            [ep, kernel_impl, validator, pks, eth_per, dep_per],
        )
        val = (end - start) * (eth_per + dep_per)
        # First call staticcall/simulate to get exact deterministic CREATE addresses, or read via eth_call before send!
        sim_out = rpc.call("eth_call", [{"from": rpc.addr, "to": deployer, "data": "0x" + cd.hex(), "value": hex(val)}, "latest"])
        addrs = [to_checksum_address(a) for a in decode(["address[]"], bytes.fromhex(sim_out[2:]))[0]]
        rpc.send_tx(deployer, cd, value=val)
        accounts.extend(addrs)
    return accounts


def deploy_forked_kernels(
    rpc: NitroRpc,
    deployer: str,
    forked_ep: str,
    kernel_impl: str,
    claim_val: str,
    claim_agg: str,
    legacy_exec: str,
    keys: list[dict[str, str]],
    count: int,
) -> tuple[list[str], dict[str, Any]]:
    """Deploys unmodified Kernel v4 accounts, installs claim_val as root + LegacyExecutor for one-time
    36 B fastCredential registration. Measures exact standalone one-time registration gas on account 0,
    then deploys accounts 1..count-1 in fast 16-account batches."""
    accounts: list[str] = []
    init_sel = selector("initialize((uint256,address,bytes,bytes)[])")
    dep_sel = selector("depositTo(address)")
    dep_fast_sel = selector("depositFast(address)")
    exec_on_sel = selector("executeOnAccount(address,address,uint256,bytes)")
    set_fast_sel = selector("setFastCredential(address,bytes32,bytes4)")
    proxy_bc = bytes.fromhex(load_artifact("ERC1967Proxy.sol/ERC1967Proxy.json")["bytecode"]["object"][2:])

    # Account 0 standalone to record exact per-account registration receipts!
    pk0 = bytes.fromhex(keys[0]["pk"][2:])
    init_cd0 = init_sel + encode(
        ["(uint256,address,bytes,bytes)[]"],
        [[(1, claim_val, pk0, b""), (2, legacy_exec, b"", b"")]],
    )
    r0 = rpc.send_tx(None, proxy_bc + encode(["address", "bytes"], [kernel_impl, init_cd0]))
    acc0 = to_checksum_address(r0["contractAddress"])
    rpc.send_tx(acc0, b"", value=10**16, gas=100_000)
    r_dep_ep = rpc.send_tx(forked_ep, dep_sel + encode(["address"], [acc0]), value=2 * 10**17, gas=200_000)
    r_dep_fast = rpc.send_tx(forked_ep, dep_fast_sel + encode(["address"], [acc0]), value=2 * 10**17, gas=200_000, record=True)
    set_cd0 = set_fast_sel + encode(["address", "bytes32", "bytes4"], [claim_agg, pk0[:32], pk0[32:36]])
    r_set = rpc.send_tx(
        legacy_exec,
        exec_on_sel + encode(["address", "address", "uint256", "bytes"], [acc0, forked_ep, 0, set_cd0]),
        record=True,
    )
    reg_stats: dict[str, Any] = {
        "depositToStockEpGas": int(r_dep_ep["gasUsed"], 16),
        "depositFastGas": int(r_dep_fast["gasUsed"], 16),
        "depositFastTxHash": r_dep_fast["transactionHash"],
        "setFastCredentialViaKernelGas": int(r_set["gasUsed"], 16),
        "setFastCredentialTxHash": r_set["transactionHash"],
        "totalCompactOneTimeRegistrationGas": int(r_dep_fast["gasUsed"], 16) + int(r_set["gasUsed"], 16),
    }
    accounts.append(acc0)

    # Accounts 1..count-1 in fast 16-account batches!
    sel = selector("deployForkedBatch(address,address,address,address,address,bytes[],uint256,uint256,uint256)")
    eth_per = 10**16
    dep_per = 2 * 10**17
    fast_per = 2 * 10**17
    batch_sz = 16
    for start in range(1, count, batch_sz):
        end = min(start + batch_sz, count)
        pks = [bytes.fromhex(keys[i]["pk"][2:]) for i in range(start, end)]
        cd = sel + encode(
            ["address", "address", "address", "address", "address", "bytes[]", "uint256", "uint256", "uint256"],
            [forked_ep, kernel_impl, claim_val, claim_agg, legacy_exec, pks, eth_per, dep_per, fast_per],
        )
        val = (end - start) * (eth_per + dep_per + fast_per)
        sim_out = rpc.call("eth_call", [{"from": rpc.addr, "to": deployer, "data": "0x" + cd.hex(), "value": hex(val)}, "latest"])
        addrs = [to_checksum_address(a) for a in decode(["address[]"], bytes.fromhex(sim_out[2:]))[0]]
        rpc.send_tx(deployer, cd, value=val)
        accounts.extend(addrs)

    return accounts, reg_stats


def run_direct_n(
    rpc: NitroRpc,
    ep: str,
    accounts: list[str],
    keys: list[dict[str, str]],
    n: int,
    max_per_tx: int = 14,
) -> dict[str, Any]:
    cd = single_transfer_cd(RECIPIENT, 1)
    ag = pack_u128_pair(400_000, 120_000)
    gf = pack_u128_pair(10**8, 4 * 10**8)
    nonces_before = [get_nonce(rpc, ep, accounts[i]) for i in range(n)]
    sign_reqs = []
    skeletons = []
    for i in range(n):
        sk_op = (accounts[i], nonces_before[i], b"", cd, ag, 60_000, gf, b"", b"")
        uoh = get_userop_hash(rpc, ep, sk_op)
        digest = keccak(USER_OP_TYPEHASH + uoh)
        sign_reqs.append({"sk": keys[i]["sk"], "digest": "0x" + digest.hex()})
        skeletons.append(sk_op)
    signed = sign_batch(sign_reqs)
    ops = []
    for i, sk_op in enumerate(skeletons):
        pk_b = bytes.fromhex(signed[i]["pk"][2:])
        sig_b = bytes.fromhex(signed[i]["sig"][2:])
        ops.append(sk_op[:-1] + (PROFILE + MODE_DIRECT + pk_b + sig_b,))

    sel = selector(f"handleOps({PACKED_OP_TYPE}[],address)")
    rec_before = rpc.balance(RECIPIENT)
    txs = []
    total_l2 = 0
    total_bytes = 0
    for start in range(0, n, max_per_tx):
        chunk = ops[start : min(start + max_per_tx, n)]
        calldata = sel + encode([f"{PACKED_OP_TYPE}[]", "address"], [chunk, BENEFICIARY])
        assert len(calldata) <= NITRO_MAX_TX_DATA, f"direct calldata {len(calldata)} > {NITRO_MAX_TX_DATA}"
        rec = rpc.send_tx(ep, calldata, record=True)
        gu = int(rec["gasUsed"], 16)
        gu_l1 = int(rec.get("gasUsedForL1", "0x0"), 16)
        l2 = gu - gu_l1
        total_l2 += l2
        total_bytes += len(calldata)
        txs.append({
            "kind": "handleOps",
            "opsInTx": len(chunk),
            "txHash": rec["transactionHash"],
            "l2Gas": l2,
            "gasUsed": gu,
            "gasUsedForL1": gu_l1,
            "inputBytes": len(calldata),
        })

    assert rpc.balance(RECIPIENT) - rec_before == n
    for i in range(n):
        assert get_nonce(rpc, ep, accounts[i]) == nonces_before[i] + 1

    return {
        "n": n,
        "txCount": len(txs),
        "maxOpsPerTx": max_per_tx,
        "l2TotalGas": total_l2,
        "l2GasPerOp": round(total_l2 / n, 1),
        "totalInputBytes": total_bytes,
        "receipts": txs,
    }


def run_stock_agg_n(
    rpc: NitroRpc,
    ep: str,
    stock_agg: str,
    accounts: list[str],
    keys: list[dict[str, str]],
    n: int,
    max_per_tx: int = 128,
) -> dict[str, Any]:
    """Runs Stock EP v0.9 handleAggregatedOps with REAL leanVM@42a684c5 LVO1 proofs + LVC1 staging.
    Splits into ceil(n / max_per_tx) independent batches (each with its own real proof + staging!)
    whenever N exceeds Nitro's 95 KB calldata cap or 32M gas limit."""
    cd = single_transfer_cd(RECIPIENT, 1)
    ag = pack_u128_pair(150_000, 120_000)
    gf = pack_u128_pair(10**8, 4 * 10**8)
    nonces_before = [get_nonce(rpc, ep, accounts[i]) for i in range(n)]

    rec_before = rpc.balance(RECIPIENT)
    all_receipts = []
    total_staging_l2 = 0
    total_exec_l2 = 0
    total_proof_bytes = 0
    total_prove_ms = 0
    total_augment_ms = 0
    sel = selector(f"handleAggregatedOps({USER_OPS_PER_AGG_TYPE}[],address)")

    for start in range(0, n, max_per_tx):
        end = min(start + max_per_tx, n)
        chunk_ops = []
        sign_reqs = []
        for i in range(start, end):
            pk_b = bytes.fromhex(keys[i]["pk"][2:])
            compact_sig = PROFILE + MODE_COMPACT + pk_b  # 40 B
            op = (accounts[i], nonces_before[i], b"", cd, ag, 60_000, gf, b"", compact_sig)
            uoh = get_userop_hash(rpc, ep, op)
            digest = keccak(USER_OP_TYPEHASH + uoh)
            sign_reqs.append({"sk": keys[i]["sk"], "digest": "0x" + digest.hex()})
            chunk_ops.append(op)

        signed = sign_batch(sign_reqs)
        prover_out = prove_lvo1(signed, rate=4)
        proof_bytes = bytes.fromhex(prover_out["proof"][2:])
        total_proof_bytes += len(proof_bytes)
        total_prove_ms += prover_out["proveMs"]
        total_augment_ms += prover_out["augmentMs"]

        locator, stage_l2, stage_recs = stage_lvc1(rpc, proof_bytes)
        total_staging_l2 += stage_l2
        all_receipts.extend(stage_recs)

        calldata = sel + encode(
            [f"{USER_OPS_PER_AGG_TYPE}[]", "address"],
            [[(chunk_ops, stock_agg, locator)], BENEFICIARY],
        )
        assert len(calldata) <= NITRO_MAX_TX_DATA, f"stockAgg calldata {len(calldata)} > {NITRO_MAX_TX_DATA}"
        rec = rpc.send_tx(ep, calldata, record=True)
        gu = int(rec["gasUsed"], 16)
        gu_l1 = int(rec.get("gasUsedForL1", "0x0"), 16)
        exec_l2 = gu - gu_l1
        total_exec_l2 += exec_l2
        all_receipts.append({
            "kind": "handleAggregatedOps",
            "opsInTx": len(chunk_ops),
            "txHash": rec["transactionHash"],
            "l2Gas": exec_l2,
            "gasUsed": gu,
            "gasUsedForL1": gu_l1,
            "inputBytes": len(calldata),
            "proofBytes": len(proof_bytes),
            "locatorBytes": len(locator),
        })

    assert rpc.balance(RECIPIENT) - rec_before == n
    for i in range(n):
        assert get_nonce(rpc, ep, accounts[i]) == nonces_before[i] + 1

    total_l2 = total_staging_l2 + total_exec_l2
    return {
        "n": n,
        "proofCount": (n + max_per_tx - 1) // max_per_tx,
        "txCount": len(all_receipts),
        "stagingTxCount": sum(1 for r in all_receipts if r["kind"] == "lvc1_stage"),
        "execTxCount": sum(1 for r in all_receipts if r["kind"] == "handleAggregatedOps"),
        "proofBytesTotal": total_proof_bytes,
        "proveMs": total_prove_ms,
        "augmentMs": total_augment_ms,
        "l2StagingGas": total_staging_l2,
        "l2VerifyAndExecGas": total_exec_l2,
        "l2TotalGas": total_l2,
        "l2GasPerOp": round(total_l2 / n, 1),
        "l2ExecOnlyGasPerOp": round(total_exec_l2 / n, 1),
        "receipts": all_receipts,
    }


def run_claim_only_n(
    rpc: NitroRpc,
    forked_ep: str,
    claim_agg: str,
    accounts: list[str],
    keys: list[dict[str, str]],
    n: int,
    max_per_tx: int = 128,
) -> dict[str, Any]:
    """Auxiliary breakdown: EntryPointClaimAgg (handleClaimAggregatedOps, standard PackedUserOperation,
    reusing userOpHash + validateUserOp claim registration, ZERO signature bytes)."""
    cd = single_transfer_cd(RECIPIENT, 1)
    ag = pack_u128_pair(150_000, 120_000)
    gf = pack_u128_pair(10**8, 4 * 10**8)
    nonces_before = [get_nonce(rpc, forked_ep, accounts[i]) for i in range(n)]

    rec_before = rpc.balance(RECIPIENT)
    all_receipts = []
    total_staging_l2 = 0
    total_exec_l2 = 0
    total_proof_bytes = 0
    sel = selector(f"handleClaimAggregatedOps({CLAIM_BATCH_TYPE}[],address)")

    for start in range(0, n, max_per_tx):
        end = min(start + max_per_tx, n)
        chunk_ops = []
        sign_reqs = []
        for i in range(start, end):
            op = (accounts[i], nonces_before[i], b"", cd, ag, 60_000, gf, b"", b"")
            uoh = get_userop_hash(rpc, forked_ep, op)
            digest = keccak(USER_OP_TYPEHASH + uoh)
            sign_reqs.append({"sk": keys[i]["sk"], "digest": "0x" + digest.hex()})
            chunk_ops.append(op)

        signed = sign_batch(sign_reqs)
        prover_out = prove_lvo1(signed, rate=4)
        proof_bytes = bytes.fromhex(prover_out["proof"][2:])
        total_proof_bytes += len(proof_bytes)

        locator, stage_l2, stage_recs = stage_lvc1(rpc, proof_bytes)
        total_staging_l2 += stage_l2
        all_receipts.extend(stage_recs)

        calldata = sel + encode(
            [f"{CLAIM_BATCH_TYPE}[]", "address"],
            [[(chunk_ops, claim_agg, locator)], BENEFICIARY],
        )
        assert len(calldata) <= NITRO_MAX_TX_DATA, f"claimOnly calldata {len(calldata)} > {NITRO_MAX_TX_DATA}"
        rec = rpc.send_tx(forked_ep, calldata, record=True)
        gu = int(rec["gasUsed"], 16)
        gu_l1 = int(rec.get("gasUsedForL1", "0x0"), 16)
        exec_l2 = gu - gu_l1
        total_exec_l2 += exec_l2
        all_receipts.append({
            "kind": "handleClaimAggregatedOps",
            "opsInTx": len(chunk_ops),
            "txHash": rec["transactionHash"],
            "l2Gas": exec_l2,
            "gasUsed": gu,
            "gasUsedForL1": gu_l1,
            "inputBytes": len(calldata),
            "proofBytes": len(proof_bytes),
        })

    assert rpc.balance(RECIPIENT) - rec_before == n
    for i in range(n):
        assert get_nonce(rpc, forked_ep, accounts[i]) == nonces_before[i] + 1

    total_l2 = total_staging_l2 + total_exec_l2
    return {
        "n": n,
        "proofCount": (n + max_per_tx - 1) // max_per_tx,
        "txCount": len(all_receipts),
        "proofBytesTotal": total_proof_bytes,
        "l2StagingGas": total_staging_l2,
        "l2VerifyAndExecGas": total_exec_l2,
        "l2TotalGas": total_l2,
        "l2GasPerOp": round(total_l2 / n, 1),
        "l2ExecOnlyGasPerOp": round(total_exec_l2 / n, 1),
        "receipts": all_receipts,
    }


def run_compact_fork_n(
    rpc: NitroRpc,
    forked_ep: str,
    claim_agg: str,
    accounts: list[str],
    keys: list[dict[str, str]],
    n: int,
    single_tx_max: int = 128,
    chunk_size: int = 64,
) -> dict[str, Any]:
    """Representative Forked EP path: EntryPointCompactChunkAgg (Layers 1-4) with EXACT SAME Stylus
    aggregate verifier & LVO1/LVC1 proof format!
    - For N <= single_tx_max: single-tx `handleCompactAggregatedOps` (1 proof + 10 staging + 1 exec tx).
    - For N > single_tx_max (e.g. N=256): Layer 4 two-phase `verifyAndCommitClaimChunks` + K x `executeClaimChunk`
      so ALL 256 ops share ONE single real LVO1 proof & ONE LVC1 staging!!"""
    cd = single_transfer_cd(RECIPIENT, 1)
    cd_hash = keccak(cd)
    max_prio, max_fee = 10**8, 4 * 10**8
    def_call_gas, def_pvg = 120_000, 10_000
    header = (max_prio, max_fee, def_call_gas, def_pvg, 0)

    seqs_before = [get_fast_seq(rpc, forked_ep, accounts[i]) for i in range(n)]
    claims_tuples = []
    sign_reqs = []
    for i in range(n):
        pk_b = bytes.fromhex(keys[i]["pk"][2:])
        op_hash = get_compact_hash(rpc, forked_ep, accounts[i], seqs_before[i], cd_hash, def_call_gas, def_pvg, max_prio, max_fee)
        digest = keccak(USER_OP_TYPEHASH + op_hash)
        sign_reqs.append({"sk": keys[i]["sk"], "digest": "0x" + digest.hex()})
        claims_tuples.append((pk_b[:32], pk_b[32:36], op_hash))

    signed = sign_batch(sign_reqs)
    prover_out = prove_lvo1(signed, rate=4)
    proof_bytes = bytes.fromhex(prover_out["proof"][2:])
    locator, stage_l2, stage_recs = stage_lvc1(rpc, proof_bytes)

    rec_before = rpc.balance(RECIPIENT)
    all_receipts = list(stage_recs)
    exec_l2 = 0
    mode_used = "single_tx_compact"

    if n <= single_tx_max:
        compact_bytes = encode_compact_ops(accounts[:n], [cd] * n)
        sel = selector(f"handleCompactAggregatedOps({COMPACT_HEADER_TYPE},address,bytes,bytes,address)")
        calldata = sel + encode(
            [COMPACT_HEADER_TYPE, "address", "bytes", "bytes", "address"],
            [header, claim_agg, compact_bytes, locator, BENEFICIARY],
        )
        assert len(calldata) <= NITRO_MAX_TX_DATA, f"compact calldata {len(calldata)} > {NITRO_MAX_TX_DATA}"
        rec = rpc.send_tx(forked_ep, calldata, record=True)
        gu = int(rec["gasUsed"], 16)
        gu_l1 = int(rec.get("gasUsedForL1", "0x0"), 16)
        l2 = gu - gu_l1
        exec_l2 += l2
        all_receipts.append({
            "kind": "handleCompactAggregatedOps",
            "opsInTx": n,
            "txHash": rec["transactionHash"],
            "l2Gas": l2,
            "gasUsed": gu,
            "gasUsedForL1": gu_l1,
            "inputBytes": len(calldata),
            "proofBytes": len(proof_bytes),
            "locatorBytes": len(locator),
        })
    else:
        mode_used = f"two_phase_chunks_{chunk_size}"
        # Phase 1: verify ONE proof over all N claims and commit chunk hashes!
        latest_ts = int(rpc.call("eth_getBlockByNumber", ["latest", False])["timestamp"], 16)
        valid_until = latest_ts + 3600
        sel_p1 = selector(f"verifyAndCommitClaimChunks(address,{AUTH_CLAIM_TYPE}[],uint32,uint48,bytes)")
        cd_p1 = sel_p1 + encode(
            ["address", f"{AUTH_CLAIM_TYPE}[]", "uint32", "uint48", "bytes"],
            [claim_agg, claims_tuples, chunk_size, valid_until, locator],
        )
        assert len(cd_p1) <= NITRO_MAX_TX_DATA, f"phase1 calldata {len(cd_p1)} > {NITRO_MAX_TX_DATA}"
        rec1 = rpc.send_tx(forked_ep, cd_p1, record=True)
        gu1 = int(rec1["gasUsed"], 16)
        gu1_l1 = int(rec1.get("gasUsedForL1", "0x0"), 16)
        l2_1 = gu1 - gu1_l1
        exec_l2 += l2_1
        all_receipts.append({
            "kind": "verifyAndCommitClaimChunks",
            "opsInTx": n,
            "txHash": rec1["transactionHash"],
            "l2Gas": l2_1,
            "gasUsed": gu1,
            "gasUsedForL1": gu1_l1,
            "inputBytes": len(cd_p1),
            "proofBytes": len(proof_bytes),
            "locatorBytes": len(locator),
        })

        # Phase 2: execute K signature-free compact chunks!
        sel_p2 = selector(f"executeClaimChunk({COMPACT_HEADER_TYPE},address,bytes,bytes,address)")
        for start in range(0, n, chunk_size):
            end = min(start + chunk_size, n)
            compact_ch = encode_compact_ops(accounts[start:end], [cd] * (end - start))
            cd_p2 = sel_p2 + encode(
                [COMPACT_HEADER_TYPE, "address", "bytes", "bytes", "address"],
                [header, claim_agg, compact_ch, b"", BENEFICIARY],
            )
            rec2 = rpc.send_tx(forked_ep, cd_p2, record=True)
            gu2 = int(rec2["gasUsed"], 16)
            gu2_l1 = int(rec2.get("gasUsedForL1", "0x0"), 16)
            l2_2 = gu2 - gu2_l1
            exec_l2 += l2_2
            all_receipts.append({
                "kind": "executeClaimChunk",
                "opsInTx": end - start,
                "txHash": rec2["transactionHash"],
                "l2Gas": l2_2,
                "gasUsed": gu2,
                "gasUsedForL1": gu2_l1,
                "inputBytes": len(cd_p2),
            })

    assert rpc.balance(RECIPIENT) - rec_before == n
    for i in range(n):
        assert get_fast_seq(rpc, forked_ep, accounts[i]) == seqs_before[i] + 1

    total_l2 = stage_l2 + exec_l2
    return {
        "n": n,
        "mode": mode_used,
        "proofCount": 1,
        "txCount": len(all_receipts),
        "stagingTxCount": len(stage_recs),
        "execTxCount": len(all_receipts) - len(stage_recs),
        "proofBytesTotal": len(proof_bytes),
        "proveMs": prover_out["proveMs"],
        "augmentMs": prover_out["augmentMs"],
        "l2StagingGas": stage_l2,
        "l2VerifyAndExecGas": exec_l2,
        "l2TotalGas": total_l2,
        "l2GasPerOp": round(total_l2 / n, 1),
        "l2ExecOnlyGasPerOp": round(exec_l2 / n, 1),
        "receipts": all_receipts,
    }


def enrich_l1_posting_gas(rpc: NitroRpc, out: dict[str, Any]) -> None:
    """Sets ArbOwner.setL1PricePerUnit = l2BaseFee (0.1 gwei -> 1:1 L1/L2 gas ratio) and queries
    Nitro's live NodeInterface.gasEstimateL1Component for EVERY recorded tx so we have exact
    Nitro Go Brotli-0 L1 posting gas units alongside pure L2 execution gas!"""
    prices = decode(["uint256", "uint256", "uint256", "uint256", "uint256", "uint256"],
                    rpc.eth_call(ARB_GAS_INFO, selector("getPricesInWei()")))
    l2_base_fee = max(int(prices[5]), 10**8)
    # Set L1 price per unit = l2_base_fee so gasEstimateForL1 == exact L1 calldata gas units!
    rpc.send_tx(ARB_OWNER, selector("setL1PricePerUnit(uint256)") + encode(["uint256"], [l2_base_fee]), gas=500_000)

    l1_cache: dict[str, int] = {}
    for txh, meta in rpc.recorded_txs.items():
        est = rpc.estimate_l1_component(meta["to"], meta["isCreate"], meta["data"])
        l1_cache[txh] = est["gasEstimateForL1"]

    def attach(entry: dict[str, Any]) -> None:
        if "receipts" not in entry:
            return
        l1_total = 0
        l1_staging = 0
        l1_exec = 0
        for r in entry["receipts"]:
            txh = r["txHash"]
            l1g = l1_cache.get(txh, 0)
            r["l1PostingGasAt1xRatio"] = l1g
            l1_total += l1g
            if r.get("kind") == "lvc1_stage":
                l1_staging += l1g
            else:
                l1_exec += l1g
        n = entry["n"]
        entry["l1PostingGasTotalAt1xRatio"] = l1_total
        entry["l1PostingGasPerOpAt1xRatio"] = round(l1_total / n, 1)
        if "l2StagingGas" in entry:
            entry["l1StagingGasAt1xRatio"] = l1_staging
            entry["l1ExecGasAt1xRatio"] = l1_exec
        entry["combinedTotalGasAt1xRatio"] = entry["l2TotalGas"] + l1_total
        entry["combinedGasPerOpAt1xRatio"] = round((entry["l2TotalGas"] + l1_total) / n, 1)

    for section in [
        "directSolidity",
        "directHandrolled",
        "directStylus",
        "aggStockStylus",
        "aggForkCompactStylus",
        "aggForkClaimOnlyStylus",
    ]:
        for entry in out[section].values():
            attach(entry)

    out["l1PricingReference"] = {
        "l2BaseFeeWei": l2_base_fee,
        "l1PricePerUnitSetWei": l2_base_fee,
        "ratioNote": "gasEstimateForL1 queried from live Nitro NodeInterface at L1_basefee == L2_basefee (1:1 ratio, i.e. exact L1 calldata gas units = brotli0_tx_bytes * 16). Multiply l1PostingGas by (L1_basefee / L2_basefee) for any mainnet fee ratio.",
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=18549)
    ap.add_argument("--container", default="sphincs-nitro-3x3")
    ap.add_argument("--keep-container", action="store_true")
    args = ap.parse_args()

    keys = load_keys_256()
    print(f"[NITRO 3x3] Starting Nitro v3.12.2 container {args.container} on port {args.port}...")
    rpc_url = start_nitro(args.container, args.port)
    try:
        rpc = NitroRpc(rpc_url, NITRO_DEV_PK)
        print(f"[NITRO 3x3] Connected: {rpc.client_version} chainId={rpc.chain_id}")

        # Warm recipient & beneficiary
        rpc.send_tx(RECIPIENT, b"", value=1, gas=100_000)
        rpc.send_tx(BENEFICIARY, b"", value=1, gas=100_000)

        # 1. Deploy Stylus direct & aggregate WASM verifiers
        print("[NITRO 3x3] Deploying Stylus direct-verifier (164608f)...")
        direct_stylus = deploy_stylus_wasm(rpc_url, DIRECT_STYLUS_WASM)
        rpc.sync_nonce()
        print(f"[NITRO 3x3]   direct_stylus = {direct_stylus}")

        print("[NITRO 3x3] Deploying Stylus aggregate-verifier-144b (leanVM@42a684c5)...")
        agg_stylus = deploy_stylus_wasm(rpc_url, AGG_STYLUS_WASM)
        rpc.sync_nonce()
        print(f"[NITRO 3x3]   agg_stylus    = {agg_stylus}")

        # Smoke test agg_stylus on a REAL N=2 LVO1 proof staged via LVC1!
        print("[NITRO 3x3] Smoke-testing agg_stylus with real N=2 leanVM@42a684c5 LVO1 proof...")
        s2 = sign_batch([
            {"sk": keys[0]["sk"], "digest": "0x" + "11" * 32},
            {"sk": keys[1]["sk"], "digest": "0x" + "22" * 32},
        ])
        p2 = prove_lvo1(s2, rate=4)
        p2_bytes = bytes.fromhex(p2["proof"][2:])
        c2_bytes = bytes.fromhex(p2["claims"][2:])
        loc2, st_l2, _ = stage_lvc1(rpc, p2_bytes)
        va_sel = selector("verifyAggregate(bytes,bytes)")
        ok_raw = rpc.eth_call(agg_stylus, va_sel + encode(["bytes", "bytes"], [c2_bytes, loc2]))
        assert decode(["bool"], ok_raw)[0] is True, "Stylus aggregate verifier rejected valid N=2 proof!"
        bad_claims = bytes([c2_bytes[0] ^ 1]) + c2_bytes[1:]
        bad_raw = rpc.eth_call(agg_stylus, va_sel + encode(["bytes", "bytes"], [bad_claims, loc2]))
        assert decode(["bool"], bad_raw)[0] is False, "Stylus aggregate verifier accepted mutated claim!"
        r_smoke = rpc.send_tx(agg_stylus, va_sel + encode(["bytes", "bytes"], [c2_bytes, loc2]))
        smoke_verify_gas = int(r_smoke["gasUsed"], 16)
        print(
            f"[NITRO 3x3]   SMOKE PASS! N=2 LVO1={len(p2_bytes)} B (native={p2['nativeBytes']} B, "
            f"whirOpen={p2['whirOpeningBytes']} B), LVC1 staging={st_l2:,} L2 gas, "
            f"bare verifyAggregate={smoke_verify_gas:,} L2 gas!"
        )

        # 2. Deploy EVM contracts (Stock EP, Forked EP, Verifiers, Aggregators, Validators, LegacyExecutor)
        stock_ep = rpc.deploy("EntryPoint.sol/EntryPoint.json")
        forked_ep = rpc.deploy("EntryPointCompactChunkAgg.sol/EntryPointCompactChunkAgg.json")
        kernel_stock_impl = rpc.deploy("KernelUUPS.sol/KernelUUPS.json", ["address"], [stock_ep])
        kernel_fork_impl = rpc.deploy("KernelUUPS.sol/KernelUUPS.json", ["address"], [forked_ep])
        legacy_exec = rpc.deploy("MigrationTestHelpers.sol/LegacyExecutor.json")

        sol_verifier = rpc.deploy(UPSTREAM_SOL_ARTIFACT)
        hr_verifier = rpc.deploy("LeanSphincsVerifierHandrolled.sol/LeanSphincsVerifierHandrolled.json")

        stock_agg = rpc.deploy(
            "LeanSphincsAggregator.sol/LeanSphincsAggregator.json",
            ["address", "address", "address"],
            [stock_ep, direct_stylus, agg_stylus],
        )
        claim_agg = rpc.deploy(
            "LeanSphincsClaimAggregator.sol/LeanSphincsClaimAggregator.json",
            ["address"],
            [agg_stylus],
        )

        val_sol = rpc.deploy("LeanSphincsValidator.sol/LeanSphincsValidator.json", ["address", "address"], [sol_verifier, "0x" + "00" * 20])
        val_hr = rpc.deploy("LeanSphincsValidator.sol/LeanSphincsValidator.json", ["address", "address"], [hr_verifier, "0x" + "00" * 20])
        val_stylus = rpc.deploy("LeanSphincsValidator.sol/LeanSphincsValidator.json", ["address", "address"], [direct_stylus, stock_agg])
        val_claim = rpc.deploy(
            "LeanSphincsClaimValidator.sol/LeanSphincsClaimValidator.json",
            ["address", "address", "address"],
            [forked_ep, direct_stylus, claim_agg],
        )

        batch_deployer = rpc.deploy("BatchKernelDeployer.sol/BatchKernelDeployer.json")
        # 3. Deploy 256 Kernel v4 accounts per group + warm all nonce slots (0 -> 1) so EVERY sweep is identical steady-state!
        print("[NITRO 3x3] Deploying 256 Kernel v4 accounts (Direct-Solidity)...")
        accs_sol = deploy_stock_kernels(rpc, batch_deployer, stock_ep, kernel_stock_impl, val_sol, keys, 256)
        print("[NITRO 3x3] Deploying 256 Kernel v4 accounts (Direct-Handrolled)...")
        accs_hr = deploy_stock_kernels(rpc, batch_deployer, stock_ep, kernel_stock_impl, val_hr, keys, 256)
        print("[NITRO 3x3] Deploying 256 Kernel v4 accounts (Direct-Stylus + Stock-Agg-Stylus)...")
        accs_stylus = deploy_stock_kernels(rpc, batch_deployer, stock_ep, kernel_stock_impl, val_stylus, keys, 256)
        print("[NITRO 3x3] Deploying 256 Kernel v4 accounts (Forked EP Compact + Claim-Only)...")
        accs_fork, reg_stats = deploy_forked_kernels(
            rpc, batch_deployer, forked_ep, kernel_fork_impl, val_claim, claim_agg, legacy_exec, keys, 256
        )
        print(f"[NITRO 3x3] Compact one-time registration per account: {reg_stats}")

        # Warm nonce 0 -> 1 on all 4 account sets so every N runs in exact steady-state!
        # Probe exact Nitro direct max_per_tx under Nitro's tx size cap (starts at 14, backs off on 'oversized data')
        direct_max = 14
        for cand in (14, 13, 12, 11, 10):
            try:
                print(f"[NITRO 3x3] Probing Direct max_per_tx={cand} on Nitro...")
                run_direct_n(rpc, stock_ep, accs_sol[:cand], keys[:cand], cand, max_per_tx=cand)
                direct_max = cand
                print(f"[NITRO 3x3] Confirmed Nitro Direct max_per_tx={direct_max}!")
                # Finish warming remaining accs_sol[cand:]
                run_direct_n(rpc, stock_ep, accs_sol[cand:], keys[cand:], 256 - cand, max_per_tx=direct_max)
                break
            except Exception as e:
                if "oversized" in str(e).lower():
                    rpc.sync_nonce()
                    continue
                raise

        print(f"[NITRO 3x3] Warming nonce 0 -> 1 across remaining 256-account sets (direct_max={direct_max})...")
        run_direct_n(rpc, stock_ep, accs_hr, keys, 256, max_per_tx=direct_max)
        run_direct_n(rpc, stock_ep, accs_stylus, keys, 256, max_per_tx=direct_max)
        # Warm both EP nonce (for Claim-Only) and fastAccount.seq0 (for Compact) on accs_fork!
        run_direct_n(rpc, forked_ep, accs_fork, keys, 256, max_per_tx=direct_max)
        run_compact_fork_n(rpc, forked_ep, claim_agg, accs_fork, keys, 256, single_tx_max=128, chunk_size=64)
        # Clear warmup tx records so only measured benchmark txs are L1-estimated!
        rpc.recorded_txs.clear()

        # 4. Run full sweeps across NS = [1..8, 16, 32, 64, 128, 256]!
        direct_sol: dict[str, Any] = {}
        direct_hr: dict[str, Any] = {}
        direct_sty: dict[str, Any] = {}
        agg_stock_sty: dict[str, Any] = {}
        agg_fork_compact_sty: dict[str, Any] = {}
        agg_fork_claim_sty: dict[str, Any] = {}

        print("\n=== SWEEP 1: Direct · stock EP v0.9 · Solidity ===")
        for n in NS:
            res = run_direct_n(rpc, stock_ep, accs_sol, keys, n, max_per_tx=direct_max)
            direct_sol[str(n)] = res
            print(f"  [Direct-Sol] N={n:3d} txs={res['txCount']:2d} l2Total={res['l2TotalGas']:>11,} l2/op={res['l2GasPerOp']:>9,.1f}")

        print("\n=== SWEEP 2: Direct · stock EP v0.9 · Handrolled EVM ===")
        for n in NS:
            res = run_direct_n(rpc, stock_ep, accs_hr, keys, n, max_per_tx=direct_max)
            direct_hr[str(n)] = res
            print(f"  [Direct-HR ] N={n:3d} txs={res['txCount']:2d} l2Total={res['l2TotalGas']:>11,} l2/op={res['l2GasPerOp']:>9,.1f}")

        print("\n=== SWEEP 3: Direct · stock EP v0.9 · Arbitrum Stylus ===")
        for n in NS:
            res = run_direct_n(rpc, stock_ep, accs_stylus, keys, n, max_per_tx=direct_max)
            direct_sty[str(n)] = res
            print(f"  [Direct-Sty] N={n:3d} txs={res['txCount']:2d} l2Total={res['l2TotalGas']:>11,} l2/op={res['l2GasPerOp']:>9,.1f}")

        # Determine exact max_per_tx for Stock EP handleAggregatedOps on Nitro (95KB cap & 32M gas)
        print("\n=== SWEEP 4: Aggregation · stock EP v0.9 · Arbitrum Stylus (REAL leanVM@42a684c5) ===")
        stock_agg_max = 128
        for n in NS:
            while True:
                try:
                    res = run_stock_agg_n(rpc, stock_ep, stock_agg, accs_stylus, keys, n, max_per_tx=stock_agg_max)
                    break
                except Exception as e:
                    rpc.sync_nonce()
                    if n >= 128 and stock_agg_max > 64:
                        next_max = 96 if stock_agg_max == 128 else 64
                        print(f"  [StockAgg-Sty] N={n} at max_per_tx={stock_agg_max} hit Nitro cap ({e}); retrying with max_per_tx={next_max}...")
                        stock_agg_max = next_max
                    else:
                        raise
            agg_stock_sty[str(n)] = res
            print(
                f"  [StockAgg-Sty] N={n:3d} proofs={res['proofCount']} txs={res['txCount']:2d} "
                f"stageL2={res['l2StagingGas']:>11,} execL2={res['l2VerifyAndExecGas']:>10,} "
                f"totalL2={res['l2TotalGas']:>11,} l2/op={res['l2GasPerOp']:>9,.1f}"
            )

        print("\n=== SWEEP 5: Aggregation · forked EP v0.9 (Compact) · Arbitrum Stylus (EXACT SAME verifier) ===")
        for n in NS:
            res = run_compact_fork_n(rpc, forked_ep, claim_agg, accs_fork, keys, n, single_tx_max=128, chunk_size=64)
            agg_fork_compact_sty[str(n)] = res
            print(
                f"  [ForkCmp-Sty ] N={n:3d} mode={res['mode']:19s} txs={res['txCount']:2d} "
                f"stageL2={res['l2StagingGas']:>11,} execL2={res['l2VerifyAndExecGas']:>10,} "
                f"totalL2={res['l2TotalGas']:>11,} l2/op={res['l2GasPerOp']:>9,.1f}"
            )

        print("\n=== SWEEP 6 (Auxiliary): Aggregation · forked EP v0.9 (Claim-Only) · Arbitrum Stylus ===")
        claim_max = min(stock_agg_max, 128)
        for n in CLAIM_ONLY_NS:
            try:
                res = run_claim_only_n(rpc, forked_ep, claim_agg, accs_fork, keys, n, max_per_tx=claim_max)
            except Exception as e:
                if n >= 128 and claim_max > 64:
                    print(f"  [ClaimOnly] N={n} at max={claim_max} hit cap ({e}); using max=64...")
                    claim_max = 64
                    res = run_claim_only_n(rpc, forked_ep, claim_agg, accs_fork, keys, n, max_per_tx=claim_max)
                else:
                    raise
            agg_fork_claim_sty[str(n)] = res
            print(
                f"  [ClaimOnly   ] N={n:3d} proofs={res['proofCount']} txs={res['txCount']:2d} "
                f"stageL2={res['l2StagingGas']:>11,} execL2={res['l2VerifyAndExecGas']:>10,} "
                f"totalL2={res['l2TotalGas']:>11,} l2/op={res['l2GasPerOp']:>9,.1f}"
            )

        # 5. Measure RingBufferProofStore warm staging on Nitro for comparison against LVC1 CREATE
        print("\n=== MICROBENCH: RingBufferProofStore warm SSTORE staging on Nitro ===")
        rb = rpc.deploy("RingBufferProofStore.sol/RingBufferProofStore.json")
        total_words = (len(p2_bytes) + 30) // 31
        pre_sel = selector("preallocate(uint256,uint256)")
        pre_total = 0
        for s in range(0, total_words, 800):
            cnt = min(800, total_words - s)
            r = rpc.send_tx(rb, pre_sel + encode(["uint256", "uint256"], [s, cnt]))
            pre_total += int(r["gasUsed"], 16)
        write_sel = selector("writeChunk(uint256,bytes)")
        rb_chunk_bytes = 750 * 31  # 23,250 B
        rb_stage_l2 = 0
        rb_txs = 0
        slot = 0
        for off in range(0, len(p2_bytes), rb_chunk_bytes):
            sl = p2_bytes[off : off + rb_chunk_bytes]
            r = rpc.send_tx(rb, write_sel + encode(["uint256", "bytes"], [slot, sl]))
            rb_stage_l2 += int(r["gasUsed"], 16)
            rb_txs += 1
            slot += (len(sl) + 30) // 31
        print(f"  RingBufferProofStore ({len(p2_bytes)} B): prealloc={pre_total:,}, warmWrite={rb_stage_l2:,} ({rb_txs} txs)")

        out: dict[str, Any] = {
            "chain": "Arbitrum Nitro v3.12.2 (ArbOS 61)",
            "clientVersion": rpc.client_version,
            "chainId": rpc.chain_id,
            "profile": "ethereum/lean-sphincs@164608f (36B PK, 5646B sig)",
            "prover": "leanEthereum/leanVM@42a684c563a203069d3b2d79363fff0f1ec27186 (144b-signatures, log_inv_rate=4)",
            "contracts": {
                "stockEntryPoint": stock_ep,
                "forkedEntryPointCompactChunkAgg": forked_ep,
                "solidityDirectVerifier": sol_verifier,
                "handrolledDirectVerifier": hr_verifier,
                "stylusDirectVerifier": direct_stylus,
                "stylusAggregateVerifier144b": agg_stylus,
                "stockAggregator": stock_agg,
                "claimAggregator": claim_agg,
            },
            "stylusSmokeTest": {
                "n": 2,
                "lvo1ProofBytes": len(p2_bytes),
                "nativeProofBytes": p2["nativeBytes"],
                "whirOpeningBytes": p2["whirOpeningBytes"],
                "lvc1StagingL2Gas": st_l2,
                "bareVerifyAggregateL2Gas": smoke_verify_gas,
            },
            "compactRegistrationPerAccount": reg_stats,
            "ringBufferWarmStagingNitro": {
                "sampleProofBytes": len(p2_bytes),
                "oneTimePreallocL2Gas": pre_total,
                "warmStagingTxCount": rb_txs,
                "warmStagingL2Gas": rb_stage_l2,
                "gasPerByte": round(rb_stage_l2 / len(p2_bytes), 2),
            },
            "directSolidity": direct_sol,
            "directHandrolled": direct_hr,
            "directStylus": direct_sty,
            "aggStockStylus": agg_stock_sty,
            "aggForkCompactStylus": agg_fork_compact_sty,
            "aggForkClaimOnlyStylus": agg_fork_claim_sty,
            "aggregationPureEvmBlocked": {
                "solidityPrimitivesLowerBoundGas": 2_742_910_861,
                "handrolledPrimitivesLowerBoundGas": 458_422_444,
                "nitroTxGasCap": 32_000_000,
                "reason": "Pure-EVM leanVM verification exceeds Nitro's 32M tx gas limit by 85.7x (Solidity) and 14.3x (Handrolled EVM).",
            },
        }

        # 6. Check if any rank reversal / break-even occurs on L2 total gas OR combined L2+L1 gas, and narrow it!
        print("\n=== ENRICHING EXACT NITRO L1 POSTING GAS VIA NodeInterface.gasEstimateL1Component ===")
        enrich_l1_posting_gas(rpc, out)

        # Print summary & detect any break-even interval to narrow
        print("\n=== NITRO 3x3 SUMMARY (L2 Exec Gas | L1 Posting Gas @1x | Combined @1x) ===")
        for n in NS:
            k = str(n)
            ds = direct_sol[k]
            dh = direct_hr[k]
            dy = direct_sty[k]
            as_ = agg_stock_sty[k]
            af = agg_fork_compact_sty[k]
            print(
                f"N={n:3d} | DirSol L2={ds['l2TotalGas']:>10,} L1={ds['l1PostingGasTotalAt1xRatio']:>9,} "
                f"| DirHR L2={dh['l2TotalGas']:>10,} "
                f"| DirSty L2={dy['l2TotalGas']:>10,} L1={dy['l1PostingGasTotalAt1xRatio']:>9,} "
                f"| StockAgg L2={as_['l2TotalGas']:>11,} L1={as_['l1PostingGasTotalAt1xRatio']:>9,} "
                f"| ForkCmp L2={af['l2TotalGas']:>11,} L1={af['l1PostingGasTotalAt1xRatio']:>9,}"
            )

        # Save initial report BEFORE optional break-even narrowing so nothing is ever lost!
        report_path = ROOT / "reports/bench_3x3_nitro.json"
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(json.dumps(out, indent=2))
        print(f"\nSaved Nitro 3x3 report to {report_path}")

        # Check for break-even intervals on L2-only, L1-only, OR Combined (1x, 10x, 100x) and run intermediate N!
        # Reset L1 price back to 0 first if we need to run intermediate N!
        extra_ns: set[int] = set()
        for idx in range(len(NS) - 1):
            n1, n2 = NS[idx], NS[idx + 1]
            if n2 - n1 <= 1:
                continue
            k1, k2 = str(n1), str(n2)
            for agg_dict in (agg_stock_sty, agg_fork_compact_sty):
                for dir_dict in (direct_sty, direct_hr):
                    # Check L2 total gas crossover
                    if agg_dict[k1]["l2TotalGas"] > dir_dict[k1]["l2TotalGas"] and agg_dict[k2]["l2TotalGas"] <= dir_dict[k2]["l2TotalGas"]:
                        extra_ns.update([n1 + (n2 - n1) // 4, (n1 + n2) // 2, n1 + 3 * (n2 - n1) // 4])
                    # Check Combined 1x crossover
                    if agg_dict[k1]["combinedTotalGasAt1xRatio"] > dir_dict[k1]["combinedTotalGasAt1xRatio"] and agg_dict[k2]["combinedTotalGasAt1xRatio"] <= dir_dict[k2]["combinedTotalGasAt1xRatio"]:
                        extra_ns.update([n1 + (n2 - n1) // 4, (n1 + n2) // 2, n1 + 3 * (n2 - n1) // 4])
                    # Check L1 posting gas crossover (important at high L1/L2 fee ratios!)
                    if agg_dict[k1]["l1PostingGasTotalAt1xRatio"] > dir_dict[k1]["l1PostingGasTotalAt1xRatio"] and agg_dict[k2]["l1PostingGasTotalAt1xRatio"] <= dir_dict[k2]["l1PostingGasTotalAt1xRatio"]:
                        extra_ns.update([n1 + (n2 - n1) // 4, (n1 + n2) // 2, n1 + 3 * (n2 - n1) // 4])
                    # Check L2 exec-only (excluding staging) crossover
                    if agg_dict[k1]["l2VerifyAndExecGas"] > dir_dict[k1]["l2TotalGas"] and agg_dict[k2]["l2VerifyAndExecGas"] <= dir_dict[k2]["l2TotalGas"]:
                        extra_ns.update([n1 + (n2 - n1) // 4, (n1 + n2) // 2, n1 + 3 * (n2 - n1) // 4])

        extra_sorted = sorted(x for x in extra_ns if str(x) not in direct_sty)
        if extra_sorted:
            print(f"\n=== BREAK-EVEN NARROWING: Running intermediate N = {extra_sorted} ===")
            rpc.send_tx(ARB_OWNER, selector("setL1PricePerUnit(uint256)") + encode(["uint256"], [0]), gas=500_000)
            for n in extra_sorted:
                direct_sol[str(n)] = run_direct_n(rpc, stock_ep, accs_sol, keys, n, max_per_tx=direct_max)
                direct_hr[str(n)] = run_direct_n(rpc, stock_ep, accs_hr, keys, n, max_per_tx=direct_max)
                direct_sty[str(n)] = run_direct_n(rpc, stock_ep, accs_stylus, keys, n, max_per_tx=direct_max)
                agg_stock_sty[str(n)] = run_stock_agg_n(rpc, stock_ep, stock_agg, accs_stylus, keys, n, max_per_tx=stock_agg_max)
                agg_fork_compact_sty[str(n)] = run_compact_fork_n(rpc, forked_ep, claim_agg, accs_fork, keys, n, single_tx_max=128, chunk_size=64)
            enrich_l1_posting_gas(rpc, out)
            report_path.write_text(json.dumps(out, indent=2))
            print(f"Updated {report_path} with intermediate break-even points {extra_sorted}!")

    finally:
        if not args.keep_container:
            subprocess.run(["docker", "rm", "-f", args.container], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            print(f"[NITRO 3x3] Stopped and removed container {args.container}.")


if __name__ == "__main__":
    main()
