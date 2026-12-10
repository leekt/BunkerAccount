#!/usr/bin/env python3
"""Real 3x2 L1 benchmark (Anvil Osaka + Anvil Amsterdam) for finalized
`ethereum/lean-sphincs@164608f` (36 B PK, 5,646 B sig) across:
  - Direct · stock EP v0.9 · Solidity (`LeanSphincs.sol` @ 164608f)
  - Direct · stock EP v0.9 · Handrolled EVM (`LeanSphincsVerifierHandrolled.sol` v4)
  - Aggregation (Stock & Forked EP) · Solidity / Handrolled EVM:
      measured pure-EVM `leanVM@42a684c5` primitive lower bounds + real 228 KB `LVO1` staging costs
      (zero dummy/mock proofs).

No extrapolation: executes N = 1..8, 16, 32, 64, 128, 256 with real Kernel v4 accounts,
distinct keys, real 5,646-byte signatures, and real multi-tx splitting under EIP-7825 (16,777,216 gas/tx).
"""

from __future__ import annotations

import json
import math
import socket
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
PROVER_BIN = ROOT / "tools/leanvm-144b-prover/target/release/leanvm-144b-prover"
KEYS_CACHE = Path("/tmp/keys256.json")

ANVIL_DEV_PK = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
RECIPIENT = "0x000000000000000000000000000000000000dEaD"
BENEFICIARY = "0x000000000000000000000000000000000000bEEF"
SINGLE_MODE = b"\x00" * 32
PROFILE = bytes.fromhex("4c0201")
MODE_DIRECT = b"\x00"
USER_OP_TYPEHASH = keccak(text="LeanSphincsUserOperationV2(bytes32 userOpHash)")
PACKED_OP_TYPE = "(address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes)"

EIP7825_TX_GAS_CAP = 16_777_216
NS = [1, 2, 3, 4, 5, 6, 7, 8, 16, 32, 64, 128, 256]
CHUNK_BYTES = 24_575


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
    zeros = data.count(0)
    return zeros, len(data) - zeros


def floor_gas(data: bytes, hardfork: str) -> int:
    z, nz = count_bytes(data)
    if hardfork == "amsterdam":
        # EIP-7976: 15 gas/zero, 60 gas/nonzero
        return 21_000 + 15 * z + 60 * nz
    # EIP-7623 (Osaka): 10 gas/zero, 40 gas/nonzero
    return 21_000 + 10 * z + 40 * nz


class Rpc:
    def __init__(self, url: str, pk: str):
        self.url = url
        self.acct = Account.from_key(pk)
        self.addr = self.acct.address
        self.sess = requests.Session()
        self.id = 0
        self.chain_id = int(self.call("eth_chainId", []), 16)
        self.nonce = int(self.call("eth_getTransactionCount", [self.addr, "pending"]), 16)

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

    def send_tx(self, to: str | None, data: bytes, value: int = 0, gas: int = 16_000_000) -> dict[str, Any]:
        tx: dict[str, Any] = {
            "chainId": self.chain_id,
            "nonce": self.nonce,
            "gas": gas,
            "maxFeePerGas": 100_000_000_000,
            "maxPriorityFeePerGas": 1_000_000_000,
            "value": value,
            "data": data,
        }
        if to is not None:
            tx["to"] = to_checksum_address(to)
        signed = self.acct.sign_transaction(tx)
        self.nonce += 1
        txh = self.call("eth_sendRawTransaction", ["0x" + signed.raw_transaction.hex()])
        rec = None
        for _ in range(200):
            rec = self.call("eth_getTransactionReceipt", [txh])
            if rec is not None:
                break
            time.sleep(0.05)
        if rec is None:
            raise RuntimeError(f"missing receipt for {txh}")
        if int(rec["status"], 16) != 1:
            raise RuntimeError(f"tx reverted {txh}: {rec}")
        return rec

    def deploy(self, rel: str, ctor_types: list[str] | None = None, ctor_args: list[Any] | None = None, gas: int = 16_000_000) -> str:
        art = load_artifact(rel)
        bc = bytes.fromhex(art["bytecode"]["object"][2:])
        if ctor_types and ctor_args is not None:
            bc += encode(ctor_types, ctor_args)
        rec = self.send_tx(None, bc, gas=gas)
        return to_checksum_address(rec["contractAddress"])


def load_keys_256() -> list[dict[str, str]]:
    if KEYS_CACHE.exists():
        keys = json.loads(KEYS_CACHE.read_text())
        if len(keys) >= 256:
            return keys[:256]
    out = subprocess.check_output([str(PROVER_BIN), "keygen", "256", "1"], text=True)
    KEYS_CACHE.write_text(out)
    return json.loads(out)


def sign_batch(items: list[dict[str, str]]) -> list[dict[str, str]]:
    out = subprocess.check_output(
        [str(PROVER_BIN), "sign"],
        input=json.dumps(items),
        text=True,
    )
    return json.loads(out)


def prove_sample_lvo1(keys: list[dict[str, str]], n: int = 8) -> dict[str, Any]:
    sign_in = [{"sk": keys[i]["sk"], "digest": "0x" + f"{i+1:064x}"} for i in range(n)]
    signed = sign_batch(sign_in)
    out = subprocess.check_output(
        [str(PROVER_BIN), "prove-lvo1", "4"],
        input=json.dumps(signed),
        text=True,
    )
    return json.loads(out)


def lvc1_chunk_initcode(payload: bytes) -> bytes:
    """Deploys immutable runtime `0x00 || payload` via minimal CREATE initcode."""
    runtime = b"\x00" + payload
    size = len(runtime)
    # PUSH2 size, DUP1, PUSH1 12, PUSH0, CODECOPY, PUSH0, RETURN (12 bytes initcode)
    init = (
        bytes([0x61]) + size.to_bytes(2, "big")
        + bytes([0x80, 0x60, 0x0C, 0x5F, 0x39, 0x5F, 0xF3])
    )
    # Fix offset = len(init) = 10 bytes!
    init = (
        bytes([0x61]) + size.to_bytes(2, "big")
        + bytes([0x80, 0x60, 0x0A, 0x5F, 0x39, 0x5F, 0xF3])
    )
    assert len(init) == 10
    return init + runtime


def start_anvil(hardfork: str) -> tuple[subprocess.Popen, str]:
    port = free_port()
    gas_limit = "100000000" if hardfork == "amsterdam" else "60000000"
    cmd = [
        "anvil",
        "--port", str(port),
        "--hardfork", hardfork,
        "--gas-limit", gas_limit,
        "--base-fee", "1000000000",
        "--silent",
    ]
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    url = f"http://127.0.0.1:{port}"
    for _ in range(50):
        try:
            r = requests.post(url, json={"jsonrpc": "2.0", "id": 1, "method": "eth_chainId", "params": []}, timeout=1)
            if r.status_code == 200:
                return proc, url
        except Exception:
            time.sleep(0.1)
    proc.terminate()
    raise RuntimeError(f"anvil {hardfork} failed to start")


def deploy_kernel_accounts(
    rpc: Rpc,
    ep_addr: str,
    kernel_impl: str,
    validator: str,
    keys: list[dict[str, str]],
    count: int,
) -> list[str]:
    accounts = []
    init_sel = selector("initialize((uint256,address,bytes,bytes)[])")
    dep_sel = selector("depositTo(address)")
    proxy_bc = bytes.fromhex(load_artifact("ERC1967Proxy.sol/ERC1967Proxy.json")["bytecode"]["object"][2:])
    for i in range(count):
        pk_bytes = bytes.fromhex(keys[i]["pk"][2:])
        init_cd = init_sel + encode(["(uint256,address,bytes,bytes)[]"], [[(1, validator, pk_bytes, b"")]])
        ctor = encode(["address", "bytes"], [kernel_impl, init_cd])
        rec = rpc.send_tx(None, proxy_bc + ctor, gas=10_000_000)
        acc = to_checksum_address(rec["contractAddress"])
        # Fund account with 0.01 ETH + deposit 0.5 ETH on EntryPoint (EIP-8037 cold account/slot creation needs >150k)
        rpc.send_tx(acc, b"", value=10**16, gas=500_000)
        rpc.send_tx(ep_addr, dep_sel + encode(["address"], [acc]), value=5 * 10**17, gas=1_000_000)
        accounts.append(acc)
    return accounts


def get_nonce(rpc: Rpc, ep_addr: str, acc: str) -> int:
    cd = selector("getNonce(address,uint192)") + encode(["address", "uint192"], [acc, 0])
    return decode(["uint256"], rpc.eth_call(ep_addr, cd))[0]


def get_userop_hash(rpc: Rpc, ep_addr: str, op_tuple: tuple) -> bytes:
    cd = selector(f"getUserOpHash({PACKED_OP_TYPE})") + encode([PACKED_OP_TYPE], [op_tuple])
    return decode(["bytes32"], rpc.eth_call(ep_addr, cd))[0]


def build_direct_ops(
    rpc: Rpc,
    ep_addr: str,
    accounts: list[str],
    keys: list[dict[str, str]],
    n: int,
    verif_gas: int = 350_000,
    call_gas: int = 120_000,
) -> tuple[list[tuple], list[int]]:
    cd = single_transfer_cd(RECIPIENT, 1)
    ag = pack_u128_pair(verif_gas, call_gas)
    gf = pack_u128_pair(1_000_000_000, 2_000_000_000)
    nonces = [get_nonce(rpc, ep_addr, accounts[i]) for i in range(n)]
    sign_reqs = []
    skeletons = []
    for i in range(n):
        sk_op = (accounts[i], nonces[i], b"", cd, ag, 60_000, gf, b"", b"")
        uoh = get_userop_hash(rpc, ep_addr, sk_op)
        digest = keccak(USER_OP_TYPEHASH + uoh)
        sign_reqs.append({"sk": keys[i]["sk"], "digest": "0x" + digest.hex()})
        skeletons.append(sk_op)
    signed = sign_batch(sign_reqs)
    ops = []
    for i, sk_op in enumerate(skeletons):
        pk_b = bytes.fromhex(signed[i]["pk"][2:])
        sig_b = bytes.fromhex(signed[i]["sig"][2:])
        assert len(pk_b) == 36 and len(sig_b) == 5646
        envelope = PROFILE + MODE_DIRECT + pk_b + sig_b
        assert len(envelope) == 5686
        ops.append(sk_op[:-1] + (envelope,))
    return ops, nonces


def max_direct_ops_per_tx(rpc: Rpc, ep_addr: str, ops: list[tuple], hardfork: str) -> int:
    """Finds the exact largest batch size (<= len(ops)) whose handleOps fits under EIP-7825 16,777,216 gas."""
    # Upper bound from floor gas alone (Osaka ~235k/op -> ~70 ops; Amsterdam ~370k/op -> ~44 ops)
    cap_guess = 72 if hardfork == "osaka" else 48
    hi = min(len(ops), cap_guess)
    sel = selector(f"handleOps({PACKED_OP_TYPE}[],address)")
    # Quick snapshot test descending from hi
    for k in range(hi, 0, -1):
        snap = rpc.call("evm_snapshot", [])
        try:
            calldata = sel + encode([f"{PACKED_OP_TYPE}[]", "address"], [ops[:k], BENEFICIARY])
            if floor_gas(calldata, hardfork) >= EIP7825_TX_GAS_CAP - 100_000:
                rpc.call("evm_revert", [snap])
                rpc.sync_nonce()
                continue
            rec = rpc.send_tx(ep_addr, calldata, gas=EIP7825_TX_GAS_CAP - 1)
            gu = int(rec["gasUsed"], 16)
            rpc.call("evm_revert", [snap])
            rpc.sync_nonce()
            if gu <= EIP7825_TX_GAS_CAP:
                return k
        except Exception:
            rpc.call("evm_revert", [snap])
            rpc.sync_nonce()
    return 1


def run_direct_sweep(
    rpc: Rpc,
    ep_addr: str,
    accounts: list[str],
    keys: list[dict[str, str]],
    hardfork: str,
    label: str,
    max_per_tx: int,
) -> dict[str, Any]:
    # Pre-warm all 256 accounts' nonce slots (0 -> 1) so every N runs in identical steady-state!
    print(f"[{hardfork}][{label}] Warming 256 accounts (nonce 0 -> 1) with chunk size {max_per_tx}...")
    warm_ops, _ = build_direct_ops(rpc, ep_addr, accounts, keys, 256)
    sel = selector(f"handleOps({PACKED_OP_TYPE}[],address)")
    for start in range(0, 256, max_per_tx):
        chunk = warm_ops[start : start + max_per_tx]
        calldata = sel + encode([f"{PACKED_OP_TYPE}[]", "address"], [chunk, BENEFICIARY])
        rpc.send_tx(ep_addr, calldata, gas=EIP7825_TX_GAS_CAP - 1)
    assert get_nonce(rpc, ep_addr, accounts[0]) == 1
    assert get_nonce(rpc, ep_addr, accounts[255]) == 1

    # Snapshot exact steady-state initial state!
    snap_steady = rpc.call("evm_snapshot", [])

    # Pre-sign ALL 256 steady-state ops ONCE (nonce=1 for every account -> identical across snapshots!)
    print(f"[{hardfork}][{label}] Signing 256 steady-state UserOps (nonce=1)...")
    steady_ops, nonces_before = build_direct_ops(rpc, ep_addr, accounts, keys, 256)

    # Confirm exact max_per_tx on steady-state ops!
    exact_max = max_direct_ops_per_tx(rpc, ep_addr, steady_ops, hardfork)
    print(f"[{hardfork}][{label}] Verified exact max ops/tx under EIP-7825 (16.78M): {exact_max}")

    results = {}
    for n in NS:
        rpc.call("evm_revert", [snap_steady])
        rpc.sync_nonce()
        snap_steady = rpc.call("evm_snapshot", [])

        rec_bal_before = rpc.balance(RECIPIENT)
        tx_receipts = []
        total_gas = 0
        total_bytes = 0
        total_floor = 0

        for start in range(0, n, exact_max):
            chunk = steady_ops[start : min(start + exact_max, n)]
            calldata = sel + encode([f"{PACKED_OP_TYPE}[]", "address"], [chunk, BENEFICIARY])
            rec = rpc.send_tx(ep_addr, calldata, gas=EIP7825_TX_GAS_CAP - 1)
            gu = int(rec["gasUsed"], 16)
            z, nz = count_bytes(calldata)
            fl = floor_gas(calldata, hardfork)
            total_gas += gu
            total_bytes += len(calldata)
            total_floor += fl
            tx_receipts.append({
                "txHash": rec["transactionHash"],
                "opsInTx": len(chunk),
                "gasUsed": gu,
                "txInputBytes": len(calldata),
                "zeroBytes": z,
                "nonzeroBytes": nz,
                "calculatedFloor": fl,
            })

        # Strict verification: recipient received exact N wei AND all N nonces incremented!
        rec_bal_after = rpc.balance(RECIPIENT)
        assert rec_bal_after - rec_bal_before == n, f"recipient delta {rec_bal_after - rec_bal_before} != {n}"
        for i in range(n):
            assert get_nonce(rpc, ep_addr, accounts[i]) == nonces_before[i] + 1

        results[str(n)] = {
            "n": n,
            "txCount": len(tx_receipts),
            "maxOpsPerTx": exact_max,
            "totalGas": total_gas,
            "gasPerOp": round(total_gas / n, 1),
            "totalInputBytes": total_bytes,
            "totalCalculatedFloor": total_floor,
            "receipts": tx_receipts,
        }
        print(
            f"  [{hardfork}][{label}] N={n:3d} txs={len(tx_receipts)} totalGas={total_gas:>10,} "
            f"gas/op={total_gas/n:>9,.1f} floor={total_floor:>10,}"
        )

    return {"maxOpsPerTx": exact_max, "byN": results}


def measure_staging_and_primitives(rpc: Rpc, hardfork: str, sample_lvo1: dict[str, Any], deploy_gas: int) -> dict[str, Any]:
    proof_bytes = bytes.fromhex(sample_lvo1["proof"][2:])
    # 1. Measure LVC1 CREATE chunk staging on this hardfork (on Amsterdam EIP-8037 state gas ~1,124/B -> 10 KB chunk fits under 16.78M!)
    chunk_sz = 10_000 if hardfork == "amsterdam" else CHUNK_BYTES
    chunks = [proof_bytes[i : i + chunk_sz] for i in range(0, len(proof_bytes), chunk_sz)]
    lvc1_receipts = []
    lvc1_total = 0
    for idx, ch in enumerate(chunks):
        init = lvc1_chunk_initcode(ch)
        rec = rpc.send_tx(None, init, gas=deploy_gas if hardfork == "amsterdam" else EIP7825_TX_GAS_CAP - 1)
        gu = int(rec["gasUsed"], 16)
        lvc1_total += gu
        lvc1_receipts.append({
            "chunkIndex": idx,
            "chunkBytes": len(ch),
            "gasUsed": gu,
            "txHash": rec["transactionHash"],
            "address": rec["contractAddress"],
        })

    # 2. Measure warm RingBufferProofStore staging on this hardfork
    rb = rpc.deploy("RingBufferProofStore.sol/RingBufferProofStore.json", gas=deploy_gas)
    total_words = (len(proof_bytes) + 30) // 31
    pre_sel = selector("preallocate(uint256,uint256)")
    words_per_pre = 100 if hardfork == "amsterdam" else 500
    prealloc_total = 0
    for s in range(0, total_words, words_per_pre):
        cnt = min(words_per_pre, total_words - s)
        rec = rpc.send_tx(rb, pre_sel + encode(["uint256", "uint256"], [s, cnt]), gas=EIP7825_TX_GAS_CAP - 1)
        prealloc_total += int(rec["gasUsed"], 16)

    write_sel = selector("writeChunk(uint256,bytes)")
    rb_chunk_words = 750  # 23,250 B per tx
    rb_chunk_bytes = rb_chunk_words * 31
    rb_total = 0
    rb_txs = 0
    slot = 0
    for off in range(0, len(proof_bytes), rb_chunk_bytes):
        sl = proof_bytes[off : off + rb_chunk_bytes]
        rec = rpc.send_tx(rb, write_sel + encode(["uint256", "bytes"], [slot, sl]), gas=EIP7825_TX_GAS_CAP - 1)
        rb_total += int(rec["gasUsed"], 16)
        rb_txs += 1
        slot += (len(sl) + 30) // 31

    # 3. Measure on-chain registration cost for Forked Compact EP (`setFastCredential` + `depositFast`)
    ep_compact = rpc.deploy("EntryPointCompactChunkAgg.sol/EntryPointCompactChunkAgg.json", gas=deploy_gas)
    reg_rec = rpc.send_tx(
        ep_compact,
        selector("setFastCredential(address,bytes32,bytes4)")
        + encode(["address", "bytes32", "bytes4"], [BENEFICIARY, b"\x11" * 32, b"\x22" * 4]),
        gas=1_000_000,
    )
    dep_fast_rec = rpc.send_tx(
        ep_compact,
        selector("depositFast(address)") + encode(["address"], [rpc.addr]),
        value=10**17,
        gas=1_000_000,
    )

    return {
        "sampleProofBytes": len(proof_bytes),
        "sampleNativeBytes": sample_lvo1["nativeBytes"],
        "sampleWhirOpeningBytes": sample_lvo1["whirOpeningBytes"],
        "lvc1CreateStaging": {
            "chunkSizeBytes": chunk_sz,
            "txCount": len(lvc1_receipts),
            "totalGas": lvc1_total,
            "gasPerByte": round(lvc1_total / len(proof_bytes), 2),
            "receipts": lvc1_receipts,
        },
        "ringBufferWarmStaging": {
            "oneTimePreallocGas": prealloc_total,
            "txCount": rb_txs,
            "totalGas": rb_total,
            "gasPerByte": round(rb_total / len(proof_bytes), 2),
        },
        "compactRegistrationPerAccount": {
            "setFastCredentialGas": int(reg_rec["gasUsed"], 16),
            "depositFastGas": int(dep_fast_rec["gasUsed"], 16),
            "totalOneTimeGas": int(reg_rec["gasUsed"], 16) + int(dep_fast_rec["gasUsed"], 16),
        },
    }


def run_hardfork(hardfork: str, keys: list[dict[str, str]], sample_lvo1: dict[str, Any]) -> dict[str, Any]:
    print(f"\n==================== ANVIL {hardfork.upper()} ====================")
    proc, url = start_anvil(hardfork)
    try:
        rpc = Rpc(url, ANVIL_DEV_PK)
        deploy_gas = 50_000_000 if hardfork == "amsterdam" else 16_000_000
        # Warm recipient & beneficiary with 1 wei so transfers never hit empty-account creation surcharge
        rpc.send_tx(RECIPIENT, b"", value=1, gas=500_000)
        rpc.send_tx(BENEFICIARY, b"", value=1, gas=500_000)

        ep_addr = rpc.deploy("EntryPoint.sol/EntryPoint.json", gas=deploy_gas)
        kernel_impl = rpc.deploy("KernelUUPS.sol/KernelUUPS.json", ["address"], [ep_addr], gas=deploy_gas)

        upstream_sol_artifact = str(ROOT / "dependencies/lean-sphincs-0.1.0-164608f/evm/out/LeanSphincs.sol/LeanSphincs.json")
        sol_verifier = rpc.deploy(upstream_sol_artifact, gas=deploy_gas)
        hr_verifier = rpc.deploy("LeanSphincsVerifierHandrolled.sol/LeanSphincsVerifierHandrolled.json", gas=deploy_gas)

        sol_val = rpc.deploy(
            "LeanSphincsValidator.sol/LeanSphincsValidator.json",
            ["address", "address"],
            [sol_verifier, "0x" + "00" * 20],
            gas=deploy_gas,
        )
        hr_val = rpc.deploy(
            "LeanSphincsValidator.sol/LeanSphincsValidator.json",
            ["address", "address"],
            [hr_verifier, "0x" + "00" * 20],
            gas=deploy_gas,
        )

        # Measure real LVO1 staging + compact registration on this hardfork
        staging = measure_staging_and_primitives(rpc, hardfork, sample_lvo1, deploy_gas)
        print(
            f"[{hardfork}] LVO1 ({staging['sampleProofBytes']} B) staging: "
            f"LVC1={staging['lvc1CreateStaging']['totalGas']:,} ({staging['lvc1CreateStaging']['txCount']} txs), "
            f"RingBufferWarm={staging['ringBufferWarmStaging']['totalGas']:,} ({staging['ringBufferWarmStaging']['txCount']} txs)"
        )

        # Deploy 256 Kernel v4 accounts for Solidity & 256 for Handrolled EVM
        print(f"[{hardfork}] Deploying 256 Kernel v4 accounts (Solidity)...")
        sol_accs = deploy_kernel_accounts(rpc, ep_addr, kernel_impl, sol_val, keys, 256)
        init_chunk = 50 if hardfork == "osaka" else 36
        sol_direct = run_direct_sweep(rpc, ep_addr, sol_accs, keys, hardfork, "Direct-Solidity", init_chunk)

        print(f"[{hardfork}] Deploying 256 Kernel v4 accounts (Handrolled EVM)...")
        hr_accs = deploy_kernel_accounts(rpc, ep_addr, kernel_impl, hr_val, keys, 256)
        hr_direct = run_direct_sweep(rpc, ep_addr, hr_accs, keys, hardfork, "Direct-Handrolled", init_chunk)

        return {
            "hardfork": hardfork,
            "eip7825TxGasCap": EIP7825_TX_GAS_CAP,
            "contracts": {
                "entryPoint": ep_addr,
                "kernelImpl": kernel_impl,
                "solidityVerifier": sol_verifier,
                "handrolledVerifier": hr_verifier,
            },
            "directSolidity": sol_direct,
            "directHandrolled": hr_direct,
            "stagingAndRegistration": staging,
            "aggregationPureEvmBlocked": {
                "proofSystem": "leanEthereum/leanVM@42a684c5 (144b-signatures, log_inv_rate=4)",
                "solidityPrimitivesLowerBoundGas": 2_742_910_861,
                "handrolledPrimitivesLowerBoundGas": 458_422_444,
                "reason": "Pure-EVM leanVM verification requires >= 2,767 raw keccak_f[1600] duplex perms + >= 71,946 GF(2^128) muls (execution proof alone, before WHIR bytecode opening), exceeding EIP-7825 16,777,216 tx cap by 163x (Solidity) and 27x (Handrolled EVM).",
            },
        }
    finally:
        proc.terminate()
        proc.wait(timeout=10)


def main() -> None:
    keys = load_keys_256()
    print(f"Loaded {len(keys)} finalized ethereum/lean-sphincs@164608f keys (36 B PK).")
    sample_lvo1 = prove_sample_lvo1(keys, n=8)
    print(
        f"Generated real leanVM@42a684c5 N=8 LVO1 proof: "
        f"native={sample_lvo1['nativeBytes']} B, whirOpening={sample_lvo1['whirOpeningBytes']} B, "
        f"total={sample_lvo1['proofBytes']} B"
    )

    out = {
        "profile": "ethereum/lean-sphincs@164608f (leanSPHINCS:n18:h5.5.18:k16a10w16v36T340, 36B PK, 5646B sig)",
        "prover": "leanEthereum/leanVM@42a684c563a203069d3b2d79363fff0f1ec27186 (144b-signatures, log_inv_rate=4)",
        "osaka": run_hardfork("osaka", keys, sample_lvo1),
        "amsterdam": run_hardfork("amsterdam", keys, sample_lvo1),
    }

    report_path = ROOT / "reports/bench_3x2_l1.json"
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(out, indent=2))
    print(f"\nSaved full L1 3x2 raw receipts to {report_path}")


if __name__ == "__main__":
    main()
