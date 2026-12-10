#!/usr/bin/env python3
"""Real Multi-Chain Standard EVM (Handrolled EVM + Pure Solidity) LeanVM Aggregate Verifier Benchmark.

Executes REAL mined `LVR1` resumable chunked-calldata verification of real `ethereum/lean-sphincs@164608f`
`LVO1` proofs (N=8 and N=256) on ALL 4 target chains:
  1. Ethereum L1 Osaka (`anvil --hardfork osaka`, EIP-7623 + EIP-7825)
  2. Ethereum L1 Amsterdam (`anvil --hardfork amsterdam`, EIP-7976 + EIP-8037 + EIP-7825)
  3. OP Stack `op-geth:v1.101503.4` (Fjord/Granite, exact Fjord FastLZ L1 fee + L2 execution gas)
  4. Arbitrum Nitro `v3.12.2-5f02f3f` (ArbOS 61, exact Nitro L2 gas + `NodeInterface.gasEstimateL1Component`)

Also verifies `verifyAggregate(claims, "LVR1" || batchId || commitment) == true` on-chain after the
final step, and records exact contract deployment gas on each chain.
"""

from __future__ import annotations

import json
import os
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from eth_abi import decode, encode
from eth_account import Account
from eth_utils import keccak, to_checksum_address
import requests

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bench_3x3_nitro as bn
import bench_abcd_l1 as l1
import bench_abcd_opstack as opb
import evm_agg_lvr1_anvil as lvr_evm
import evm_agg_test_helper as ref

ROOT = Path(__file__).resolve().parents[2]
PROVER_BIN = ROOT / "tools/leanvm-144b-prover/target/release/leanvm-144b-prover"
KEYS_512 = Path("/tmp/keys512.json")

SEL_INIT = keccak(b"initSession(bytes32,bytes,bytes32,bytes,uint32)")[:4]
SEL_STEP = keccak(b"stepSession(bytes32,uint32,bool,bytes,uint32)")[:4]
SEL_SID = keccak(b"computeSessionId(bytes32,bytes32,bytes32)")[:4]
SEL_VERIFY = keccak(b"verifyAggregate(bytes,bytes)")[:4]


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def load_art(sol_file: str, name: str) -> dict[str, Any]:
    return json.loads((ROOT / "out" / sol_file / f"{name}.json").read_text())


def gen_proof(keys: list[dict[str, str]], n: int) -> tuple[bytes, bytes, dict[str, Any]]:
    reqs = [{"sk": keys[i]["sk"], "digest": "0x" + (i + 1001).to_bytes(32, "big").hex()} for i in range(n)]
    sigs = json.loads(subprocess.check_output([str(PROVER_BIN), "sign"], input=json.dumps(reqs).encode()))
    pr = json.loads(subprocess.check_output([str(PROVER_BIN), "prove-lvo1", "4"], input=json.dumps(sigs).encode()))
    return bytes.fromhex(pr["claims"][2:]), bytes.fromhex(pr["proof"][2:]), pr


def deploy_evm_suites(rpc: Any, deploy_fn: Any) -> tuple[str, str, dict[str, int]]:
    dep_gas: dict[str, int] = {}

    def dep(sol_file: str, name: str, types: list[str] | None = None, args: list[Any] | None = None) -> str:
        art = load_art(sol_file, name)
        ctor = encode(types, args) if types and args is not None else b""
        addr, g = deploy_fn(art, ctor)
        dep_gas[name] = g
        return addr

    kf_hr = dep("LeanVmKeccakFHandrolled.sol", "LeanVmKeccakFHandrolled")
    f_whir = dep("LeanVmLvrFacets.sol", "LeanVmLvrWhirFacet")
    f_bus = dep("LeanVmLvrFacets.sol", "LeanVmLvrBusFacet")
    f_kec = dep("LeanVmLvrFacets.sol", "LeanVmLvrKeccakFacet")

    w_full_hr = dep("LeanVmWhirEngine.sol", "LeanVmWhirFullHR", ["address"], [kf_hr])
    w_step_hr = dep("LeanVmWhirEngine.sol", "LeanVmWhirStepHR", ["address"], [kf_hr])
    b_step_hr = dep("LeanVmBusTableEngine.sol", "LeanVmBusTableStepHR", ["address"], [kf_hr])
    b_full_hr = dep("LeanVmBusTableEngine.sol", "LeanVmBusTableFullHR", ["address", "address"], [kf_hr, b_step_hr])
    k_full_hr = dep("LeanVmKeccakGkrEngine.sol", "LeanVmKeccakGkrFullHR", ["address"], [kf_hr])
    k_step_hr = dep("LeanVmKeccakGkrEngine.sol", "LeanVmKeccakGkrStepHR", ["address"], [kf_hr])
    ver_hr = dep(
        "LeanVmAggregateVerifierHandrolled.sol",
        "LeanVmAggregateVerifierHandrolled",
        ["(address,address,address,address,address,address,address,address,address)"],
        [(w_full_hr, b_full_hr, k_full_hr, w_step_hr, b_step_hr, k_step_hr, f_whir, f_bus, f_kec)],
    )

    w_full_sol = dep("LeanVmWhirEngine.sol", "LeanVmWhirFullSol")
    w_step_sol = dep("LeanVmWhirEngine.sol", "LeanVmWhirStepSol")
    b_step_sol = dep("LeanVmBusTableEngine.sol", "LeanVmBusTableStepSol")
    b_full_sol = dep("LeanVmBusTableEngine.sol", "LeanVmBusTableFullSol", ["address"], [b_step_sol])
    k_full_sol = dep("LeanVmKeccakGkrEngine.sol", "LeanVmKeccakGkrFullSol")
    k_step_sol = dep("LeanVmKeccakGkrEngine.sol", "LeanVmKeccakGkrStepSol")
    ver_sol = dep(
        "LeanVmAggregateVerifierSolidity.sol",
        "LeanVmAggregateVerifierSolidity",
        ["(address,address,address,address,address,address,address,address,address)"],
        [(w_full_sol, b_full_sol, k_full_sol, w_step_sol, b_step_sol, k_step_sol, f_whir, f_bus, f_kec)],
    )

    dep_gas["totalHandrolledSuiteDeployGas"] = sum(
        dep_gas[k] for k in [
            "LeanVmKeccakFHandrolled", "LeanVmLvrWhirFacet", "LeanVmLvrBusFacet", "LeanVmLvrKeccakFacet",
            "LeanVmWhirFullHR", "LeanVmWhirStepHR", "LeanVmBusTableStepHR", "LeanVmBusTableFullHR",
            "LeanVmKeccakGkrFullHR", "LeanVmKeccakGkrStepHR", "LeanVmAggregateVerifierHandrolled",
        ]
    )
    dep_gas["totalSoliditySuiteDeployGas"] = sum(
        dep_gas[k] for k in [
            "LeanVmLvrWhirFacet", "LeanVmLvrBusFacet", "LeanVmLvrKeccakFacet",
            "LeanVmWhirFullSol", "LeanVmWhirStepSol", "LeanVmBusTableStepSol", "LeanVmBusTableFullSol",
            "LeanVmKeccakGkrFullSol", "LeanVmKeccakGkrStepSol", "LeanVmAggregateVerifierSolidity",
        ]
    )
    return ver_hr, ver_sol, dep_gas


def run_lvr1_on_rpc(
    send_fn: Any,
    call_fn: Any,
    verifier: str,
    claims: bytes,
    proof: bytes,
    profile: str,
    batch_tag: int,
    tx_gas_cap: int,
) -> dict[str, Any]:
    header_bytes, steps, commitment = lvr_evm.build_lvr1_schedule(claims, proof, profile)
    batch_id = batch_tag.to_bytes(32, "big")
    lvr1_loc = b"LVR1" + batch_id + commitment

    # Check premature verify == false
    pre_ok = int.from_bytes(call_fn(verifier, SEL_VERIFY + encode(["bytes", "bytes"], [claims, lvr1_loc])), "big")
    assert pre_ok == 0, "must be false before init"

    tx_list: list[dict[str, Any]] = []
    init_cd = SEL_INIT + encode(
        ["bytes32", "bytes", "bytes32", "bytes", "uint32"],
        [batch_id, claims, commitment, header_bytes, len(proof)],
    )
    m0 = send_fn(verifier, init_cd, tx_gas_cap, "initSession")
    tx_list.append(m0)

    sid = call_fn(verifier, SEL_SID + encode(["bytes32", "bytes32", "bytes32"], [batch_id, keccak(claims), commitment]))

    max_gas = m0["gasUsed"]
    max_label = "initSession"
    tot_gas = m0["gasUsed"]
    tot_cd = len(init_cd)
    tot_l1_gas = m0.get("l1Gas", 0)
    tot_l1_wei = m0.get("l1FeeWei", 0)
    tot_l1_in_l2 = m0.get("l1FeeInL2Gas", 0)

    for idx, st in enumerate(steps):
        cd = SEL_STEP + encode(
            ["bytes32", "uint32", "bool", "bytes", "uint32"],
            [sid, st["offset"], bool(st["is_back"]), st["chunk"], st["max_work"]],
        )
        m = send_fn(verifier, cd, tx_gas_cap, st["label"])
        tx_list.append(m)
        g = m["gasUsed"]
        tot_gas += g
        tot_cd += len(cd)
        tot_l1_gas += m.get("l1Gas", 0)
        tot_l1_wei += m.get("l1FeeWei", 0)
        tot_l1_in_l2 += m.get("l1FeeInL2Gas", 0)
        if g > max_gas:
            max_gas = g
            max_label = st["label"]

    final_ok = int.from_bytes(call_fn(verifier, SEL_VERIFY + encode(["bytes", "bytes"], [claims, lvr1_loc])), "big")
    assert final_ok == 1, f"{profile} final LVR1 verifyAggregate MUST return true!"

    return {
        "profile": profile,
        "proofBytes": len(proof),
        "claimsBytes": len(claims),
        "txCount": len(tx_list),
        "totalGas": tot_gas,
        "maxTxGas": max_gas,
        "maxTxLabel": max_label,
        "totalCalldataBytes": tot_cd,
        "totalL1Gas": tot_l1_gas,
        "totalL1FeeWei": tot_l1_wei,
        "totalL1FeeInL2Gas": tot_l1_in_l2,
        "verifiedOnChain": True,
        "sampleTxs": [tx_list[0], tx_list[-1]],
    }


def bench_l1_fork(hardfork: str, p8: tuple[bytes, bytes, dict], p256: tuple[bytes, bytes, dict]) -> dict[str, Any]:
    port = free_port()
    proc = subprocess.Popen(
        ["anvil", "--port", str(port), "--hardfork", hardfork, "--gas-limit", "60000000", "--silent"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    time.sleep(1.0)
    try:
        rpc = l1.Rpc(f"http://127.0.0.1:{port}", l1.ANVIL_DEV_PK, default_deploy_gas=50_000_000 if hardfork == "amsterdam" else 16_000_000)
        ver_hr, ver_sol, dep_gas = deploy_evm_suites(rpc, lambda art, ctor: rpc.deploy(art, ctor))

        def send_l1(to: str, cd: bytes, cap: int, label: str) -> dict[str, Any]:
            rcpt = rpc.send_tx(to, cd, gas=cap)
            return {"label": label, "txHash": rcpt["transactionHash"], "gasUsed": int(rcpt["gasUsed"], 16), "inputBytes": len(cd)}

        cap = 45_000_000 if hardfork == "amsterdam" else l1.EIP7825_TX_GAS_CAP - 10_000
        hr_8 = run_lvr1_on_rpc(send_l1, rpc.eth_call, ver_hr, p8[0], p8[1], "hr", 108, cap)
        print(f"[{hardfork.upper()}] HR  N=  8 LVR1: txs={hr_8['txCount']} total={hr_8['totalGas']:,} maxTx={hr_8['maxTxGas']:,} ({hr_8['maxTxLabel']})")
        hr_256 = run_lvr1_on_rpc(send_l1, rpc.eth_call, ver_hr, p256[0], p256[1], "hr", 256, cap)
        print(f"[{hardfork.upper()}] HR  N=256 LVR1: txs={hr_256['txCount']} total={hr_256['totalGas']:,} maxTx={hr_256['maxTxGas']:,} ({hr_256['maxTxLabel']})")
        sol_8 = run_lvr1_on_rpc(send_l1, rpc.eth_call, ver_sol, p8[0], p8[1], "sol", 308, cap)
        print(f"[{hardfork.upper()}] SOL N=  8 LVR1: txs={sol_8['txCount']} total={sol_8['totalGas']:,} maxTx={sol_8['maxTxGas']:,} ({sol_8['maxTxLabel']})")
        return {"deployGas": dep_gas, "handrolled_N8": hr_8, "handrolled_N256": hr_256, "solidity_N8": sol_8}
    finally:
        proc.terminate()
        proc.wait(timeout=5)


def bench_opstack(p8: tuple[bytes, bytes, dict], p256: tuple[bytes, bytes, dict]) -> dict[str, Any]:
    container = "sphincs-opgeth-evm-agg"
    port = free_port()
    subprocess.run(["docker", "rm", "-f", container], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.check_call([
        "docker", "run", "-d", "--name", container, "-p", f"{port}:8545",
        opb.OPGETH_IMAGE,
        "--dev", "--dev.gaslimit", "60000000", "--miner.gaslimit", "60000000",
        "--http", "--http.addr", "0.0.0.0", "--http.port", "8545",
        "--http.api", "eth,net,web3,debug", "--http.vhosts=*",
        "--override.fjord", "0", "--override.granite", "0",
    ], stdout=subprocess.DEVNULL)
    url = f"http://127.0.0.1:{port}"
    time.sleep(2.5)
    try:
        sess = requests.Session()
        dev_acct = sess.post(url, json={"jsonrpc": "2.0", "id": 1, "method": "eth_accounts", "params": []}).json()["result"][0]
        target_addr = Account.from_key(l1.ANVIL_DEV_PK).address
        txh = sess.post(url, json={
            "jsonrpc": "2.0", "id": 2, "method": "eth_sendTransaction",
            "params": [{"from": dev_acct, "to": target_addr, "value": hex(500 * 10**18), "gas": hex(21_000)}],
        }).json()["result"]
        for _ in range(100):
            if sess.post(url, json={"jsonrpc": "2.0", "id": 3, "method": "eth_getTransactionReceipt", "params": [txh]}).json()["result"]:
                break
            time.sleep(0.05)

        rpc = opb.OpRpc(url, l1.ANVIL_DEV_PK)
        ver_hr, ver_sol, dep_gas = deploy_evm_suites(rpc, lambda art, ctor: rpc.deploy(art, ctor, gas=25_000_000))

        def send_op(to: str, cd: bytes, cap: int, label: str) -> dict[str, Any]:
            rcpt = rpc.send_tx(to, cd, gas=cap)
            fm = opb.op_fjord_l1_metrics(rpc.last_raw_tx)
            return {
                "label": label,
                "txHash": rcpt["transactionHash"],
                "gasUsed": int(rcpt["gasUsed"], 16),
                "inputBytes": len(cd),
                "l1Gas": fm["l1GasEquiv"],
                "l1FeeWei": fm["l1FeeWeiMainnet"],
                "l1FeeInL2Gas": fm["l1FeeInL2GasMainnet"],
            }

        cap = 16_000_000
        hr_8 = run_lvr1_on_rpc(send_op, rpc.eth_call, ver_hr, p8[0], p8[1], "hr", 108, cap)
        print(f"[OP STACK] HR  N=  8 LVR1: txs={hr_8['txCount']} L2={hr_8['totalGas']:,} L1Gas={hr_8['totalL1Gas']:,}")
        hr_256 = run_lvr1_on_rpc(send_op, rpc.eth_call, ver_hr, p256[0], p256[1], "hr", 256, cap)
        print(f"[OP STACK] HR  N=256 LVR1: txs={hr_256['txCount']} L2={hr_256['totalGas']:,} L1Gas={hr_256['totalL1Gas']:,}")
        sol_8 = run_lvr1_on_rpc(send_op, rpc.eth_call, ver_sol, p8[0], p8[1], "sol", 308, cap)
        print(f"[OP STACK] SOL N=  8 LVR1: txs={sol_8['txCount']} L2={sol_8['totalGas']:,} L1Gas={sol_8['totalL1Gas']:,}")
        return {"deployGas": dep_gas, "handrolled_N8": hr_8, "handrolled_N256": hr_256, "solidity_N8": sol_8}
    finally:
        subprocess.run(["docker", "rm", "-f", container], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def bench_nitro(p8: tuple[bytes, bytes, dict], p256: tuple[bytes, bytes, dict]) -> dict[str, Any]:
    container = "sphincs-nitro-evm-agg"
    port = free_port()
    rpc_url = bn.start_nitro(container, port)
    try:
        rpc = bn.NitroRpc(rpc_url, bn.NITRO_DEV_PK)

        def dep_nitro(art: dict[str, Any], ctor: bytes) -> tuple[str, int]:
            bc = bytes.fromhex(art["bytecode"]["object"][2:]) + ctor
            rcpt = rpc.send_tx(None, bc, gas=30_000_000)
            return to_checksum_address(rcpt["contractAddress"]), int(rcpt["gasUsed"], 16)

        ver_hr, ver_sol, dep_gas = deploy_evm_suites(rpc, dep_nitro)
        tx_records: list[tuple[str, str, bytes]] = []

        def send_nitro(to: str, cd: bytes, cap: int, label: str) -> dict[str, Any]:
            rcpt = rpc.send_tx(to, cd, gas=cap, record=True)
            gu = int(rcpt["gasUsed"], 16)
            l1g = int(rcpt.get("gasUsedForL1", "0x0"), 16)
            tx_records.append((rcpt["transactionHash"], to, cd))
            return {"label": label, "txHash": rcpt["transactionHash"], "gasUsed": gu - l1g, "inputBytes": len(cd)}

        cap = 16_000_000
        hr_8 = run_lvr1_on_rpc(send_nitro, rpc.eth_call, ver_hr, p8[0], p8[1], "hr", 108, cap)
        print(f"[NITRO EVM] HR  N=  8 LVR1: txs={hr_8['txCount']} L2={hr_8['totalGas']:,} maxTx={hr_8['maxTxGas']:,}")
        hr_256 = run_lvr1_on_rpc(send_nitro, rpc.eth_call, ver_hr, p256[0], p256[1], "hr", 256, cap)
        print(f"[NITRO EVM] HR  N=256 LVR1: txs={hr_256['txCount']} L2={hr_256['totalGas']:,} maxTx={hr_256['maxTxGas']:,}")
        sol_8 = run_lvr1_on_rpc(send_nitro, rpc.eth_call, ver_sol, p8[0], p8[1], "sol", 308, cap)
        print(f"[NITRO EVM] SOL N=  8 LVR1: txs={sol_8['txCount']} L2={sol_8['totalGas']:,} maxTx={sol_8['maxTxGas']:,}")

        # Query Nitro NodeInterface.gasEstimateL1Component at 1:1 ratio for exact L1 posting gas!
        prices = decode(
            ["uint256", "uint256", "uint256", "uint256", "uint256", "uint256"],
            rpc.eth_call(bn.ARB_GAS_INFO, bn.selector("getPricesInWei()")),
        )
        l2_bf = max(int(prices[5]), 10**8)
        rpc.send_tx(bn.ARB_OWNER, bn.selector("setL1PricePerUnit(uint256)") + encode(["uint256"], [l2_bf]), gas=500_000)

        idx = 0
        for entry in (hr_8, hr_256, sol_8):
            cnt = entry["txCount"]
            l1_sum = 0
            for _, to, cd in tx_records[idx : idx + cnt]:
                l1_sum += rpc.estimate_l1_component(to, False, cd)["gasEstimateForL1"]
            entry["totalL1Gas"] = l1_sum
            idx += cnt
        print(f"[NITRO EVM] L1 posting gas (1x): HR_N8={hr_8['totalL1Gas']:,}, HR_N256={hr_256['totalL1Gas']:,}, SOL_N8={sol_8['totalL1Gas']:,}")
        return {"deployGas": dep_gas, "handrolled_N8": hr_8, "handrolled_N256": hr_256, "solidity_N8": sol_8}
    finally:
        subprocess.run(["docker", "rm", "-f", container], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def main() -> None:
    keys = json.loads(KEYS_512.read_text())
    print("Generating real N=8 and N=256 LVO1 proofs...")
    p8 = gen_proof(keys, 8)
    p256 = gen_proof(keys, 256)
    print(f"Proofs ready: N=8 -> {len(p8[1]):,} B, N=256 -> {len(p256[1]):,} B")

    out = {
        "osaka": bench_l1_fork("osaka", p8, p256),
        "amsterdam": bench_l1_fork("amsterdam", p8, p256),
        "opstack": bench_opstack(p8, p256),
        "nitro": bench_nitro(p8, p256),
    }
    p = ROOT / "reports/bench_evm_agg_multichain.json"
    p.write_text(json.dumps(out, indent=2))
    print(f"\nSaved Standard EVM LVR1 multi-chain benchmark to {p}")


if __name__ == "__main__":
    main()
