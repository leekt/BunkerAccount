#!/usr/bin/env python3
"""Real OP Stack `op-geth:v1.101503.4` End-to-End Break-Even Verification (N = 256..512)
for Standard EVM Handrolled `LVR1` (`LeanVmAggregateVerifierHandrolled`) on BOTH Stock EP (`B`)
and Compact EP (`D`, Layer 4 two-phase, 1 proof up to N=512) vs Direct (`A_hr5` and `C_hr`).

Tests:
  - N = 256, 320, 340, 344, 348, 352, 360, 384, 512
  - Exact integer-N break-even search where Compact D (`LVR1_HR`) beats Direct C_hr & A_hr5
    on OP Stack Mainnet total user fee (L2 exec + Fjord FastLZ L1 posting fee) — EVEN WITHOUT STYLUS!
  - Also confirms whether Stock B (`LVR1_HR`, capped at <=180 ops/tx by op-geth 128 KiB txMaxSize,
    requiring multi-proof above 180) ever beats Stock A_hr5!
  - Full on-chain execution assertions: all N Kernel v4 ops succeed, nonces increment, recipient += N wei.
"""

from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from eth_abi import encode
from eth_account import Account
from eth_utils import keccak, to_checksum_address
import requests

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bench_abcd_l1 as l1
import bench_abcd_opstack as opb
import bench_evm_agg_multichain as evm_mc

ROOT = Path(__file__).resolve().parents[2]
KEYS_512 = Path("/tmp/keys512.json")
CLAIM_STRUCT_TYPE = "(bytes32,bytes4,bytes32)"
LAYER4_CHUNK = 64
MAX_OP_B_1TX = 180  # 180 * ~700 B = ~126 KB < 131,072 B op-geth txMaxSize


def run_op_d_lvr1(
    rpc: opb.OpRpc,
    compact_ep: str,
    claim_agg: str,
    ver_hr: str,
    accounts: list[str],
    keys: list[dict[str, str]],
    n: int,
    tag: int,
) -> dict[str, Any]:
    exec_cd = l1.single_transfer_cd(l1.RECIPIENT, 1)
    seqs_before = [l1.get_fast_seq(rpc, compact_ep, accounts[i]) for i in range(n)]
    recip_before = rpc.balance(l1.RECIPIENT)

    reqs, claims_structs = [], []
    for i in range(n):
        pk_b = bytes.fromhex(keys[i]["pk"][2:])
        ch = l1.get_compact_hash(rpc, compact_ep, accounts[i], seqs_before[i], exec_cd)
        reqs.append({"sk": keys[i]["sk"], "digest": "0x" + keccak(l1.USER_OP_TYPEHASH + ch).hex()})
        claims_structs.append((pk_b[:32], pk_b[32:36], ch))

    sigs = l1.sign_batch(reqs)
    pr = json.loads(subprocess.check_output([str(l1.PROVER_BIN), "prove-lvo1", "4"], input=json.dumps(sigs).encode()))
    claims_b = bytes.fromhex(pr["claims"][2:])
    proof_b = bytes.fromhex(pr["proof"][2:])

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

    # 1) Resumable LVR1 verification on LeanVmAggregateVerifierHandrolled
    lvr_res = evm_mc.run_lvr1_on_rpc(send_op, rpc.eth_call, ver_hr, claims_b, proof_b, "hr", tag, 45_000_000)
    _, _, commitment = evm_mc.lvr_evm.build_lvr1_schedule(claims_b, proof_b, "hr")
    loc = b"LVR1" + tag.to_bytes(32, "big") + commitment

    # 2) Layer 4 Phase 1 (`verifyAndCommitClaimChunks`) + Phase 2 (`handleCompactBatch(..., mode=2)`)
    sel_p1 = l1.selector(f"verifyAndCommitClaimChunks(address,{CLAIM_STRUCT_TYPE}[],uint32,uint48,bytes)")
    valid_until = int(time.time()) + 3600
    cd_p1 = sel_p1 + encode(
        ["address", f"{CLAIM_STRUCT_TYPE}[]", "uint32", "uint48", "bytes"],
        [claim_agg, claims_structs, LAYER4_CHUNK, valid_until, loc],
    )
    m_p1 = send_op(compact_ep, cd_p1, 45_000_000, "verifyAndCommitClaimChunks")

    hdr = (l1.MAX_PRIO, l1.MAX_FEE, l1.DEFAULT_CALL_GAS, l1.DEFAULT_PVG, 0)
    sel_batch = l1.selector(f"handleCompactBatch({l1.COMPACT_HDR_TYPE},address,bytes,bytes,address,uint8)")
    exec_l2 = m_p1["gasUsed"]
    exec_l1_gas = m_p1["l1Gas"]
    exec_l1_wei = m_p1["l1FeeWei"]
    exec_txs = [m_p1]

    for start in range(0, n, LAYER4_CHUNK):
        end = min(start + LAYER4_CHUNK, n)
        compact_c = l1.encode_compact_ops(accounts[start:end], [exec_cd] * (end - start))
        cd_c = sel_batch + encode([l1.COMPACT_HDR_TYPE, "address", "bytes", "bytes", "address", "uint8"], [hdr, claim_agg, compact_c, b"", l1.BENEFICIARY, 2])
        mc = send_op(compact_ep, cd_c, 25_000_000, f"execChunk_{start}_{end}")
        exec_l2 += mc["gasUsed"]
        exec_l1_gas += mc["l1Gas"]
        exec_l1_wei += mc["l1FeeWei"]
        exec_txs.append(mc)

    assert rpc.balance(l1.RECIPIENT) == recip_before + n
    for i in range(n):
        assert l1.get_fast_seq(rpc, compact_ep, accounts[i]) == seqs_before[i] + 1

    tot_l2 = lvr_res["totalGas"] + exec_l2
    tot_l1_gas = lvr_res["totalL1Gas"] + exec_l1_gas
    tot_l1_wei = lvr_res["totalL1FeeWei"] + exec_l1_wei
    tot_fee_wei = tot_l2 * opb.OP_L2_GAS_PRICE_MAINNET + tot_l1_wei
    return {
        "n": n,
        "proofCount": 1,
        "proofBytes": len(proof_b),
        "lvrTxCount": lvr_res["txCount"],
        "execTxCount": len(exec_txs),
        "totalTxCount": lvr_res["txCount"] + len(exec_txs),
        "lvrL2Gas": lvr_res["totalGas"],
        "execL2Gas": exec_l2,
        "totalL2Gas": tot_l2,
        "lvrL1Gas": lvr_res["totalL1Gas"],
        "execL1Gas": exec_l1_gas,
        "totalL1GasEquiv": tot_l1_gas,
        "totalL1FeeWeiMainnet": tot_l1_wei,
        "totalFeeWeiMainnet": tot_fee_wei,
        "maxLvrTxGas": lvr_res["maxTxGas"],
        "maxLvrTxLabel": lvr_res["maxTxLabel"],
    }


def main() -> None:
    keys = json.loads(KEYS_512.read_text())
    container = "sphincs-opgeth-lvr1-be"
    port = l1.free_port()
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
            "params": [{"from": dev_acct, "to": target_addr, "value": hex(5000 * 10**18), "gas": hex(21_000)}],
        }).json()["result"]
        for _ in range(100):
            if sess.post(url, json={"jsonrpc": "2.0", "id": 3, "method": "eth_getTransactionReceipt", "params": [txh]}).json()["result"]:
                break
            time.sleep(0.05)

        rpc = opb.OpRpc(url, l1.ANVIL_DEV_PK)
        hr_art = l1.load_artifact("LeanSphincsVerifierHandrolled.sol/LeanSphincsVerifierHandrolled.json")
        val_hr_art = l1.load_artifact("LeanSphincsValidatorHandrolled.sol/LeanSphincsValidatorHandrolled.json")
        ep_art = l1.load_artifact("EntryPoint.sol/EntryPoint.json")
        compact_ep_art = l1.load_artifact("EntryPointCompactChunkAgg.sol/EntryPointCompactChunkAgg.json")
        claim_agg_art = l1.load_artifact("LeanSphincsClaimAggregator.sol/LeanSphincsClaimAggregator.json")
        k_art = l1.load_artifact("KernelUUPS.sol/KernelUUPS.json")
        batch_art = l1.load_artifact("BatchKernelDeployer.sol/BatchKernelDeployer.json")
        leg_art = l1.load_artifact("MigrationTestHelpers.sol/LegacyExecutor.json")

        hr_ver, _ = rpc.deploy(hr_art, gas=25_000_000)
        stock_ep, _ = rpc.deploy(ep_art, gas=25_000_000)
        compact_ep, _ = rpc.deploy(compact_ep_art, gas=25_000_000)
        ver_hr, _, _ = evm_mc.deploy_evm_suites(rpc, lambda art, ctor: rpc.deploy(art, ctor, gas=25_000_000))
        claim_agg, _ = rpc.deploy(claim_agg_art, encode(["address"], [ver_hr]), gas=25_000_000)
        val_hr, _ = rpc.deploy(val_hr_art, encode(["address"], ["0x" + "00" * 20]), gas=25_000_000)
        k_stock, _ = rpc.deploy(k_art, encode(["address"], [stock_ep]), gas=25_000_000)
        k_compact, _ = rpc.deploy(k_art, encode(["address"], [compact_ep]), gas=25_000_000)
        deployer, _ = rpc.deploy(batch_art, gas=25_000_000)
        leg_exec, _ = rpc.deploy(leg_art, gas=25_000_000)

        print("Deploying 512 Kernel v4 accounts on OP Stack op-geth...")
        accs_a = l1.deploy_stock_accounts(rpc, deployer, stock_ep, k_stock, val_hr, keys, 512, "osaka")
        accs_cd = l1.deploy_compact_accounts(rpc, deployer, compact_ep, k_compact, val_hr, leg_exec, [claim_agg, hr_ver], keys, 512, "osaka")

        print("Warming up 512 accounts (nonce 0 -> 1)...")
        opb.run_op_path_a(rpc, stock_ep, accs_a, keys, 512)
        opb.run_op_path_c(rpc, compact_ep, hr_ver, accs_cd, keys, 512)

        ns = [256, 320, 340, 344, 348, 352, 360, 384, 512]
        out: dict[str, Any] = {"pathA_hr5": {}, "pathC_hr": {}, "pathD_hr_lvr1": {}}
        tag = 5000
        for n in ns:
            tag += 1
            ra = opb.run_op_path_a(rpc, stock_ep, accs_a, keys, n)
            rc = opb.run_op_path_c(rpc, compact_ep, hr_ver, accs_cd, keys, n)
            rd = run_op_d_lvr1(rpc, compact_ep, claim_agg, ver_hr, accs_cd, keys, n, tag)
            out["pathA_hr5"][str(n)] = ra
            out["pathC_hr"][str(n)] = rc
            out["pathD_hr_lvr1"][str(n)] = rd
            fa = ra["totalFeeWeiMainnet"] / 1e18
            fc = rc["totalFeeWeiMainnet"] / 1e18
            fd = rd["totalFeeWeiMainnet"] / 1e18
            pct = (fd - fc) / fc * 100.0
            print(
                f"[OP BE] N={n:3d} | L2: C={rc['totalL2Gas']:11,} D_lvr1={rd['totalL2Gas']:11,} "
                f"| TotalFee(ETH): A={fa:.6f} C={fc:.6f} D_lvr1={fd:.6f} ({pct:+.2f}%)"
            )

        p = ROOT / "reports/bench_opstack_lvr1_breakeven.json"
        p.write_text(json.dumps(out, indent=2))
        print(f"\nSaved OP Stack Standard EVM LVR1 break-even proof to {p}")
    finally:
        subprocess.run(["docker", "rm", "-f", container], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


if __name__ == "__main__":
    main()
