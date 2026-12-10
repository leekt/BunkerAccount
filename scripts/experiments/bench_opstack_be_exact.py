#!/usr/bin/env python3
"""Exact integer-N break-even verification on OP Stack `op-geth:v1.101503.4` (N = 348, 349, 350, 351, 352)
plus independent seed_tag=2 batch replication at N = 349, 350, 351."""

from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from eth_abi import encode
from eth_account import Account
import requests

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bench_abcd_l1 as l1
import bench_abcd_opstack as opb
import bench_evm_agg_multichain as evm_mc
import bench_opstack_lvr1_breakeven as opbe

ROOT = Path(__file__).resolve().parents[2]
KEYS_512 = Path("/tmp/keys512.json")
KEYS_360_S2 = Path("/tmp/keys360_seed2.json")


def main() -> None:
    keys1 = json.loads(KEYS_512.read_text())
    if not KEYS_360_S2.exists():
        KEYS_360_S2.write_bytes(subprocess.check_output([str(l1.PROVER_BIN), "keygen", "360", "2"]))
    keys2 = json.loads(KEYS_360_S2.read_text())

    container = "sphincs-opgeth-be-exact"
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
        hr_ver, _ = rpc.deploy(l1.load_artifact("LeanSphincsVerifierHandrolled.sol/LeanSphincsVerifierHandrolled.json"), gas=25_000_000)
        compact_ep, _ = rpc.deploy(l1.load_artifact("EntryPointCompactChunkAgg.sol/EntryPointCompactChunkAgg.json"), gas=25_000_000)
        ver_hr, _, _ = evm_mc.deploy_evm_suites(rpc, lambda art, ctor: rpc.deploy(art, ctor, gas=25_000_000))
        claim_agg, _ = rpc.deploy(l1.load_artifact("LeanSphincsClaimAggregator.sol/LeanSphincsClaimAggregator.json"), encode(["address"], [ver_hr]), gas=25_000_000)
        val_hr, _ = rpc.deploy(l1.load_artifact("LeanSphincsValidatorHandrolled.sol/LeanSphincsValidatorHandrolled.json"), encode(["address"], ["0x" + "00" * 20]), gas=25_000_000)
        k_compact, _ = rpc.deploy(l1.load_artifact("KernelUUPS.sol/KernelUUPS.json"), encode(["address"], [compact_ep]), gas=25_000_000)
        deployer, _ = rpc.deploy(l1.load_artifact("BatchKernelDeployer.sol/BatchKernelDeployer.json"), gas=25_000_000)
        leg_exec, _ = rpc.deploy(l1.load_artifact("MigrationTestHelpers.sol/LegacyExecutor.json"), gas=25_000_000)

        accs1 = l1.deploy_compact_accounts(rpc, deployer, compact_ep, k_compact, val_hr, leg_exec, [claim_agg, hr_ver], keys1, 355, "osaka")
        accs2 = l1.deploy_compact_accounts(rpc, deployer, compact_ep, k_compact, val_hr, leg_exec, [claim_agg, hr_ver], keys2, 355, "osaka")
        opb.run_op_path_c(rpc, compact_ep, hr_ver, accs1, keys1, 355)
        opb.run_op_path_c(rpc, compact_ep, hr_ver, accs2, keys2, 355)

        out: dict[str, Any] = {"seed1": {}, "seed2": {}}
        tag = 8000
        for n in (348, 349, 350, 351, 352):
            tag += 1
            rc = opb.run_op_path_c(rpc, compact_ep, hr_ver, accs1, keys1, n)
            rd = opbe.run_op_d_lvr1(rpc, compact_ep, claim_agg, ver_hr, accs1, keys1, n, tag)
            out["seed1"][str(n)] = {"C_hr": rc, "D_hr_lvr1": rd}
            fc, fd = rc["totalFeeWeiMainnet"] / 1e18, rd["totalFeeWeiMainnet"] / 1e18
            print(f"[OP EXACT seed1] N={n} | C={fc:.6f} D={fd:.6f} ({(fd-fc)/fc*100:+.3f}%)")

        for n in (349, 350, 351):
            tag += 1
            rc = opb.run_op_path_c(rpc, compact_ep, hr_ver, accs2, keys2, n)
            rd = opbe.run_op_d_lvr1(rpc, compact_ep, claim_agg, ver_hr, accs2, keys2, n, tag)
            out["seed2"][str(n)] = {"C_hr": rc, "D_hr_lvr1": rd}
            fc, fd = rc["totalFeeWeiMainnet"] / 1e18, rd["totalFeeWeiMainnet"] / 1e18
            print(f"[OP EXACT seed2] N={n} | C={fc:.6f} D={fd:.6f} ({(fd-fc)/fc*100:+.3f}%)")

        p = ROOT / "reports/bench_opstack_be_exact.json"
        p.write_text(json.dumps(out, indent=2))
        print(f"Saved exact OP Stack integer break-even to {p}")
    finally:
        subprocess.run(["docker", "rm", "-f", container], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


if __name__ == "__main__":
    main()
