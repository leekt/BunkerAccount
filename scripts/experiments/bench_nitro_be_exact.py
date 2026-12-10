#!/usr/bin/env python3
"""Exact integer-N Nitro boundary micro-sweep:
  - 20x break-even: N = 49, 50, 51 (seed1 + seed2)
  - 1x break-even (D vs C): N = 88, 90, 91, 92, 93
  - Stock B multi-proof re-inversion (MAX_B_PER_TX=96): N = 97, 98, 99, 100
  - Pure L2 permanent break-even (D vs C, 6-step LVR1 + Layer 4): N = 149, 150, 151
"""

from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from eth_abi import encode

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bench_3x3_nitro as bn
import bench_abcd_nitro as an

ROOT = Path(__file__).resolve().parents[2]
KEYS_512 = Path("/tmp/keys512.json")
KEYS_S2 = Path("/tmp/keys160_seed2.json")


def main() -> None:
    keys1 = json.loads(KEYS_512.read_text())
    keys2 = json.loads(KEYS_S2.read_text())

    container = "sphincs-nitro-be-exact"
    port = an.free_port()
    rpc_url = bn.start_nitro(container, port)
    try:
        rpc = bn.NitroRpc(rpc_url, bn.NITRO_DEV_PK)
        stylus_dir = bn.deploy_stylus_wasm(rpc_url, an.STYLUS_DIRECT_WASM)
        stylus_agg = bn.deploy_stylus_wasm(rpc_url, an.STYLUS_AGG_WASM)
        rpc.sync_nonce()

        stock_ep = rpc.deploy("EntryPoint.sol/EntryPoint.json")
        compact_ep = rpc.deploy("EntryPointCompactChunkAgg.sol/EntryPointCompactChunkAgg.json")
        stock_agg = rpc.deploy("LeanSphincsAggregator.sol/LeanSphincsAggregator.json", ["address", "address", "address"], [stock_ep, stylus_dir, stylus_agg])
        claim_agg = rpc.deploy("LeanSphincsClaimAggregator.sol/LeanSphincsClaimAggregator.json", ["address"], [stylus_agg])
        val_sty = rpc.deploy("LeanSphincsValidatorFast.sol/LeanSphincsValidatorFast.json", ["address", "address"], [stylus_dir, stock_agg])
        k_stock = rpc.deploy("KernelUUPS.sol/KernelUUPS.json", ["address"], [stock_ep])
        k_compact = rpc.deploy("KernelUUPS.sol/KernelUUPS.json", ["address"], [compact_ep])
        deployer = rpc.deploy("BatchKernelDeployer.sol/BatchKernelDeployer.json")
        leg_exec = rpc.deploy("MigrationTestHelpers.sol/LegacyExecutor.json")

        accs_a1 = an.deploy_stock_batch(rpc, deployer, stock_ep, k_stock, val_sty, keys1, 152)
        accs_c1 = an.deploy_compact_batch(rpc, deployer, compact_ep, k_compact, val_sty, leg_exec, [claim_agg, stylus_dir], keys1, 152)
        accs_a2 = an.deploy_stock_batch(rpc, deployer, stock_ep, k_stock, val_sty, keys2, 52)
        accs_c2 = an.deploy_compact_batch(rpc, deployer, compact_ep, k_compact, val_sty, leg_exec, [claim_agg, stylus_dir], keys2, 52)

        an.run_nitro_path_a(rpc, stock_ep, accs_a1, keys1, 152)
        an.run_nitro_path_c(rpc, compact_ep, stylus_dir, accs_c1, keys1, 152)
        an.run_nitro_path_a(rpc, stock_ep, accs_a2, keys2, 52)
        an.run_nitro_path_c(rpc, compact_ep, stylus_dir, accs_c2, keys2, 52)

        out: dict[str, Any] = {
            "pathA_stylus": {}, "pathC_stylus": {},
            "pathB_stylus_lvr1": {}, "pathD_stylus_lvr1": {},
            "boundaryReplication_seed2": {},
        }
        for n in (49, 50, 51, 88, 90, 91, 92, 93, 97, 98, 99, 100, 149, 150, 151):
            out["pathA_stylus"][str(n)] = an.run_nitro_path_a(rpc, stock_ep, accs_a1, keys1, n)
            out["pathC_stylus"][str(n)] = an.run_nitro_path_c(rpc, compact_ep, stylus_dir, accs_c1, keys1, n)
            out["pathB_stylus_lvr1"][str(n)] = an.run_nitro_path_b(rpc, stock_ep, stock_agg, stylus_agg, accs_a1, keys1, n, "lvr1", "ex1")
            out["pathD_stylus_lvr1"][str(n)] = an.run_nitro_path_d(rpc, compact_ep, claim_agg, stylus_agg, accs_c1, keys1, n, "lvr1", "ex1")
            print(f"[NITRO EXACT] N={n} done")

        for n in (49, 50, 51):
            out["boundaryReplication_seed2"][str(n)] = {
                "pathA_stylus": an.run_nitro_path_a(rpc, stock_ep, accs_a2, keys2, n),
                "pathC_stylus": an.run_nitro_path_c(rpc, compact_ep, stylus_dir, accs_c2, keys2, n),
                "pathB_stylus_lvr1": an.run_nitro_path_b(rpc, stock_ep, stock_agg, stylus_agg, accs_a2, keys2, n, "lvr1", "ex2"),
                "pathD_stylus_lvr1": an.run_nitro_path_d(rpc, compact_ep, claim_agg, stylus_agg, accs_c2, keys2, n, "lvr1", "ex2"),
            }
            print(f"[NITRO EXACT SEED2] N={n} done")

        an.enrich_nitro_l1_gas(rpc, out)
        p = ROOT / "reports/bench_nitro_be_exact.json"
        p.write_text(json.dumps(out, indent=2))
        for n in (49, 50, 51, 88, 90, 91, 92, 93, 97, 98, 99, 100, 149, 150, 151):
            s = str(n)
            a, c, b, d = out["pathA_stylus"][s], out["pathC_stylus"][s], out["pathB_stylus_lvr1"][s], out["pathD_stylus_lvr1"][s]
            print(
                f"N={n:3d} | L2: D vs C {(d['totalL2Gas']-c['totalL2Gas'])/c['totalL2Gas']*100:+6.2f}% "
                f"| 1x: B vs A {(b['total1x']-a['total1x'])/a['total1x']*100:+6.2f}% D vs C {(d['total1x']-c['total1x'])/c['total1x']*100:+6.2f}% "
                f"| 20x: B vs A {(b['total20x']-a['total20x'])/a['total20x']*100:+6.2f}% D vs C {(d['total20x']-c['total20x'])/c['total20x']*100:+6.2f}%"
            )
        for n in (49, 50, 51):
            rep = out["boundaryReplication_seed2"][str(n)]
            a, c, b, d = rep["pathA_stylus"], rep["pathC_stylus"], rep["pathB_stylus_lvr1"], rep["pathD_stylus_lvr1"]
            print(f"SEED2 N={n:3d} | 20x: B vs A {(b['total20x']-a['total20x'])/a['total20x']*100:+6.2f}% D vs C {(d['total20x']-c['total20x'])/c['total20x']*100:+6.2f}%")
    finally:
        subprocess.run(["docker", "rm", "-f", container], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


if __name__ == "__main__":
    main()
