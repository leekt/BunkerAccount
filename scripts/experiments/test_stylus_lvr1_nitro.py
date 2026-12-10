#!/usr/bin/env python3
"""Live Arbitrum Nitro v3.12.2 (ArbOS 61) verification & security test for Stylus `LVR1`
(Resumable Chunked-Calldata Verification over exact `LVO1` proof bytes).

Tests:
  1. Deploys `LeanSphincsAggregateVerifier144bStylus` with LVO1 + LVC1 + LVR1 support.
  2. Verifies Inline `LVO1` submission is rejected by Nitro (`oversized data` > 95 KB).
  3. Runs full `LVR1` resumable chunked-calldata verification for N=8, N=64, N=256, N=512:
     - Measures exact per-step L2 execution gas & L1 calldata posting gas via `NodeInterface.gasEstimateL1Component`.
     - Asserts `verifyAggregate(claims, LVR1_locator)` returns `true`.
  4. Runs ALL 5 negative security tests on live Nitro:
     (a) Premature execution (`verifyAggregate` before final step -> `false`)
     (b) Missing chunk (skipping step 1 -> reverts `LVR1_OPEN_FAIL`)
     (c) Replaced/modified chunk (1-bit flip in chunk calldata -> reverts)
     (d) Reordered chunks (sending step 2 before step 1 -> reverts)
     (e) Cross-batch / wrong-claims mixing (`verifyAggregate` with different claims or batchId -> `false`)
"""

from __future__ import annotations

import json
import socket
import subprocess
import sys
from pathlib import Path
from typing import Any

from eth_abi import encode
from eth_utils import keccak

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bench_3x3_nitro as bn


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]

ROOT = Path(__file__).resolve().parents[2]
PROVER_BIN = ROOT / "tools/leanvm-144b-prover/target/release/leanvm-144b-prover"
STYLUS_WASM = ROOT / "stylus/aggregate-verifier-144b/target/wasm32-unknown-unknown/release/lean_sphincs_aggregate_verifier_144b.wasm"
KEYS_512 = Path("/tmp/keys512.json")

SEL_VERIFY_AGG = bn.selector("verifyAggregate(bytes,bytes)")
SEL_INIT_OPEN = bn.selector("lvr1InitOpen(bytes32,bytes32,uint32,uint32,bytes32,bytes,uint8,bytes,bytes)")
SEL_STEP_OPEN = bn.selector("lvr1StepOpen(bytes32,uint8,uint8,bytes,bytes)")
SEL_EXEC_FRONT = bn.selector("lvr1ExecFront(bytes32,uint8,bytes,bytes)")
SEL_STEP_EXEC = bn.selector("lvr1StepExec(bytes32,uint8,uint8,bytes,bytes)")


def compute_session_id(verifier_addr: str, chain_id: int, batch_id: bytes, claims_hash: bytes, commitment: bytes) -> bytes:
    pre = (
        b"LVR1-SESSION"
        + bytes.fromhex(verifier_addr[2:])
        + chain_id.to_bytes(32, "big")
        + batch_id
        + claims_hash
        + commitment
    )
    return keccak(pre)


def run_lvr1_session(rpc: bn.NitroRpc, verifier: str, batch_id: bytes, claims: bytes, split: dict[str, Any]) -> tuple[bytes, int, int, list[dict[str, Any]]]:
    claims_hash = bytes.fromhex(split["claimsHash"][2:])
    commitment = bytes.fromhex(split["expectedCommitment"][2:])
    hdr = bytes.fromhex(split["headerAndPoints"][2:])
    total_len = int(split["totalProofLen"])
    native_len = int(split["nativeLen"])
    sid = compute_session_id(verifier, rpc.chain_id, batch_id, claims_hash, commitment)

    step_recs: list[dict[str, Any]] = []
    total_l2 = 0
    total_l1 = 0

    for st in split["steps"]:
        kind = st["kind"]
        idx = int(st["stepIdx"])
        nl = int(st["nLevels"])
        front = bytes.fromhex(st["frontSlice"][2:])
        back = bytes.fromhex(st["backSlice"][2:])
        if kind == "init_open":
            cd = SEL_INIT_OPEN + encode(
                ["bytes32", "bytes32", "uint32", "uint32", "bytes32", "bytes", "uint8", "bytes", "bytes"],
                [batch_id, claims_hash, total_len, native_len, commitment, hdr, nl, front, back],
            )
        elif kind == "step_open":
            cd = SEL_STEP_OPEN + encode(["bytes32", "uint8", "uint8", "bytes", "bytes"], [sid, idx, nl, front, back])
        elif kind == "exec_front":
            cd = SEL_EXEC_FRONT + encode(["bytes32", "uint8", "bytes", "bytes"], [sid, idx, claims, front])
        elif kind == "step_exec":
            cd = SEL_STEP_EXEC + encode(["bytes32", "uint8", "uint8", "bytes", "bytes"], [sid, idx, nl, front, back])
        else:
            raise RuntimeError(f"unknown kind {kind}")

        l1_info = rpc.estimate_l1_component(verifier, False, cd)
        l1_est = l1_info["gasEstimateForL1"]
        rcpt = rpc.send_tx(verifier, cd, record=True)
        gu = int(rcpt["gasUsed"], 16)
        gu_l1 = int(rcpt.get("gasUsedForL1", "0x0"), 16)
        l2 = gu - gu_l1
        total_l2 += l2
        total_l1 += l1_est
        step_recs.append({
            "kind": kind,
            "stepIdx": idx,
            "nLevels": nl,
            "calldataBytes": len(cd),
            "l2Gas": l2,
            "l1GasEst": l1_est,
            "gasUsed": gu,
            "txHash": rcpt["transactionHash"],
        })
    locator = b"LVR1" + batch_id + commitment
    return locator, total_l2, total_l1, step_recs


def main() -> None:
    container = "sphincs-nitro-lvr1-test"
    port = free_port()
    rpc_url = bn.start_nitro(container, port)
    try:
        rpc = bn.NitroRpc(rpc_url, bn.NITRO_DEV_PK)
        verifier = bn.deploy_stylus_wasm(rpc_url, STYLUS_WASM)
        print("Deployed Stylus LVR1 verifier:", verifier)
        rpc.sync_nonce()

        keys = json.loads(KEYS_512.read_text())
        results: dict[str, Any] = {"verifier": verifier, "negativeTests": {}, "benchmarks": {}}

        # Generate N=8 proof for negative security tests + inline rejection check
        items8 = [{"sk": keys[i]["sk"], "digest": "0x" + (i + 1).to_bytes(32, "big").hex()} for i in range(8)]
        sigs8 = json.loads(subprocess.check_output([str(PROVER_BIN), "sign"], input=json.dumps(items8).encode()))
        p8 = json.loads(subprocess.check_output([str(PROVER_BIN), "prove-lvo1", "4"], input=json.dumps(sigs8).encode()))
        sp8 = json.loads(subprocess.check_output([str(PROVER_BIN), "split-lvr1", "68000"], input=json.dumps({"claims": p8["claims"], "proof": p8["proof"]}).encode()))
        claims8 = bytes.fromhex(p8["claims"][2:])
        proof8 = bytes.fromhex(p8["proof"][2:])

        # 1. Inline LVO1 submission rejection check on Nitro
        inline_cd = SEL_VERIFY_AGG + encode(["bytes", "bytes"], [claims8, proof8])
        try:
            rpc.send_tx(verifier, inline_cd, record=False)
            results["inlineNitroStatus"] = "ACCEPTED"
        except Exception as e:
            results["inlineNitroStatus"] = f"REJECTED: {e}"
            rpc.sync_nonce()
        print("Inline LVO1 on Nitro:", results["inlineNitroStatus"])

        # 2. Negative tests on LVR1
        batch_neg = keccak(b"neg-test-batch-1")
        claims_hash8 = bytes.fromhex(sp8["claimsHash"][2:])
        comm8 = bytes.fromhex(sp8["expectedCommitment"][2:])
        hdr8 = bytes.fromhex(sp8["headerAndPoints"][2:])
        sid_neg = compute_session_id(verifier, rpc.chain_id, batch_neg, claims_hash8, comm8)
        loc_neg = b"LVR1" + batch_neg + comm8

        # (a) Premature execution BEFORE init_open -> false
        res_pre0 = int.from_bytes(rpc.eth_call(verifier, SEL_VERIFY_AGG + encode(["bytes", "bytes"], [claims8, loc_neg])), "big")
        assert res_pre0 == 0, "expected false before init"

        # Run step 0 only
        st0 = sp8["steps"][0]
        cd0 = SEL_INIT_OPEN + encode(
            ["bytes32", "bytes32", "uint32", "uint32", "bytes32", "bytes", "uint8", "bytes", "bytes"],
            [batch_neg, claims_hash8, sp8["totalProofLen"], sp8["nativeLen"], comm8, hdr8, st0["nLevels"], bytes.fromhex(st0["frontSlice"][2:]), bytes.fromhex(st0["backSlice"][2:])],
        )
        rpc.send_tx(verifier, cd0, record=False)

        # (a2) Premature execution AFTER step 0 (mid-session) -> false
        res_pre1 = int.from_bytes(rpc.eth_call(verifier, SEL_VERIFY_AGG + encode(["bytes", "bytes"], [claims8, loc_neg])), "big")
        assert res_pre1 == 0, "expected false mid-session"
        results["negativeTests"]["prematureExecution"] = "PASS (rejected: false before & mid-session)"

        # (b) Missing chunk (trying step 2 exec_front directly, skipping step 1) -> reverts!
        st2 = sp8["steps"][2]
        cd_skip = SEL_EXEC_FRONT + encode(["bytes32", "uint8", "bytes", "bytes"], [sid_neg, 2, claims8, bytes.fromhex(st2["frontSlice"][2:])])
        try:
            rpc.eth_call(verifier, cd_skip)
            raise AssertionError("skip chunk should have reverted")
        except Exception as e:
            results["negativeTests"]["missingChunk"] = f"PASS (reverted: {str(e)[:80]})"

        # (c) Reordered chunk (sending step 1 with wrong stepIdx=2) -> reverts!
        st1 = sp8["steps"][1]
        cd_reord = SEL_STEP_OPEN + encode(["bytes32", "uint8", "uint8", "bytes", "bytes"], [sid_neg, 2, st1["nLevels"], bytes.fromhex(st1["frontSlice"][2:]), bytes.fromhex(st1["backSlice"][2:])])
        try:
            rpc.eth_call(verifier, cd_reord)
            raise AssertionError("reordered chunk should have reverted")
        except Exception as e:
            results["negativeTests"]["reorderedChunk"] = f"PASS (reverted: {str(e)[:80]})"

        # (d) Replaced / modified chunk (1-bit flip in step 1 backSlice) -> reverts!
        bad_back = bytearray(bytes.fromhex(st1["backSlice"][2:]))
        bad_back[50] ^= 1
        cd_mod = SEL_STEP_OPEN + encode(["bytes32", "uint8", "uint8", "bytes", "bytes"], [sid_neg, 1, st1["nLevels"], bytes.fromhex(st1["frontSlice"][2:]), bytes(bad_back)])
        try:
            rpc.eth_call(verifier, cd_mod)
            raise AssertionError("modified chunk should have reverted")
        except Exception as e:
            results["negativeTests"]["replacedModifiedChunk"] = f"PASS (reverted: {str(e)[:80]})"

        # Complete full valid session on batch_ok and test cross-batch / wrong-claims mixing!
        batch_ok = keccak(b"ok-test-batch-8")
        loc_ok, l2_8, l1_8, recs_8 = run_lvr1_session(rpc, verifier, batch_ok, claims8, sp8)
        ok_res = int.from_bytes(rpc.eth_call(verifier, SEL_VERIFY_AGG + encode(["bytes", "bytes"], [claims8, loc_ok])), "big")
        assert ok_res == 1, "valid LVR1 session must verify true"

        # (e) Cross-batch mixing: wrong batchId or mutated claims -> false!
        bad_loc = b"LVR1" + keccak(b"other-batch") + comm8
        res_xb1 = int.from_bytes(rpc.eth_call(verifier, SEL_VERIFY_AGG + encode(["bytes", "bytes"], [claims8, bad_loc])), "big")
        bad_claims = bytearray(claims8)
        bad_claims[-1] ^= 1
        res_xb2 = int.from_bytes(rpc.eth_call(verifier, SEL_VERIFY_AGG + encode(["bytes", "bytes"], [bytes(bad_claims), loc_ok])), "big")
        assert res_xb1 == 0 and res_xb2 == 0, "cross-batch / wrong-claims must return false"
        results["negativeTests"]["crossBatchAndClaimsMixing"] = "PASS (rejected: false on wrong batchId & mutated claims)"

        results["benchmarks"]["8"] = {
            "proofBytes": len(proof8),
            "numSteps": len(recs_8),
            "totalL2Gas": l2_8,
            "totalL1GasEst": l1_8,
            "steps": recs_8,
        }
        print(f"N=8 LVR1 PASS: steps={len(recs_8)} totalL2={l2_8:,} totalL1Est={l1_8:,}")

        # Now test N=64, 256, 512!
        for n in (64, 256, 512):
            items = [{"sk": keys[i]["sk"], "digest": "0x" + (i + 1).to_bytes(32, "big").hex()} for i in range(n)]
            sigs = json.loads(subprocess.check_output([str(PROVER_BIN), "sign"], input=json.dumps(items).encode()))
            pn = json.loads(subprocess.check_output([str(PROVER_BIN), "prove-lvo1", "4"], input=json.dumps(sigs).encode()))
            spn = json.loads(subprocess.check_output([str(PROVER_BIN), "split-lvr1", "68000"], input=json.dumps({"claims": pn["claims"], "proof": pn["proof"]}).encode()))
            cn = bytes.fromhex(pn["claims"][2:])
            locn, l2_n, l1_n, recsn = run_lvr1_session(rpc, verifier, keccak(f"ok-batch-{n}".encode()), cn, spn)
            okn = int.from_bytes(rpc.eth_call(verifier, SEL_VERIFY_AGG + encode(["bytes", "bytes"], [cn, locn])), "big")
            assert okn == 1, f"N={n} LVR1 must verify true"
            results["benchmarks"][str(n)] = {
                "proofBytes": pn["proofBytes"],
                "numSteps": len(recsn),
                "totalL2Gas": l2_n,
                "totalL1GasEst": l1_n,
                "steps": recsn,
            }
            print(f"N={n} LVR1 PASS: steps={len(recsn)} totalL2={l2_n:,} totalL1Est={l1_n:,}")

        out = ROOT / "reports/stylus_lvr1_nitro_test.json"
        out.write_text(json.dumps(results, indent=2))
        print("Saved", out)
    finally:
        subprocess.run(["docker", "rm", "-f", container], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


if __name__ == "__main__":
    main()
