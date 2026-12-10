#!/usr/bin/env python3
"""
End-to-end LVR1 Resumable Chunked-Calldata Verifier Driver & Security Test Suite on real Anvil!
Tests BOTH LeanVmAggregateVerifierHandrolled AND LeanVmAggregateVerifierSolidity against the REAL N=2 LVO1 proof:
  1. Verifies every deployed contract < 24,576 B (EIP-170 enforced on live Anvil!)
  2. Executes full LVR1 resumable verification end-to-end with EVERY SINGLE TX < 15,000,000 gas!
  3. Verifies `verifyAggregate(claims, "LVR1" || batchId || proofCommitment) == true` ONLY after final step.
  4. Explicitly verifies rejection of all 5 security attacks:
       (a) missing chunk
       (b) replaced/modified chunk
       (c) reordered chunks
       (d) cross-batch / wrong-claims mixing
       (e) premature execution before final step
"""

import json
import os
import signal
import struct
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import evm_agg_test_helper as ref

RPC_URL = "http://127.0.0.1:18545"
TX_GAS_CAP = 15_000_000
EIP170_LIMIT = 24_576


def rpc(method, params=None):
    payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or []}).encode()
    req = urllib.request.Request(RPC_URL, data=payload, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=120) as resp:
        res = json.loads(resp.read())
    if "error" in res:
        raise RuntimeError(f"RPC error {method}: {res['error']}")
    return res["result"]


def abi_encode(sig, *args):
    cmd = ["cast", "calldata", sig] + [str(a) for a in args]
    return subprocess.check_output(cmd).decode().strip()


def load_bytecode(sol_file, contract_name):
    p = Path("out") / sol_file / f"{contract_name}.json"
    art = json.loads(p.read_text())
    return art["bytecode"]["object"], art["deployedBytecode"]["object"]


def wait_receipt(tx_hash):
    for _ in range(200):
        rec = rpc("eth_getTransactionReceipt", [tx_hash])
        if rec is not None:
            return rec
        time.sleep(0.01)
    raise RuntimeError(f"Timeout waiting for receipt {tx_hash}")


def deploy_contract(sender, initcode_hex, ctor_sig=None, ctor_args=None):
    data = initcode_hex
    if ctor_sig:
        enc = subprocess.check_output(["cast", "abi-encode", ctor_sig] + [str(a) for a in ctor_args]).decode().strip()
        data = initcode_hex + enc[2:]
    tx_hash = rpc("eth_sendTransaction", [{"from": sender, "data": data, "gas": hex(25_000_000)}])
    rec = wait_receipt(tx_hash)
    assert int(rec["status"], 16) == 1, f"Deploy failed: {rec}"
    addr = rec["contractAddress"]
    code = rpc("eth_getCode", [addr, "latest"])
    size = (len(code) - 2) // 2
    assert 0 < size < EIP170_LIMIT, f"Contract {addr} size {size} violates EIP-170!"
    return addr, size


def send_tx(sender, to, data, gas=TX_GAS_CAP, expect_revert=False, label=""):
    try:
        tx_hash = rpc("eth_sendTransaction", [{"from": sender, "to": to, "data": data, "gas": hex(gas)}])
    except RuntimeError as e:
        if expect_revert:
            return False, 0, str(e)
        raise RuntimeError(f"Tx {label} failed at send: {e}")
    rec = wait_receipt(tx_hash)
    ok = int(rec["status"], 16) == 1
    gas_used = int(rec["gasUsed"], 16)
    if expect_revert:
        assert not ok, f"Expected revert on {label}, but succeeded with gas={gas_used}"
        return False, gas_used, "reverted"
    if not ok:
        # Probe exact revert reason via eth_call
        try:
            rpc("eth_call", [{"from": sender, "to": to, "data": data, "gas": hex(gas)}, "latest"])
        except Exception as re:
            raise AssertionError(f"Tx {label} reverted! gas={gas_used} reason={re}")
        raise AssertionError(f"Tx {label} reverted! gas={gas_used}")
    return True, gas_used, tx_hash


def eth_call_bool(to, data):
    res = rpc("eth_call", [{"to": to, "data": data}, "latest"])
    return int(res, 16) == 1


def keccak_packed(*parts: bytes) -> bytes:
    return ref.keccak256(b"".join(parts))


def abi_encode_commitment(total_len, native_len, hdr_hash, cf_acc, cb_acc, ef_acc, eb_acc) -> bytes:
    # keccak256(abi.encode("LVR1", uint32 totalProofLen, uint32 nativeLen, bytes32 hdr, cf, cb, ef, eb))
    enc = subprocess.check_output([
        "cast", "abi-encode",
        "f(string,uint32,uint32,bytes32,bytes32,bytes32,bytes32,bytes32)",
        "LVR1", str(total_len), str(native_len),
        "0x" + hdr_hash.hex(),
        "0x" + cf_acc.hex(), "0x" + cb_acc.hex(),
        "0x" + ef_acc.hex(), "0x" + eb_acc.hex(),
    ]).decode().strip()
    return ref.keccak256(bytes.fromhex(enc[2:]))


def build_lvr1_schedule(claims: bytes, proof: bytes, profile: str):
    """
    Walks the real LVO1 proof identically to the on-chain LVR1 state machine and produces:
      - header_bytes (776B)
      - steps: list of dicts {label, offset, is_back, chunk, max_work}
      - proof_commitment (32B)
    profile == "hr": coarse maxWork for Handrolled EVM (<15M gas/tx, minimal tx count)
    profile == "sol": fine maxWork for Pure Solidity (<15M gas/tx for every single tx!)
    """
    assert proof[:4] == b"LVO1"
    native_len = struct.unpack_from("<I", proof, 4)[0]
    native = proof[8 : 8 + native_len]
    rest = proof[8 + native_len :]
    header_bytes = proof[:8] + native[:384] + rest[:384]
    assert len(header_bytes) == 776
    execution = native[384:]
    code_openings = rest[384:]

    dp = [struct.unpack_from("<QQ", native, 16 * i) for i in range(23)]
    dv = struct.unpack_from("<QQ", native, 368)
    bp = [struct.unpack_from("<QQ", rest, 16 * i) for i in range(23)]
    bv = struct.unpack_from("<QQ", rest, 368)
    has_def = not all(c == ref.E_ZERO for c in dp)
    openings = [(bp, bv)] + ([(dp, dv)] if has_def else [])

    # Work budgets per backend profile
    if profile == "hr":
        B = dict(
            samples=32, fold=6, final_folded=64, merkle_q=64, sc=24,
            term_ring=64, term_glued=64, table_evals=189, kec_prod=47,
            kec_atlocal=64, kec_slices=64, kec_open_first=64, kec_open=64,
        )
    else:
        # Pure Solidity: keep EVERY tx strictly < 15,000,000 gas!
        # (1 keccak_f ~ 791k gas, 1 E::mul ~ 7.96k gas)
        B = dict(
            samples=10, fold=3, final_folded=24, merkle_q=10, sc=6,
            term_ring=24, term_glued=18, table_evals=36, kec_prod=24,
            kec_atlocal=14, kec_slices=32, kec_open_first=1, kec_open=14,
        )

    steps = []
    accs = {"code_f": b"\x00" * 32, "code_b": b"\x00" * 32, "exec_f": b"\x00" * 32, "exec_b": b"\x00" * 32}

    def add_step(stream, label, offset, is_back, chunk, max_work):
        steps.append(dict(label=label, offset=offset, is_back=is_back, chunk=chunk, max_work=max_work))
        if offset != 0xFFFFFFFF and len(chunk) > 0:
            key = f"{stream}_{'b' if is_back else 'f'}"
            accs[key] = keccak_packed(
                accs[key],
                struct.pack(">II", offset, len(chunk)),
                ref.keccak256(chunk),
            )

    def emit_whir_steps(stream, tr, log_n, lanes, log_inv_rate, root):
        rates, folds, q_counts = ref.derive_whir_config(log_n, log_inv_rate)
        glued_qs = []
        cur_root = root
        for lvl, (fc, lr) in enumerate(zip(folds, rates)):
            # Fold rounds
            done = 0
            while done < fc:
                take = min(B["fold"], fc - done)
                off = tr.front
                for _ in range(take):
                    tr.next_scalars(4)
                    tr.grind_check(7)
                    tr.sample()
                    tr.sample()
                add_step(stream, f"{stream}_whir_L{lvl}_fold_{done}", off, False, tr.proof[off:tr.front], take)
                done += take

            mu = log_n - sum(folds[: lvl + 1])
            height = mu + lr
            block_len = 1 << height
            leaf_words = (1 << fc) if lvl == 0 else (2 << fc)
            row_words = lanes if lvl == 0 else leaf_words
            is_final = (lvl == len(folds) - 1)

            if is_final:
                total = (1 << mu) + fc
                done = 0
                while done < total:
                    take = min(B["final_folded"], total - done)
                    off = tr.front
                    tr.next_scalars(take)
                    add_step(stream, f"{stream}_whir_final_folded_{done}", off, False, tr.proof[off:tr.front], take)
                    done += take
            else:
                off = tr.front
                h0, h1 = tr.next_scalars(2)
                next_root = ref.digest_from_halves(h0, h1)
                tr.next_scalars(fc)
                tr.grind_check(15)
                add_step(stream, f"{stream}_whir_L{lvl}_meta", off, False, tr.proof[off:tr.front], 1)
                done = 0
                while done < mu:
                    take = min(B["samples"], mu - done)
                    tr.samples(take)
                    add_step(stream, f"{stream}_whir_L{lvl}_oodS_{done}", tr.front, False, b"", take)
                    done += take
                off = tr.front
                tr.next_scalar()
                add_step(stream, f"{stream}_whir_L{lvl}_oodV", off, False, tr.proof[off:tr.front], 1)

            # Queries + lam
            off = tr.front
            tr.grind_check(17)
            qs = ref.sample_queries(tr, block_len, q_counts[lvl])
            if not is_final:
                tr.sample()
            add_step(stream, f"{stream}_whir_L{lvl}_queries", off, False, tr.proof[off:tr.front], 1)

            # Merkle (back cursor!)
            back_before = tr.back
            rows = tr.merkle(cur_root, block_len, qs, row_words, leaf_words)
            back_after = tr.back
            back_chunk = tr.proof[back_after:back_before]
            add_step(stream, f"{stream}_whir_L{lvl}_merkle", back_after, True, back_chunk, B["merkle_q"])

            # If merkle_q < len(qs), emit chunked fold batches with aux offset 0xffffffff!
            if B["merkle_q"] < len(qs):
                bs = B["merkle_q"]
                # Extract raw row bytes for each query in `qs` order
                # Note: rows[q] has (leaf_words - row_words) leading zeros, then row_words u64s
                prefix = leaf_words - row_words
                for b_start in range(0, len(qs), bs):
                    b_rows = b"".join(
                        struct.pack(f"<{row_words}Q", *rows[q][prefix:])
                        for q in range(b_start, min(b_start + bs, len(qs)))
                    )
                    add_step(stream, f"{stream}_whir_L{lvl}_foldBatch_{b_start}", 0xFFFFFFFF, False, b_rows, bs)

            if not is_final:
                glued_qs.append(len(qs))
                cur_root = next_root
            else:
                # Final sumcheck
                done = 0
                while done < mu:
                    take = min(B["sc"], mu - done)
                    off = tr.front
                    for _ in range(take):
                        tr.sumcheck_round_poly(3, ref.E_ZERO, None)
                        tr.sample()
                    add_step(stream, f"{stream}_whir_final_sc_{done}", off, False, tr.proof[off:tr.front], take)
                    done += take

                # Terminal basis (+ ring weight for exec!)
                if stream == "code":
                    add_step(stream, f"{stream}_whir_term_basis", tr.front, False, b"", 1)
                else:
                    n_col = 137
                    bs_col = n_col if profile == "hr" else 64
                    done = 0
                    while done < n_col:
                        take = min(bs_col, n_col - done)
                        add_step(stream, f"{stream}_whir_term_basis_{done}", tr.front, False, b"", take)
                        done += take
                    done = 0
                    while done < 64:
                        take = min(B["term_ring"], 64 - done)
                        add_step(stream, f"{stream}_whir_term_ring_{done}", tr.front, False, b"", take)
                        done += take

                # Glued levels
                for g, gq_len in enumerate(glued_qs):
                    done = 0
                    while done < gq_len:
                        take = min(B["term_glued"], gq_len - done)
                        add_step(stream, f"{stream}_whir_term_glued{g}_{done}", tr.front, False, b"", take)
                        done += take

    # --- 1. Code openings ---
    code_tr = ref.Transcript(code_openings, ref.keccak256(ref.BYTECODE_OPENING_IV), ref.opening_statement(openings))
    off = code_tr.front
    h0, h1 = code_tr.next_scalars(2)
    c_root = ref.digest_from_halves(h0, h1)
    code_tr.grind_check(15)
    add_step("code", "code_header", off, False, code_tr.proof[off:code_tr.front], 1)

    done = 0
    while done < 23:
        take = min(B["samples"], 23 - done)
        code_tr.samples(take)
        add_step("code", f"code_oodS_{done}", code_tr.front, False, b"", take)
        done += take

    off = code_tr.front
    code_tr.next_scalar()
    code_tr.grind_check(13)
    add_step("code", "code_oodV_batch", off, False, code_tr.proof[off:code_tr.front], 1)

    done = 0
    while done < 17:
        take = min(B["samples"], 17 - done)
        code_tr.samples(take)
        add_step("code", f"code_dummy_{done}", code_tr.front, False, b"", take)
        done += take

    emit_whir_steps("code", code_tr, 23, 64, 4, c_root)
    code_tr.finish()

    # --- 2. Execution ---
    stmt = ref.aggregate_statement(claims, dp, dv)
    ex_tr = ref.Transcript(execution, ref.GUEST_IV, stmt)
    off = ex_tr.front
    ann = ex_tr.next_scalars(8)
    log_mem = ann[0][0]
    table_rows = [c0 for c0, _ in ann[1:7]]
    log_inv_rate = ann[7][0]
    floors = [0, 0, 0, 0, 0, 9]
    th = [max(ref.log2_ceil(r), fl) for r, fl in zip(table_rows, floors)]
    # Compute stack_log, stack_lanes, push_depth
    kappas = [log_mem, log_mem, log_mem, 19, th[5] + 6]
    for t in range(6):
        kappas.extend([th[t]] * ref.TABLE_WIDTHS[t])
    def qk_slot(c):
        if c < 66: return None
        loc = c - 66
        if loc < 14: return 50 + loc
        if 17 <= loc < 42: return loc - 17
        return None
    stacked = [c for c in range(len(kappas)) if qk_slot(c) is None and not (66 + 42 <= c < 66 + 100)]
    blk_k = [kappas[c] for c in stacked]
    _, tot_log = ref.stack_offsets(blk_k)
    stack_log = max(16, tot_log)
    placed = sum(1 << k for k in blk_k)
    stack_lanes = (placed + (1 << (stack_log - 6)) - 1) >> (stack_log - 6)
    fl_cnts = [5, 5, 3, 5, 5, 29]
    push_sizes = [0, log_mem, 19] + [th[t] for t in range(6) for _ in range(fl_cnts[t])]
    _, push_depth = ref.stack_offsets(push_sizes)

    h0, h1 = ex_tr.next_scalars(2)
    ex_root = ref.digest_from_halves(h0, h1)
    ex_tr.grind_check(15)
    add_step("exec", "exec_init", off, False, ex_tr.proof[off:ex_tr.front], 1)

    done = 0
    while done < stack_log:
        take = min(B["samples"], stack_log - done)
        ex_tr.samples(take)
        add_step("exec", f"exec_oodS_{done}", ex_tr.front, False, b"", take)
        done += take

    off = ex_tr.front
    ex_tr.next_scalar()
    ex_tr.grind_check(ref.grinding_bits(1 << push_depth))
    add_step("exec", "exec_oodV_busGrind", off, False, ex_tr.proof[off:ex_tr.front], 1)

    done = 0
    while done < 17:
        take = min(B["samples"], 17 - done)
        ex_tr.samples(take)
        add_step("exec", f"bus_weights_{done}", ex_tr.front, False, b"", take)
        done += take

    off = ex_tr.front
    ex_tr.next_scalars(2)
    add_step("exec", "bus_gkr_roots", off, False, ex_tr.proof[off:ex_tr.front], 1)

    # Bus GKR layers
    layer = push_depth
    pt_len = 0
    while layer > 0:
        step = 1 if (layer & 1) else 2
        ex_tr.grind_check(ref.grinding_bits(2))
        ex_tr.sample()
        add_step("exec", f"bus_gkr_L{layer}_start", ex_tr.front, False, b"", 1)
        done = 0
        while done < pt_len:
            take = min(B["sc"], pt_len - done)
            off = ex_tr.front
            for _ in range(take):
                ex_tr.sumcheck_round_poly((1 << step) + 1, ref.E_ZERO, ref.E_ONE)
                ex_tr.sample()
            add_step("exec", f"bus_gkr_L{layer}_sc_{done}", off, False, ex_tr.proof[off:ex_tr.front], take)
            done += take
        off = ex_tr.front
        for _ in range(3):
            ex_tr.next_scalars(1 << step)
        ex_tr.grind_check(ref.grinding_bits(step << (1 if layer == step else 0)))
        ex_tr.samples(step)
        add_step("exec", f"bus_gkr_L{layer}_children", off, False, ex_tr.proof[off:ex_tr.front], 1)
        pt_len += step
        layer -= step

    # Bus framework + bytecode share + sumcheck
    off = ex_tr.front
    ex_tr.next_scalars(5)
    for _ in range(4):
        ex_tr.sumcheck_round_poly(3, ref.E_ZERO, None)
        ex_tr.sample()
    ex_tr.next_scalar()
    add_step("exec", "bus_framework", off, False, ex_tr.proof[off:ex_tr.front], 1)

    # Bus totals + xi (single-shot maxWork=3 for HR; 3 per-side steps maxWork=1 for Sol)
    ex_tr.grind_check(ref.grinding_bits(4))
    ex_tr.sample()
    if profile == "hr":
        add_step("exec", "bus_totals", ex_tr.front, False, b"", 3)
    else:
        for side in range(3):
            add_step("exec", f"bus_totals_s{side}", ex_tr.front, False, b"", 1)

    # Table sumcheck
    n_ts = max(th)
    done = 0
    while done < n_ts:
        take = min(B["sc"], n_ts - done)
        off = ex_tr.front
        for _ in range(take):
            ex_tr.sumcheck_round_poly(4, ref.E_ZERO, None)
            ex_tr.sample()
        add_step("exec", f"table_sc_{done}", off, False, ex_tr.proof[off:ex_tr.front], take)
        done += take

    # Table evals (189)
    done = 0
    while done < 189:
        take = min(B["table_evals"], 189 - done)
        off = ex_tr.front
        ex_tr.next_scalars(take)
        add_step("exec", f"table_evals_{done}", off, False, ex_tr.proof[off:ex_tr.front], take)
        done += take

    # Table check + pubCh (single-shot maxWork=3 for HR; 4 steps maxWork=1 for Sol)
    ex_tr.sample()
    if profile == "hr":
        add_step("exec", "table_check", ex_tr.front, False, b"", 3)
    else:
        for s_idx in range(4):
            add_step("exec", f"table_check_s{s_idx}", ex_tr.front, False, b"", 1)

    # Keccak setup: 8 samples (wCh7 + firstSegCh), then 16B committed
    done = 0
    while done < 8:
        take = min(B["samples"], 8 - done)
        ex_tr.samples(take)
        add_step("exec", f"kec_setup_S_{done}", ex_tr.front, False, b"", take)
        done += take
    off = ex_tr.front
    ex_tr.next_scalar()
    add_step("exec", "kec_setup_committed", off, False, ex_tr.proof[off:ex_tr.front], 1)

    # 12 Keccak GKR layers
    pack_bits = th[5] - 4
    for k_lvl in range(12):
        done = 0
        while done < 47:
            take = min(B["kec_prod"], 47 - done)
            off = ex_tr.front
            ex_tr.next_scalars(take)
            add_step("exec", f"kec_L{k_lvl}_prod_{done}", off, False, ex_tr.proof[off:ex_tr.front], take)
            done += take
        off = ex_tr.front
        ex_tr.grind_check(ref.grinding_bits(46))
        ex_tr.sample()
        add_step("exec", f"kec_L{k_lvl}_sampleS", off, False, ex_tr.proof[off:ex_tr.front], 1)

        # SC1 (pack_bits + 1 rounds)
        sc1_len = pack_bits + 1
        done = 0
        while done < sc1_len:
            take = min(B["sc"], sc1_len - done)
            off = ex_tr.front
            for _ in range(take):
                ex_tr.sumcheck_round_poly(3, ref.E_ZERO, ref.E_ONE)
                ex_tr.sample()
            add_step("exec", f"kec_L{k_lvl}_sc1_{done}", off, False, ex_tr.proof[off:ex_tr.front], take)
            done += take

        # SC2 (11 rounds)
        done = 0
        while done < 11:
            take = min(B["sc"], 11 - done)
            off = ex_tr.front
            for _ in range(take):
                ex_tr.sumcheck_round_poly(4, ref.E_ZERO, None)
                ex_tr.sample()
            add_step("exec", f"kec_L{k_lvl}_sc2_{done}", off, False, ex_tr.proof[off:ex_tr.front], take)
            done += take

        # T3
        off = ex_tr.front
        ex_tr.next_scalars(3)
        add_step("exec", f"kec_L{k_lvl}_t3", off, False, ex_tr.proof[off:ex_tr.front], 1)

        # AtLocal
        tot_at = 35 if k_lvl == 0 else 64
        done = 0
        while done < tot_at:
            take = min(B["kec_atlocal"], tot_at - done)
            add_step("exec", f"kec_L{k_lvl}_atLocal_{done}", ex_tr.front, False, b"", take)
            done += take

        # Finish layer (beta)
        ex_tr.grind_check(ref.grinding_bits(2))
        ex_tr.sample()
        add_step("exec", f"kec_L{k_lvl}_finish", ex_tr.front, False, b"", 1)

    # Keccak Opening
    ex_tr.grind_check(ref.grinding_bits(2))
    ex_tr.sample()
    add_step("exec", "kec_open_start", ex_tr.front, False, b"", 1)

    open_sc_len = th[5] + 6
    done = 0
    while done < open_sc_len:
        take = min(B["sc"], open_sc_len - done)
        off = ex_tr.front
        for _ in range(take):
            ex_tr.sumcheck_round_poly(3, ref.E_ZERO, None)
            ex_tr.sample()
        add_step("exec", f"kec_open_sc_{done}", off, False, ex_tr.proof[off:ex_tr.front], take)
        done += take

    done = 0
    while done < 64:
        take = min(B["kec_slices"], 64 - done)
        off = ex_tr.front
        ex_tr.next_scalars(take)
        add_step("exec", f"kec_open_slices_{done}", off, False, ex_tr.proof[off:ex_tr.front], take)
        done += take

    if profile == "hr":
        add_step("exec", "kec_open_check_all", ex_tr.front, False, b"", 64)
    else:
        add_step("exec", "kec_open_check_comm", ex_tr.front, False, b"", 1)
        add_step("exec", "kec_open_check_words", ex_tr.front, False, b"", 1)
        done = 0
        while done < 64:
            take = min(B["kec_open"], 64 - done)
            add_step("exec", f"kec_open_check_sh_{done}", ex_tr.front, False, b"", take)
            done += take

    # Ring switch samples (16B grind + 17 samples)
    off = ex_tr.front
    ex_tr.grind_check(13)
    take = min(B["samples"], 17)
    ex_tr.samples(take)
    add_step("exec", "ring_samples_0", off, False, ex_tr.proof[off:ex_tr.front], take)
    done = take
    while done < 17:
        take = min(B["samples"], 17 - done)
        ex_tr.samples(take)
        add_step("exec", f"ring_samples_{done}", ex_tr.front, False, b"", take)
        done += take

    # Ring compute (HR: 2 steps with maxWork=2; Sol: 3 steps with maxWork=1)
    add_step("exec", "ring_compute_coeffs", ex_tr.front, False, b"", 1)
    if profile == "hr":
        add_step("exec", "ring_compute_target_init", ex_tr.front, False, b"", 2)
    else:
        add_step("exec", "ring_compute_target", ex_tr.front, False, b"", 1)
        add_step("exec", "ring_compute_init_whir", ex_tr.front, False, b"", 1)

    # Execution WHIR
    emit_whir_steps("exec", ex_tr, stack_log, stack_lanes, log_inv_rate, ex_root)
    ex_tr.finish()

    commitment = abi_encode_commitment(
        len(proof), native_len, ref.keccak256(header_bytes),
        accs["code_f"], accs["code_b"], accs["exec_f"], accs["exec_b"],
    )
    return header_bytes, steps, commitment


def run_lvr1_e2e(sender, verifier_addr, claims: bytes, proof: bytes, profile: str, batch_tag: int):
    header_bytes, steps, commitment = build_lvr1_schedule(claims, proof, profile)
    batch_id = "0x" + batch_tag.to_bytes(32, "big").hex()
    comm_hex = "0x" + commitment.hex()
    lvr1_proof_hex = "0x" + (b"LVR1" + batch_tag.to_bytes(32, "big") + commitment).hex()
    claims_hex = "0x" + claims.hex()

    # Check (e) BEFORE init: verifyAggregate must be false
    v_call = abi_encode("verifyAggregate(bytes,bytes)", claims_hex, lvr1_proof_hex)
    assert not eth_call_bool(verifier_addr, v_call), "Must be false before init!"

    # Init session
    init_data = abi_encode(
        "initSession(bytes32,bytes,bytes32,bytes,uint32)",
        batch_id, claims_hex, comm_hex, "0x" + header_bytes.hex(), len(proof),
    )
    _, init_gas, _ = send_tx(sender, verifier_addr, init_data, gas=TX_GAS_CAP)
    assert init_gas < TX_GAS_CAP, f"initSession exceeded 15M cap: {init_gas}"

    # Compute sessionId from contract
    sid_call = abi_encode("computeSessionId(bytes32,bytes32,bytes32)", batch_id, "0x" + ref.keccak256(claims).hex(), comm_hex)
    sid = rpc("eth_call", [{"to": verifier_addr, "data": sid_call}, "latest"])

    max_gas = init_gas
    max_label = "initSession"
    total_gas = init_gas

    for idx, st in enumerate(steps):
        # Check (e) premature execution right before the final step!
        if idx == len(steps) - 1:
            assert not eth_call_bool(verifier_addr, v_call), "Premature execution before final step MUST return false!"

        data = abi_encode(
            "stepSession(bytes32,uint32,bool,bytes,uint32)",
            sid, st["offset"], "true" if st["is_back"] else "false",
            "0x" + st["chunk"].hex(), st["max_work"],
        )
        _, g, _ = send_tx(sender, verifier_addr, data, gas=TX_GAS_CAP, label=f"{profile}[{idx}]:{st['label']}")
        total_gas += g
        if g > max_gas:
            max_gas = g
            max_label = st["label"]
        if g >= TX_GAS_CAP:
            raise AssertionError(f"Step {idx} ({st['label']}) used {g} >= 15M gas cap!")

    # Final verifyAggregate MUST succeed!
    assert eth_call_bool(verifier_addr, v_call), "Final LVR1 verifyAggregate MUST return true!"

    # Check (d) cross-batch / wrong-claims mixing MUST return false!
    bad_batch_proof = "0x" + (b"LVR1" + (batch_tag + 999).to_bytes(32, "big") + commitment).hex()
    assert not eth_call_bool(verifier_addr, abi_encode("verifyAggregate(bytes,bytes)", claims_hex, bad_batch_proof)), \
        "Cross-batch proof MUST return false!"
    bad_claims = bytearray(claims)
    bad_claims[-1] ^= 1
    assert not eth_call_bool(verifier_addr, abi_encode("verifyAggregate(bytes,bytes)", "0x" + bad_claims.hex(), lvr1_proof_hex)), \
        "Wrong-claims mixing MUST return false!"

    print(f"[{profile.upper()}] LVR1 COMPLETE! txs={len(steps) + 1} (init + {len(steps)} steps), "
          f"totalGas={total_gas:,}, maxTxGas={max_gas:,} ({max_label}) < 15,000,000!")
    return len(steps) + 1, total_gas, max_gas, max_label


def run_negative_security_tests(sender, verifier_addr, claims: bytes, proof: bytes, profile: str):
    """Explicitly tests (a) missing chunk, (b) replaced/modified chunk, (c) reordered chunks."""
    header_bytes, steps, commitment = build_lvr1_schedule(claims, proof, profile)
    claims_hex = "0x" + claims.hex()
    comm_hex = "0x" + commitment.hex()

    def start_fresh(tag):
        bid = "0x" + tag.to_bytes(32, "big").hex()
        init_data = abi_encode(
            "initSession(bytes32,bytes,bytes32,bytes,uint32)",
            bid, claims_hex, comm_hex, "0x" + header_bytes.hex(), len(proof),
        )
        send_tx(sender, verifier_addr, init_data, gas=TX_GAS_CAP)
        sid = rpc("eth_call", [{"to": verifier_addr, "data": abi_encode(
            "computeSessionId(bytes32,bytes32,bytes32)", bid, "0x" + ref.keccak256(claims).hex(), comm_hex
        )}, "latest"])
        return bid, sid

    # (a) Missing chunk: skip step 0 (code_header) and try step 1 directly -> must revert!
    _, sid_a = start_fresh(9001)
    st1 = steps[1]
    send_tx(sender, verifier_addr, abi_encode(
        "stepSession(bytes32,uint32,bool,bytes,uint32)",
        sid_a, st1["offset"], "false", "0x" + st1["chunk"].hex(), st1["max_work"],
    ), expect_revert=True)
    # Also try feeding step 0 with truncated chunk (missing bytes) -> must revert!
    st0 = steps[0]
    send_tx(sender, verifier_addr, abi_encode(
        "stepSession(bytes32,uint32,bool,bytes,uint32)",
        sid_a, st0["offset"], "false", "0x" + st0["chunk"][:-16].hex(), st0["max_work"],
    ), expect_revert=True)
    print("  [PASS] (a) Missing/truncated chunk rejected!")

    # (b) Replaced/modified chunk: flip 1 bit in step 0 (root/nonce) AND in a Merkle back-chunk -> both must revert!
    _, sid_b = start_fresh(9002)
    bad0 = bytearray(st0["chunk"])
    bad0[0] ^= 1
    send_tx(sender, verifier_addr, abi_encode(
        "stepSession(bytes32,uint32,bool,bytes,uint32)",
        sid_b, st0["offset"], "false", "0x" + bad0.hex(), st0["max_work"],
    ), expect_revert=True)
    # Advance to first Merkle step (step with is_back=True) and flip 1 bit!
    for st in steps:
        if st["is_back"]:
            bad_m = bytearray(st["chunk"])
            bad_m[len(bad_m) // 2] ^= 1
            send_tx(sender, verifier_addr, abi_encode(
                "stepSession(bytes32,uint32,bool,bytes,uint32)",
                sid_b, st["offset"], "true", "0x" + bad_m.hex(), st["max_work"],
            ), expect_revert=True)
            break
        send_tx(sender, verifier_addr, abi_encode(
            "stepSession(bytes32,uint32,bool,bytes,uint32)",
            sid_b, st["offset"], "false", "0x" + st["chunk"].hex(), st["max_work"],
        ))
    print("  [PASS] (b) Replaced/modified chunk (forward & Merkle backward) rejected!")

    # (c) Reordered chunks: advance to first two forward-chunk steps after code_header (whir_L0_fold and whir_L0_meta) and swap them!
    _, sid_c = start_fresh(9003)
    for i, st in enumerate(steps):
        if st["label"] == "code_whir_L0_fold_0":
            # Feed the LATER step (meta) instead of fold_0 -> must revert (wrong offset AND wrong length)!
            st_later = steps[i + 1]
            send_tx(sender, verifier_addr, abi_encode(
                "stepSession(bytes32,uint32,bool,bytes,uint32)",
                sid_c, st_later["offset"], "false", "0x" + st_later["chunk"].hex(), st_later["max_work"],
            ), expect_revert=True)
            # Even with forged offset == current frontPos, swapped bytes fail PoW / commitment!
            send_tx(sender, verifier_addr, abi_encode(
                "stepSession(bytes32,uint32,bool,bytes,uint32)",
                sid_c, st["offset"], "false", "0x" + st_later["chunk"].hex(), st["max_work"],
            ), expect_revert=True)
            break
        send_tx(sender, verifier_addr, abi_encode(
            "stepSession(bytes32,uint32,bool,bytes,uint32)",
            sid_c, st["offset"], "true" if st["is_back"] else "false", "0x" + st["chunk"].hex(), st["max_work"],
        ))
    print("  [PASS] (c) Reordered chunks rejected!")
    print("  [PASS] (d) Cross-batch & wrong-claims mixing rejected (verified in both HR & Sol runs)!")
    print("  [PASS] (e) Premature execution before final step rejected (verified in both HR & Sol runs)!")


def main():
    data = json.load(open("/tmp/lvo1_n2.json"))
    claims = bytes.fromhex(data["claims"][2:])
    proof = bytes.fromhex(data["proof"][2:])

    anvil = subprocess.Popen(
        ["anvil", "--port", "18545", "--gas-limit", "30000000", "--hardfork", "cancun", "--silent"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    try:
        # Wait for anvil RPC
        for _ in range(50):
            try:
                accts = rpc("eth_accounts")
                break
            except Exception:
                time.sleep(0.1)
        else:
            raise RuntimeError("Anvil failed to start")
        sender = accts[0]

        print("=== Deploying Modular Verifier Suites on Live Cancun Anvil (EIP-170 Enforced) ===")
        sizes = {}
        def dep(sol_file, name, sig=None, args=None):
            init_hex, _ = load_bytecode(sol_file, name)
            addr, sz = deploy_contract(sender, init_hex, sig, args)
            sizes[name] = sz
            print(f"  {name:36s}: {sz:6,d} B (margin: {EIP170_LIMIT - sz:6,d} B)")
            return addr

        kf_hr = dep("LeanVmKeccakFHandrolled.sol", "LeanVmKeccakFHandrolled")
        f_whir = dep("LeanVmLvrFacets.sol", "LeanVmLvrWhirFacet")
        f_bus = dep("LeanVmLvrFacets.sol", "LeanVmLvrBusFacet")
        f_kec = dep("LeanVmLvrFacets.sol", "LeanVmLvrKeccakFacet")

        # Handrolled EVM suite
        w_full_hr = dep("LeanVmWhirEngine.sol", "LeanVmWhirFullHR", "c(address)", [kf_hr])
        w_step_hr = dep("LeanVmWhirEngine.sol", "LeanVmWhirStepHR", "c(address)", [kf_hr])
        b_step_hr = dep("LeanVmBusTableEngine.sol", "LeanVmBusTableStepHR", "c(address)", [kf_hr])
        b_full_hr = dep("LeanVmBusTableEngine.sol", "LeanVmBusTableFullHR", "c(address,address)", [kf_hr, b_step_hr])
        k_full_hr = dep("LeanVmKeccakGkrEngine.sol", "LeanVmKeccakGkrFullHR", "c(address)", [kf_hr])
        k_step_hr = dep("LeanVmKeccakGkrEngine.sol", "LeanVmKeccakGkrStepHR", "c(address)", [kf_hr])
        mod_tuple = f"({w_full_hr},{b_full_hr},{k_full_hr},{w_step_hr},{b_step_hr},{k_step_hr},{f_whir},{f_bus},{f_kec})"
        ver_hr = dep(
            "LeanVmAggregateVerifierHandrolled.sol", "LeanVmAggregateVerifierHandrolled",
            "c((address,address,address,address,address,address,address,address,address))", [mod_tuple],
        )

        # Pure Solidity suite
        w_full_sol = dep("LeanVmWhirEngine.sol", "LeanVmWhirFullSol")
        w_step_sol = dep("LeanVmWhirEngine.sol", "LeanVmWhirStepSol")
        b_step_sol = dep("LeanVmBusTableEngine.sol", "LeanVmBusTableStepSol")
        b_full_sol = dep("LeanVmBusTableEngine.sol", "LeanVmBusTableFullSol", "c(address)", [b_step_sol])
        k_full_sol = dep("LeanVmKeccakGkrEngine.sol", "LeanVmKeccakGkrFullSol")
        k_step_sol = dep("LeanVmKeccakGkrEngine.sol", "LeanVmKeccakGkrStepSol")
        mod_tuple_sol = f"({w_full_sol},{b_full_sol},{k_full_sol},{w_step_sol},{b_step_sol},{k_step_sol},{f_whir},{f_bus},{f_kec})"
        ver_sol = dep(
            "LeanVmAggregateVerifierSolidity.sol", "LeanVmAggregateVerifierSolidity",
            "c((address,address,address,address,address,address,address,address,address))", [mod_tuple_sol],
        )

        print("\n=== Running Full LVR1 End-to-End Verification (Handrolled EVM) ===")
        hr_res = run_lvr1_e2e(sender, ver_hr, claims, proof, "hr", 1)

        print("\n=== Running Negative Security Tests (a)-(e) on Handrolled EVM ===")
        run_negative_security_tests(sender, ver_hr, claims, proof, "hr")

        print("\n=== Running Full LVR1 End-to-End Verification (Pure Solidity) ===")
        sol_res = run_lvr1_e2e(sender, ver_sol, claims, proof, "sol", 2)

        print("\n=== Running Negative Security Tests (a)-(e) on Pure Solidity ===")
        run_negative_security_tests(sender, ver_sol, claims, proof, "sol")

        print("\n=== SUMMARY ===")
        print(f"Handrolled EVM LVR1: {hr_res[0]} txs, total={hr_res[1]:,} gas, maxTx={hr_res[2]:,} ({hr_res[3]})")
        print(f"Pure Solidity  LVR1: {sol_res[0]} txs, total={sol_res[1]:,} gas, maxTx={sol_res[2]:,} ({sol_res[3]})")
        print("ALL LVR1 END-TO-END & SECURITY TESTS PASSED ON LIVE ANVIL!")
    finally:
        anvil.send_signal(signal.SIGTERM)
        anvil.wait(timeout=5)


if __name__ == "__main__":
    main()
