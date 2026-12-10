#!/usr/bin/env python3
"""Full Symmetric A/B/C/D Benchmark on a Pinned General Non-Stylus EVM L2:
OP Stack `op-geth:v1.101503.4` (Git commit `2b9abb39`, Fjord/Granite active, 60M block gas limit,
128 KB txpool `txMaxSize` limit).

Measures BOTH:
  1. Real L2 execution gas (`receipt.gasUsed` on live `op-geth:v1.101503.4`)
  2. Real L1 data posting cost (exact OP Stack Fjord `flzCompressLen` on every raw signed RLP tx:
     `estimatedSize = max(100, (-42.5856 + 0.8365 * flzCompressLen(rawTx)))`, `l1GasUsed = 16 * estimatedSize`,
     plus pinned OP Mainnet / Base Ecotone+Fjord fee formula `(16*l1BaseFee*baseFeeScalar + l1BlobBaseFee*blobBaseFeeScalar)*estimatedSize/1e6`).

Covers:
  - Path A (Stock EP v0.9 Direct): Solidity (`LeanSphincsValidatorFast`) & Handrolled EVM (`LeanSphincsValidatorHandrolled` v5 inlined)
  - Path C (Symmetric Compact EP Fork Direct — `EntryPointCompactChunkAgg.handleCompactBatch(..., mode=1)`): Solidity & Handrolled EVM
  - EP Fork Overhead Decomposition (B vs Minimal Claim-Only vs Compact D at N=1, 8, 64)
  - Real `LVO1` Proof Delivery on OP Stack:
      * Inline calldata (`LVO1` 230–266 KB -> tests actual `op-geth` 128 KB txpool submission rejection!)
      * Code storage (`LVC1` 24,575 B `CREATE` chunks -> actual L2 gas + L1 posting bytes!)
"""

from __future__ import annotations

import json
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

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bench_abcd_l1 as l1

ROOT = Path(__file__).resolve().parents[2]
OPGETH_IMAGE = "us-docker.pkg.dev/oplabs-tools-artifacts/images/op-geth:v1.101503.4"
KEYS_CACHE = Path("/tmp/keys512.json")

# Pinned OP Mainnet Fjord L1 fee parameters (documented realistic mainnet regime)
OP_FJORD_INTERCEPT = -42_585_600
OP_FJORD_FASTLZ_COEF = 836_500
OP_FJORD_MIN_TX_SIZE = 100
# Realistic OP Mainnet fee parameters (ETH wei):
# L1 basefee = 10 gwei, L1 blobBaseFee = 1 gwei, baseFeeScalar = 1368, blobBaseFeeScalar = 810949, L2 baseFee = 0.005 gwei
OP_L1_BASE_FEE = 10_000_000_000       # 10 gwei
OP_L1_BLOB_BASE_FEE = 1_000_000_000   # 1 gwei
OP_BASE_FEE_SCALAR = 1_368
OP_BLOB_BASE_FEE_SCALAR = 810_949
OP_L2_GAS_PRICE_MAINNET = 5_000_000   # 0.005 gwei (typical OP Mainnet / Base)

# op-geth txpool limit = 128 KB (131,072 B RLP signed tx); direct sig = 5,646 B -> max ~21 ops/tx
MAX_OP_A_PER_TX = 20
MAX_OP_C_PER_TX = 22
NS = [1, 2, 3, 4, 5, 6, 7, 8, 16, 32, 64, 128, 256]


def flz_compress_len(ib: bytes) -> int:
    """Exact port of OP Stack `op-geth` `types.FlzCompressLen` (FastLZ level 1, Solady/OP Fjord spec)."""
    n = 0
    ht = [0] * 8192
    ip = 2
    ip_limit = len(ib) - 13
    ip_bound = len(ib) - 2
    anchor = 0

    def u24(p: int) -> int:
        return ib[p] | (ib[p + 1] << 8) | (ib[p + 2] << 16)

    def hash_u24(v: int) -> int:
        h = ((v * 2654435769) & 0xFFFFFFFF) >> 19
        return h & 8191

    while ip < ip_limit:
        seq = u24(ip)
        h = hash_u24(seq)
        ref = ht[h]
        ht[h] = ip
        distance = ip - ref
        if distance == 0 or distance >= 8192 or u24(ref) != seq:
            ip += 1
            continue
        # Emit literals before match
        lit = ip - anchor
        if lit > 0:
            n += lit + (lit + 31) // 32
        # Extend match
        match_len = 3
        ip_m = ip + 3
        ref_m = ref + 3
        while ip_m < ip_bound and ib[ip_m] == ib[ref_m]:
            ip_m += 1
            ref_m += 1
            match_len += 1
        # Encode match length in FastLZ level 1
        rem = match_len - 2
        if rem < 7:
            n += 2
        else:
            rem -= 7
            n += 3 + (rem // 255)
        ip = ip_m
        anchor = ip
        if ip < ip_limit:
            ht[hash_u24(u24(ip - 2))] = ip - 2
            ht[hash_u24(u24(ip - 1))] = ip - 1

    # Remaining literals
    lit = len(ib) - anchor
    if lit > 0:
        n += lit + (lit + 31) // 32
    return n


def op_fjord_l1_metrics(raw_tx: bytes) -> dict[str, int]:
    flz_len = flz_compress_len(raw_tx)
    scaled = OP_FJORD_INTERCEPT + OP_FJORD_FASTLZ_COEF * flz_len
    est_size = max(OP_FJORD_MIN_TX_SIZE, scaled // 1_000_000)
    l1_gas_equiv = est_size * 16
    # Exact Ecotone/Fjord L1 fee in wei (with pinned OP Mainnet scalars)
    weighted_l1_price = 16 * OP_L1_BASE_FEE * OP_BASE_FEE_SCALAR + OP_L1_BLOB_BASE_FEE * OP_BLOB_BASE_FEE_SCALAR
    l1_fee_wei = (weighted_l1_price * est_size) // 1_000_000
    # Express L1 fee in equivalent L2 gas at OP_L2_GAS_PRICE_MAINNET (0.005 gwei)
    l1_fee_in_l2_gas_mainnet = l1_fee_wei // OP_L2_GAS_PRICE_MAINNET
    return {
        "rawTxBytes": len(raw_tx),
        "fastLzBytes": flz_len,
        "fjordEstBytes": est_size,
        "l1GasEquiv": l1_gas_equiv,
        "l1FeeWeiMainnet": l1_fee_wei,
        "l1FeeInL2GasMainnet": l1_fee_in_l2_gas_mainnet,
    }


class OpRpc(l1.Rpc):
    def __init__(self, url: str, pk: str):
        super().__init__(url, pk)
        self.last_raw_tx: bytes = b""

    def send_tx(self, to: str | None, data: bytes, value: int = 0, gas: int = 25_000_000, allow_revert: bool = False) -> dict[str, Any]:
        tx: dict[str, Any] = {
            "chainId": self.chain_id,
            "nonce": self.nonce,
            "gas": gas,
            "maxFeePerGas": 10_000_000_000,
            "maxPriorityFeePerGas": 1_000_000_000,
            "value": value,
            "data": data,
            "type": 2,
        }
        if to is not None:
            tx["to"] = to_checksum_address(to)
        signed = self.acct.sign_transaction(tx)
        self.last_raw_tx = bytes(signed.raw_transaction)
        tx_hash = self.call("eth_sendRawTransaction", ["0x" + self.last_raw_tx.hex()])
        self.nonce += 1
        for _ in range(400):
            rcpt = self.call("eth_getTransactionReceipt", [tx_hash])
            if rcpt is not None:
                if not allow_revert and int(rcpt["status"], 16) != 1:
                    raise RuntimeError(f"op-geth tx reverted: {tx_hash} gasUsed={int(rcpt['gasUsed'],16)}")
                return rcpt
            time.sleep(0.025)
        raise RuntimeError(f"timeout waiting for {tx_hash}")


def run_op_path_a(rpc: OpRpc, ep: str, accounts: list[str], keys: list[dict[str, str]], n: int) -> dict[str, Any]:
    exec_cd = l1.single_transfer_cd(l1.RECIPIENT, 1)
    nonces_before = [l1.get_nonce(rpc, ep, accounts[i]) for i in range(n)]
    recip_before = rpc.balance(l1.RECIPIENT)

    ops_dummy = []
    sign_reqs = []
    for i in range(n):
        op_d = (
            accounts[i], nonces_before[i], b"", exec_cd,
            l1.pack_u128_pair(300_000, l1.DEFAULT_CALL_GAS), l1.DEFAULT_PVG,
            l1.pack_u128_pair(1_000_000_000, 10_000_000_000), b"", b"",
        )
        uoh = l1.get_userop_hash(rpc, ep, op_d)
        sign_reqs.append({"sk": keys[i]["sk"], "digest": "0x" + keccak(l1.USER_OP_TYPEHASH + uoh).hex()})
        ops_dummy.append(op_d)

    signed = l1.sign_batch(sign_reqs)
    ops_real = [
        (*ops_dummy[i][:8], l1.PROFILE + l1.MODE_DIRECT + bytes.fromhex(keys[i]["pk"][2:]) + bytes.fromhex(signed[i]["sig"][2:]))
        for i in range(n)
    ]

    sel = l1.selector(f"handleOps({l1.PACKED_OP_TYPE}[],address)")
    tot_l2 = 0
    tot_l1_gas = 0
    tot_l1_wei = 0
    tot_l1_in_l2 = 0
    tot_raw = 0
    tx_recs = []
    for start in range(0, n, MAX_OP_A_PER_TX):
        chunk = ops_real[start : start + MAX_OP_A_PER_TX]
        cd = sel + encode([f"{l1.PACKED_OP_TYPE}[]", "address"], [chunk, l1.BENEFICIARY])
        rcpt = rpc.send_tx(ep, cd, gas=25_000_000)
        l2_g = int(rcpt["gasUsed"], 16)
        m = op_fjord_l1_metrics(rpc.last_raw_tx)
        tot_l2 += l2_g
        tot_l1_gas += m["l1GasEquiv"]
        tot_l1_wei += m["l1FeeWeiMainnet"]
        tot_l1_in_l2 += m["l1FeeInL2GasMainnet"]
        tot_raw += m["rawTxBytes"]
        tx_recs.append({"ops": len(chunk), "txHash": rcpt["transactionHash"], "l2Gas": l2_g, **m})

    assert rpc.balance(l1.RECIPIENT) == recip_before + n
    for i in range(n):
        assert l1.get_nonce(rpc, ep, accounts[i]) == nonces_before[i] + 1

    return {
        "n": n,
        "txCount": len(tx_recs),
        "totalL2Gas": tot_l2,
        "l2GasPerOp": round(tot_l2 / n, 1),
        "totalL1GasEquiv": tot_l1_gas,
        "l1GasPerOp": round(tot_l1_gas / n, 1),
        "totalL1FeeWeiMainnet": tot_l1_wei,
        "totalFeeWeiMainnet": tot_l2 * OP_L2_GAS_PRICE_MAINNET + tot_l1_wei,
        "totalEquivL2GasMainnet": tot_l2 + tot_l1_in_l2,
        "totalRawTxBytes": tot_raw,
        "txs": tx_recs,
    }


def run_op_path_c(rpc: OpRpc, forked_ep: str, direct_ver: str, accounts: list[str], keys: list[dict[str, str]], n: int) -> dict[str, Any]:
    exec_cd = l1.single_transfer_cd(l1.RECIPIENT, 1)
    seqs_before = [l1.get_fast_seq(rpc, forked_ep, accounts[i]) for i in range(n)]
    recip_before = rpc.balance(l1.RECIPIENT)

    sign_reqs = []
    for i in range(n):
        ch = l1.get_compact_hash(rpc, forked_ep, accounts[i], seqs_before[i], exec_cd)
        sign_reqs.append({"sk": keys[i]["sk"], "digest": "0x" + keccak(l1.USER_OP_TYPEHASH + ch).hex()})
    sigs = [bytes.fromhex(s["sig"][2:]) for s in l1.sign_batch(sign_reqs)]

    hdr = (l1.MAX_PRIO, l1.MAX_FEE, l1.DEFAULT_CALL_GAS, l1.DEFAULT_PVG, 0)
    sel = l1.selector(f"handleCompactBatch({l1.COMPACT_HDR_TYPE},address,bytes,bytes,address,uint8)")
    tot_l2 = 0
    tot_l1_gas = 0
    tot_l1_wei = 0
    tot_l1_in_l2 = 0
    tot_raw = 0
    tx_recs = []
    for start in range(0, n, MAX_OP_C_PER_TX):
        end = min(start + MAX_OP_C_PER_TX, n)
        compact_b = l1.encode_compact_ops(accounts[start:end], [exec_cd] * (end - start))
        packed_s = b"".join(sigs[start:end])
        cd = sel + encode([l1.COMPACT_HDR_TYPE, "address", "bytes", "bytes", "address", "uint8"], [hdr, direct_ver, compact_b, packed_s, l1.BENEFICIARY, 1])
        rcpt = rpc.send_tx(forked_ep, cd, gas=25_000_000)
        l2_g = int(rcpt["gasUsed"], 16)
        m = op_fjord_l1_metrics(rpc.last_raw_tx)
        tot_l2 += l2_g
        tot_l1_gas += m["l1GasEquiv"]
        tot_l1_wei += m["l1FeeWeiMainnet"]
        tot_l1_in_l2 += m["l1FeeInL2GasMainnet"]
        tot_raw += m["rawTxBytes"]
        tx_recs.append({"ops": end - start, "txHash": rcpt["transactionHash"], "l2Gas": l2_g, **m})

    assert rpc.balance(l1.RECIPIENT) == recip_before + n
    for i in range(n):
        assert l1.get_fast_seq(rpc, forked_ep, accounts[i]) == seqs_before[i] + 1

    return {
        "n": n,
        "txCount": len(tx_recs),
        "totalL2Gas": tot_l2,
        "l2GasPerOp": round(tot_l2 / n, 1),
        "totalL1GasEquiv": tot_l1_gas,
        "l1GasPerOp": round(tot_l1_gas / n, 1),
        "totalL1FeeWeiMainnet": tot_l1_wei,
        "totalFeeWeiMainnet": tot_l2 * OP_L2_GAS_PRICE_MAINNET + tot_l1_wei,
        "totalEquivL2GasMainnet": tot_l2 + tot_l1_in_l2,
        "totalRawTxBytes": tot_raw,
        "txs": tx_recs,
    }


def main() -> None:
    container = "sphincs-opgeth-abcd"
    port = l1.free_port()
    subprocess.run(["docker", "rm", "-f", container], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.check_call([
        "docker", "run", "-d", "--name", container, "-p", f"{port}:8545",
        OPGETH_IMAGE,
        "--dev", "--dev.gaslimit", "60000000", "--miner.gaslimit", "60000000",
        "--http", "--http.addr", "0.0.0.0", "--http.port", "8545",
        "--http.api", "eth,net,web3,debug", "--http.vhosts=*",
        "--override.fjord", "0", "--override.granite", "0",
    ], stdout=subprocess.DEVNULL)
    url = f"http://127.0.0.1:{port}"
    time.sleep(2.5)

    try:
        # Fund our deterministic ANVIL_DEV_PK account from op-geth's pre-funded --dev coinbase!
        sess = requests.Session()
        dev_acct = sess.post(url, json={"jsonrpc": "2.0", "id": 1, "method": "eth_accounts", "params": []}).json()["result"][0]
        target_addr = Account.from_key(l1.ANVIL_DEV_PK).address
        txh = sess.post(url, json={
            "jsonrpc": "2.0", "id": 2, "method": "eth_sendTransaction",
            "params": [{"from": dev_acct, "to": target_addr, "value": hex(5000 * 10**18), "gas": hex(21_000)}],
        }).json()["result"]
        for _ in range(100):
            r = sess.post(url, json={"jsonrpc": "2.0", "id": 3, "method": "eth_getTransactionReceipt", "params": [txh]}).json()["result"]
            if r is not None:
                break
            time.sleep(0.05)

        rpc = OpRpc(url, l1.ANVIL_DEV_PK)
        keys = json.loads(KEYS_CACHE.read_text())

        sol_art = l1.load_artifact(str(ROOT / "dependencies/lean-sphincs-0.1.0-164608f/evm/out/LeanSphincs.sol/LeanSphincs.json"))
        hr_art = l1.load_artifact("LeanSphincsVerifierHandrolled.sol/LeanSphincsVerifierHandrolled.json")
        val_fast_art = l1.load_artifact("LeanSphincsValidatorFast.sol/LeanSphincsValidatorFast.json")
        val_hr_art = l1.load_artifact("LeanSphincsValidatorHandrolled.sol/LeanSphincsValidatorHandrolled.json")
        ep_art = l1.load_artifact("EntryPoint.sol/EntryPoint.json")
        claim_ep_art = l1.load_artifact("EntryPointClaimAgg.sol/EntryPointClaimAgg.json")
        compact_ep_art = l1.load_artifact("EntryPointCompactChunkAgg.sol/EntryPointCompactChunkAgg.json")
        k_art = l1.load_artifact("KernelUUPS.sol/KernelUUPS.json")
        batch_art = l1.load_artifact("BatchKernelDeployer.sol/BatchKernelDeployer.json")
        leg_art = l1.load_artifact("MigrationTestHelpers.sol/LegacyExecutor.json")

        sol_ver, g_sol = rpc.deploy(sol_art, gas=25_000_000)
        hr_ver, g_hr = rpc.deploy(hr_art, gas=25_000_000)
        stock_ep, g_ep = rpc.deploy(ep_art, gas=25_000_000)
        claim_ep, g_cep = rpc.deploy(claim_ep_art, gas=25_000_000)
        compact_ep, g_fep = rpc.deploy(compact_ep_art, gas=25_000_000)
        k_impl_stock, _ = rpc.deploy(k_art, encode(["address"], [stock_ep]), gas=25_000_000)
        k_impl_claim, _ = rpc.deploy(k_art, encode(["address"], [claim_ep]), gas=25_000_000)
        k_impl_compact, _ = rpc.deploy(k_art, encode(["address"], [compact_ep]), gas=25_000_000)
        deployer, _ = rpc.deploy(batch_art, gas=25_000_000)
        leg_exec, _ = rpc.deploy(leg_art, gas=25_000_000)

        val_sol_fast, g_vsf = rpc.deploy(val_fast_art, encode(["address", "address"], [sol_ver, "0x" + "00" * 20]), gas=25_000_000)
        val_hr_v5, g_vh5 = rpc.deploy(val_hr_art, encode(["address"], ["0x" + "00" * 20]), gas=25_000_000)

        pk0 = bytes.fromhex(keys[0]["pk"][2:])
        r_dep = rpc.send_tx(compact_ep, l1.selector("depositFast(address)") + encode(["address"], [rpc.addr]), value=10**16, gas=500_000)
        r_cred = rpc.send_tx(
            compact_ep,
            l1.selector("setFastCredential(address,bytes32,bytes4)") + encode(["address", "bytes32", "bytes4"], [hr_ver, pk0[:32], pk0[32:36]]),
            gas=500_000,
        )

        print("=== [OP STACK op-geth v1.101503.4] Deploying 256 accounts for Path A & Path C ===")
        accs_a_sol = l1.deploy_stock_accounts(rpc, deployer, stock_ep, k_impl_stock, val_sol_fast, keys, 256, "osaka")
        accs_a_hr = l1.deploy_stock_accounts(rpc, deployer, stock_ep, k_impl_stock, val_hr_v5, keys, 256, "osaka")
        accs_c = l1.deploy_compact_accounts(rpc, deployer, compact_ep, k_impl_compact, val_hr_v5, leg_exec, [sol_ver, hr_ver], keys, 256, "osaka")

        # Warm up nonce 0 -> 1
        print("[OP STACK] Warming up accounts (nonce 0 -> 1)...")
        run_op_path_a(rpc, stock_ep, accs_a_sol, keys, 256)
        run_op_path_a(rpc, stock_ep, accs_a_hr, keys, 256)
        run_op_path_c(rpc, compact_ep, hr_ver, accs_c, keys, 256)

        res_a_sol, res_a_hr, res_c_sol, res_c_hr = {}, {}, {}, {}
        for n in NS:
            res_a_sol[str(n)] = run_op_path_a(rpc, stock_ep, accs_a_sol, keys, n)
            res_a_hr[str(n)] = run_op_path_a(rpc, stock_ep, accs_a_hr, keys, n)
            res_c_sol[str(n)] = run_op_path_c(rpc, compact_ep, sol_ver, accs_c, keys, n)
            res_c_hr[str(n)] = run_op_path_c(rpc, compact_ep, hr_ver, accs_c, keys, n)
            print(
                f"[OP STACK] N={n:3d} | A_sol={res_a_sol[str(n)]['totalL2Gas']:10,} A_hr5={res_a_hr[str(n)]['totalL2Gas']:10,} "
                f"| C_sol={res_c_sol[str(n)]['totalL2Gas']:10,} C_hr={res_c_hr[str(n)]['totalL2Gas']:10,} "
                f"| L1Gas: A_hr5={res_a_hr[str(n)]['totalL1GasEquiv']:9,} C_hr={res_c_hr[str(n)]['totalL1GasEquiv']:9,}"
            )

        print("[OP STACK] Running EP fork overhead decomposition (N=1, 8, 64)...")
        decomp = l1.run_fork_decomposition(
            rpc, stock_ep, claim_ep, compact_ep, k_impl_stock, k_impl_claim, k_impl_compact, deployer, leg_exec, hr_ver, keys, "osaka"
        )

        # Measure real LVO1 proof delivery on op-geth (Inline 230KB rejection test + LVC1 CREATE chunks)
        print("[OP STACK] Testing real LVO1 delivery (Inline & LVC1) at N=8 and N=256...")
        sink_r = rpc.send_tx(None, bytes.fromhex("60018060095f395ff300"), gas=200_000)
        sink = to_checksum_address(sink_r["contractAddress"])
        delivery: dict[str, Any] = {}
        for n in (8, 256):
            items = [{"sk": keys[i]["sk"], "digest": "0x" + (i + 1).to_bytes(32, "big").hex()} for i in range(n)]
            sigs = l1.sign_batch(items)
            pr = json.loads(subprocess.check_output([str(l1.PROVER_BIN), "prove-lvo1", "4"], input=json.dumps(sigs).encode()))
            proof = bytes.fromhex(pr["proof"][2:])
            try:
                r_in = rpc.send_tx(sink, proof, gas=25_000_000)
                inline_info = {"submitted": True, "l2Gas": int(r_in["gasUsed"], 16), **op_fjord_l1_metrics(rpc.last_raw_tx)}
            except Exception as e:
                rpc.sync_nonce()
                inline_info = {"submitted": False, "txBytes": len(proof), "error": str(e)}

            chunks = [proof[i : i + l1.CHUNK_BYTES] for i in range(0, len(proof), l1.CHUNK_BYTES)]
            lvc1_l2 = 0
            lvc1_l1_gas = 0
            lvc1_l1_wei = 0
            lvc1_txs = []
            for idx, ch in enumerate(chunks):
                init = l1.lvc1_chunk_initcode(ch)
                r_ch = rpc.send_tx(None, init, gas=25_000_000)
                l2g = int(r_ch["gasUsed"], 16)
                m = op_fjord_l1_metrics(rpc.last_raw_tx)
                lvc1_l2 += l2g
                lvc1_l1_gas += m["l1GasEquiv"]
                lvc1_l1_wei += m["l1FeeWeiMainnet"]
                lvc1_txs.append({"chunkIndex": idx, "bytes": len(ch), "l2Gas": l2g, "txHash": r_ch["transactionHash"], **m})

            delivery[str(n)] = {
                "proofBytes": len(proof),
                "inlineDelivery": inline_info,
                "lvc1CodeStorage": {
                    "chunkCount": len(chunks),
                    "totalL2Gas": lvc1_l2,
                    "totalL1GasEquiv": lvc1_l1_gas,
                    "totalL1FeeWeiMainnet": lvc1_l1_wei,
                    "txs": lvc1_txs,
                },
            }

        out = {
            "client": OPGETH_IMAGE,
            "gitCommit": "2b9abb39077cb88f6e8a513f09a5ea2c2569dfed",
            "hardfork": "OP Stack Fjord+Granite (--override.fjord 0 --override.granite 0)",
            "blockGasLimit": 60_000_000,
            "txMaxSizeBytes": 131_072,
            "l1FeeFormula": {
                "model": "OP Stack Fjord FastLZ (exact flzCompressLen on raw signed RLP tx)",
                "l1BaseFeeWei": OP_L1_BASE_FEE,
                "l1BlobBaseFeeWei": OP_L1_BLOB_BASE_FEE,
                "baseFeeScalar": OP_BASE_FEE_SCALAR,
                "blobBaseFeeScalar": OP_BLOB_BASE_FEE_SCALAR,
                "l2GasPriceMainnetWei": OP_L2_GAS_PRICE_MAINNET,
            },
            "setupCosts": {
                "deploy_LeanSphincs_sol": g_sol,
                "deploy_LeanSphincsVerifierHandrolled_v4": g_hr,
                "deploy_LeanSphincsValidatorFast": g_vsf,
                "deploy_LeanSphincsValidatorHandrolled_v5_inlined": g_vh5,
                "deploy_EntryPoint_v09": g_ep,
                "deploy_EntryPointClaimAgg": g_cep,
                "deploy_EntryPointCompactChunkAgg": g_fep,
                "account_depositFast_cold": int(r_dep["gasUsed"], 16),
                "account_setFastCredential_36B_cold": int(r_cred["gasUsed"], 16),
            },
            "pathA_solidity_after": res_a_sol,
            "pathA_handrolled_v5_after": res_a_hr,
            "pathC_compact_direct_solidity": res_c_sol,
            "pathC_compact_direct_handrolled": res_c_hr,
            "forkOverheadDecomposition_epOnly": decomp,
            "realLvo1Delivery": delivery,
        }
        p = ROOT / "reports/bench_abcd_opstack.json"
        p.write_text(json.dumps(out, indent=2))
        print(f"\nSaved full OP Stack L2 A/B/C/D benchmark to {p}")
    finally:
        subprocess.run(["docker", "rm", "-f", container], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


if __name__ == "__main__":
    main()
