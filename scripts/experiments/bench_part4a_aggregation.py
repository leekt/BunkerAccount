"""Part 4 — Patch A End-to-End Aggregation Benchmark (Paths A, B, and C at N = 1, 8, 32, 64).

Compares three leanSPHINCS paths end to end on real Arbitrum Nitro v3.12.2 (chainId 412346)
with the deployed reproducible Stylus WASM aggregate verifier:
  - Path A: Stock EntryPoint v0.9 `handleOps` with direct `LeanSphincsVerifierUnrolled`
  - Path B: Stock EntryPoint v0.9 `handleAggregatedOps` with 36-byte compact envelopes
            and a real leanVM group proof staged in LVC1 contract chunks
  - Path C: Patched `EntryPointClaimAgg.handleClaimAggregatedOps` with 0-byte signatures,
            reusing `opInfo.userOpHash` + validation-registered `(aggregator, credential)`,
            and a real leanVM group proof regenerated for EntryPointClaimAgg's domain

Also measures L1 Osaka (Anvil 1.9.0) calldata/EIP-7623 transport deltas for A vs B vs C
(with an explicit label that EVM has no native leanVM verifier, so L1 measures EntryPoint
calldata/overhead excluding proof verification).
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import socket
import subprocess
import time
from dataclasses import astuple, dataclass
from pathlib import Path
from typing import Any

import requests
from eth_abi import decode, encode
from eth_account import Account
from eth_utils import keccak, to_checksum_address

try:
    import brotli
except ImportError:
    brotli = None

ROOT = Path(__file__).resolve().parents[2]
PROVER = Path("/Users/leekt/workspace/project-sphincs/target/release/sphincs")
EXPORTER = Path("/Users/leekt/workspace/project-sphincs/stylus/guest-export/target/release/lean-sphincs-stylus-guest-export")

NITRO_DEV_PK = "0x" + "03".zfill(64)
ANVIL_DEV_PK = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
ZERO_ADDR = "0x" + "00" * 20
RECIPIENT = "0x000000000000000000000000000000000000dEaD"
SINGLE_MODE = b"\x00" * 32
PACKED_OP_TYPE = "(address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes)"
USER_OPS_PER_AGG_TYPE = f"({PACKED_OP_TYPE}[],address,bytes)"
CLAIM_BATCH_TYPE = f"({PACKED_OP_TYPE}[],address,bytes)"
USER_OP_TYPEHASH = keccak(text="LeanSphincsUserOperationV1(bytes32 userOpHash)")

DIRECT_PER_TX = 10
CHUNK_BYTES = 24_575


def hx(data: bytes) -> str:
    return "0x" + data.hex()


def raw(data: str) -> bytes:
    return bytes.fromhex(data[2:] if data.startswith("0x") else data)


def fn_call(sig: str, types: list[str] | tuple[str, ...] = (), values: list[Any] | tuple[Any, ...] = ()) -> bytes:
    sel = keccak(text=f"{sig}({','.join(types)})")[:4]
    return sel + (encode(types, values) if types else b"")


def pack128(hi: int, lo: int) -> bytes:
    return ((hi << 128) | lo).to_bytes(32, "big")


def tool_req(binary: Path, cmd: str, payload: dict[str, Any]) -> dict[str, Any]:
    out = subprocess.check_output([str(binary), cmd], input=json.dumps(payload), text=True)
    return json.loads(out)


@dataclass(frozen=True)
class PackedUserOp:
    sender: str
    nonce: int
    initCode: bytes = b""
    callData: bytes = b""
    accountGasLimits: bytes = pack128(450_000, 120_000)
    preVerificationGas: int = 120_000
    gasFees: bytes = pack128(10**8, 4 * 10**8)
    paymasterAndData: bytes = b""
    signature: bytes = b""


class RpcChain:
    def __init__(self, url: str, privkey: str, is_nitro: bool):
        self.url = url
        self.is_nitro = is_nitro
        self.acct = Account.from_key(privkey)
        self.sender = self.acct.address
        self.http = requests.Session()
        self.chain_id = int(self.rpc("eth_chainId"), 16)
        self.client_version = self.rpc("web3_clientVersion")
        self.nonce = int(self.rpc("eth_getTransactionCount", self.sender, "latest"), 16)

    def rpc(self, method: str, *params: Any) -> Any:
        r = self.http.post(self.url, json={"jsonrpc": "2.0", "id": 1, "method": method, "params": list(params)}, timeout=300)
        r.raise_for_status()
        body = r.json()
        if "error" in body:
            raise RuntimeError(f"RPC {method}: {body['error']}")
        return body["result"]

    def call(self, to: str, data: bytes, ret_types: list[str]) -> tuple[Any, ...]:
        res = self.rpc("eth_call", {"from": self.sender, "to": to, "data": hx(data)}, "latest")
        return decode(ret_types, raw(res))

    def estimate_gas(self, to: str | None, data: bytes, value: int = 0) -> int:
        tx: dict[str, Any] = {"from": self.sender, "data": hx(data), "value": hex(value)}
        if to is not None:
            tx["to"] = to
        return int(self.rpc("eth_estimateGas", tx), 16)

    def send_tx(self, to: str | None, data: bytes = b"", value: int = 0, gas: int | None = None) -> dict[str, Any]:
        gas_price = max(int(self.rpc("eth_gasPrice"), 16), 10**8) if self.is_nitro else 10**9
        if gas is None:
            est = self.estimate_gas(to, data, value)
            gas = min(int(est * 1.25) + 50_000, 31_000_000 if self.is_nitro else 16_000_000)
        tx: dict[str, Any] = {
            "nonce": self.nonce,
            "gasPrice": gas_price * 2 if self.is_nitro else gas_price,
            "gas": gas,
            "value": value,
            "data": data,
            "chainId": self.chain_id,
        }
        if to is not None:
            tx["to"] = to
        signed = self.acct.sign_transaction(tx)
        raw_tx = signed.raw_transaction
        t0 = time.time()
        tx_hash = self.rpc("eth_sendRawTransaction", hx(raw_tx))
        self.nonce += 1
        rcpt = None
        for _ in range(300):
            rcpt = self.rpc("eth_getTransactionReceipt", tx_hash)
            if rcpt is not None:
                break
            time.sleep(0.05)
        elapsed = time.time() - t0
        assert rcpt is not None and int(rcpt["status"], 16) == 1, f"tx failed: {tx_hash} {rcpt}"
        zeros = data.count(0)
        info: dict[str, Any] = {
            "txHash": tx_hash,
            "gasUsed": int(rcpt["gasUsed"], 16),
            "calldataBytes": len(data),
            "calldataZeroBytes": zeros,
            "calldataNonzeroBytes": len(data) - zeros,
            "seconds": round(elapsed, 3),
            "contractAddress": rcpt.get("contractAddress"),
        }
        if "gasUsedForL1" in rcpt:
            info["gasUsedForL1"] = int(rcpt["gasUsedForL1"], 16)
        if brotli:
            info["calldataBrotliBytes"] = len(brotli.compress(data, quality=0))
        if not self.is_nitro:
            tokens = zeros + 4 * (len(data) - zeros)
            info["eip7623Floor"] = 21_000 + 10 * tokens
            info["eip7976Floor"] = 21_000 + 64 * len(data)
        return info

    def deploy(self, artifact_rel: str, ctor_types: list[str] = (), ctor_vals: list[Any] = ()) -> str:
        art = json.loads((ROOT / "out" / artifact_rel).read_text())
        code = raw(art["bytecode"]["object"])
        if ctor_types:
            code += encode(ctor_types, ctor_vals)
        rcpt = self.send_tx(None, code)
        return to_checksum_address(rcpt["contractAddress"])


def stage_proof(chain: RpcChain, proof_hex: str) -> tuple[bytes, dict[str, Any]]:
    proof = raw(proof_hex)
    t0 = time.time()
    receipts = []
    addrs = []
    for off in range(0, len(proof), CHUNK_BYTES):
        chunk = b"\x00" + proof[off : off + CHUNK_BYTES]
        size = len(chunk).to_bytes(4, "big")
        init = b"\x63" + size + b"\x60\x12\x60\x00\x39\x63" + size + b"\x60\x00\xf3" + chunk
        rcpt = chain.send_tx(None, init)
        receipts.append({k: v for k, v in rcpt.items() if k != "contractAddress"})
        addrs.append(raw(rcpt["contractAddress"]))
    locator = b"LVC1" + len(proof).to_bytes(4, "little") + keccak(proof) + b"".join(addrs)
    return locator, {
        "chunks": len(receipts),
        "seconds": round(time.time() - t0, 3),
        "totalGasUsed": sum(r["gasUsed"] for r in receipts),
        "totalCalldataBytes": sum(r["calldataBytes"] for r in receipts),
        "locatorBytes": len(locator),
        "receipts": receipts,
    }


def prove_claims(signatures: list[dict[str, str]], log_inv_rate: int = 1) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    ordered = sorted(signatures, key=lambda s: (s["publicKey"], s["digest"]))
    payload: dict[str, Any] = {"signatures": ordered, "logInvRate": log_inv_rate}
    t0 = time.time()
    native = tool_req(PROVER, "prove", payload)
    prove_s = time.time() - t0
    t1 = time.time()
    aug = tool_req(EXPORTER, "augment", {"claims": native["claims"], "proof": native["proof"]})
    aug_s = time.time() - t1
    # Independently verify the native proof off-chain!
    ver = tool_req(PROVER, "verify-proof", {"claims": native["claims"], "proof": native["proof"]})
    assert ver.get("valid") is True, f"off-chain proof verification failed: {ver}"
    metrics = {
        "logInvRate": native["metrics"]["logInvRate"],
        "nativeProofBytes": aug["nativeBytes"],
        "augmentedProofBytes": aug["proofBytes"],
        "guestOpeningBytes": aug["proofBytes"] - aug["nativeBytes"],
        "provingSeconds": round(prove_s, 3),
        "proverReportedProveMs": round(native["metrics"]["proveMs"], 1),
        "augmentingSeconds": round(aug_s, 3),
    }
    return native, aug, metrics


def run_suite(
    chain: RpcChain,
    agg_verifier_addr: str,
    sizes: list[int],
    run_inline_limit_check: bool = True,
    also_rate4_at_64: bool = True,
) -> dict[str, Any]:
    max_n = max(sizes)
    seeds = ["0x" + hashlib.sha256(f"part4a-agg-seed-{i}".encode()).hexdigest() for i in range(max_n)]
    with ThreadPoolExecutor(8) as pool:
        pks_hex = list(pool.map(lambda s: tool_req(PROVER, "public-key", {"seed": s})["publicKey"], seeds))
    pks_bytes = [raw(p) for p in pks_hex]

    # Ensure recipient is pre-funded with 1 wei so transfers don't create a fresh account
    chain.send_tx(RECIPIENT, b"", value=1)

    # Deploy both EntryPoints (distinct addresses -> distinct userOpHash domains!)
    stock_ep = chain.deploy("EntryPoint.sol/EntryPoint.json")
    claim_ep = chain.deploy("EntryPointClaimAgg.sol/EntryPointClaimAgg.json")

    # Same direct verifier across all paths
    direct_verifier = chain.deploy("LeanSphincsVerifierUnrolled.sol/LeanSphincsVerifierUnrolled.json")

    # Stock Path A & B aggregator + validators
    stock_agg = chain.deploy(
        "LeanSphincsAggregator.sol/LeanSphincsAggregator.json",
        ["address", "address", "address"],
        [stock_ep, direct_verifier, agg_verifier_addr],
    )
    val_direct = chain.deploy(
        "LeanSphincsValidator.sol/LeanSphincsValidator.json",
        ["address", "address"],
        [direct_verifier, ZERO_ADDR],
    )
    val_stock_agg = chain.deploy(
        "LeanSphincsValidator.sol/LeanSphincsValidator.json",
        ["address", "address"],
        [direct_verifier, stock_agg],
    )

    # Patched Path C aggregator + validator
    claim_agg = chain.deploy(
        "LeanSphincsClaimAggregator.sol/LeanSphincsClaimAggregator.json",
        ["address"],
        [agg_verifier_addr],
    )
    val_claim_agg = chain.deploy(
        "LeanSphincsClaimValidator.sol/LeanSphincsClaimValidator.json",
        ["address", "address", "address"],
        [claim_ep, direct_verifier, claim_agg],
    )

    # Kernel v4 implementations pinned to each EntryPoint
    kernel_stock_impl = chain.deploy("KernelUUPS.sol/KernelUUPS.json", ["address"], [stock_ep])
    kernel_claim_impl = chain.deploy("KernelUUPS.sol/KernelUUPS.json", ["address"], [claim_ep])

    single_transfer_cd = fn_call("execute", ["bytes32", "bytes"], [SINGLE_MODE, raw(RECIPIENT) + (1).to_bytes(32, "big")])

    def deploy_accounts(ep_addr: str, kernel_impl: str, validator: str, count: int) -> list[str]:
        accs = []
        for i in range(count):
            init = fn_call("initialize", ["(uint256,address,bytes,bytes)[]"], [[(1, validator, pks_bytes[i], b"")]])
            acc = chain.deploy("ERC1967Proxy.sol/ERC1967Proxy.json", ["address", "bytes"], [kernel_impl, init])
            # Fund account with 1 ether + deposit 0.2 ether on EntryPoint
            chain.send_tx(acc, b"", value=10**16)
            chain.send_tx(ep_addr, fn_call("depositTo", ["address"], [acc]), value=2 * 10**17)
            accs.append(acc)
        return accs

    print(f"[4A] Deploying {max_n} Kernel accounts per path (A, B, C)...", flush=True)
    accs_a = deploy_accounts(stock_ep, kernel_stock_impl, val_direct, max_n)
    accs_b = deploy_accounts(stock_ep, kernel_stock_impl, val_stock_agg, max_n)
    accs_c = deploy_accounts(claim_ep, kernel_claim_impl, val_claim_agg, max_n)

    def get_op_hash(ep_addr: str, op: PackedUserOp) -> bytes:
        return chain.call(ep_addr, fn_call("getUserOpHash", [PACKED_OP_TYPE], [astuple(op)]), ["bytes32"])[0]

    def get_nonce(ep_addr: str, sender: str) -> int:
        return chain.call(ep_addr, fn_call("getNonce", ["address", "uint192"], [sender, 0]), ["uint256"])[0]

    def sign_batch_parallel(indices: list[int], op_hashes: list[bytes]) -> tuple[list[dict[str, str]], float]:
        t0 = time.time()

        def one(pair: tuple[int, bytes]) -> dict[str, str]:
            idx, oph = pair
            digest = keccak(encode(["bytes32", "bytes32"], [USER_OP_TYPEHASH, oph]))
            sig_hex = tool_req(PROVER, "sign", {"seed": seeds[idx], "digest": hx(digest)})["signature"]
            return {"publicKey": pks_hex[idx], "digest": hx(digest), "signature": sig_hex}

        with ThreadPoolExecutor(8) as pool:
            sigs = list(pool.map(one, zip(indices, op_hashes)))
        return sigs, round(time.time() - t0, 3)

    # Warm up all accounts with 1 op (nonce 0 -> 1) so N=1,8,32,64 measure steady-state active accounts!
    print("[4A] Warming up accounts to steady state (nonce 0 -> 1)...", flush=True)
    for ep_addr, accs, mode in [(stock_ep, accs_a, "A"), (stock_ep, accs_b, "B"), (claim_ep, accs_c, "C")]:
        ops = []
        hashes = []
        for i in range(max_n):
            sig_placeholder = b"" if mode == "C" else (bytes.fromhex("4c010102") + pks_bytes[i] if mode == "B" else b"")
            op = PackedUserOp(sender=accs[i], nonce=0, callData=single_transfer_cd, signature=sig_placeholder)
            ops.append(op)
            hashes.append(get_op_hash(ep_addr, op))
        sigs, _ = sign_batch_parallel(list(range(max_n)), hashes)
        if mode == "A":
            for off in range(0, max_n, DIRECT_PER_TX):
                chunk_ops = [
                    PackedUserOp(
                        **{
                            **ops[j].__dict__,
                            "signature": bytes.fromhex("4c010100") + pks_bytes[j] + raw(sigs[j]["signature"]),
                        }
                    )
                    for j in range(off, min(off + DIRECT_PER_TX, max_n))
                ]
                cd = fn_call("handleOps", [PACKED_OP_TYPE + "[]", "address"], [[astuple(o) for o in chunk_ops], chain.sender])
                chain.send_tx(ep_addr, cd)
        else:
            native_w, aug, _ = prove_claims(sigs, log_inv_rate=1)
            locator, _ = stage_proof(chain, aug["proof"])
            if not chain.is_nitro:
                chain.send_tx(agg_verifier_addr, fn_call("setExpected", ["bytes", "bytes"], [raw(native_w["claims"]), locator]))
            if mode == "B":
                cd = fn_call(
                    "handleAggregatedOps",
                    [USER_OPS_PER_AGG_TYPE + "[]", "address"],
                    [[([astuple(o) for o in ops], stock_agg, locator)], chain.sender],
                )
            else:
                cd = fn_call(
                    "handleClaimAggregatedOps",
                    [CLAIM_BATCH_TYPE + "[]", "address"],
                    [[([astuple(o) for o in ops], claim_agg, locator)], chain.sender],
                )
            chain.send_tx(ep_addr, cd)

    # Check inline-proof transport limit on Nitro (try passing full augmented proof directly in handleClaimAggregatedOps for N=1)
    inline_limit_check: dict[str, Any] = {}
    if run_inline_limit_check:
        op_inline = PackedUserOp(sender=accs_c[0], nonce=get_nonce(claim_ep, accs_c[0]), callData=single_transfer_cd, signature=b"")
        oph_inline = get_op_hash(claim_ep, op_inline)
        sigs_i, _ = sign_batch_parallel([0], [oph_inline])
        _, aug_i, pm_i = prove_claims(sigs_i, log_inv_rate=1)
        inline_cd = fn_call(
            "handleClaimAggregatedOps",
            [CLAIM_BATCH_TYPE + "[]", "address"],
            [[([astuple(op_inline)], claim_agg, raw(aug_i["proof"]))], chain.sender],
        )
        try:
            chain.estimate_gas(claim_ep, inline_cd)
            inline_limit_check = {"attemptedCalldataBytes": len(inline_cd), "accepted": True}
        except RuntimeError as e:
            inline_limit_check = {"attemptedCalldataBytes": len(inline_cd), "accepted": False, "error": str(e)}

    results_by_n: dict[str, Any] = {}
    for n in sizes:
        print(f"[4A] Running N={n} (Paths A, B, C)...", flush=True)
        # --- Path A: Direct stock handleOps ---
        ops_a_base = [PackedUserOp(sender=accs_a[i], nonce=get_nonce(stock_ep, accs_a[i]), callData=single_transfer_cd) for i in range(n)]
        hashes_a = [get_op_hash(stock_ep, o) for o in ops_a_base]
        sigs_a, sign_a_s = sign_batch_parallel(list(range(n)), hashes_a)
        a_txs = []
        for off in range(0, n, DIRECT_PER_TX):
            chunk = [
                PackedUserOp(
                    **{
                        **ops_a_base[j].__dict__,
                        "signature": bytes.fromhex("4c010100") + pks_bytes[j] + raw(sigs_a[j]["signature"]),
                    }
                )
                for j in range(off, min(off + DIRECT_PER_TX, n))
            ]
            cd = fn_call("handleOps", [PACKED_OP_TYPE + "[]", "address"], [[astuple(o) for o in chunk], chain.sender])
            a_txs.append(chain.send_tx(stock_ep, cd))
        a_total_gas = sum(t["gasUsed"] for t in a_txs)
        a_total_cd = sum(t["calldataBytes"] for t in a_txs)

        # --- Path B: Stock handleAggregatedOps ---
        ops_b = [
            PackedUserOp(
                sender=accs_b[i],
                nonce=get_nonce(stock_ep, accs_b[i]),
                callData=single_transfer_cd,
                signature=bytes.fromhex("4c010102") + pks_bytes[i],
            )
            for i in range(n)
        ]
        hashes_b = [get_op_hash(stock_ep, o) for o in ops_b]
        sigs_b, sign_b_s = sign_batch_parallel(list(range(n)), hashes_b)
        native_b, aug_b, proof_b_metrics = prove_claims(sigs_b, log_inv_rate=1)
        loc_b, stage_b = stage_proof(chain, aug_b["proof"])
        if not chain.is_nitro:
            chain.send_tx(agg_verifier_addr, fn_call("setExpected", ["bytes", "bytes"], [raw(native_b["claims"]), loc_b]))
        cd_b = fn_call(
            "handleAggregatedOps",
            [USER_OPS_PER_AGG_TYPE + "[]", "address"],
            [[([astuple(o) for o in ops_b], stock_agg, loc_b)], chain.sender],
        )
        final_b = chain.send_tx(stock_ep, cd_b)
        b_total_gas = stage_b["totalGasUsed"] + final_b["gasUsed"]
        b_total_cd = stage_b["totalCalldataBytes"] + final_b["calldataBytes"]

        # --- Path C: Patched EntryPointClaimAgg.handleClaimAggregatedOps ---
        ops_c = [
            PackedUserOp(
                sender=accs_c[i],
                nonce=get_nonce(claim_ep, accs_c[i]),
                callData=single_transfer_cd,
                signature=b"",
            )
            for i in range(n)
        ]
        hashes_c = [get_op_hash(claim_ep, o) for o in ops_c]
        sigs_c, sign_c_s = sign_batch_parallel(list(range(n)), hashes_c)
        native_c, aug_c, proof_c_metrics = prove_claims(sigs_c, log_inv_rate=1)
        loc_c, stage_c = stage_proof(chain, aug_c["proof"])
        if not chain.is_nitro:
            chain.send_tx(agg_verifier_addr, fn_call("setExpected", ["bytes", "bytes"], [raw(native_c["claims"]), loc_c]))
        cd_c = fn_call(
            "handleClaimAggregatedOps",
            [CLAIM_BATCH_TYPE + "[]", "address"],
            [[([astuple(o) for o in ops_c], claim_agg, loc_c)], chain.sender],
        )
        final_c = chain.send_tx(claim_ep, cd_c)
        c_total_gas = stage_c["totalGasUsed"] + final_c["gasUsed"]
        c_total_cd = stage_c["totalCalldataBytes"] + final_c["calldataBytes"]

        entry: dict[str, Any] = {
            "N": n,
            "pathA_direct": {
                "txCount": len(a_txs),
                "signingSeconds": sign_a_s,
                "totalGasUsed": a_total_gas,
                "gasPerOp": round(a_total_gas / n, 1),
                "totalCalldataBytes": a_total_cd,
                "calldataBytesPerOp": round(a_total_cd / n, 1),
                "receipts": a_txs,
            },
            "pathB_stockAgg": {
                "signingSeconds": sign_b_s,
                "proof": proof_b_metrics,
                "staging": stage_b,
                "finalReceipt": final_b,
                "totalGasUsed": b_total_gas,
                "gasPerOpTotal": round(b_total_gas / n, 1),
                "gasPerOpFinalOnly": round(final_b["gasUsed"] / n, 1),
                "totalCalldataBytes": b_total_cd,
                "finalCalldataBytes": final_b["calldataBytes"],
            },
            "pathC_patchedClaimAgg": {
                "signingSeconds": sign_c_s,
                "proof": proof_c_metrics,
                "staging": stage_c,
                "finalReceipt": final_c,
                "totalGasUsed": c_total_gas,
                "gasPerOpTotal": round(c_total_gas / n, 1),
                "gasPerOpFinalOnly": round(final_c["gasUsed"] / n, 1),
                "totalCalldataBytes": c_total_cd,
                "finalCalldataBytes": final_c["calldataBytes"],
            },
            "deltas": {
                "B_minus_A_totalGas": b_total_gas - a_total_gas,
                "B_minus_A_totalGasPerOp": round((b_total_gas - a_total_gas) / n, 1),
                "B_minus_A_finalOnlyGas": final_b["gasUsed"] - a_total_gas,
                "B_minus_A_finalOnlyGasPerOp": round((final_b["gasUsed"] - a_total_gas) / n, 1),
                "B_minus_A_finalCalldataBytes": final_b["calldataBytes"] - a_total_cd,
                "C_minus_B_totalGas": c_total_gas - b_total_gas,
                "C_minus_B_totalGasPerOp": round((c_total_gas - b_total_gas) / n, 1),
                "C_minus_B_finalOnlyGas": final_c["gasUsed"] - final_b["gasUsed"],
                "C_minus_B_finalOnlyGasPerOp": round((final_c["gasUsed"] - final_b["gasUsed"]) / n, 1),
                "C_minus_B_finalCalldataBytes": final_c["calldataBytes"] - final_b["calldataBytes"],
                "C_minus_B_finalCalldataBytesPerOp": round((final_c["calldataBytes"] - final_b["calldataBytes"]) / n, 1),
                "breakevenProofDeliveryBudget_B_vs_A_total": a_total_gas - final_b["gasUsed"],
                "breakevenProofDeliveryBudget_C_vs_A_total": a_total_gas - final_c["gasUsed"],
                "breakevenProofDeliveryBudget_C_vs_A_perOp": round((a_total_gas - final_c["gasUsed"]) / n, 1),
            },
        }
        results_by_n[str(n)] = entry

    # Also measure logInvRate=4 at N=64 on Path B and Path C to quantify rate-4 impact!
    rate4_64: dict[str, Any] = {}
    if also_rate4_at_64 and 64 in sizes:
        print("[4A] Running N=64 at logInvRate=4 (Paths B and C)...", flush=True)
        ops_b4 = [
            PackedUserOp(
                sender=accs_b[i],
                nonce=get_nonce(stock_ep, accs_b[i]),
                callData=single_transfer_cd,
                signature=bytes.fromhex("4c010102") + pks_bytes[i],
            )
            for i in range(64)
        ]
        sigs_b4, _ = sign_batch_parallel(list(range(64)), [get_op_hash(stock_ep, o) for o in ops_b4])
        _, aug_b4, pm_b4 = prove_claims(sigs_b4, log_inv_rate=4)
        loc_b4, st_b4 = stage_proof(chain, aug_b4["proof"])
        fin_b4 = chain.send_tx(
            stock_ep,
            fn_call("handleAggregatedOps", [USER_OPS_PER_AGG_TYPE + "[]", "address"], [[([astuple(o) for o in ops_b4], stock_agg, loc_b4)], chain.sender]),
        )

        ops_c4 = [
            PackedUserOp(sender=accs_c[i], nonce=get_nonce(claim_ep, accs_c[i]), callData=single_transfer_cd, signature=b"")
            for i in range(64)
        ]
        sigs_c4, _ = sign_batch_parallel(list(range(64)), [get_op_hash(claim_ep, o) for o in ops_c4])
        _, aug_c4, pm_c4 = prove_claims(sigs_c4, log_inv_rate=4)
        loc_c4, st_c4 = stage_proof(chain, aug_c4["proof"])
        fin_c4 = chain.send_tx(
            claim_ep,
            fn_call("handleClaimAggregatedOps", [CLAIM_BATCH_TYPE + "[]", "address"], [[([astuple(o) for o in ops_c4], claim_agg, loc_c4)], chain.sender]),
        )
        a64_gas = results_by_n["64"]["pathA_direct"]["totalGasUsed"]
        rate4_64 = {
            "pathB_rate4": {
                "proof": pm_b4,
                "stagingTotalGas": st_b4["totalGasUsed"],
                "stagingChunks": st_b4["chunks"],
                "finalGasUsed": fin_b4["gasUsed"],
                "totalGasUsed": st_b4["totalGasUsed"] + fin_b4["gasUsed"],
                "breakevenBudgetVsA": a64_gas - fin_b4["gasUsed"],
            },
            "pathC_rate4": {
                "proof": pm_c4,
                "stagingTotalGas": st_c4["totalGasUsed"],
                "stagingChunks": st_c4["chunks"],
                "finalGasUsed": fin_c4["gasUsed"],
                "totalGasUsed": st_c4["totalGasUsed"] + fin_c4["gasUsed"],
                "breakevenBudgetVsA": a64_gas - fin_c4["gasUsed"],
                "C_minus_B_finalOnlyGas": fin_c4["gasUsed"] - fin_b4["gasUsed"],
            },
        }

    return {
        "chain": {"clientVersion": chain.client_version, "chainId": chain.chain_id, "isNitro": chain.is_nitro},
        "contracts": {
            "stockEntryPoint": stock_ep,
            "claimEntryPoint": claim_ep,
            "directVerifier": direct_verifier,
            "aggregateVerifier": agg_verifier_addr,
            "stockAggregator": stock_agg,
            "claimAggregator": claim_agg,
        },
        "inlineProofLimitCheck": inline_limit_check,
        "byBatchSize": results_by_n,
        "rate4At64": rate4_64,
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--nitro-url", default="http://127.0.0.1:18549")
    ap.add_argument("--stylus-agg", required=True)
    ap.add_argument("--out", type=Path, default=ROOT / "reports" / "part4a_aggregation.json")
    ns = ap.parse_args()

    nitro = RpcChain(ns.nitro_url, NITRO_DEV_PK, is_nitro=True)
    nitro_res = run_suite(nitro, to_checksum_address(ns.stylus_agg), [1, 8, 32, 64], True, True)
    ns.out.parent.mkdir(parents=True, exist_ok=True)
    (ns.out.parent / "part4a_nitro_partial.json").write_text(json.dumps(nitro_res, indent=2) + "\n")

    # Also run Anvil Osaka L1 calldata/EIP-7623 delta check (no EVM leanVM verifier; uses StatementBoundAggregateVerifier
    # while still generating & off-chain-verifying real proofs!) for N=1, 8, 32, 64.
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    anvil = subprocess.Popen(
        ["anvil", "--silent", "--host", "127.0.0.1", "--port", str(port), "--chain-id", "31337", "--hardfork", "osaka", "--gas-limit", "120000000", "--base-fee", "0"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        for _ in range(100):
            try:
                anvil_chain = RpcChain(f"http://127.0.0.1:{port}", ANVIL_DEV_PK, is_nitro=False)
                break
            except requests.ConnectionError:
                time.sleep(0.05)
        anvil_chain.rpc("anvil_setBalance", anvil_chain.sender, hex(10**26))
        mock_agg_verifier = anvil_chain.deploy("EntryPointClaimAggregation.t.sol/StatementBoundAggregateVerifier.json")
        # Anvil Osaka transport/overhead suite (skip rate4 and inline limit; note mock verifier has ~0 verify gas)
        osaka_transport_res = run_suite(anvil_chain, mock_agg_verifier, [1, 8, 32, 64], False, False)
        osaka_transport_res["note"] = (
            "L1 Osaka transport/EntryPoint overhead only: no EVM leanVM aggregate verifier exists; "
            "proofs are real and verified off-chain via `sphincs verify-proof`, while on-chain `verifyAggregate` "
            "runs StatementBoundAggregateVerifier (statement-hash check only)."
        )
    finally:
        anvil.terminate()
        anvil.wait(timeout=10)

    out = {"nitroRealStylus": nitro_res, "anvilOsakaTransportOnly": osaka_transport_res}
    ns.out.parent.mkdir(parents=True, exist_ok=True)
    ns.out.write_text(json.dumps(out, indent=2) + "\n")

    print("=== PART 4A SUMMARY (NITRO v3.12.2 REAL STYLUS AGGREGATE VERIFIER) ===")
    print("INLINE PROOF CHECK:", nitro_res["inlineProofLimitCheck"])
    for n_str, row in nitro_res["byBatchSize"].items():
        a = row["pathA_direct"]
        b = row["pathB_stockAgg"]
        c = row["pathC_patchedClaimAgg"]
        d = row["deltas"]
        print(
            f"N={n_str:>2s} | A={a['totalGasUsed']:10d} ({a['gasPerOp']:8.1f}/op, {a['totalCalldataBytes']:7d}B) "
            f"| B_fin={b['finalReceipt']['gasUsed']:10d} B_tot={b['totalGasUsed']:10d} (stage={b['staging']['totalGasUsed']:10d}, {b['proof']['augmentedProofBytes']}B) "
            f"| C_fin={c['finalReceipt']['gasUsed']:10d} C_tot={c['totalGasUsed']:10d} "
            f"| C-B_fin={d['C_minus_B_finalOnlyGas']:9d} ({d['C_minus_B_finalOnlyGasPerOp']:7.1f}/op, {d['C_minus_B_finalCalldataBytes']:+6d}B) "
            f"| budget_C={d['breakevenProofDeliveryBudget_C_vs_A_total']:+10d}"
        )
    if nitro_res["rate4At64"]:
        print("RATE 4 @ N=64:", json.dumps(nitro_res["rate4At64"], indent=2))
    print("=== PART 4A L1 OSAKA TRANSPORT/OVERHEAD (C - B) ===")
    for n_str, row in osaka_transport_res["byBatchSize"].items():
        d = row["deltas"]
        print(
            f"N={n_str:>2s} | A_osaka={row['pathA_direct']['totalGasUsed']:10d} "
            f"| B_fin={row['pathB_stockAgg']['finalReceipt']['gasUsed']:9d} ({row['pathB_stockAgg']['finalCalldataBytes']}B) "
            f"| C_fin={row['pathC_patchedClaimAgg']['finalReceipt']['gasUsed']:9d} ({row['pathC_patchedClaimAgg']['finalCalldataBytes']}B) "
            f"| C-B_fin={d['C_minus_B_finalOnlyGas']:+8d} ({d['C_minus_B_finalOnlyGasPerOp']:+7.1f}/op, {d['C_minus_B_finalCalldataBytes']:+6d}B)"
        )


if __name__ == "__main__":
    main()
