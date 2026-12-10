#!/usr/bin/env python3
"""Opcode-level profiler for finalized `ethereum/lean-sphincs@164608f` direct verification:
  - Bare `LeanSphincs.sol` (upstream 164608f)
  - Bare `LeanSphincsVerifierHandrolled.sol` (v4)
  - Full `EntryPoint v0.9 handleOps` -> `KernelUUPS` -> `LeanSphincsValidator` -> Verifier

Uses Anvil `debug_traceTransaction` (structLogs) to break down exact gas by opcode category:
  KECCAK256, CALLDATALOAD/CALLDATACOPY, MEMORY (MSTORE/MSTORE8/MLOAD + expansion),
  CALL/STATICCALL, STORAGE (SLOAD/SSTORE), CONTROL (JUMP/JUMPI/JUMPDEST), ARITH/STACK/OTHER.
"""

from __future__ import annotations

import json
import socket
import subprocess
import time
from collections import defaultdict
from pathlib import Path
from typing import Any

import requests
from eth_abi import encode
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


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def selector(sig: str) -> bytes:
    return keccak(text=sig)[:4]


def load_artifact(rel: str) -> dict[str, Any]:
    p = Path(rel)
    if p.is_absolute():
        return json.loads(p.read_text())
    return json.loads((ROOT / "out" / rel).read_text())


def classify_op(op: str) -> str:
    if op == "KECCAK256":
        return "keccak"
    if op in ("CALLDATALOAD", "CALLDATACOPY", "CALLDATASIZE"):
        return "calldata"
    if op in ("MSTORE", "MSTORE8", "MLOAD", "MCOPY", "MSIZE"):
        return "memory"
    if op in ("STATICCALL", "CALL", "DELEGATECALL", "CALLCODE", "EXTCODESIZE", "EXTCODECOPY"):
        return "extcall"
    if op in ("SLOAD", "SSTORE", "TLOAD", "TSTORE"):
        return "storage"
    if op in ("JUMP", "JUMPI", "JUMPDEST"):
        return "control"
    if op.startswith("PUSH") or op.startswith("DUP") or op.startswith("SWAP") or op == "POP":
        return "stack"
    return "arith_other"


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

    def send_tx(self, to: str | None, data: bytes, value: int = 0, gas: int = 12_000_000) -> dict[str, Any]:
        tx: dict[str, Any] = {
            "chainId": self.chain_id,
            "nonce": self.nonce,
            "gas": gas,
            "maxFeePerGas": 100_000_000_000,
            "maxPriorityFeePerGas": 1_000_000_000,
            "value": value,
            "data": data,
            "type": 2,
        }
        if to is not None:
            tx["to"] = to_checksum_address(to)
        signed = self.acct.sign_transaction(tx)
        tx_hash = self.call("eth_sendRawTransaction", ["0x" + signed.raw_transaction.hex()])
        self.nonce += 1
        for _ in range(200):
            rcpt = self.call("eth_getTransactionReceipt", [tx_hash])
            if rcpt is not None:
                if int(rcpt["status"], 16) != 1:
                    raise RuntimeError(f"tx reverted: {tx_hash}")
                return rcpt
            time.sleep(0.02)
        raise RuntimeError(f"timeout {tx_hash}")

    def deploy(self, artifact: dict[str, Any], ctor_args: bytes = b"") -> str:
        bc = bytes.fromhex(artifact["bytecode"]["object"].removeprefix("0x")) + ctor_args
        rcpt = self.send_tx(None, bc, gas=10_000_000)
        return to_checksum_address(rcpt["contractAddress"])


def analyze_trace(rpc: Rpc, tx_hash: str) -> dict[str, Any]:
    trace = rpc.call("debug_traceTransaction", [tx_hash, {"disableStorage": True, "disableMemory": True, "disableStack": True}])
    logs = trace["structLogs"]
    cat_gas: dict[str, int] = defaultdict(int)
    cat_cnt: dict[str, int] = defaultdict(int)
    depth_gas: dict[int, int] = defaultdict(int)
    top_ops: dict[str, int] = defaultdict(int)

    n = len(logs)
    for i, step in enumerate(logs):
        op = step["op"]
        d = step["depth"]
        # Compute exact step gas delta when next step is at same depth, else fallback to gasCost
        if i + 1 < n and logs[i + 1]["depth"] == d:
            g = step["gas"] - logs[i + 1]["gas"]
        else:
            g = step["gasCost"]
        if op in ("STATICCALL", "CALL", "DELEGATECALL", "CALLCODE"):
            # Separate call overhead from child frame gas:
            # child executes at depth d+1; find return to depth d
            child_start = i + 1
            if child_start < n and logs[child_start]["depth"] == d + 1:
                # gas charged by CALL opcode itself before entering child is step["gasCost"] minus forwarded stipend,
                # or easier: compute (gas_before - gas_after_return) - child_total_gas.
                # For clean additive attribution across depths, assign only non-child cost here!
                j = child_start
                while j < n and logs[j]["depth"] > d:
                    j += 1
                if j < n:
                    total_span = step["gas"] - logs[j]["gas"]
                    child_used = logs[child_start]["gas"] - (logs[j - 1]["gas"] - logs[j - 1]["gasCost"])
                    g = max(0, total_span - child_used)
                else:
                    g = step["gasCost"]
        cat = classify_op(op)
        cat_gas[cat] += g
        cat_cnt[cat] += 1
        depth_gas[d] += g
        top_ops[op] += g

    return {
        "totalExecGas": sum(cat_gas.values()),
        "totalSteps": n,
        "byCategory": dict(sorted(cat_gas.items(), key=lambda kv: -kv[1])),
        "countsByCategory": dict(cat_cnt),
        "byDepth": dict(sorted(depth_gas.items())),
        "topOpcodes": dict(sorted(top_ops.items(), key=lambda kv: -kv[1])[:15]),
    }


def main() -> None:
    port = free_port()
    proc = subprocess.Popen(
        ["anvil", "--port", str(port), "--hardfork", "osaka", "--gas-limit", "60000000", "--steps-tracing", "--silent"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    time.sleep(1.0)
    try:
        rpc = Rpc(f"http://127.0.0.1:{port}", ANVIL_DEV_PK)
        keys = json.loads(KEYS_CACHE.read_text())
        k0 = keys[0]
        pk_bytes = bytes.fromhex(k0["pk"][2:])
        digest = keccak(b"profile-direct-evm-164608f")

        signed = json.loads(
            subprocess.check_output(
                [str(PROVER_BIN), "sign"],
                input=json.dumps([{"sk": k0["sk"], "digest": "0x" + digest.hex()}]).encode(),
            )
        )[0]
        sig_bytes = bytes.fromhex(signed["sig"][2:])

        sol_art = load_artifact(str(ROOT / "dependencies/lean-sphincs-0.1.0-164608f/evm/out/LeanSphincs.sol/LeanSphincs.json"))
        hr_art = load_artifact("LeanSphincsVerifierHandrolled.sol/LeanSphincsVerifierHandrolled.json")
        ep_art = load_artifact("EntryPoint.sol/EntryPoint.json")
        k_art = load_artifact("KernelUUPS.sol/KernelUUPS.json")
        val_art = load_artifact("LeanSphincsValidator.sol/LeanSphincsValidator.json")
        val_fast_art = load_artifact("LeanSphincsValidatorFast.sol/LeanSphincsValidatorFast.json")
        val_hr_art = load_artifact("LeanSphincsValidatorHandrolled.sol/LeanSphincsValidatorHandrolled.json")
        proxy_art = load_artifact("ERC1967Proxy.sol/ERC1967Proxy.json")

        sol_addr = rpc.deploy(sol_art)
        hr_addr = rpc.deploy(hr_art)
        val_hr_bare = rpc.deploy(val_hr_art, encode(["address"], ["0x" + "00" * 20]))

        p_word = pk_bytes[:18] + b"\x00" * 14
        r_word = pk_bytes[18:36] + b"\x00" * 14
        verify_cd = selector("verify(bytes32,bytes32,bytes32,bytes32,bytes)") + encode(
            ["bytes32", "bytes32", "bytes32", "bytes32", "bytes"],
            [p_word, r_word, digest, b"\x00" * 32, sig_bytes],
        )

        rcpt_sol = rpc.send_tx(sol_addr, verify_cd, gas=1_000_000)
        tr_sol = analyze_trace(rpc, rcpt_sol["transactionHash"])

        rcpt_hr = rpc.send_tx(hr_addr, verify_cd, gas=1_000_000)
        tr_hr = analyze_trace(rpc, rcpt_hr["transactionHash"])

        rcpt_hr5 = rpc.send_tx(val_hr_bare, verify_cd, gas=1_000_000)
        tr_hr5 = analyze_trace(rpc, rcpt_hr5["transactionHash"])

        # Verify negative check on val_hr_bare (bit-flipped sig returns false == 0)
        bad_sig = bytearray(sig_bytes)
        bad_sig[100] ^= 1
        bad_cd = selector("verify(bytes32,bytes32,bytes32,bytes32,bytes)") + encode(
            ["bytes32", "bytes32", "bytes32", "bytes32", "bytes"],
            [p_word, r_word, digest, b"\x00" * 32, bytes(bad_sig)],
        )
        assert int.from_bytes(bytes.fromhex(rpc.call("eth_call", [{"to": val_hr_bare, "data": "0x" + verify_cd.hex()}, "latest"])[2:]), "big") == 1
        assert int.from_bytes(bytes.fromhex(rpc.call("eth_call", [{"to": val_hr_bare, "data": "0x" + bad_cd.hex()}, "latest"])[2:]), "big") == 0

        # Now trace full EntryPoint -> KernelUUPS -> Validator -> Verifier
        ep_addr = rpc.deploy(ep_art)
        k_impl = rpc.deploy(k_art, encode(["address"], [ep_addr]))

        results: dict[str, Any] = {
            "bare_solidity_164608f": {
                "receiptGas": int(rcpt_sol["gasUsed"], 16),
                "trace": tr_sol,
            },
            "bare_handrolled_v4": {
                "receiptGas": int(rcpt_hr["gasUsed"], 16),
                "trace": tr_hr,
            },
            "bare_handrolled_v5_inlined": {
                "receiptGas": int(rcpt_hr5["gasUsed"], 16),
                "trace": tr_hr5,
            },
        }

        configs = [
            ("handleOps_solidity_before", val_art, encode(["address", "address"], [sol_addr, "0x" + "00" * 20])),
            ("handleOps_solidity_after_fast_val", val_fast_art, encode(["address", "address"], [sol_addr, "0x" + "00" * 20])),
            ("handleOps_handrolled_v4_before", val_art, encode(["address", "address"], [hr_addr, "0x" + "00" * 20])),
            ("handleOps_handrolled_v5_after_inlined", val_hr_art, encode(["address"], ["0x" + "00" * 20])),
        ]

        for label, v_art, v_ctor in configs:
            val_addr = rpc.deploy(v_art, v_ctor)
            init_cd = selector("initialize((uint256,address,bytes,bytes)[])") + encode(
                ["(uint256,address,bytes,bytes)[]"],
                [[(1, val_addr, pk_bytes, b"")]],
            )
            acct = rpc.deploy(proxy_art, encode(["address", "bytes"], [k_impl, init_cd]))
            rpc.send_tx(acct, b"", value=10**16, gas=100_000)
            rpc.send_tx(ep_addr, selector("depositTo(address)") + encode(["address"], [acct]), value=10**17, gas=200_000)

            exec_cd = selector("execute(bytes32,bytes)") + encode(
                ["bytes32", "bytes"], [SINGLE_MODE, bytes.fromhex(RECIPIENT[2:]) + (1).to_bytes(32, "big")]
            )
            op_dummy = (
                acct, 0, b"", exec_cd,
                ((300_000 << 128) | 100_000).to_bytes(32, "big"),
                50_000,
                ((1_000_000_000 << 128) | 10_000_000_000).to_bytes(32, "big"),
                b"", b"",
            )
            # Get real userOpHash
            uoh = bytes.fromhex(
                rpc.call(
                    "eth_call",
                    [{"to": ep_addr, "data": "0x" + (selector(f"getUserOpHash({PACKED_OP_TYPE})") + encode([PACKED_OP_TYPE], [op_dummy])).hex()}, "latest"],
                )[2:]
            )
            u_digest = keccak(USER_OP_TYPEHASH + uoh)
            u_sig = bytes.fromhex(
                json.loads(
                    subprocess.check_output(
                        [str(PROVER_BIN), "sign"],
                        input=json.dumps([{"sk": k0["sk"], "digest": "0x" + u_digest.hex()}]).encode(),
                    )
                )[0]["sig"][2:]
            )
            wrapped_sig = PROFILE + MODE_DIRECT + pk_bytes + u_sig
            op_real = (*op_dummy[:8], wrapped_sig)
            ho_cd = selector(f"handleOps({PACKED_OP_TYPE}[],address)") + encode([f"{PACKED_OP_TYPE}[]", "address"], [[op_real], BENEFICIARY])

            # Warm up once (nonce 0) so we profile steady-state nonce 1!
            rpc.send_tx(ep_addr, ho_cd, gas=2_000_000)

            op_dummy2 = (acct, 1, *op_dummy[2:])
            uoh2 = bytes.fromhex(
                rpc.call(
                    "eth_call",
                    [{"to": ep_addr, "data": "0x" + (selector(f"getUserOpHash({PACKED_OP_TYPE})") + encode([PACKED_OP_TYPE], [op_dummy2])).hex()}, "latest"],
                )[2:]
            )
            u_digest2 = keccak(USER_OP_TYPEHASH + uoh2)
            u_sig2 = bytes.fromhex(
                json.loads(
                    subprocess.check_output(
                        [str(PROVER_BIN), "sign"],
                        input=json.dumps([{"sk": k0["sk"], "digest": "0x" + u_digest2.hex()}]).encode(),
                    )
                )[0]["sig"][2:]
            )
            op_real2 = (*op_dummy2[:8], PROFILE + MODE_DIRECT + pk_bytes + u_sig2)
            ho_cd2 = selector(f"handleOps({PACKED_OP_TYPE}[],address)") + encode([f"{PACKED_OP_TYPE}[]", "address"], [[op_real2], BENEFICIARY])

            rcpt_ho = rpc.send_tx(ep_addr, ho_cd2, gas=2_000_000)
            tr_ho = analyze_trace(rpc, rcpt_ho["transactionHash"])
            z = ho_cd2.count(0)
            nz = len(ho_cd2) - z
            results[label] = {
                "calldataBytes": len(ho_cd2),
                "zeros": z,
                "nonzeros": nz,
                "osakaFloor": 21_000 + 10 * z + 40 * nz,
                "amsterdamFloor": 21_000 + 15 * z + 60 * nz,
                "receiptGas": int(rcpt_ho["gasUsed"], 16),
                "trace": tr_ho,
            }

        out_p = ROOT / "reports/direct_evm_profile_before_after.json"
        out_p.write_text(json.dumps(results, indent=2))
        print(json.dumps({
            k: {
                "receiptGas": v["receiptGas"],
                "osakaFloor": v.get("osakaFloor"),
                "amsterdamFloor": v.get("amsterdamFloor"),
                "totalExecGas": v["trace"]["totalExecGas"],
                "byCategory": v["trace"]["byCategory"],
                "byDepth": v["trace"]["byDepth"],
            }
            for k, v in results.items()
        }, indent=2))
    finally:
        proc.terminate()
        proc.wait()


if __name__ == "__main__":
    main()
