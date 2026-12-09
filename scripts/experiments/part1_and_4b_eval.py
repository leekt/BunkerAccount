#!/usr/bin/env python3
"""Part 1 + Part 4B on real Anvil 1.9.0.

Part 1: consumed-signer deadlock audit across hosts (stock EntryPoint v0.9, --hardfork osaka) and an executable
wallet-side recovery model: identical rebroadcast, fee replacement, dropped op, reorg (evm_snapshot/evm_revert).

Part 4B: Patch B signer-freshness gas & storage benchmark (--hardfork osaka and --hardfork amsterdam) comparing
  (a) BunkerAccount                  + stock EntryPoint v0.9        (wallet preflight only, baseline)
  (b) BunkerAccountNextLaneControl   + stock EntryPoint v0.9        (account calls getNonce(next lane) in validation)
  (c) BunkerAccountNonceFreshness    + EntryPointNonceFreshness     (Patch B: 64-byte (validationData, nextKey))
  (d) MigrationValidator on KernelUUPS + stock EntryPoint v0.9      (validator-local _usedSigners)
using debug_traceTransaction callTracer + prestateTracer(diffMode) for an identical steady-state rotation with a
1-wei transfer to a pre-funded 1-wei recipient.

EntryPoints are constructed in place at the canonical v0.9 address (constructor executed at that address, like
forge's deployCodeTo), so EIP-712 and SenderCreator immutables match a real deployment.

Build first: `forge build` (or the forge test for test/experiments/Part1And4BMeasurements.t.sol).
Usage: python3 scripts/experiments/part1_and_4b_eval.py --out reports/part1_and_4b.json
"""

from __future__ import annotations

import argparse
import json
import socket
import subprocess
import time
from contextlib import contextmanager
from dataclasses import astuple, dataclass, replace
from pathlib import Path
from typing import Any

import requests
from eth_abi import decode, encode
from eth_keys import keys
from eth_utils import keccak, to_checksum_address

ROOT = Path(__file__).resolve().parents[2]

EP_ADDR = to_checksum_address("0x433709009B8330FDa32311DF1C2AFA402eD8D009")
STOCK_EP = "EntryPoint.sol/EntryPoint.json"
PATCHED_EP = "EntryPointNonceFreshness.sol/EntryPointNonceFreshness.json"
BATCH_OPDATA_MODE = bytes.fromhex("01000000000078210002" + "00" * 22)
OP_T = "(address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes)"
CALLS_T = "(address,uint256,bytes)[]"
ZERO = "0x" + "00" * 20
GWEI = 10**9
RECIPIENT = to_checksum_address("0x000000000000000000000000000000000000dEaD")
KERNEL_LANE_TAG = 0xB007

USER_OP_EVENT = "0x" + keccak(text="UserOperationEvent(bytes32,address,address,uint256,bool,uint256,uint256)").hex()
REVERT_REASON_EVENT = "0x" + keccak(text="UserOperationRevertReason(bytes32,address,uint256,bytes)").hex()
SEL_FAILED_OP = keccak(text="FailedOp(uint256,string)")[:4]
SEL_FAILED_OP_REVERT = keccak(text="FailedOpWithRevert(uint256,string,bytes)")[:4]
KNOWN_ERRORS = {
    keccak(text=sig)[:4]: sig
    for sig in [
        "InvalidNewSigner()",
        "InvalidNonce()",
        "InvalidNextAuth()",
        "AccountUnauthorized(address)",
        "NotBunkerMode()",
        "ValidationContextInactive()",
        "ExecutionFailed()",
    ]
}

# Storage layout (verified against sources): EntryPoint StakeManager.deposits @0, NonceManager.nonceSequenceNumber @1;
# MigrationValidator._accounts @0, _usedSigners @1 (mapping(signer => mapping(account => bool))).
EP_NONCE_MAPPING_SLOT = 1
MV_USED_SIGNERS_SLOT = 1

# Measured-op gas: callGasLimit 40,000 => EntryPoint v0.9's 10% unused-gas penalty (only when unused > 40,000)
# can never apply, so UserOperationEvent.actualGasUsed carries no penalty component.
MEASURE_VGL, MEASURE_CGL, PVG = 300_000, 40_000, 50_000
FEES = (1 * GWEI, 2 * GWEI)  # (maxPriorityFeePerGas, maxFeePerGas)


# --------------------------------------------------------------------------------------------------------------------
# Encoding / keys
# --------------------------------------------------------------------------------------------------------------------


def hx(b: bytes) -> str:
    return "0x" + b.hex()


def raw(s: str) -> bytes:
    return bytes.fromhex(s[2:] if s.startswith("0x") else s)


def fn(sig: str, types=(), values=()) -> bytes:
    return keccak(text=f"{sig}({','.join(types)})")[:4] + (encode(list(types), list(values)) if types else b"")


def pack128(hi: int, lo: int) -> bytes:
    return ((hi << 128) | lo).to_bytes(32, "big")


def priv(n: int) -> keys.PrivateKey:
    return keys.PrivateKey(n.to_bytes(32, "big"))


def addr(n: int) -> str:
    return priv(n).public_key.to_checksum_address()


def sign(n: int, digest: bytes) -> bytes:
    sig = priv(n).sign_msg_hash(digest).to_bytes()
    return sig[:64] + bytes([27 + sig[64]])


def recover_pubkey(digest: bytes, sig65: bytes) -> keys.PublicKey:
    return keys.Signature(sig65[:64] + bytes([sig65[64] - 27])).recover_public_key_from_msg_hash(digest)


def map_slot(key_word: bytes, base: int) -> str:
    return "0x" + keccak(key_word + base.to_bytes(32, "big")).hex()


def addr_word(a: str) -> bytes:
    return int(a, 16).to_bytes(32, "big")


def calldata_metrics(data: bytes) -> dict[str, int]:
    zero = data.count(0)
    return {"bytes": len(data), "zeroBytes": zero, "nonzeroBytes": len(data) - zero}


def decode_revert(data: bytes) -> dict[str, Any]:
    if data[:4] == SEL_FAILED_OP:
        idx, reason = decode(["uint256", "string"], data[4:])
        return {"error": "FailedOp", "opIndex": idx, "reason": reason}
    if data[:4] == SEL_FAILED_OP_REVERT:
        idx, reason, inner = decode(["uint256", "string", "bytes"], data[4:])
        out: dict[str, Any] = {"error": "FailedOpWithRevert", "opIndex": idx, "reason": reason, "inner": hx(inner)}
        if inner[:4] in KNOWN_ERRORS:
            out["innerDecoded"] = KNOWN_ERRORS[inner[:4]]
        elif len(inner) == 64:
            w0, w1 = decode(["uint256", "uint256"], inner)
            out["innerDecoded"] = f"64-byte validateUserOp return (validationData={w0}, nextKey={hex(w1)})"
        return out
    return {"error": "unknown", "data": hx(data)}


def short(r: dict[str, Any] | None) -> str:
    if r is None:
        return "accepted"
    s = f"{r.get('error')}({r.get('opIndex')}, {r.get('reason')!r}"
    if "innerDecoded" in r:
        s += f", {r['innerDecoded']}"
    return s + ")"


@dataclass(frozen=True)
class UserOp:
    sender: str
    nonce: int
    initCode: bytes = b""
    callData: bytes = b""
    accountGasLimits: bytes = pack128(MEASURE_VGL, MEASURE_CGL)
    preVerificationGas: int = PVG
    gasFees: bytes = pack128(*FEES)
    paymasterAndData: bytes = b""
    signature: bytes = b""


def rotation_calldata(calls: list[tuple[str, int, bytes]], next_addr: str) -> bytes:
    return fn("execute", ["bytes32", "bytes"], [BATCH_OPDATA_MODE, encode([CALLS_T, "bytes"], [calls, raw(next_addr)])])


def handle_ops(ops: list[UserOp], beneficiary: str) -> bytes:
    return fn("handleOps", [OP_T + "[]", "address"], [[astuple(o) for o in ops], beneficiary])


# --------------------------------------------------------------------------------------------------------------------
# Anvil node
# --------------------------------------------------------------------------------------------------------------------


class RpcError(RuntimeError):
    def __init__(self, method: str, error: dict[str, Any]):
        super().__init__(f"{method}: {error}")
        self.error = error

    @property
    def data(self) -> bytes:
        d = self.error.get("data")
        if isinstance(d, dict):
            d = d.get("data")
        return raw(d) if isinstance(d, str) and d.startswith("0x") else b""


class Node:
    def __init__(self, url: str, fork: str, chain_id: int):
        self.url, self.fork, self.chain_id = url, fork, chain_id
        self.http = requests.Session()
        accts = self.rpc("eth_accounts")
        self.deployer, self.beneficiary, self.bundler1, self.bundler2 = accts[0], accts[1], accts[2], accts[3]
        self.client_version = self.rpc("web3_clientVersion")
        self.tx_gas = 30_000_000 if fork == "amsterdam" else 16_000_000
        self.deploy_gas = 90_000_000 if fork == "amsterdam" else 16_000_000

    def rpc(self, method: str, *params: Any) -> Any:
        r = self.http.post(self.url, json={"jsonrpc": "2.0", "id": 1, "method": method, "params": list(params)},
                           timeout=300)
        r.raise_for_status()
        body = r.json()
        if "error" in body:
            raise RpcError(method, body["error"])
        return body["result"]

    def call(self, to: str, data: bytes, ret: list[str]) -> tuple[Any, ...]:
        return decode(ret, raw(self.rpc("eth_call", {"from": self.deployer, "to": to, "data": hx(data)}, "latest")))

    def try_call(self, to: str, data: bytes, sender: str | None = None) -> tuple[bool, bytes]:
        try:
            out = self.rpc("eth_call", {"from": sender or self.bundler1, "to": to, "data": hx(data),
                                        "gas": hex(self.tx_gas)}, "latest")
            return True, raw(out)
        except RpcError as e:
            return False, e.data

    def submit(self, to: str | None, data: bytes = b"", value: int = 0, gas: int | None = None,
               sender: str | None = None, gas_price: int = GWEI) -> str:
        tx: dict[str, Any] = {"from": sender or self.deployer, "data": hx(data), "value": hex(value),
                              "gas": hex(gas or self.tx_gas), "gasPrice": hex(gas_price)}
        if to is not None:
            tx["to"] = to
        return self.rpc("eth_sendTransaction", tx)

    def receipt(self, tx_hash: str) -> dict[str, Any]:
        for _ in range(200):
            rc = self.rpc("eth_getTransactionReceipt", tx_hash)
            if rc is not None:
                return rc
            time.sleep(0.02)
        raise RuntimeError(f"no receipt for {tx_hash}")

    def send(self, to: str | None, data: bytes = b"", value: int = 0, gas: int | None = None,
             sender: str | None = None, expect: bool | None = True) -> dict[str, Any]:
        rc = self.receipt(self.submit(to, data, value, gas, sender))
        if expect is not None:
            assert (int(rc["status"], 16) == 1) == expect, (to, rc["status"], self.tx_revert(rc["transactionHash"]))
        return rc

    def deploy(self, artifact: str, types=(), values=()) -> str:
        art = json.loads((ROOT / "out" / artifact).read_text())
        code = raw(art["bytecode"]["object"]) + (encode(list(types), list(values)) if types else b"")
        return to_checksum_address(self.send(None, code, gas=self.deploy_gas)["contractAddress"])

    def install_ep_in_place(self, artifact: str, at: str = EP_ADDR) -> str:
        """Run the EntryPoint constructor AT `at` (equivalent to forge deployCodeTo) and install its runtime."""
        art = json.loads((ROOT / "out" / artifact).read_text())
        self.rpc("anvil_setCode", at, art["bytecode"]["object"])
        rc = self.send(at, b"", gas=self.deploy_gas)
        runtime = self.rpc("debug_traceTransaction", rc["transactionHash"], {"tracer": "callTracer"})["output"]
        self.rpc("anvil_setCode", at, runtime)
        return at

    def balance(self, who: str) -> int:
        return int(self.rpc("eth_getBalance", who, "latest"), 16)

    def block(self) -> dict[str, Any]:
        b = self.rpc("eth_getBlockByNumber", "latest", False)
        return {"number": int(b["number"], 16), "hash": b["hash"]}

    def deposit(self, who: str, amount: int = 10**18) -> None:
        self.send(EP_ADDR, fn("depositTo", ["address"], [who]), value=amount)

    def deposit_of(self, who: str, ep: str = EP_ADDR) -> int:
        return self.call(ep, fn("balanceOf", ["address"], [who]), ["uint256"])[0]

    def get_nonce(self, sender: str, key: int, ep: str = EP_ADDR) -> int:
        return self.call(ep, fn("getNonce", ["address", "uint192"], [sender, key]), ["uint256"])[0] & (2**64 - 1)

    def op_hash(self, op: UserOp) -> bytes:
        return self.call(EP_ADDR, fn("getUserOpHash", [OP_T], [astuple(op)]), ["bytes32"])[0]

    def call_trace(self, tx_hash: str) -> dict[str, Any]:
        return self.rpc("debug_traceTransaction", tx_hash, {"tracer": "callTracer"})

    def state_diff(self, tx_hash: str) -> dict[str, Any]:
        return self.rpc("debug_traceTransaction", tx_hash, {"tracer": "prestateTracer", "tracerConfig": {"diffMode": True}})

    def tx_revert(self, tx_hash: str) -> dict[str, Any] | None:
        tr = self.call_trace(tx_hash)
        if "error" not in tr:
            return None
        return decode_revert(raw(tr.get("output", "0x")))

    def trace_call_frames(self, to: str, data: bytes) -> dict[str, Any]:
        return self.rpc("debug_traceCall", {"from": self.bundler1, "to": to, "data": hx(data), "gas": hex(self.tx_gas)},
                        "latest", {"tracer": "callTracer"})

    def snapshot(self) -> str:
        return self.rpc("evm_snapshot")

    def revert_to(self, snap: str) -> None:
        assert self.rpc("evm_revert", snap) is True

    def state_gas(self, tx_hash: str) -> dict[str, Any]:
        if self.fork != "amsterdam":
            return {}
        steps = self.rpc("debug_traceTransaction", tx_hash,
                         {"disableStorage": True, "disableStack": True, "enableMemory": False})["structLogs"]
        total, sstores = 0, []
        for i, s in enumerate(steps):
            if s["op"] == "SSTORE" and i + 1 < len(steps):
                r0, r1 = s.get("stateGasReservoir"), steps[i + 1].get("stateGasReservoir")
                d = (r0 - r1) if (r0 is not None and r1 is not None) else 0
                total += d
                sstores.append({"depth": s["depth"], "gasDelta": s["gas"] - steps[i + 1]["gas"], "reservoirDelta": d})
        return {"sstoreCount": len(sstores), "reservoirStateGas": total, "sstores": sstores}


@contextmanager
def anvil(fork: str, chain_id: int = 31337):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    proc = subprocess.Popen(
        ["anvil", "--silent", "--host", "127.0.0.1", "--port", str(port), "--chain-id", str(chain_id),
         "--hardfork", fork, "--gas-limit", "120000000", "--base-fee", "0", "--timestamp", "1800000000",
         "--steps-tracing"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(200):
            try:
                node = Node(f"http://127.0.0.1:{port}", fork, chain_id)
                break
            except requests.ConnectionError:
                if proc.poll() is not None:
                    raise RuntimeError("anvil exited during startup")
                time.sleep(0.05)
        else:
            raise RuntimeError("anvil startup timed out")
        yield node
    finally:
        proc.terminate()
        proc.wait(timeout=10)


# --------------------------------------------------------------------------------------------------------------------
# Hosts
# --------------------------------------------------------------------------------------------------------------------


class Host:
    def __init__(self, node: Node, kind: str, account: str, validator: str):
        self.node, self.kind, self.account, self.validator = node, kind, account, validator

    @property
    def lane_host(self) -> bool:
        return self.kind in ("standalone", "nonceKernel")

    def nonce(self, n: int, stream: int = 0, seq: int = 0) -> int:
        if self.kind == "standalone":
            return int(addr(n), 16) << 64
        if self.kind == "nonceKernel":
            return (int(addr(n), 16) << 80) | (KERNEL_LANE_TAG << 64)
        prefix = int(self.validator, 16) << 96 if self.kind == "portableMSA" else 0
        return prefix | (stream << 64) | seq

    def seq(self, nonce: int) -> int:
        return self.node.get_nonce(self.account, nonce >> 64)

    def slots(self) -> tuple[str, str]:
        if self.kind == "standalone":
            return tuple(to_checksum_address(self.node.call(self.account, fn("signer", ["uint8"], [i]), ["address"])[0])
                         for i in (0, 1))  # type: ignore[return-value]
        return tuple(to_checksum_address(self.node.call(
            self.validator, fn("bunkerSigner", ["address", "uint8"], [self.account, i]), ["address"])[0])
            for i in (0, 1))  # type: ignore[return-value]

    def set_call(self, slot: int, who: str) -> tuple[str, int, bytes]:
        return (self.validator, 0, fn("setSigner", ["uint8", "address"], [slot, who]))

    def op(self, n: int, nonce: int, calls: list, next_addr: str, cgl: int = MEASURE_CGL,
           fees: tuple[int, int] = FEES, sign_with: int | None = None) -> UserOp:
        op = UserOp(self.account, nonce, callData=rotation_calldata(calls, next_addr),
                    accountGasLimits=pack128(MEASURE_VGL, cgl), gasFees=pack128(*fees))
        return replace(op, signature=sign(sign_with if sign_with is not None else n, self.node.op_hash(op)))


def deploy_host(node: Node, kind: str, first: int, impl: str = "BunkerAccount", second: int | None = None) -> Host:
    def proxy(impl_addr: str, init: bytes) -> str:
        return node.deploy("ERC1967Proxy.sol/ERC1967Proxy.json", ["address", "bytes"], [impl_addr, init])

    kernel_init = lambda v: fn("initialize", ["(uint256,address,bytes,bytes)[]"], [[(1, v, raw(addr(first)), b"")]])
    if kind == "standalone":
        impl_addr = node.deploy(f"{impl}.sol/{impl}.json")
        account = proxy(impl_addr, fn("initialize", ["address", "address"],
                                      [addr(first), addr(second) if second is not None else ZERO]))
        validator = account
    elif kind == "nonceKernel":
        validator = node.deploy("KernelNonceLaneValidator.sol/KernelNonceLaneValidator.json", ["address"], [ZERO])
        impl_addr = node.deploy("KernelUUPSWithValidationContext.sol/KernelUUPSWithValidationContext.json",
                                ["address"], [EP_ADDR])
        account = proxy(impl_addr, kernel_init(validator))
    elif kind == "portableKernel":
        validator = node.deploy("MigrationValidator.sol/MigrationValidator.json")
        impl_addr = node.deploy("KernelUUPS.sol/KernelUUPS.json", ["address"], [EP_ADDR])
        account = proxy(impl_addr, kernel_init(validator))
    elif kind == "portableMSA":
        validator = node.deploy("MigrationValidator.sol/MigrationValidator.json")
        impl_addr = node.deploy("ERC7579PortableMigration.t.sol/MSAAdvancedV09.json")
        bootstrap = node.deploy("Bootstrap.sol/Bootstrap.json")
        cfg = "(address,bytes)"
        init_msa = node.call(bootstrap, fn("_getInitMSACalldata", [cfg + "[]", cfg + "[]", cfg, cfg + "[]"],
                                           [[(validator, raw(addr(first)))], [], (ZERO, b""), []]), ["bytes"])[0]
        account = node.deploy("MSAProxy.sol/MSAProxy.json", ["address", "bytes"],
                              [impl_addr, fn("initializeAccount", ["bytes"], [init_msa])])
    else:
        raise ValueError(kind)
    node.rpc("anvil_setBalance", account, hex(10 * 10**18))
    node.deposit(account)
    return Host(node, kind, account, validator)


def events(rc: dict[str, Any]) -> list[dict[str, Any]]:
    out = []
    for log in rc["logs"]:
        if log["topics"] and log["topics"][0].lower() == USER_OP_EVENT.lower():
            nonce, success, cost, used = decode(["uint256", "bool", "uint256", "uint256"], raw(log["data"]))
            out.append({"userOpHash": log["topics"][1], "success": success, "actualGasCost": cost,
                        "actualGasUsed": used})
        elif log["topics"] and log["topics"][0].lower() == REVERT_REASON_EVENT.lower():
            _, reason = decode(["uint256", "bytes"], raw(log["data"]))
            out.append({"executionRevert": KNOWN_ERRORS.get(reason[:4], hx(reason))})
    return out


def uop(r: dict[str, Any]) -> dict[str, Any]:
    """The UserOperationEvent of an included single-op bundle."""
    evs = [e for e in r["events"] if "success" in e]
    assert len(evs) == 1, r["events"]
    return evs[0]


def ok(r: dict[str, Any]) -> bool:
    return bool(r["status"]) and uop(r)["success"]


def include(node: Node, ops: list[UserOp], sender: str | None = None) -> dict[str, Any]:
    """Mine handleOps(ops). Returns receipt-level outcome without asserting success."""
    rc = node.send(EP_ADDR, handle_ops(ops, node.beneficiary), sender=sender or node.bundler1, expect=None)
    mined = int(rc["status"], 16) == 1
    return {"tx": rc["transactionHash"], "status": mined, "block": int(rc["blockNumber"], 16),
            "events": events(rc) if mined else [], "revert": None if mined else node.tx_revert(rc["transactionHash"]),
            "receipt": rc}


def simulate(node: Node, ops: list[UserOp]) -> dict[str, Any] | None:
    success, data = node.try_call(EP_ADDR, handle_ops(ops, node.beneficiary))
    return None if success else decode_revert(data)


def inner_validator_revert(node: Node, ops: list[UserOp], validator: str) -> str | None:
    """debug_traceCall: the revert payload of the frame that called `validator` (hosts may swallow it)."""
    tree = node.trace_call_frames(EP_ADDR, handle_ops(ops, node.beneficiary))

    def walk(f: dict[str, Any]) -> str | None:
        if f.get("to", "").lower() == validator.lower() and "error" in f:
            out = raw(f.get("output", "0x"))
            return KNOWN_ERRORS.get(out[:4], hx(out))
        for c in f.get("calls", []):
            r = walk(c)
            if r:
                return r
        return None

    return walk(tree)


def race(node: Node, first: tuple[str, list[UserOp]], second: tuple[str, list[UserOp]]) -> list[dict[str, Any]]:
    """Two bundlers submit handleOps into the SAME block (automine off). `first` pays a higher tip, so it is ordered
    first. Returns outcomes in block order."""
    node.rpc("evm_setAutomine", False)
    try:
        h1 = node.submit(EP_ADDR, handle_ops(first[1], node.beneficiary), sender=node.bundler1, gas_price=2 * GWEI)
        h2 = node.submit(EP_ADDR, handle_ops(second[1], node.beneficiary), sender=node.bundler2, gas_price=GWEI)
        node.rpc("evm_mine")
    finally:
        node.rpc("evm_setAutomine", True)
    outs = []
    for label, h in ((first[0], h1), (second[0], h2)):
        rc = node.receipt(h)
        mined = int(rc["status"], 16) == 1
        outs.append({"op": label, "block": int(rc["blockNumber"], 16), "txIndex": int(rc["transactionIndex"], 16),
                     "status": mined, "events": events(rc) if mined else [],
                     "revert": None if mined else node.tx_revert(h)})
    outs.sort(key=lambda o: o["txIndex"])
    assert outs[0]["block"] == outs[1]["block"] and [o["op"] for o in outs] == [first[0], second[0]], outs
    return outs


def order_summary(outs: list[dict[str, Any]]) -> list[str]:
    return [f"{o['op']}: " + ("included" if o["status"] else short(o["revert"])) for o in outs]


# --------------------------------------------------------------------------------------------------------------------
# Part 1a: consumed-signer deadlock audit (all hosts, Anvil osaka, stock EntryPoint v0.9)
# --------------------------------------------------------------------------------------------------------------------


def host_audit(kind: str, sibling: bool) -> dict[str, Any]:
    K0, K1, K2, K5, K6, S, S1, S2 = 0x7100, 0x7101, 0x7102, 0x7105, 0x7106, 0x7111, 0x7112, 0x7113
    lbl = {addr(k).lower(): name for k, name in
           [(K0, "K0"), (K1, "K1"), (K2, "K2"), (K5, "K5"), (K6, "K6"), (S, "S"), (S1, "S'"), (S2, "S''")]}
    lbl[ZERO.lower()] = "-"
    with anvil("osaka") as node:
        node.install_ep_in_place(STOCK_EP)
        h = deploy_host(node, kind, K0)

        def slots() -> list[str]:
            return [lbl.get(a.lower(), a) for a in h.slots()]

        log: list[dict[str, Any]] = []
        first = include(node, [h.op(K0, h.nonce(K0, 0, 0), [h.set_call(1, addr(S))] if sibling else [], addr(K1),
                                    cgl=300_000)])
        assert ok(first)
        log.append({"step": "K0 -> K1" + (" + setSigner(1,S)" if sibling else ""), "result": "included",
                    "slots": slots()})
        back = h.op(K1, h.nonce(K1, 0, 1), [], addr(K0))
        inner = None if h.lane_host else inner_validator_revert(node, [back], h.validator)
        sim = simulate(node, [back])
        res = include(node, [back])
        log.append({"step": "K1 -> K0 (rotate slot 0 back into CONSUMED K0)", "result": short(res["revert"]),
                    "innerValidatorRevert": inner, "slots": slots()})
        out: dict[str, Any] = {"host": kind, "activeSlots": 2 if sibling else 1,
                               "rotationIntoConsumedSigner": "accepted" if res["status"] else "rejected",
                               "rejection": sim, "innerValidatorRevert": inner}
        if res["status"]:
            assert slots()[0] == "K0" and h.seq(h.nonce(K0)) == 1
            probes = {
                "K0 seq0 (registered slot-0, lane consumed)": simulate(node, [h.op(K0, h.nonce(K0), [], addr(K5))]),
                "K0 seq1": simulate(node, [h.op(K0, h.nonce(K0) | 1, [], addr(K5))]),
                "K1 (retired, lane consumed)": simulate(node, [h.op(K1, h.nonce(K1), [], addr(K5))]),
                "K5 (fresh, unregistered)": simulate(node, [h.op(K5, h.nonce(K5), [], addr(K6))]),
            }
            for k, v in probes.items():
                assert v is not None, k
            out["slot0SignerLaneSeq"] = h.seq(h.nonce(K0))
            out["probes"] = {k: short(v) for k, v in probes.items()}
            if not sibling:
                success, data = node.try_call(h.validator, fn("setSigner", ["uint8", "address"], [0, addr(K5)]),
                                         sender=node.deployer)
                out["directSetSignerFromEOA"] = KNOWN_ERRORS.get(data[:4], hx(data))
                out["outcome"] = "PERMANENTLY WEDGED: no key can produce an accepted op; no usable signer remains"
                out["log"] = log
                return out
        else:
            assert slots()[0] == "K1" and h.seq(back.nonce) == 1
            cont = include(node, [h.op(K1, h.nonce(K1, 0, 1), [], addr(K2))])
            assert cont["status"]
            log.append({"step": "K1 -> K2 (outgoing signer immediately usable)", "result": "included", "slots": slots()})
            if not sibling:
                out["outcome"] = "never finishes a rotation into a consumed signer; account stays usable"
                out["log"] = log
                return out
        # Sibling recovery (2 active slots)
        bad = include(node, [h.op(S, h.nonce(S, 1, 0), [h.set_call(0, addr(K1))], addr(S1), cgl=300_000)])
        assert bad["status"] and not uop(bad)["success"]
        log.append({"step": "S: setSigner(0, K1 consumed) + S -> S'", "result": "included, execution reverted "
                    f"({[e.get('executionRevert') for e in bad['events'] if 'executionRevert' in e]}); "
                    "sibling rotation persisted", "slots": slots()})
        rec = include(node, [h.op(S1, h.nonce(S1, 1, 1), [h.set_call(0, addr(K5))], addr(S2), cgl=300_000)])
        assert ok(rec)
        log.append({"step": "S': setSigner(0, K5 fresh) + S' -> S''", "result": "included", "slots": slots()})
        seq0 = 0 if h.lane_host else 2
        after = include(node, [h.op(K5, h.nonce(K5, 0, seq0), [], addr(K6))])
        assert ok(after)
        log.append({"step": "K5 -> K6", "result": "included", "slots": slots()})
        assert slots() == ["K6", "S''"]
        out["outcome"] = ("RECOVERED by healthy sibling setSigner(0, fresh)" if res["status"]
                          else "not wedged; sibling recovery path also verified")
        out["log"] = log
        return out


# --------------------------------------------------------------------------------------------------------------------
# Part 1b: wallet-side recovery model (stock BunkerAccount + stock EntryPoint v0.9, Anvil osaka)
# --------------------------------------------------------------------------------------------------------------------


class Wallet:
    """Wallet-side key lifecycle. Keys are derived monotonically (an index is never reused). Policy: a key signs at
    most one digest; the only exception is the single-slot fallback where the exposed key is the sole authorizer and
    signs exactly one more digest whose only purpose is to rotate itself out to a FRESH successor."""

    def __init__(self, base: int):
        self.base, self.idx = base, 0
        self.keys: dict[str, dict[str, Any]] = {}

    def derive(self, label: str) -> int:
        n = self.base + self.idx
        self.idx += 1
        self.keys[label] = {"seed": n, "address": addr(n), "digests": [], "status": "fresh", "derivationIndex": self.idx - 1}
        return n

    def n(self, label: str) -> int:
        return self.keys[label]["seed"]

    def note_signed(self, label: str, digest: bytes) -> None:
        k = self.keys[label]
        if hx(digest) not in k["digests"]:
            k["digests"].append(hx(digest))
        k["status"] = "exposed"

    def mark(self, label: str, status: str) -> None:
        self.keys[label]["status"] = status

    def labels(self) -> dict[str, str]:
        out = {k["address"].lower(): lbl for lbl, k in self.keys.items()}
        out[ZERO.lower()] = "-"
        return out

    def summary(self) -> dict[str, Any]:
        return {lbl: {"address": k["address"], "derivationIndex": k["derivationIndex"],
                      "distinctDigestsSigned": len(k["digests"]), "status": k["status"]}
                for lbl, k in self.keys.items()}


class Scenario:
    def __init__(self, node: Node, name: str, base: int, sibling: bool):
        self.node, self.name = node, name
        self.w = Wallet(base)
        self.A = self.w.derive("A")
        self.S = self.w.derive("S") if sibling else None
        self.recipient = to_checksum_address((0xFEED0000 + base).to_bytes(20, "big"))
        node.rpc("anvil_setBalance", self.recipient, "0x1")
        self.h = deploy_host(node, "standalone", self.A, second=self.S)
        self.w.mark("A", "active")
        if sibling:
            self.w.mark("S", "active")
        self.steps: list[dict[str, Any]] = []

    def payload(self) -> list[tuple[str, int, bytes]]:
        return [(self.recipient, 1, b"")]

    def sign_op(self, label: str, calls: list, next_label: str, fees: tuple[int, int] = FEES,
                cgl: int = 200_000) -> tuple[UserOp, bytes]:
        n = self.w.n(label)
        op = UserOp(self.h.account, self.h.nonce(n), callData=rotation_calldata(calls, self.w.keys[next_label]["address"]),
                    accountGasLimits=pack128(MEASURE_VGL, cgl), gasFees=pack128(*fees))
        digest = self.node.op_hash(op)
        self.w.note_signed(label, digest)
        return replace(op, signature=sign(n, digest)), digest

    def lanes(self) -> dict[str, int]:
        return {lbl: self.h.seq(self.h.nonce(k["seed"])) for lbl, k in self.w.keys.items()}

    def state(self) -> dict[str, Any]:
        lbl = self.w.labels()
        s0, s1 = self.h.slots()
        b = self.node.block()
        return {"block": b["number"], "blockHash": b["hash"], "slot0": lbl.get(s0.lower(), s0),
                "slot1": lbl.get(s1.lower(), s1), "laneSeq": self.lanes(),
                "payloadExecutions": self.node.balance(self.recipient) - 1}

    def step(self, what: str, result: Any = None, **extra: Any) -> None:
        self.steps.append({"step": what, **({"result": result} if result is not None else {}), **extra,
                           "state": self.state()})

    def exposure(self, op: UserOp, digest: bytes, label: str) -> dict[str, Any]:
        pub = recover_pubkey(digest, op.signature)
        return {"key": label, "recoveredPublicKey": hx(pub.to_bytes()),
                "matchesKey": pub.to_checksum_address() == self.w.keys[label]["address"],
                "laneSeqAtExposure": self.h.seq(op.nonce)}

    def readmission_probe(self, signer: str, target: str) -> dict[str, Any]:
        """Would the chain re-admit `target` (exposed off-chain / in an orphaned block) via setSigner? Simulation only;
        the signing key is NOT recorded as having signed (eth_call), and the wallet refuses this by policy."""
        n = self.w.n(signer)
        slot = 1 if self.S is not None else 0
        probe_next = 0xDEAD0000 + n
        op = UserOp(self.h.account, self.h.nonce(n),
                    callData=rotation_calldata([self.h.set_call(slot, self.w.keys[target]["address"])], addr(probe_next)),
                    accountGasLimits=pack128(MEASURE_VGL, 300_000))
        op = replace(op, signature=sign(n, self.node.op_hash(op)))
        snap = self.node.snapshot()
        r = include(self.node, [op])
        accepted = ok(r)
        self.node.revert_to(snap)
        return {"probe": f"{signer}-signed setSigner({slot}, {target}) [simulation, reverted]",
                "entryPointLaneSeqOfTarget": self.h.seq(self.h.nonce(self.w.n(target))),
                "onChainWouldReadmit": accepted}

    def result(self, **extra: Any) -> dict[str, Any]:
        return {"scenario": self.name, "activeSlots": 2 if self.S is not None else 1, **extra, "steps": self.steps,
                "wallet": self.w.summary()}


def scenario_identical_rebroadcast(node: Node) -> dict[str, Any]:
    sc = Scenario(node, "1_identical_rebroadcast", 0x810000, sibling=False)
    B = sc.w.derive("B")
    op1, h1 = sc.sign_op("A", sc.payload(), "B")
    sc.w.mark("B", "pending")
    sc.step("wallet signs op1 = A -> B (+1 wei) once and broadcasts", userOpHash=hx(h1),
            exposure=sc.exposure(op1, h1, "A"))
    outs = race(node, ("op1 via bundler1", [op1]), ("op1 via bundler2 (identical bytes)", [replace(op1)]))
    sc.step("two bundlers include the byte-identical op1 in the same block", result=order_summary(outs))
    assert sum(o["status"] for o in outs) == 1
    again = simulate(node, [op1])
    sc.step("identical rebroadcast after inclusion", result=short(again))
    assert again and again["reason"] == "AA25 invalid account nonce"
    sc.w.mark("A", "retired")
    sc.w.mark("B", "active")
    assert sc.w.keys["A"]["digests"] == [hx(h1)]
    return sc.result(
        sameUserOpHash=True, sameSignatureBytes=True, distinctDigestsSignedByA=1, acceptedOpsOnLaneA=1,
        conclusion="Safe: rebroadcasting the identical signed op exposes no new signature. EntryPoint accepts it once "
                   "(the duplicate reverts AA25) and the key has signed exactly one digest.")


def scenario_fee_replacement(node: Node) -> dict[str, Any]:
    bumped = (2 * GWEI, 4 * GWEI)
    out: dict[str, Any] = {"scenario": "2_fee_replacement"}

    # ---- naive replacement (shown on the 1-slot account) ----
    sc = Scenario(node, "2a_fee_replacement_naive_resign", 0x820000, sibling=False)
    sc.w.derive("B")
    op1, h1 = sc.sign_op("A", sc.payload(), "B")
    sc.step("op1 = A -> B (+1 wei) broadcast at 1 gwei; stuck in the UserOp mempool", userOpHash=hx(h1),
            exposure=sc.exposure(op1, h1, "A"))
    op1b, h1b = sc.sign_op("A", sc.payload(), "B", fees=bumped)
    assert h1b != h1
    sc.step("naive: wallet bumps maxFeePerGas/maxPriorityFeePerGas and re-signs with A (NEW digest)",
            userOpHash=hx(h1b), bothValid=[simulate(node, [op1]) is None, simulate(node, [op1b]) is None])
    snap = node.snapshot()
    outs = race(node, ("op1' (bumped, A)", [op1b]), ("op1 (original, A)", [op1]))
    sc.step("both versions reach bundlers; mined in one block", result=order_summary(outs))
    assert sum(o["status"] for o in outs) == 1
    node.revert_to(snap)
    out["naive"] = sc.result(
        distinctDigestsSignedByA=len(sc.w.keys["A"]["digests"]), acceptedOpsOnLaneA=1,
        conclusion="EntryPoint still accepts exactly one op on lane A (classical replay/double-execution prevented), "
                   "but A has now signed TWO different digests before inclusion. That is a key-exposure boundary "
                   "EntryPoint does not police.")

    # ---- recommended, single slot: A is the sole authorizer -> one more signature, FRESH successor C ----
    sc = Scenario(node, "2b_fee_replacement_single_slot", 0x830000, sibling=False)
    sc.w.derive("B")
    op1, h1 = sc.sign_op("A", sc.payload(), "B")
    sc.w.mark("B", "pending")
    sc.step("op1 = A -> B (+1 wei) broadcast; stuck", userOpHash=hx(h1), exposure=sc.exposure(op1, h1, "A"))
    sc.w.derive("C")
    op2, h2 = sc.sign_op("A", sc.payload(), "C", fees=bumped)
    sc.w.mark("C", "pending")
    sc.step("replacement op2 = A -> C (FRESH successor, same payload, bumped fees) signed by exposed A",
            userOpHash=hx(h2))
    orders = {}
    for name, first, second in (("replacementWins", ("op2", [op2]), ("op1", [op1])),
                                ("originalWins", ("op1", [op1]), ("op2", [op2]))):
        snap = node.snapshot()
        outs = race(node, first, second)
        st = sc.state()
        orders[name] = {"blockOrder": order_summary(outs),
                        "slot0": st["slot0"], "laneSeqA": st["laneSeq"]["A"],
                        "payloadExecutions": st["payloadExecutions"]}
        assert sum(o["status"] for o in outs) == 1 and st["payloadExecutions"] == 1 and st["laneSeq"]["A"] == 1
        node.revert_to(snap)
    sc.step("race op1 vs op2 in one block, both orders (snapshot/revert)", result=orders)
    race(node, ("op2", [op2]), ("op1", [op1]))
    sc.w.mark("A", "retired")
    winner = sc.state()["slot0"]
    sc.w.mark(winner, "active")
    sc.w.mark("C" if winner == "B" else "B", "burned (touched successor; never reused)")
    sc.step("final (replacement mined first)", result=winner)
    out["singleSlot"] = sc.result(
        distinctDigestsSignedByA=len(sc.w.keys["A"]["digests"]), orders=orders,
        nextKey="A signs the replacement (unavoidable: it is the only authorizer) naming a FRESH successor C. Exactly "
                "one of op1/op2 lands; A's lane is consumed either way, which retires A immediately. slot0 (B or C) is "
                "an on-chain witness of which signed op won; the loser successor is burned.")

    # ---- recommended, two slots: never touch A again; sibling S replaces it ----
    sc = Scenario(node, "2c_fee_replacement_two_slot", 0x840000, sibling=True)
    sc.w.derive("B")
    op1, h1 = sc.sign_op("A", sc.payload(), "B")
    sc.w.mark("B", "pending")
    sc.step("op1 = A -> B (+1 wei) broadcast; stuck", userOpHash=hx(h1), exposure=sc.exposure(op1, h1, "A"))
    sc.w.derive("C")
    sc.w.derive("S'")
    ops, hs = sc.sign_op("S", [sc.h.set_call(0, sc.w.keys["C"]["address"])], "S'", fees=bumped)
    sc.step("sibling op_s = S -> S' + setSigner(0, C fresh), bumped fees, NO application payload", userOpHash=hx(hs))
    orders = {}
    for name, first, second in (("siblingWins", ("op_s", [ops]), ("op1", [op1])),
                                ("originalWins", ("op1", [op1]), ("op_s", [ops]))):
        snap = node.snapshot()
        outs = race(node, first, second)
        st = sc.state()
        orders[name] = {"blockOrder": order_summary(outs),
                        "slot0": st["slot0"], "slot1": st["slot1"], "laneSeqA": st["laneSeq"]["A"],
                        "payloadExecutions": st["payloadExecutions"]}
        assert st["slot0"] == "C" and st["slot1"] == "S'" and st["payloadExecutions"] <= 1
        node.revert_to(snap)
    sc.step("race op1 vs op_s in one block, both orders (snapshot/revert)", result=orders)
    r = include(node, [ops])
    assert ok(r)
    sc.w.mark("S", "retired")
    sc.w.mark("S'", "active")
    sc.w.mark("C", "active")
    sc.w.mark("A", "burned (exposed, lane never consumed; must never be re-admitted)")
    sc.w.mark("B", "burned (touched successor; never reused)")
    late = simulate(node, [op1])
    sc.step("sibling replacement included; stale op1 rebroadcast", result=short(late))
    assert late and late["reason"] == "AA24 signature error"
    readmit = sc.readmission_probe("C", "A")
    sc.step("can the chain tell that A is exposed?", result=readmit)
    sc.w.derive("D")
    op3, _ = sc.sign_op("C", sc.payload(), "D")
    r = include(node, [op3])
    assert ok(r)
    sc.w.mark("C", "retired")
    sc.w.mark("D", "active")
    sc.step("payload re-issued from fresh C: C -> D (+1 wei)", result="included")
    out["twoSlot"] = sc.result(
        distinctDigestsSignedByA=len(sc.w.keys["A"]["digests"]), orders=orders, readmissionProbe=readmit,
        nextKey="Do not use exposed A again. The healthy sibling S replaces slot 0 with fresh C, without the payload, "
                "so it cannot double-execute if op1 lands first. If op1 lands first, setSigner(0,C) overwrites B. "
                "If op_s lands first, op1 fails AA24. The payload is re-issued from C afterwards.")
    out["securityBoundary"] = {
        "entryPointGuarantee": "At most one op is accepted per (sender, nonce key) lane, and each signer has its own "
                               "lane. However many digests A signs, only one A-authorized op can ever be included. "
                               "This blocks classical replay and double-execution.",
        "keyExposureBoundary": "Each broadcast ECDSA signature reveals A's public key via ecrecover, before "
                               "inclusion (recoveredPublicKey above, captured while laneSeq(A)=0). Signing a second "
                               "digest with A widens the pre-inclusion window. It also adds a second (r,s) under the "
                               "same key, which matters classically only with bad nonce generation (k reuse/bias). "
                               "A quantum adversary needs just one exposed signature on an unincluded or replaced op: "
                               "it can derive A's private key from the mempool and race a competing op on lane A. "
                               "EntryPoint would accept that op too, because it is also 'one op on lane A'. "
                               "So the one-op-per-lane rule and the one-signature-per-key rule are different "
                               "guarantees; only the wallet can enforce the second.",
        "policy": {"twoSlotHealthySibling": "rotate/replace the exposed primary via sibling setSigner; never sign "
                                            "with the exposed key again",
                   "singleSlot": "re-sign the replacement with the exposed key exactly once, naming a fresh successor, "
                                 "so inclusion of either version retires the exposed key immediately"},
    }
    return out


def scenario_dropped(node: Node) -> dict[str, Any]:
    out: dict[str, Any] = {"scenario": "3_dropped_never_included"}
    for sibling in (True, False):
        sc = Scenario(node, f"3{'a' if sibling else 'b'}_dropped_{'two' if sibling else 'single'}_slot",
                      0x850000 if sibling else 0x860000, sibling=sibling)
        sc.w.derive("B")
        op1, h1 = sc.sign_op("A", sc.payload(), "B")
        sc.w.mark("B", "pending")
        exp = sc.exposure(op1, h1, "A")
        sc.step("op1 = A -> B (+1 wei) broadcast, then dropped (never included); rotation did not persist",
                userOpHash=hx(h1), exposure=exp)
        st = sc.state()
        assert st["slot0"] == "A" and st["laneSeq"]["A"] == 0 and st["payloadExecutions"] == 0
        if sibling:
            sc.w.derive("C")
            sc.w.derive("S'")
            ops, _ = sc.sign_op("S", [sc.h.set_call(0, sc.w.keys["C"]["address"])], "S'")
            r = include(node, [ops])
            assert ok(r)
            sc.w.mark("S", "retired")
            sc.w.mark("S'", "active")
            sc.w.mark("C", "active")
            sc.w.mark("A", "burned (exposed, lane never consumed; must never be re-admitted)")
            sc.w.mark("B", "burned (touched successor; never reused)")
            sc.step("sibling S: setSigner(0, C fresh) + S -> S' (exposed A never used again)", result="included")
            late = simulate(node, [op1])
            sc.step("adversary rebroadcasts dropped op1", result=short(late))
            assert late and late["reason"] == "AA24 signature error"
            readmit = sc.readmission_probe("C", "A")
            sc.step("can the chain tell that A is exposed?", result=readmit)
            sc.w.derive("D")
            op3, _ = sc.sign_op("C", sc.payload(), "D")
            r = include(node, [op3])
            assert ok(r)
            sc.w.mark("C", "retired")
            sc.w.mark("D", "active")
            sc.step("payload re-issued: C -> D (+1 wei)", result="included")
            out["twoSlot"] = sc.result(distinctDigestsSignedByA=len(sc.w.keys["A"]["digests"]),
                                       readmissionProbe=readmit,
                                       conclusion="Sibling recovery retires exposed A without signing with it again. "
                                                  "A's lane is still fresh on-chain (seq 0), so EntryPoint freshness "
                                                  "checks (setSigner getNonce, Patch B) would re-admit it. Only the "
                                                  "wallet's exposure log prevents that.")
        else:
            sc.w.derive("C")
            op2, h2 = sc.sign_op("A", sc.payload(), "C")
            r = include(node, [op2])
            assert ok(r)
            sc.w.mark("A", "retired")
            sc.w.mark("C", "active")
            sc.w.mark("B", "burned (touched successor; never reused)")
            sc.step("single-slot fallback: still-active exposed A signs ONE more op: A -> C (fresh, NOT B)",
                    userOpHash=hx(h2), result="included")
            late = simulate(node, [op1])
            sc.step("adversary rebroadcasts dropped op1", result=short(late))
            assert late and late["reason"] == "AA25 invalid account nonce"
            nxt = sc.w.derive("D")
            sc.step(f"next successor allocated = D (derivation index {sc.w.keys['D']['derivationIndex']}); "
                    "touched B is never reused")
            assert sc.w.keys["D"]["address"] != sc.w.keys["B"]["address"] and nxt != sc.w.n("B")
            out["singleSlot"] = sc.result(distinctDigestsSignedByA=len(sc.w.keys["A"]["digests"]),
                                          conclusion="With one slot, the exposed key is the only authorizer, so it is "
                                                     "used exactly once more, solely to rotate to a fresh successor. "
                                                     "The dropped op is then dead (AA25). B stays burned, so a "
                                                     "resurrected op1 (e.g. after a reorg) can never activate a key "
                                                     "the wallet later reuses elsewhere.")
    return out


def scenario_reorg(node: Node) -> dict[str, Any]:
    sc = Scenario(node, "4_reorg", 0x870000, sibling=True)
    sc.w.derive("B")
    sc.w.derive("D")
    snap0 = node.snapshot()
    before = sc.state()
    op1, h1 = sc.sign_op("A", sc.payload(), "B")
    r1 = include(node, [op1])
    op_b, hb = sc.sign_op("B", sc.payload(), "D")
    r2 = include(node, [op_b])
    assert r1["status"] and r2["status"]
    included = sc.state()
    orphan_blocks = [r1["block"], r2["block"]]
    sc.steps.append({"step": "pre-reorg state", "state": before})
    sc.steps.append({"step": "op1 = A -> B (+1) in block N+1, op_b = B -> D (+1) in block N+2", "state": included,
                     "blocks": orphan_blocks})
    node.revert_to(snap0)
    after = sc.state()
    gone = [node.rpc("eth_getBlockByNumber", hex(b), False) for b in orphan_blocks]
    sc.steps.append({"step": "REORG (evm_revert to pre-op snapshot): blocks N+1, N+2 orphaned", "state": after,
                     "orphanedBlocksNowCanonical": [g is not None and g["hash"] in (r1["receipt"]["blockHash"],
                                                                                    r2["receipt"]["blockHash"])
                                                    for g in gone]})
    assert after["slot0"] == "A" and after["laneSeq"]["A"] == 0 and after["laneSeq"]["B"] == 0
    assert after["payloadExecutions"] == 0 and after["block"] == before["block"]

    # (i) identical rebroadcast
    snap1 = node.snapshot()
    ra, rb = include(node, [op1]), include(node, [op_b])
    assert ra["status"] and rb["status"]
    identical = sc.state()
    assert identical["slot0"] == included["slot0"] == "D" and identical["laneSeq"] == included["laneSeq"]
    identical_summary = {"state": identical, "newSignatures": 0,
                         "digestsSigned": {k: len(sc.w.keys[k]["digests"]) for k in ("A", "B")}}
    node.revert_to(snap1)

    # (iii) counterexample: re-signing after the reorg (not recommended)
    snap2 = node.snapshot()
    resigned = UserOp(sc.h.account, sc.h.nonce(sc.A), callData=rotation_calldata(sc.payload(), sc.w.keys["B"]["address"]),
                      accountGasLimits=pack128(MEASURE_VGL, 200_000), gasFees=pack128(2 * GWEI, 4 * GWEI))
    hr = node.op_hash(resigned)
    resigned = replace(resigned, signature=sign(sc.A, hr))
    outs = race(node, ("op1'' (re-signed by A after reorg)", [resigned]), ("op1 (orphaned, resurrected)", [op1]))
    counter = {"newDigestUnderA": hx(hr), "distinctDigestsUnderA": 2, "blockOrder": order_summary(outs),
               "note": "Still one accepted op on lane A, but A now has two signatures, and the orphaned op1 stays "
                       "valid for anyone to resurrect. Identical rebroadcast avoids both."}
    assert sum(o["status"] for o in outs) == 1
    node.revert_to(snap2)

    # (ii) sibling replacement
    sc.w.derive("C")
    sc.w.derive("S'")
    ops, _ = sc.sign_op("S", [sc.h.set_call(0, sc.w.keys["C"]["address"])], "S'")
    r = include(node, [ops])
    assert ok(r)
    replaced = sc.state()
    late1, late2 = simulate(node, [op1]), simulate(node, [op_b])
    assert late1["reason"] == late2["reason"] == "AA24 signature error"
    readmit = sc.readmission_probe("C", "B")
    for k, s in (("S", "retired"), ("S'", "active"), ("C", "active"),
                 ("A", "burned (signature exposed in orphaned block)"),
                 ("B", "burned (signature exposed in orphaned block)"), ("D", "burned (touched successor)")):
        sc.w.mark(k, s)
    sc.steps.append({"step": "(ii) sibling replacement: S -> S' + setSigner(0, C fresh)", "state": replaced,
                     "orphanedOp1Rebroadcast": short(late1), "orphanedOpBRebroadcast": short(late2),
                     "readmissionProbe": readmit})
    return sc.result(
        orphanedBlocks=orphan_blocks, stateBeforeOps=before, stateIncluded=included, stateAfterReorg=after,
        identicalRebroadcast=identical_summary, siblingReplacement={"state": replaced, "readmissionProbe": readmit},
        counterexampleResign=counter,
        conclusion="After a reorg, the identical signed ops can be rebroadcast in order. They reproduce the "
                   "pre-reorg state with zero new signatures. Sibling replacement also works: it burns every key "
                   "whose signature appeared in the orphaned blocks (A, B) plus the touched successor D. On the new "
                   "branch those lanes are fresh again (seq 0), so EntryPoint-level freshness, including Patch B, "
                   "cannot see the orphaned exposure.")


# --------------------------------------------------------------------------------------------------------------------
# Part 4B: Patch B benchmark
# --------------------------------------------------------------------------------------------------------------------

CONFIGS = {
    "a_stock": ("BunkerAccount", STOCK_EP, "standalone"),
    "b_nextLaneControl": ("BunkerAccountNextLaneControl", STOCK_EP, "standalone"),
    "c_patchB": ("BunkerAccountNonceFreshness", PATCHED_EP, "standalone"),
    "d_portableKernel": ("BunkerAccount", STOCK_EP, "portableKernel"),
}
VARIANTS = {"1slot": (False, False), "2slot_slot0Signs": (True, False), "2slot_slot1Signs": (True, True)}
K0, K1, K2, K3, S0, S1 = 0x4B00, 0x4B01, 0x4B02, 0x4B03, 0x4B11, 0x4B12


def setup_config(node: Node, cfg: str, sibling: bool) -> Host:
    impl, ep, kind = CONFIGS[cfg]
    node.install_ep_in_place(ep)
    node.rpc("anvil_setBalance", RECIPIENT, "0x1")
    h = deploy_host(node, kind, K0, impl)
    calls = [(RECIPIENT, 1, b"")] + ([h.set_call(1, addr(S0))] if sibling else [])
    r = include(node, [h.op(K0, h.nonce(K0, 0, 0), calls, addr(K1), cgl=300_000)])
    assert ok(r), (cfg, r)
    return h


def validation_frame(trace: dict[str, Any], account: str, labels: dict[str, str]) -> dict[str, Any]:
    def find(f: dict[str, Any]) -> dict[str, Any] | None:
        if f.get("to", "").lower() == account.lower() and f.get("input", "").startswith("0x19822f7c"):
            return f
        for c in f.get("calls", []):
            r = find(c)
            if r:
                return r
        return None

    def summ(f: dict[str, Any]) -> dict[str, Any]:
        to = f.get("to", "")
        return {"to": labels.get(to.lower(), to), "type": f.get("type"), "selector": f.get("input", "")[:10],
                "gasUsed": int(f["gasUsed"], 16), "outputBytes": (len(f.get("output", "0x")) - 2) // 2,
                "calls": [summ(c) for c in f.get("calls", [])]}

    f = find(trace)
    return summ(f) if f else {}


def storage_changes(diff: dict[str, Any], labels: dict[str, str], known: dict[str, str]) -> dict[str, Any]:
    pre, post = diff.get("pre", {}), diff.get("post", {})
    z = "0x" + "00" * 32
    by_owner: dict[str, dict[str, int]] = {}
    fresh_detail = []
    for a in sorted(set(pre) | set(post)):
        ps, qs = pre.get(a, {}).get("storage", {}), post.get(a, {}).get("storage", {})
        owner = labels.get(a.lower(), a)
        for slot in set(ps) | set(qs):
            b, c = ps.get(slot, z), qs.get(slot, z)
            if b == c:
                continue
            kind = "fresh" if int(b, 16) == 0 and int(c, 16) != 0 else "cleared" if int(c, 16) == 0 else "warmWrite"
            by_owner.setdefault(owner, {"fresh": 0, "warmWrite": 0, "cleared": 0})[kind] += 1
            if kind == "fresh":
                fresh_detail.append({"owner": owner, "slot": slot, "meaning": known.get(slot.lower(), "unknown"),
                                     "after": c})
    return {"byOwner": by_owner, "freshSlots": fresh_detail}


def measure(fork: str, cfg: str, variant: str) -> dict[str, Any]:
    sibling, slot1 = VARIANTS[variant]
    with anvil(fork) as node:
        h = setup_config(node, cfg, sibling)
        labels = {EP_ADDR.lower(): "EntryPoint", h.account.lower(): "Account", RECIPIENT.lower(): "Recipient",
                  node.beneficiary.lower(): "Beneficiary"}
        if h.validator != h.account:
            labels[h.validator.lower()] = "MigrationValidator"
        signer, nxt = (S0, S1) if slot1 else (K1, K2)
        # Portable hosts share stream 0 so the measured op is a warm EntryPoint nonce write.
        op = h.op(signer, h.nonce(signer, 0, 1), [(RECIPIENT, 1, b"")], addr(nxt))
        signer_key = op.nonce >> 64
        known = {
            map_slot(signer_key.to_bytes(32, "big"), int(map_slot(addr_word(h.account), EP_NONCE_MAPPING_SLOT), 16)):
                f"EntryPoint.nonceSequenceNumber[account][{hex(signer_key)}]",
            map_slot(addr_word(h.account), int(map_slot(addr_word(addr(nxt)), MV_USED_SIGNERS_SLOT), 16)):
                "MigrationValidator._usedSigners[next][account]",
        }
        data = handle_ops([op], node.beneficiary)
        dep0 = node.deposit_of(h.account)
        rc = node.send(EP_ADDR, data, sender=node.bundler1)
        ev = events(rc)
        assert [e for e in ev if e.get("success")], (cfg, variant, ev)
        slots = h.slots()
        assert slots == ((addr(K1), addr(S1)) if slot1 else (addr(K2), addr(S0) if sibling else ZERO)), slots
        assert node.balance(RECIPIENT) == 3
        tr = node.call_trace(rc["transactionHash"])
        diff = node.state_diff(rc["transactionHash"])
        vf = validation_frame(tr, h.account, labels)
        st = storage_changes(diff, labels, known)
        return {
            "config": cfg, "variant": variant, "fork": fork, "tx": rc["transactionHash"],
            "receiptGasUsed": int(rc["gasUsed"], 16),
            "eventActualGasUsed": [e for e in ev if "success" in e][0]["actualGasUsed"],
            "eventActualGasCost": [e for e in ev if "success" in e][0]["actualGasCost"],
            "payerDepositDelta": dep0 - node.deposit_of(h.account),
            "validationGasFromTrace": vf.get("gasUsed"), "validationFrame": vf,
            "validateUserOpReturnBytes": vf.get("outputBytes"),
            "outerCalldata": calldata_metrics(data),
            "storage": st,
            "stateGas": node.state_gas(rc["transactionHash"]),
        }


def rejection(cfg: str, sibling: bool) -> dict[str, Any]:
    with anvil("osaka") as node:
        h = setup_config(node, cfg, sibling)
        backup = addr(S0) if sibling else ZERO
        bad = h.op(K1, h.nonce(K1, 0, 1), [(RECIPIENT, 1, b"")], addr(K0))  # K0's lane / used-signer is spent
        outgoing_before = h.seq(bad.nonce)
        lbl = {addr(K0): "K0", addr(K1): "K1", addr(K3): "K3", addr(S0): "S", ZERO: "-"}
        out: dict[str, Any] = {"config": cfg, "activeSlots": 2 if sibling else 1,
                               "attempt": "K1 -> K0 (K0 spent by the warm-up op)"}
        if cfg == "a_stock":
            r = include(node, [bad])
            assert ok(r)
            out["result"] = "ACCEPTED (no freshness check)"
            out["slotsAfter"] = [lbl.get(a, a) for a in h.slots()]
            out["nextOpFromSlot0"] = short(simulate(node, [h.op(K0, h.nonce(K0), [(RECIPIENT, 1, b"")], addr(K3))]))
            out["wedged"] = not sibling
            return out
        sim = simulate(node, [bad])
        inner = inner_validator_revert(node, [bad], h.validator) if h.kind == "portableKernel" else None
        r = include(node, [bad])  # mined, reverts
        assert not r["status"]
        out["result"] = short(sim)
        out["minedTxRevert"] = short(r["revert"])
        if inner:
            out["innerValidatorRevert"] = inner
        slots_after = h.slots()
        out["slotsUnchanged"] = slots_after == (addr(K1), backup)
        out["outgoingNonceUnchanged"] = h.seq(bad.nonce) == outgoing_before
        out["outgoingNonceSeq"] = {"before": outgoing_before, "after": h.seq(bad.nonce)}
        good = include(node, [h.op(K1, h.nonce(K1, 0, 1), [(RECIPIENT, 1, b"")], addr(K3))])
        out["originalSignerRotatesToFreshKey"] = bool(ok(good) and h.slots() == (addr(K3), backup))
        out["slotsAfterFreshRotation"] = [lbl.get(a, a) for a in h.slots()]
        assert out["slotsUnchanged"] and out["outgoingNonceUnchanged"] and out["originalSignerRotatesToFreshKey"]
        return out


def fail_closed() -> dict[str, Any]:
    with anvil("osaka") as node:
        node.install_ep_in_place(STOCK_EP)
        node.rpc("anvil_setBalance", RECIPIENT, "0x1")
        h = deploy_host(node, "standalone", K0, "BunkerAccountNonceFreshness")
        op = h.op(K0, h.nonce(K0), [(RECIPIENT, 1, b"")], addr(K1))
        sim = simulate(node, [op])
        r = include(node, [op])
        assert sim and sim["reason"] == "AA23 reverted" and not r["status"]
        inner = raw(sim["inner"])
        assert decode(["uint256", "uint256"], inner) == (0, int(addr(K1), 16))
        unchanged = h.slots() == (addr(K0), ZERO) and h.seq(op.nonce) == 0 and node.balance(RECIPIENT) == 1
        # Terminal migration: validation switches to ERC-7913 mode, the hook is skipped, 32-byte return.
        term = UserOp(h.account, h.nonce(K0), callData=fn("execute", ["bytes32", "bytes"], [BATCH_OPDATA_MODE, encode(
            [CALLS_T, "bytes"], [[], raw(EP_ADDR) + b"\x01"])]), accountGasLimits=pack128(MEASURE_VGL, 300_000))
        term = replace(term, signature=sign(K0, node.op_hash(term)))
        t = include(node, [term])
        mode = node.call(h.account, fn("authMode"), ["uint8"])[0]
        return {"account": "BunkerAccountNonceFreshness", "entryPoint": "stock v0.9", "result": short(sim),
                "revertPayload": sim["inner"], "stateUnchanged": unchanged,
                "explanation": "validateUserOp returns 64 bytes (validationData=0, nextKey=K1). Stock v0.9 treats any "
                               "returndatasize != 32 as failure and reverts AA23 with that 64-byte word as payload. "
                               "Ordinary rotations therefore fail closed.",
                "terminalMigrationOnStock": {"status": t["status"], "authModeAfter": mode,
                                             "note": "The terminal Bunker->ERC-7913 op switches to ERC-7913 mode "
                                                     "during validation, so the freshness hook is skipped and a "
                                                     "32-byte word is returned. It still works on stock v0.9 (no "
                                                     "successor ECDSA lane exists)."}}


def scope_probes() -> dict[str, Any]:
    """Executable probes for the scope of the Patch B guarantee."""
    out: dict[str, Any] = {}
    with anvil("osaka") as node:
        h = setup_config(node, "c_patchB", False)  # K0 spent on this account; K1 active
        # Cross-account: a second Patch B account rotating INTO K0 (spent on the first account) is accepted.
        boot = 0x4BB0
        impl = node.deploy("BunkerAccountNonceFreshness.sol/BunkerAccountNonceFreshness.json")
        acct2 = node.deploy("ERC1967Proxy.sol/ERC1967Proxy.json", ["address", "bytes"],
                            [impl, fn("initialize", ["address", "address"], [addr(boot), ZERO])])
        node.deposit(acct2)
        h2 = Host(node, "standalone", acct2, acct2)
        r = include(node, [h2.op(boot, h2.nonce(boot), [], addr(K0))])
        out["crossAccount"] = {"laneK0OnAccount1": h.seq(h.nonce(K0)), "laneK0OnAccount2Before": 0,
                               "rotationIntoK0OnAccount2": "accepted" if r["status"] else short(r["revert"]),
                               "note": "Lanes are keyed by (sender, key). A key spent on one account is fresh on "
                                       "every other account."}
        # Reorg: K1 -> K2 and K2 -> K3 included, then orphaned. K2 was exposed but is fresh again on the new branch.
        snap = node.snapshot()
        a = include(node, [h.op(K1, h.nonce(K1), [], addr(K2))])
        b = include(node, [h.op(K2, h.nonce(K2), [], addr(K3))])
        assert a["status"] and b["status"]
        exposed_lane = h.seq(h.nonce(K2))
        node.revert_to(snap)
        fresh_again = h.seq(h.nonce(K2))
        diff_digest = include(node, [h.op(K1, h.nonce(K1), [(RECIPIENT, 1, b"")], addr(K2))])
        out["reorg"] = {"laneK2InOrphanedBranch": exposed_lane, "laneK2AfterReorg": fresh_again,
                        "rotationIntoK2AfterReorg": "accepted" if diff_digest["status"] else short(diff_digest["revert"]),
                        "note": "Patch B reads canonical state at validation time. A key whose signature appeared in "
                                "an orphaned block is fresh again, so the check accepts it."}
        # Different EntryPoint address: nonce state lives in the EntryPoint's storage.
        other = to_checksum_address("0x0000000000000000000000000000000000E9E9E9")
        node.install_ep_in_place(PATCHED_EP, at=other)
        out["differentEntryPoint"] = {"laneK0AtCanonicalEP": h.seq(h.nonce(K0)),
                                      "laneK0AtOtherEP": node.get_nonce(h.account, h.nonce(K0) >> 64, ep=other),
                                      "note": "A new EntryPoint (e.g. a v0.10 migration) starts with every lane at "
                                              "seq 0. Lanes consumed at the old EntryPoint are invisible to it. "
                                              "BunkerAccount also hard-codes ENTRYPOINT_V09, so an EntryPoint "
                                              "migration needs an account upgrade that rotates every slot to a key "
                                              "never used under any EntryPoint."}
        acct_addr, lane_k1 = h.account, h.seq(h.nonce(K1))
    with anvil("osaka", chain_id=31338) as node2:
        node2.install_ep_in_place(PATCHED_EP)
        node2.rpc("anvil_setBalance", RECIPIENT, "0x1")
        h3 = deploy_host(node2, "standalone", K0, "BunkerAccountNonceFreshness")  # same deployment sequence
        before = h3.seq(h3.nonce(K1))
        r = include(node2, [h3.op(K0, h3.nonce(K0), [], addr(K1))])
        out["crossChain"] = {"sameAccountAddress": h3.account == acct_addr, "otherChainId": 31338,
                             "laneK1OnChain31337": lane_k1, "laneK1OnChain31338": before,
                             "rotationIntoK1OnChain31338": "accepted" if r["status"] else short(r["revert"]),
                             "note": "Nonce state is per chain and userOpHash binds chainId. The same account address "
                                     "accepts a rotation into a key already consumed on another chain."}
    return out


def deltas(rows: list[dict[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for fork in ("osaka", "amsterdam"):
        for variant in VARIANTS:
            r = {x["config"]: x for x in rows if x["fork"] == fork and x["variant"] == variant}
            if len(r) < 4:
                continue
            d: dict[str, Any] = {}
            for metric in ("receiptGasUsed", "eventActualGasUsed", "validationGasFromTrace"):
                a, b, c = (r[k][metric] for k in ("a_stock", "b_nextLaneControl", "c_patchB"))
                d[metric] = {"b-a": b - a, "c-a": c - a, "c-b": c - b, "d-a": r["d_portableKernel"][metric] - a}
            # EntryPoint-side Patch B cost (outside the account frame): receipt delta minus account-frame delta.
            d["patchB_entryPointSideGas"] = d["receiptGasUsed"]["c-a"] - d["validationGasFromTrace"]["c-a"]
            sel = hx(keccak(text="getNonce(address,uint192)")[:4])

            def frames(f: dict[str, Any]) -> list[dict[str, Any]]:
                return ([f] if f.get("selector") == sel else []) + [x for c in f.get("calls", []) for x in frames(c)]

            getnonce = frames(r["b_nextLaneControl"]["validationFrame"])
            d["nextLaneControl_getNonceFrame"] = ({"type": getnonce[0]["type"], "gasUsed": getnonce[0]["gasUsed"]}
                                                  if getnonce else None)
            d["receiptMinusActualGasUsed"] = {k: v["receiptGasUsed"] - v["eventActualGasUsed"] for k, v in r.items()}
            if fork == "amsterdam":
                d["reservoirStateGas"] = {k: v["stateGas"]["reservoirStateGas"] for k, v in r.items()}
            out[f"{fork}/{variant}"] = d
    return out


# --------------------------------------------------------------------------------------------------------------------


PART4B_NOTES = {
    "deltaSigns": "deltas are (row - column) on the same fork/variant; 'c-b' < 0 means Patch B is cheaper than the "
                  "account-side getNonce control.",
    "validationGasFromTrace": "gasUsed of the EntryPoint -> account validateUserOp call frame (callTracer). Patch B's "
                              "freshness SLOAD and 64-byte return handling run in EntryPoint outside that frame; "
                              "patchB_entryPointSideGas = receipt delta (c-a) minus account-frame delta (c-a).",
    "freshSlots": "From prestateTracer diffMode: zero -> non-zero slots of the measured tx. (a)/(b)/(c): exactly one, "
                  "EntryPoint.nonceSequenceNumber[account][signer lane]; Patch B adds a cold READ, not a slot. "
                  "(d): exactly one, MigrationValidator._usedSigners[next][account]; the EntryPoint stream nonce is a "
                  "warm write. Each design creates one fresh slot per rotation.",
    "amsterdam": "On --hardfork amsterdam (EIP-8037), that one fresh slot is charged 97,920 state gas from the "
                 "reservoir in every configuration. EntryPoint v0.9 measures actualGasUsed with gasleft(), so it misses "
                 "the reservoir draw: receipt.gasUsed exceeds UserOperationEvent.actualGasUsed by about 92k. The "
                 "bundler bears the difference (see Part 5). The freshness deltas (b-a, c-a) are identical on osaka "
                 "and amsterdam because the check adds only reads and calls.",
}


GUARANTEE_SCOPE = {
    "whatPatchBChecks": "In EntryPointNonceFreshness._callValidateUserOp, after validateUserOp returns 64 bytes: "
                        "nextKey <= uint192.max AND nextKey != op.nonce>>64 AND "
                        "nonceSequenceNumber[sender][nextKey] == 0, evaluated against canonical state at validation "
                        "time. If any condition fails, the whole bundle reverts with FailedOp('next nonce lane "
                        "unavailable'), including the account's provisional signer write.",
    "accounts": "Per sender. The same ECDSA key is fresh on every other account (crossAccount probe). Wallets must "
                "derive disjoint key streams per account.",
    "chains": "Per chain. nonceSequenceNumber is chain-local state and userOpHash binds chainId. A key consumed on "
              "chain X is fresh on chain Y (crossChain probe). Wallets must derive disjoint streams per chainId.",
    "reorgs": "Canonical-state only. If the block that consumed a lane is orphaned, the lane is fresh again and Patch "
              "B admits the key, even though its signature was public (reorg probe; wallet scenario 4). The wallet "
              "must rebroadcast identical signed ops or burn every key exposed in orphaned blocks.",
    "offChainExposure": "Invisible. A signed op that was broadcast but dropped or replaced never consumes the lane "
                        "(wallet scenarios 2 and 3: readmission probes accepted). Only the wallet's exposure log "
                        "prevents re-admission.",
    "differentEntryPoint": "Per EntryPoint address. Lanes live in the EntryPoint's storage. A migration to another "
                           "EntryPoint address (e.g. v0.10) starts every lane at 0 (differentEntryPoint probe). The "
                           "Bunker accounts also hard-code ENTRYPOINT_V09 (setSigner's getNonce check and AccountBase "
                           "auth), so moving EntryPoints requires an account upgrade plus a full rotation to keys "
                           "never used under any EntryPoint, or carrying a used-signer set forward.",
    "sameBundle": "Covered. Validation of op i sees lanes consumed by ops 0..i-1 of the same bundle (forge test "
                  "test_patchSingle/test_patchSibling pairs a -> bad).",
    "selfInflicted": "Not covered. The account's own execution can still call EntryPoint.incrementNonce(key) on a "
                     "registered signer's lane after validation (owner-authorized self-wedge).",
    "terminalMigration": "Not applicable. The Bunker -> ERC-7913 op returns 32 bytes (ERC-7913 mode is active by "
                         "then), so it works on stock and patched EntryPoints alike.",
    "stockFallback": "BunkerAccountNonceFreshness fails closed on stock v0.9 for every ordinary rotation (AA23 with "
                     "the 64-byte return as payload); nothing is half-applied.",
    "portableMigrationValidatorComparison": "MigrationValidator._usedSigners is keyed by (signer, account) inside one "
                                            "validator deployment, so it has the same per-account and per-chain "
                                            "scope. It survives EntryPoint migration, because it is validator "
                                            "storage, but not a switch to a different validator address. It is "
                                            "equally blind to off-chain and orphaned-block exposure. Unlike "
                                            "EntryPoint lanes, it records ADMITTED successors (rotation targets), "
                                            "not consumed lanes.",
}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(ROOT / "reports" / "part1_and_4b.json"))
    args = ap.parse_args()
    t0 = time.time()
    version = subprocess.check_output(["anvil", "--version"], text=True).splitlines()[0]

    print("== Part 1a: consumed-signer deadlock audit (osaka) ==")
    audit = []
    for kind in ("standalone", "nonceKernel", "portableKernel", "portableMSA"):
        for sibling in (False, True):
            a = host_audit(kind, sibling)
            audit.append(a)
            print(f"  {kind:15s} slots={a['activeSlots']} rotation-into-consumed={a['rotationIntoConsumedSigner']:8s}"
                  f" {short(a['rejection']) if a['rejection'] else ''} inner={a['innerValidatorRevert']} -> "
                  f"{a['outcome']}")

    print("== Part 1b: wallet-side recovery model (osaka) ==")
    with anvil("osaka") as node:
        node.install_ep_in_place(STOCK_EP)
        wallet = {
            "1_identical_rebroadcast": scenario_identical_rebroadcast(node),
            "2_fee_replacement": scenario_fee_replacement(node),
            "3_dropped": scenario_dropped(node),
            "4_reorg": scenario_reorg(node),
        }
        part1_client = node.client_version
    for k, v in wallet.items():
        print(f"  {k}: ok")

    print("== Part 4B: benchmark (osaka + amsterdam) ==")
    rows = []
    for fork in ("osaka", "amsterdam"):
        for variant in VARIANTS:
            for cfg in CONFIGS:
                r = measure(fork, cfg, variant)
                rows.append(r)
                print(f"  {fork:9s} {variant:17s} {cfg:18s} receipt={r['receiptGasUsed']:7d} "
                      f"actual={r['eventActualGasUsed']:7d} validation={r['validationGasFromTrace']:6d} "
                      f"ret={r['validateUserOpReturnBytes']}B storage={r['storage']['byOwner']}")
    d = deltas(rows)
    summary = {f"{r['fork']}/{r['variant']}/{r['config']}": {
        "receiptGasUsed": r["receiptGasUsed"], "eventActualGasUsed": r["eventActualGasUsed"],
        "validationGasFromTrace": r["validationGasFromTrace"], "validateUserOpReturnBytes": r["validateUserOpReturnBytes"],
        "freshSlots": {o: v["fresh"] for o, v in r["storage"]["byOwner"].items()},
        "freshSlotMeaning": [f["meaning"] for f in r["storage"]["freshSlots"]],
        **({"amsterdamReservoirStateGas": r["stateGas"]["reservoirStateGas"]} if r["stateGas"] else {})}
        for r in rows}
    for k, v in d.items():
        print(f"  delta {k}: receipt {v['receiptGasUsed']} validation {v['validationGasFromTrace']} "
              f"EP-side(c)={v['patchB_entryPointSideGas']} getNonceFrame(b)={v['nextLaneControl_getNonceFrame']}"
              + (f" reservoirStateGas={v['reservoirStateGas']}" if "reservoirStateGas" in v else ""))
    rej = [rejection(cfg, sib) for cfg in CONFIGS for sib in (False, True)]
    for r in rej:
        print(f"  reject {r['config']:18s} slots={r['activeSlots']} {r['result']}")
    fc = fail_closed()
    print(f"  fail-closed on stock EP: {fc['result']}")
    scope = scope_probes()
    print(f"  scope probes: { {k: {kk: vv for kk, vv in v.items() if kk != 'note'} for k, v in scope.items()} }")

    report = {
        "meta": {"anvil": version, "clientVersion": part1_client, "forks": ["osaka", "amsterdam"],
                 "entryPointAddress": EP_ADDR, "entryPointDeployment": "constructor executed in place (deployCodeTo)",
                 "measuredOp": {"verificationGasLimit": MEASURE_VGL, "callGasLimit": MEASURE_CGL,
                                "preVerificationGas": PVG, "maxPriorityFeePerGas": FEES[0], "maxFeePerGas": FEES[1],
                                "unusedGasPenalty": "never (callGasLimit <= 40,000 threshold)",
                                "payload": "1-wei transfer to pre-funded 1-wei recipient", "steadyState":
                                "second rotation after a first-use warm-up op; portable host shares stream 0"},
                 "elapsedSeconds": None},
        "part1": {
            "deadlockAudit": audit,
            "deadlockSummary": {
                f"{a['host']}/{a['activeSlots']}slot": {"rotationIntoConsumed": a["rotationIntoConsumedSigner"],
                                                        "outcome": a["outcome"]} for a in audit},
            "walletRecovery": wallet,
        },
        "part4b": {"notes": PART4B_NOTES, "summary": summary, "deltas": d, "rows": rows, "rejectedRotation": rej, "failClosedOnStockEntryPoint": fc,
                   "scopeProbes": scope, "guaranteeScope": GUARANTEE_SCOPE},
    }
    report["meta"]["elapsedSeconds"] = round(time.time() - t0, 1)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2, default=str) + "\n")
    print(f"wrote {out} in {report['meta']['elapsedSeconds']}s")


if __name__ == "__main__":
    main()
