"""Part 3: Receipt-based gas reconciliation across standalone, migrated BunkerAccount,
Kernel v4, and portable MSAAdvanced hosts on Anvil 1.9.0 (osaka & amsterdam).

Measures independent top-level transactions for equivalent 1-wei transfers using the
same pinned leanSPHINCS verifier (`LeanSphincsVerifierUnrolled`) and 7,740-byte profile,
recording:
  - bare verifier gas (`ILeanSphincsVerifier.verify` vs native ERC-7913 `verify` vs wrapper `ERC7913LeanSphincsVerifier`)
  - account validation gas from `debug_traceTransaction(callTracer)` with call-frame breakdown
  - packed UserOperation bytes, outer tx.input bytes, zero/nonzero byte counts
  - EIP-7623 calldata floor (measured), EIP-7976 floor (projected: 21000 + 64 * bytes),
    EIP-8037 state gas (measured on anvil --hardfork amsterdam)
  - receipt.gasUsed, UserOperationEvent.actualGasUsed, payer charge (deposit delta)
  - fresh storage slots by owner (from prestateTracer diffMode), including EntryPoint NonceManager
  - 1-op vs mixed bundles comparing LeanSphincsVerifierUnrolled (58.8k) vs LeanSphincsVerifierEVM (147.5k)
    to demonstrate when verifier optimization actually lowers receipt.gasUsed and payer charge.
"""

from __future__ import annotations

import hashlib
import json
import os
import socket
import subprocess
import time
from contextlib import contextmanager
from dataclasses import astuple, dataclass
from pathlib import Path
from typing import Any

import requests
from eth_abi import decode, encode
from eth_keys import keys
from eth_utils import keccak, to_checksum_address

ROOT = Path(__file__).resolve().parents[2]
PROVER = Path("/Users/leekt/workspace/project-sphincs/target/release/sphincs")

EP_ADDR = "0x433709009B8330FDa32311DF1C2AFA402eD8D009"
BATCH_MODE = bytes.fromhex("01" + "00" * 31)
BATCH_OPDATA_MODE = bytes.fromhex("01000000000078210002" + "00" * 22)
SINGLE_MODE = b"\x00" * 32
PACKED_OP_TYPE = "(address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes)"
CALLS_TYPE = "(address,uint256,bytes)[]"
USER_OP_TYPEHASH = keccak(text="LeanSphincsUserOperationV1(bytes32 userOpHash)")
USER_OP_EVENT_TOPIC = "0x" + keccak(
    text="UserOperationEvent(bytes32,address,address,uint256,bool,uint256,uint256)"
).hex()

GWEI = 10**9
RECIPIENT = "0x000000000000000000000000000000000000dEaD"


def hx(data: bytes) -> str:
    return "0x" + data.hex()


def raw(data: str) -> bytes:
    return bytes.fromhex(data[2:] if data.startswith("0x") else data)


def fn_call(sig: str, types: list[str] | tuple[str, ...] = (), values: list[Any] | tuple[Any, ...] = ()) -> bytes:
    sel = keccak(text=f"{sig}({','.join(types)})")[:4]
    return sel + (encode(types, values) if types else b"")


def pack128(hi: int, lo: int) -> bytes:
    return ((hi << 128) | lo).to_bytes(32, "big")


def prover_req(cmd: str, payload: dict[str, Any]) -> dict[str, Any]:
    out = subprocess.check_output(
        [str(PROVER), cmd],
        input=json.dumps(payload),
        text=True,
    )
    return json.loads(out)


def calldata_metrics(data: bytes) -> dict[str, int]:
    zero = data.count(0)
    nonzero = len(data) - zero
    eip7623_tokens = zero + 4 * nonzero
    eip7623_floor = 21_000 + 10 * eip7623_tokens
    eip7976_floor = 21_000 + 64 * len(data)
    standard_calldata = 21_000 + 4 * zero + 16 * nonzero
    return {
        "bytes": len(data),
        "zeroBytes": zero,
        "nonzeroBytes": nonzero,
        "standardCalldataGas": standard_calldata,
        "eip7623Floor": eip7623_floor,
        "eip7976ProjectedFloor": eip7976_floor,
    }


@dataclass(frozen=True)
class PackedUserOp:
    sender: str
    nonce: int
    initCode: bytes = b""
    callData: bytes = b""
    accountGasLimits: bytes = pack128(450_000, 120_000)
    preVerificationGas: int = 50_000
    gasFees: bytes = pack128(GWEI, 2 * GWEI)
    paymasterAndData: bytes = b""
    signature: bytes = b""

    def packed_bytes(self) -> int:
        # ERC-7562 packed ABI-encoded UserOperation size (without outer offset word)
        return len(encode([PACKED_OP_TYPE], [astuple(self)])) - 32


class AnvilNode:
    def __init__(self, url: str, fork: str):
        self.url = url
        self.fork = fork
        self.http = requests.Session()
        accs = self.rpc("eth_accounts")
        self.deployer = accs[0]
        self.beneficiary = accs[1]
        self.client_version = self.rpc("web3_clientVersion")
        self.default_gas = 30_000_000 if fork == "amsterdam" else 16_000_000

    def rpc(self, method: str, *params: Any) -> Any:
        r = self.http.post(
            self.url,
            json={"jsonrpc": "2.0", "id": 1, "method": method, "params": list(params)},
            timeout=180,
        )
        r.raise_for_status()
        body = r.json()
        if "error" in body:
            raise RuntimeError(f"RPC {method} error: {body['error']}")
        return body["result"]

    def call(self, to: str, data: bytes, ret_types: list[str]) -> tuple[Any, ...]:
        res = self.rpc("eth_call", {"from": self.deployer, "to": to, "data": hx(data)}, "latest")
        return decode(ret_types, raw(res))

    def send_tx(self, to: str | None, data: bytes = b"", value: int = 0, gas: int | None = None) -> dict[str, Any]:
        tx: dict[str, Any] = {
            "from": self.deployer,
            "data": hx(data),
            "value": hex(value),
            "gas": hex(gas or self.default_gas),
            "gasPrice": hex(GWEI),
        }
        if to is not None:
            tx["to"] = to
        tx_hash = self.rpc("eth_sendTransaction", tx)
        receipt = None
        for _ in range(50):
            receipt = self.rpc("eth_getTransactionReceipt", tx_hash)
            if receipt is not None:
                break
            time.sleep(0.05)
        if receipt is None:
            # Diagnose via eth_call
            try:
                self.rpc("eth_call", tx, "latest")
            except Exception as e:
                raise RuntimeError(f"tx {tx_hash} not mined; eth_call error: {e}") from e
            raise RuntimeError(f"tx {tx_hash} not mined (receipt None)")
        assert int(receipt["status"], 16) == 1, f"tx failed: {tx_hash} {receipt}"
        return receipt

    def deploy(self, artifact_rel: str, ctor_types: list[str] = (), ctor_vals: list[Any] = ()) -> str:
        art = json.loads((ROOT / "out" / artifact_rel).read_text())
        code = raw(art["bytecode"]["object"])
        if ctor_types:
            code += encode(ctor_types, ctor_vals)
        gas = 90_000_000 if self.fork == "amsterdam" else self.default_gas
        receipt = self.send_tx(None, code, gas=gas)
        return to_checksum_address(receipt["contractAddress"])

    def install_entrypoint(self) -> str:
        tmp = self.deploy("EntryPoint.sol/EntryPoint.json")
        code = self.rpc("eth_getCode", tmp, "latest")
        self.rpc("anvil_setCode", EP_ADDR, code)
        return EP_ADDR

    def deposit(self, account: str, amount: int = 2 * 10**18) -> None:
        self.send_tx(EP_ADDR, fn_call("depositTo", ["address"], [account]), value=amount)

    def deposit_of(self, account: str) -> int:
        return self.call(EP_ADDR, fn_call("balanceOf", ["address"], [account]), ["uint256"])[0]

    def get_user_op_hash(self, op: PackedUserOp) -> bytes:
        return self.call(EP_ADDR, fn_call("getUserOpHash", [PACKED_OP_TYPE], [astuple(op)]), ["bytes32"])[0]

    def call_trace(self, tx_hash: str) -> dict[str, Any]:
        return self.rpc("debug_traceTransaction", tx_hash, {"tracer": "callTracer"})

    def state_diff(self, tx_hash: str) -> dict[str, Any]:
        return self.rpc(
            "debug_traceTransaction",
            tx_hash,
            {"tracer": "prestateTracer", "tracerConfig": {"diffMode": True}},
        )

    def op_trace_state_gas(self, tx_hash: str) -> dict[str, Any]:
        if self.fork != "amsterdam":
            return {}
        tr = self.rpc(
            "debug_traceTransaction",
            tx_hash,
            {"disableStorage": True, "disableStack": True, "enableMemory": False},
        )
        steps = tr["structLogs"]
        sstores = []
        total_reservoir_delta = 0
        for i, s in enumerate(steps):
            if s["op"] == "SSTORE" and i + 1 < len(steps):
                r0 = s.get("stateGasReservoir")
                r1 = steps[i + 1].get("stateGasReservoir")
                delta = (r0 - r1) if (r0 is not None and r1 is not None) else 0
                total_reservoir_delta += delta
                sstores.append(
                    {
                        "pc": s["pc"],
                        "depth": s["depth"],
                        "gasDelta": s["gas"] - steps[i + 1]["gas"],
                        "reservoirDelta": delta,
                    }
                )
        return {"sstoreCount": len(sstores), "totalReservoirStateGas": total_reservoir_delta, "sstores": sstores}


@contextmanager
def start_anvil(fork: str):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    cmd = [
        "anvil",
        "--silent",
        "--host",
        "127.0.0.1",
        "--port",
        str(port),
        "--chain-id",
        "31337",
        "--hardfork",
        fork,
        "--gas-limit",
        "120000000",
        "--base-fee",
        "0",
        "--timestamp",
        "1800000000",
        "--steps-tracing",
    ]
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    url = f"http://127.0.0.1:{port}"
    try:
        for _ in range(100):
            try:
                node = AnvilNode(url, fork)
                break
            except requests.ConnectionError:
                time.sleep(0.05)
        else:
            raise RuntimeError("Anvil startup timed out")
        yield node
    finally:
        proc.terminate()
        proc.wait(timeout=10)


def count_fresh_slots_by_owner(diff: dict[str, Any], labels: dict[str, str]) -> dict[str, dict[str, int]]:
    pre = diff.get("pre", {})
    post = diff.get("post", {})
    out: dict[str, dict[str, int]] = {}
    all_addrs = sorted(set(pre.keys()) | set(post.keys()))
    zero32 = "0x" + "00" * 32
    for addr in all_addrs:
        pre_s = pre.get(addr, {}).get("storage", {})
        post_s = post.get(addr, {}).get("storage", {})
        fresh = 0
        warm_write = 0
        cleared = 0
        for slot in set(pre_s.keys()) | set(post_s.keys()):
            before = pre_s.get(slot, zero32)
            after = post_s.get(slot, zero32)
            if before == after:
                continue
            if before == zero32 and after != zero32:
                fresh += 1
            elif before != zero32 and after == zero32:
                cleared += 1
            else:
                warm_write += 1
        if fresh or warm_write or cleared:
            cs = to_checksum_address(addr)
            label = labels.get(cs.lower(), cs)
            out[label] = {"fresh": fresh, "warmWrite": warm_write, "cleared": cleared}
    return out


def extract_validation_breakdown(trace: dict[str, Any], sender: str, labels: dict[str, str]) -> dict[str, Any]:
    """Find the validateUserOp call frame to `sender` and summarize nested calls."""
    target = sender.lower()

    def walk(frame: dict[str, Any]) -> dict[str, Any] | None:
        inp = frame.get("input", "")
        if frame.get("to", "").lower() == target and inp.startswith("0x19822f7c"):
            return frame
        for child in frame.get("calls", []):
            found = walk(child)
            if found is not None:
                return found
        return None

    def summarize(frame: dict[str, Any]) -> dict[str, Any]:
        to_addr = frame.get("to", "")
        lbl = labels.get(to_addr.lower(), to_addr)
        sel = frame.get("input", "")[:10]
        return {
            "to": lbl,
            "type": frame.get("type"),
            "selector": sel,
            "gasUsed": int(frame["gasUsed"], 16),
            "calls": [summarize(c) for c in frame.get("calls", [])],
        }

    vframe = walk(trace)
    if vframe is None:
        return {}
    return summarize(vframe)


def parse_user_op_events(receipt: dict[str, Any]) -> list[dict[str, Any]]:
    events = []
    for log in receipt["logs"]:
        if log["topics"] and log["topics"][0].lower() == USER_OP_EVENT_TOPIC.lower():
            sender = to_checksum_address("0x" + log["topics"][2][-40:])
            nonce, success, actual_gas_cost, actual_gas_used = decode(
                ["uint256", "bool", "uint256", "uint256"], raw(log["data"])
            )
            events.append(
                {
                    "sender": sender,
                    "nonce": nonce,
                    "success": success,
                    "actualGasCost": actual_gas_cost,
                    "actualGasUsed": actual_gas_used,
                }
            )
    return events


def sign_ecdsa(priv_int: int, digest: bytes) -> bytes:
    pk = keys.PrivateKey(priv_int.to_bytes(32, "big"))
    sig = pk.sign_msg_hash(digest).to_bytes()
    return sig[:64] + bytes([27 + sig[64]])


def addr_of(priv_int: int) -> str:
    return keys.PrivateKey(priv_int.to_bytes(32, "big")).public_key.to_checksum_address()


def run_fork(fork: str) -> dict[str, Any]:
    seed = "0x" + hashlib.sha256(b"part3-receipts-lean-sphincs-seed").hexdigest()
    pk_hex = prover_req("public-key", {"seed": seed})["publicKey"]
    pk_bytes = raw(pk_hex)

    with start_anvil(fork) as node:
        node.install_entrypoint()
        node.rpc("anvil_setBalance", RECIPIENT, "0x1")

        # Deploy verifiers
        verifier_unrolled = node.deploy("LeanSphincsVerifierUnrolled.sol/LeanSphincsVerifierUnrolled.json")
        verifier_evm = node.deploy("LeanSphincsVerifierEVM.sol/LeanSphincsVerifierEVM.json")
        wrapper_7913 = node.deploy(
            "ERC7913LeanSphincsVerifier.sol/ERC7913LeanSphincsVerifier.json",
            ["address"],
            [verifier_unrolled],
        )

        # Deploy shared modules & implementations
        migration_val = node.deploy("MigrationValidator.sol/MigrationValidator.json")
        lean_plugin_val_unrolled = node.deploy(
            "LeanSphincsValidator.sol/LeanSphincsValidator.json",
            ["address", "address"],
            [verifier_unrolled, "0x" + "00" * 20],
        )
        lean_plugin_val_evm = node.deploy(
            "LeanSphincsValidator.sol/LeanSphincsValidator.json",
            ["address", "address"],
            [verifier_evm, "0x" + "00" * 20],
        )

        standalone_impl = node.deploy("LeanSphincsAccount.sol/LeanSphincsAccount.json")
        bunker_impl = node.deploy("BunkerAccount.sol/BunkerAccount.json")
        kernel_impl = node.deploy("KernelUUPS.sol/KernelUUPS.json", ["address"], [EP_ADDR])
        msa_impl = node.deploy("ERC7579PortableMigration.t.sol/MSAAdvancedV09.json")
        bootstrap = node.deploy("Bootstrap.sol/Bootstrap.json")

        labels = {
            EP_ADDR.lower(): "EntryPoint",
            verifier_unrolled.lower(): "LeanSphincsVerifierUnrolled",
            verifier_evm.lower(): "LeanSphincsVerifierEVM",
            wrapper_7913.lower(): "ERC7913LeanSphincsVerifier",
            migration_val.lower(): "MigrationValidator",
            lean_plugin_val_unrolled.lower(): "LeanSphincsValidator(Unrolled)",
            lean_plugin_val_evm.lower(): "LeanSphincsValidator(EVM)",
            standalone_impl.lower(): "LeanSphincsAccountImpl",
            bunker_impl.lower(): "BunkerAccountImpl",
            kernel_impl.lower(): "KernelUUPSImpl",
            msa_impl.lower(): "MSAAdvancedV09Impl",
        }

        # 1. Bare verifier gas measurements (warm & cold via independent top-level txs)
        test_digest = keccak(text="bare-verifier-benchmark-digest")
        bare_sig = raw(prover_req("sign", {"seed": seed, "digest": hx(test_digest)})["signature"])

        bare_results: dict[str, Any] = {}
        for name, target, data in [
            (
                "LeanSphincsVerifierUnrolled.verify(bytes32,bytes32,bytes)",
                verifier_unrolled,
                fn_call("verify", ["bytes32", "bytes32", "bytes"], [pk_bytes, test_digest, bare_sig]),
            ),
            (
                "LeanSphincsVerifierUnrolled.verify(bytes,bytes32,bytes)[ERC7913-native]",
                verifier_unrolled,
                fn_call("verify", ["bytes", "bytes32", "bytes"], [pk_bytes, test_digest, bare_sig]),
            ),
            (
                "ERC7913LeanSphincsVerifier.verify(bytes,bytes32,bytes)[wrapper]",
                wrapper_7913,
                fn_call("verify", ["bytes", "bytes32", "bytes"], [pk_bytes, test_digest, bare_sig]),
            ),
            (
                "LeanSphincsVerifierEVM.verify(bytes32,bytes32,bytes)",
                verifier_evm,
                fn_call("verify", ["bytes32", "bytes32", "bytes"], [pk_bytes, test_digest, bare_sig]),
            ),
        ]:
            rcpt = node.send_tx(target, data)
            ct = node.call_trace(rcpt["transactionHash"])
            cm = calldata_metrics(data)
            bare_results[name] = {
                "txGasUsed": int(rcpt["gasUsed"], 16),
                "execGasFromCallTrace": int(ct["gasUsed"], 16),
                "calldata": cm,
                "returnValue": ct.get("output"),
            }

        # Helper: deploy accounts
        def make_standalone(v_addr: str) -> str:
            init = fn_call("initialize", ["bytes32", "address"], [pk_bytes, v_addr])
            acc = node.deploy("ERC1967Proxy.sol/ERC1967Proxy.json", ["address", "bytes"], [standalone_impl, init])
            node.rpc("anvil_setBalance", acc, hex(5 * 10**18))
            node.deposit(acc)
            return acc

        def make_migrated_bunker(erc7913_verifier: str) -> str:
            k0 = 0xB10001
            init = fn_call("initialize", ["address", "address"], [addr_of(k0), "0x" + "00" * 20])
            acc = node.deploy("ERC1967Proxy.sol/ERC1967Proxy.json", ["address", "bytes"], [bunker_impl, init])
            node.rpc("anvil_setBalance", acc, hex(5 * 10**18))
            node.deposit(acc)
            # Perform terminal Bunker -> ERC-7913 migration
            cred = raw(erc7913_verifier) + pk_bytes
            cd = fn_call("execute", ["bytes32", "bytes"], [BATCH_OPDATA_MODE, encode([CALLS_TYPE, "bytes"], [[], cred])])
            op = PackedUserOp(sender=acc, nonce=int(addr_of(k0), 16) << 64, callData=cd)
            op_hash = node.get_user_op_hash(op)
            op = PackedUserOp(**{**op.__dict__, "signature": sign_ecdsa(k0, op_hash)})
            node.send_tx(EP_ADDR, fn_call("handleOps", [PACKED_OP_TYPE + "[]", "address"], [[astuple(op)], node.beneficiary]))
            return acc

        def make_kernel_migration_val(erc7913_verifier: str) -> str:
            cred = raw(erc7913_verifier) + pk_bytes
            pkgs = [(1, migration_val, cred, b"")]
            init = fn_call("initialize", ["(uint256,address,bytes,bytes)[]"], [pkgs])
            acc = node.deploy("ERC1967Proxy.sol/ERC1967Proxy.json", ["address", "bytes"], [kernel_impl, init])
            node.rpc("anvil_setBalance", acc, hex(5 * 10**18))
            node.deposit(acc)
            return acc

        def make_kernel_plugin_val(val_addr: str) -> str:
            pkgs = [(1, val_addr, pk_bytes, b"")]
            init = fn_call("initialize", ["(uint256,address,bytes,bytes)[]"], [pkgs])
            acc = node.deploy("ERC1967Proxy.sol/ERC1967Proxy.json", ["address", "bytes"], [kernel_impl, init])
            node.rpc("anvil_setBalance", acc, hex(5 * 10**18))
            node.deposit(acc)
            return acc

        def make_msa_migration_val(erc7913_verifier: str) -> str:
            cred = raw(erc7913_verifier) + pk_bytes
            cfg_t = "(address,bytes)"
            init_msa = node.call(
                bootstrap,
                fn_call(
                    "_getInitMSACalldata",
                    [cfg_t + "[]", cfg_t + "[]", cfg_t, cfg_t + "[]"],
                    [[(migration_val, cred)], [], ("0x" + "00" * 20, b""), []],
                ),
                ["bytes"],
            )[0]
            init = fn_call("initializeAccount", ["bytes"], [init_msa])
            acc = node.deploy("MSAProxy.sol/MSAProxy.json", ["address", "bytes"], [msa_impl, init])
            node.rpc("anvil_setBalance", acc, hex(5 * 10**18))
            node.deposit(acc)
            return acc

        # Create accounts for all configurations
        acc_standalone_unrolled = make_standalone(verifier_unrolled)
        acc_standalone_evm = make_standalone(verifier_evm)
        acc_bunker_native = make_migrated_bunker(verifier_unrolled)
        acc_bunker_wrapper = make_migrated_bunker(wrapper_7913)
        acc_kernel_mig_native = make_kernel_migration_val(verifier_unrolled)
        acc_kernel_mig_wrapper = make_kernel_migration_val(wrapper_7913)
        acc_kernel_plugin_unrolled = make_kernel_plugin_val(lean_plugin_val_unrolled)
        acc_kernel_plugin_evm = make_kernel_plugin_val(lean_plugin_val_evm)
        acc_msa_mig_native = make_msa_migration_val(verifier_unrolled)
        acc_msa_mig_wrapper = make_msa_migration_val(wrapper_7913)

        for lbl, addr in [
            ("LeanSphincsAccount(Unrolled)", acc_standalone_unrolled),
            ("LeanSphincsAccount(EVM)", acc_standalone_evm),
            ("MigratedBunker(Native7913)", acc_bunker_native),
            ("MigratedBunker(Wrapper7913)", acc_bunker_wrapper),
            ("KernelV4+MigrationVal(Native7913)", acc_kernel_mig_native),
            ("KernelV4+MigrationVal(Wrapper7913)", acc_kernel_mig_wrapper),
            ("KernelV4+LeanSphincsVal(Unrolled)", acc_kernel_plugin_unrolled),
            ("KernelV4+LeanSphincsVal(EVM)", acc_kernel_plugin_evm),
            ("MSAAdvanced+MigrationVal(Native7913)", acc_msa_mig_native),
            ("MSAAdvanced+MigrationVal(Wrapper7913)", acc_msa_mig_wrapper),
        ]:
            labels[addr.lower()] = lbl

        batch_1wei_cd = fn_call(
            "execute",
            ["bytes32", "bytes"],
            [BATCH_MODE, encode([CALLS_TYPE], [[(RECIPIENT, 1, b"")]])],
        )
        single_1wei_cd = fn_call(
            "execute",
            ["bytes32", "bytes"],
            [SINGLE_MODE, raw(RECIPIENT) + (1).to_bytes(32, "big")],
        )

        def build_pq_op(
            sender: str,
            nonce: int,
            calldata: bytes,
            envelope_mode: bool = False,
            ver_gas: int = 450_000,
            call_gas: int = 120_000,
        ) -> PackedUserOp:
            op = PackedUserOp(
                sender=sender,
                nonce=nonce,
                callData=calldata,
                accountGasLimits=pack128(ver_gas, call_gas),
            )
            op_hash = node.get_user_op_hash(op)
            if envelope_mode:
                digest = keccak(encode(["bytes32", "bytes32"], [USER_OP_TYPEHASH, op_hash]))
                sig = raw(prover_req("sign", {"seed": seed, "digest": hx(digest)})["signature"])
                sig_bytes = bytes.fromhex("4c010100") + pk_bytes + sig
            else:
                sig_bytes = raw(prover_req("sign", {"seed": seed, "digest": hx(op_hash)})["signature"])
            return PackedUserOp(**{**op.__dict__, "signature": sig_bytes})

        def run_single(
            name: str,
            sender: str,
            nonce: int,
            calldata: bytes,
            envelope_mode: bool = False,
        ) -> dict[str, Any]:
            op = build_pq_op(sender, nonce, calldata, envelope_mode=envelope_mode)
            tx_data = fn_call("handleOps", [PACKED_OP_TYPE + "[]", "address"], [[astuple(op)], node.beneficiary])
            dep_before = node.deposit_of(sender)
            rcpt = node.send_tx(EP_ADDR, tx_data)
            dep_after = node.deposit_of(sender)
            events = parse_user_op_events(rcpt)
            assert len(events) == 1 and events[0]["success"], f"{name} failed: {events}"
            ct = node.call_trace(rcpt["transactionHash"])
            sd = node.state_diff(rcpt["transactionHash"])
            vbreak = extract_validation_breakdown(ct, sender, labels)
            fresh_slots = count_fresh_slots_by_owner(sd, labels)
            op_sg = node.op_trace_state_gas(rcpt["transactionHash"])
            return {
                "name": name,
                "txHash": rcpt["transactionHash"],
                "packedUserOpBytes": op.packed_bytes(),
                "outerCalldata": calldata_metrics(tx_data),
                "receiptGasUsed": int(rcpt["gasUsed"], 16),
                "eventActualGasUsed": events[0]["actualGasUsed"],
                "payerChargeWei": dep_before - dep_after,
                "payerChargeGasUnits": (dep_before - dep_after) // GWEI,
                "validationGasFromTrace": vbreak.get("gasUsed"),
                "validationTrace": vbreak,
                "freshSlotsByOwner": fresh_slots,
                "stateGas": op_sg,
            }

        single_rows: list[dict[str, Any]] = []
        msa_nonce_prefix = int(migration_val, 16) << 96

        configs = [
            ("standalone_unrolled", acc_standalone_unrolled, 0, batch_1wei_cd, False),
            ("standalone_evm", acc_standalone_evm, 0, batch_1wei_cd, False),
            ("migrated_bunker_native7913", acc_bunker_native, 0, batch_1wei_cd, False),
            ("migrated_bunker_wrapper7913", acc_bunker_wrapper, 0, batch_1wei_cd, False),
            ("kernel_migval_native7913", acc_kernel_mig_native, 0, batch_1wei_cd, False),
            ("kernel_migval_wrapper7913", acc_kernel_mig_wrapper, 0, batch_1wei_cd, False),
            ("kernel_plugin_unrolled", acc_kernel_plugin_unrolled, 0, single_1wei_cd, True),
            ("kernel_plugin_evm", acc_kernel_plugin_evm, 0, single_1wei_cd, True),
            ("msa_migval_native7913", acc_msa_mig_native, msa_nonce_prefix, batch_1wei_cd, False),
            ("msa_migval_wrapper7913", acc_msa_mig_wrapper, msa_nonce_prefix, batch_1wei_cd, False),
        ]

        for slug, addr, nbase, cd, env_mode in configs:
            single_rows.append(run_single(f"{slug}_first_use", addr, nbase + 0, cd, env_mode))
            single_rows.append(run_single(f"{slug}_steady_state", addr, nbase + 1, cd, env_mode))

        # Mixed bundle test: demonstrate when verifier optimization (58.8k vs 147.5k) changes receipt.gasUsed!
        # Heavy workload target: 10 fresh SSTOREs (~200k gas) via a helper BunkerAccount or simple storage burner.
        # Use a fresh BunkerAccount performing 2 consecutive rotations + 10 set-like calls, OR deploy a small
        # StorageBurner? Even simpler: deploy a tiny BunkerAccount that rotates + sends 8 ETH transfers to fresh
        # addresses (each 25,000 gas new-account call -> 200,000 gas execution, minimal calldata!).
        def make_bunker_for_mixed(key_seed: int) -> tuple[str, int]:
            init = fn_call("initialize", ["address", "address"], [addr_of(key_seed), "0x" + "00" * 20])
            acc = node.deploy("ERC1967Proxy.sol/ERC1967Proxy.json", ["address", "bytes"], [bunker_impl, init])
            node.rpc("anvil_setBalance", acc, hex(5 * 10**18))
            node.deposit(acc)
            return acc, key_seed

        def build_heavy_bunker_op(acc: str, cur_k: int, next_k: int, num_fresh_receivers: int, salt_base: int) -> PackedUserOp:
            calls = [
                (to_checksum_address((salt_base + i).to_bytes(20, "big")), 1, b"")
                for i in range(num_fresh_receivers)
            ]
            cd = fn_call(
                "execute",
                ["bytes32", "bytes"],
                [BATCH_OPDATA_MODE, encode([CALLS_TYPE, "bytes"], [calls, raw(addr_of(next_k))])],
            )
            op = PackedUserOp(
                sender=acc,
                nonce=int(addr_of(cur_k), 16) << 64,
                callData=cd,
                accountGasLimits=pack128(350_000, 600_000),
            )
            op_hash = node.get_user_op_hash(op)
            return PackedUserOp(**{**op.__dict__, "signature": sign_ecdsa(cur_k, op_hash)})

        mixed_rows: list[dict[str, Any]] = []
        # 1. Mixed bundle [PQ steady-state + Bunker fresh-slot 1-wei rotation] (still near/at floor vs above)
        for label, pq_acc, pq_nonce, heavy_n, salt_b, k0, k1 in [
            ("mixed_light_unrolled_plus_bunker", acc_standalone_unrolled, 2, 0, 0x990100, 0xC10001, 0xC10002),
            ("mixed_light_evm_plus_bunker", acc_standalone_evm, 2, 0, 0x990200, 0xC20001, 0xC20002),
            ("mixed_heavy_unrolled_plus_heavy_bunker", acc_standalone_unrolled, 3, 10, 0x990300, 0xC30001, 0xC30002),
            ("mixed_heavy_evm_plus_heavy_bunker", acc_standalone_evm, 3, 10, 0x990400, 0xC40001, 0xC40002),
        ]:
            b_acc, _ = make_bunker_for_mixed(k0)
            pq_op = build_pq_op(pq_acc, pq_nonce, batch_1wei_cd, envelope_mode=False)
            b_op = build_heavy_bunker_op(b_acc, k0, k1, heavy_n, salt_b)
            tx_data = fn_call("handleOps", [PACKED_OP_TYPE + "[]", "address"], [[astuple(pq_op), astuple(b_op)], node.beneficiary])
            pq_before = node.deposit_of(pq_acc)
            b_before = node.deposit_of(b_acc)
            rcpt = node.send_tx(EP_ADDR, tx_data)
            pq_after = node.deposit_of(pq_acc)
            b_after = node.deposit_of(b_acc)
            evs = parse_user_op_events(rcpt)
            assert len(evs) == 2 and all(e["success"] for e in evs), f"{label} failed: {evs}"
            mixed_rows.append(
                {
                    "name": label,
                    "txHash": rcpt["transactionHash"],
                    "outerCalldata": calldata_metrics(tx_data),
                    "receiptGasUsed": int(rcpt["gasUsed"], 16),
                    "pqEventActualGasUsed": evs[0]["actualGasUsed"],
                    "bunkerEventActualGasUsed": evs[1]["actualGasUsed"],
                    "pqPayerChargeGas": (pq_before - pq_after) // GWEI,
                    "bunkerPayerChargeGas": (b_before - b_after) // GWEI,
                    "totalPayerChargeGas": ((pq_before - pq_after) + (b_before - b_after)) // GWEI,
                }
            )

        return {
            "fork": fork,
            "clientVersion": node.client_version,
            "publicKey": pk_hex,
            "bareVerifiers": bare_results,
            "singleOps": single_rows,
            "mixedBundles": mixed_rows,
        }


def main() -> None:
    out_path = ROOT / "reports" / "part3_receipts.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    result = {
        "osaka": run_fork("osaka"),
        "amsterdam": run_fork("amsterdam"),
    }
    out_path.write_text(json.dumps(result, indent=2) + "\n")

    print("=== PART 3 SUMMARY (OSAKA) ===")
    osaka = result["osaka"]
    for k, v in osaka["bareVerifiers"].items():
        print(f"BARE {k}: exec={v['execGasFromCallTrace']} txGas={v['txGasUsed']} floor7623={v['calldata']['eip7623Floor']}")
    for r in osaka["singleOps"]:
        print(
            f"{r['name']:42s} valTrace={r['validationGasFromTrace']:7d} "
            f"rcpt={r['receiptGasUsed']:7d} floor7623={r['outerCalldata']['eip7623Floor']:7d} "
            f"proj7976={r['outerCalldata']['eip7976ProjectedFloor']:7d} "
            f"evGas={r['eventActualGasUsed']:7d} payer={r['payerChargeGasUnits']:7d} "
            f"packed={r['packedUserOpBytes']:5d} outer={r['outerCalldata']['bytes']:5d} "
            f"fresh={r['freshSlotsByOwner']}"
        )
    print("=== MIXED BUNDLES (OSAKA) ===")
    for r in osaka["mixedBundles"]:
        print(
            f"{r['name']:42s} rcpt={r['receiptGasUsed']:7d} "
            f"floor7623={r['outerCalldata']['eip7623Floor']:7d} "
            f"pqEv={r['pqEventActualGasUsed']:7d} bEv={r['bunkerEventActualGasUsed']:7d}"
        )


if __name__ == "__main__":
    main()
