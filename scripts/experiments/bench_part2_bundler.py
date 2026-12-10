"""Part 2: Real bundler verification for Kernel v4 (`KernelUUPS`) and portable ERC-7579 (`MSAAdvancedV09`).

Runs both migration paths (`Legacy -> Bunker -> leanSPHINCS` and `Legacy -> leanSPHINCS`)
through a real pinned EntryPoint v0.9 Alto bundler (`localhost/alto:9652959`) backed by
`anvil 1.9.0 --hardfork osaka`.

Exercises:
  - Canonical `--safe-mode true` bundler vs PQ-enabled `--safe-mode false --supports-eip7623 true`
  - `eth_estimateUserOperationGas`, `eth_sendUserOperation`, `eth_getUserOperationReceipt`
  - Wallet pre-flight PQ submission probe before irreversible Bunker -> PQ cutover
  - Inclusion of the first ordinary PQ transfer after cutover at the exact same address
  - Retirement of legacy validators, executors, fallbacks, hooks, and Bunker ECDSA signers
  - ERC-1271 before and after migration through real account routing
"""

from __future__ import annotations

import hashlib
import json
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
ALTO_IMAGE = "localhost/alto:9652959"

EP_ADDR = "0x433709009B8330FDa32311DF1C2AFA402eD8D009"
BATCH_MODE = bytes.fromhex("01" + "00" * 31)
BATCH_OPDATA_MODE = bytes.fromhex("01000000000078210002" + "00" * 22)
PACKED_OP_TYPE = "(address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes)"
CALLS_TYPE = "(address,uint256,bytes)[]"
SENTINEL = "0x0000000000000000000000000000000000000001"
ZERO_ADDR = "0x0000000000000000000000000000000000000000"
RECIPIENT = "0x000000000000000000000000000000000000dEaD"
ERC1271_MAGIC = "0x1626ba7e"

# Anvil default accounts 1 (executor) and 2 (utility)
EXECUTOR_PK = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"
UTILITY_PK = "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a"

GWEI = 10**9
MAX_CANONICAL_USEROP_BYTES = 8192


def hx(data: bytes) -> str:
    return "0x" + data.hex()


def raw(data: str) -> bytes:
    return bytes.fromhex(data[2:] if data.startswith("0x") else data)


def fn_call(sig: str, types: list[str] | tuple[str, ...] = (), values: list[Any] | tuple[Any, ...] = ()) -> bytes:
    sel = keccak(text=f"{sig}({','.join(types)})")[:4]
    return sel + (encode(types, values) if types else b"")


def pack128(hi: int, lo: int) -> bytes:
    return ((hi << 128) | lo).to_bytes(32, "big")


def sign_ecdsa(priv_int: int, digest: bytes) -> bytes:
    pk = keys.PrivateKey(priv_int.to_bytes(32, "big"))
    sig = pk.sign_msg_hash(digest).to_bytes()
    return sig[:64] + bytes([27 + sig[64]])


def addr_of(priv_int: int) -> str:
    return keys.PrivateKey(priv_int.to_bytes(32, "big")).public_key.to_checksum_address()


def prover_req(cmd: str, payload: dict[str, Any]) -> dict[str, Any]:
    out = subprocess.check_output([str(PROVER), cmd], input=json.dumps(payload), text=True)
    return json.loads(out)


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def kernel_v4_1271_digest(account: str, chain_id: int, app_hash: bytes) -> bytes:
    domain_type = keccak(text="EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)")
    domain_sep = keccak(
        encode(
            ["bytes32", "bytes32", "bytes32", "uint256", "address"],
            [domain_type, keccak(text="Kernel"), keccak(text="0.4.0"), chain_id, account],
        )
    )
    personal_type = bytes.fromhex("983e65e5148e570cd828ead231ee759a8d7958721a768f93bc4483ba005c32de")
    struct_hash = keccak(encode(["bytes32", "bytes32"], [personal_type, app_hash]))
    return keccak(b"\x19\x01" + domain_sep + struct_hash)


def packed_userop_size(op: dict[str, Any]) -> int:
    tup = (
        op["sender"],
        int(op["nonce"], 16),
        b"",
        raw(op["callData"]),
        pack128(int(op["verificationGasLimit"], 16), int(op["callGasLimit"], 16)),
        int(op["preVerificationGas"], 16),
        pack128(int(op["maxPriorityFeePerGas"], 16), int(op["maxFeePerGas"], 16)),
        b"",
        raw(op["signature"]),
    )
    return len(encode([PACKED_OP_TYPE], [tup])) - 32


class Chain:
    def __init__(self, url: str):
        self.url = url
        self.http = requests.Session()
        self.deployer = self.rpc("eth_accounts")[0]
        self.client_version = self.rpc("web3_clientVersion")
        self.chain_id = int(self.rpc("eth_chainId"), 16)

    def rpc(self, method: str, *params: Any) -> Any:
        r = self.http.post(self.url, json={"jsonrpc": "2.0", "id": 1, "method": method, "params": list(params)}, timeout=120)
        r.raise_for_status()
        body = r.json()
        if "error" in body:
            raise RuntimeError(f"chain {method}: {body['error']}")
        return body["result"]

    def call(self, to: str, data: bytes, ret_types: list[str]) -> tuple[Any, ...]:
        res = self.rpc("eth_call", {"from": self.deployer, "to": to, "data": hx(data)}, "latest")
        return decode(ret_types, raw(res))

    def call_raw(self, to: str, data: bytes) -> str:
        return self.rpc("eth_call", {"from": self.deployer, "to": to, "data": hx(data)}, "latest")

    def send_tx(self, to: str | None, data: bytes = b"", value: int = 0, gas: int = 12_000_000) -> dict[str, Any]:
        tx: dict[str, Any] = {"from": self.deployer, "data": hx(data), "value": hex(value), "gas": hex(gas)}
        if to is not None:
            tx["to"] = to
        h = self.rpc("eth_sendTransaction", tx)
        rcpt = self.rpc("eth_getTransactionReceipt", h)
        assert rcpt is not None and int(rcpt["status"], 16) == 1, f"tx failed: {h} {rcpt}"
        return rcpt

    def deploy(self, artifact_rel: str, ctor_types: list[str] = (), ctor_vals: list[Any] = ()) -> str:
        art = json.loads((ROOT / "out" / artifact_rel).read_text())
        code = raw(art["bytecode"]["object"])
        if ctor_types:
            code += encode(ctor_types, ctor_vals)
        return to_checksum_address(self.send_tx(None, code)["contractAddress"])

    def install_entrypoint(self) -> None:
        tmp = self.deploy("EntryPoint.sol/EntryPoint.json")
        self.rpc("anvil_setCode", EP_ADDR, self.rpc("eth_getCode", tmp, "latest"))

    def deposit(self, acc: str, amount: int = 5 * 10**18) -> None:
        self.send_tx(EP_ADDR, fn_call("depositTo", ["address"], [acc]), value=amount)

    def get_user_op_hash(self, op: dict[str, Any]) -> bytes:
        tup = (
            op["sender"],
            int(op["nonce"], 16),
            b"",
            raw(op["callData"]),
            pack128(int(op["verificationGasLimit"], 16), int(op["callGasLimit"], 16)),
            int(op["preVerificationGas"], 16),
            pack128(int(op["maxPriorityFeePerGas"], 16), int(op["maxFeePerGas"], 16)),
            b"",
            b"",
        )
        return self.call(EP_ADDR, fn_call("getUserOpHash", [PACKED_OP_TYPE], [tup]), ["bytes32"])[0]

    def get_nonce(self, sender: str, key: int) -> int:
        return self.call(EP_ADDR, fn_call("getNonce", ["address", "uint192"], [sender, key]), ["uint256"])[0]

    def balance(self, addr: str) -> int:
        return int(self.rpc("eth_getBalance", addr, "latest"), 16)


class Bundler:
    def __init__(self, url: str):
        self.url = url
        self.http = requests.Session()

    def rpc_raw(self, method: str, *params: Any) -> dict[str, Any]:
        r = self.http.post(
            self.url,
            json={"jsonrpc": "2.0", "id": 1, "method": method, "params": list(params)},
            timeout=120,
        )
        return r.json()

    def rpc(self, method: str, *params: Any) -> Any:
        body = self.rpc_raw(method, *params)
        if "error" in body:
            raise RuntimeError(f"bundler {method} error: {body['error']}")
        return body["result"]


@contextmanager
def start_anvil():
    port = free_port()
    proc = subprocess.Popen(
        [
            "anvil",
            "--silent",
            "--host",
            "0.0.0.0",
            "--port",
            str(port),
            "--chain-id",
            "31337",
            "--hardfork",
            "osaka",
            "--gas-limit",
            "30000000",
            "--block-base-fee-per-gas",
            str(GWEI),
            "--timestamp",
            "1800000000",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    url = f"http://127.0.0.1:{port}"
    try:
        for _ in range(100):
            try:
                chain = Chain(url)
                break
            except requests.ConnectionError:
                time.sleep(0.05)
        else:
            raise RuntimeError("Anvil startup timed out")
        yield chain, port
    finally:
        proc.terminate()
        proc.wait(timeout=10)


@contextmanager
def start_alto(anvil_port: int, safe_mode: bool, supports_eip7623: bool = True, tag: str = "pq"):
    alto_port = free_port()
    cname = f"bunker-alto-{tag}-{alto_port}"
    cmd = [
        "docker",
        "run",
        "--rm",
        "--name",
        cname,
        "-p",
        f"127.0.0.1:{alto_port}:3000",
        "--add-host=host.docker.internal:host-gateway",
        ALTO_IMAGE,
        "run",
        "--rpc-url",
        f"http://host.docker.internal:{anvil_port}",
        "--port",
        "3000",
        "--entrypoints",
        EP_ADDR,
        "--executor-private-keys",
        EXECUTOR_PK,
        "--utility-private-key",
        UTILITY_PK,
        "--safe-mode",
        "true" if safe_mode else "false",
        "--supports-eip7623",
        "true" if supports_eip7623 else "false",
        "--deploy-simulations-contract",
        "true",
        "--min-executor-balance",
        "1000000000000000000",
        "--max-bundle-interval",
        "500",
        "--block-time",
        "500",
        "--log-level",
        "warn",
    ]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    bundler = Bundler(f"http://127.0.0.1:{alto_port}/rpc")
    try:
        for _ in range(120):
            if proc.poll() is not None:
                out = proc.stdout.read() if proc.stdout else ""
                raise RuntimeError(f"Alto exited early ({proc.returncode}): {out}")
            try:
                res = bundler.rpc_raw("eth_supportedEntryPoints")
                if "result" in res and EP_ADDR.lower() in [e.lower() for e in res["result"]]:
                    break
            except Exception:
                pass
            time.sleep(0.5)
        else:
            raise RuntimeError("Alto startup timed out")
        yield bundler, cname
    finally:
        subprocess.run(["docker", "rm", "-f", cname], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()


def submit_via_bundler(
    chain: Chain,
    bundler: Bundler,
    sender: str,
    nonce: int,
    calldata: bytes,
    dummy_sig: bytes,
    sign_fn,
    label: str,
) -> dict[str, Any]:
    gas_price = int(chain.rpc("eth_gasPrice"), 16)
    max_fee = max(gas_price * 3, 3 * GWEI)
    max_prio = max(gas_price, GWEI)
    base_op: dict[str, Any] = {
        "sender": sender,
        "nonce": hex(nonce),
        "callData": hx(calldata),
        "callGasLimit": hex(500_000),
        "verificationGasLimit": hex(500_000),
        "preVerificationGas": hex(400_000),
        "maxFeePerGas": hex(max_fee),
        "maxPriorityFeePerGas": hex(max_prio),
        "signature": hx(dummy_sig),
    }

    est_resp = bundler.rpc_raw("eth_estimateUserOperationGas", base_op, EP_ADDR)
    if "error" in est_resp:
        raise RuntimeError(f"{label} eth_estimateUserOperationGas failed: {est_resp}")
    est = est_resp["result"]

    final_op = {
        **base_op,
        "callGasLimit": hex(max(int(est["callGasLimit"], 16) + 50_000, 120_000)),
        "verificationGasLimit": hex(max(int(est["verificationGasLimit"], 16) + 80_000, 180_000)),
        "preVerificationGas": hex(int(est["preVerificationGas"], 16) + 20_000),
    }
    op_hash = chain.get_user_op_hash(final_op)
    final_op["signature"] = hx(sign_fn(op_hash))

    pbytes = packed_userop_size(final_op)
    send_resp = bundler.rpc_raw("eth_sendUserOperation", final_op, EP_ADDR)
    if "error" in send_resp:
        raise RuntimeError(f"{label} eth_sendUserOperation failed: {send_resp} (est={est})")
    uo_hash = send_resp["result"]

    rcpt = None
    for _ in range(60):
        r = bundler.rpc_raw("eth_getUserOperationReceipt", uo_hash)
        if r.get("result") is not None:
            rcpt = r["result"]
            break
        time.sleep(0.25)
    assert rcpt is not None, f"timed out waiting for receipt of {label} ({uo_hash})"
    assert rcpt["success"] is True, f"{label} UserOp reverted: {rcpt}"
    tx_rcpt = rcpt["receipt"]
    return {
        "label": label,
        "stage": "included",
        "userOpHash": uo_hash,
        "packedBytes": pbytes,
        "canonicalLimit": MAX_CANONICAL_USEROP_BYTES,
        "exceedsCanonical8192": pbytes > MAX_CANONICAL_USEROP_BYTES,
        "estimate": est,
        "actualGasUsed": int(rcpt["actualGasUsed"], 16),
        "actualGasCost": int(rcpt["actualGasCost"], 16),
        "txHash": tx_rcpt["transactionHash"],
        "txGasUsed": int(tx_rcpt["gasUsed"], 16),
    }


def main() -> None:
    seed = "0x" + hashlib.sha256(b"part2-bundler-migration-seed").hexdigest()
    pk_hex = prover_req("public-key", {"seed": seed})["publicKey"]
    pk_bytes = raw(pk_hex)

    # Dummy valid-length 7,740-byte signature for eth_estimateUserOperationGas
    dummy_pq_sig = raw(prover_req("sign", {"seed": seed, "digest": "0x" + "11" * 32})["signature"])
    assert len(dummy_pq_sig) == 7740

    def sign_pq(digest: bytes) -> bytes:
        return raw(prover_req("sign", {"seed": seed, "digest": hx(digest)})["signature"])

    legacy_k = 0x1E6AC7
    extra_k = 0xE77A01
    bunker_k0 = 0xB00001
    bunker_k1 = 0xB00002
    dummy_ecdsa = sign_ecdsa(legacy_k, b"\xaa" * 32)

    with start_anvil() as (chain, anvil_port):
        chain.install_entrypoint()
        chain.rpc("anvil_setBalance", RECIPIENT, "0x1")

        # Deploy shared contracts
        verifier = chain.deploy("LeanSphincsVerifierUnrolled.sol/LeanSphincsVerifierUnrolled.json")
        mig_val = chain.deploy("MigrationValidator.sol/MigrationValidator.json")
        legacy_root = chain.deploy("MigrationTestHelpers.sol/LegacyECDSAValidator.json")
        legacy_extra = chain.deploy("MigrationTestHelpers.sol/LegacyECDSAValidator.json")
        legacy_exec = chain.deploy("MigrationTestHelpers.sol/LegacyExecutor.json")
        legacy_fb = chain.deploy("MigrationTestHelpers.sol/LegacyFallback.json")
        legacy_hook = chain.deploy("MigrationTestHelpers.sol/LegacyGlobalHook.json")

        kernel_impl = chain.deploy("KernelUUPS.sol/KernelUUPS.json", ["address"], [EP_ADDR])
        msa_impl = chain.deploy("ERC7579PortableMigration.t.sol/MSAAdvancedV09.json")
        bootstrap = chain.deploy("Bootstrap.sol/Bootstrap.json")

        erc7913_cred = raw(verifier) + pk_bytes
        execute_sel = keccak(text="execute(bytes32,bytes)")[:4]
        legacy_ping_sel = keccak(text="legacyPing()")[:4]

        def deploy_kernel_with_legacy() -> str:
            pkgs = [
                (1, legacy_root, raw(addr_of(legacy_k)), b""),
                (1, legacy_extra, raw(addr_of(extra_k)), execute_sel),
                (2, legacy_exec, b"", b""),
                (3, legacy_fb, b"", legacy_ping_sel + b"\x00"),
            ]
            init = fn_call("initialize", ["(uint256,address,bytes,bytes)[]"], [pkgs])
            acc = chain.deploy("ERC1967Proxy.sol/ERC1967Proxy.json", ["address", "bytes"], [kernel_impl, init])
            chain.rpc("anvil_setBalance", acc, hex(5 * 10**18))
            chain.deposit(acc)
            return acc

        def deploy_msa_with_legacy() -> str:
            cfg_t = "(address,bytes)"
            init_msa = chain.call(
                bootstrap,
                fn_call(
                    "_getInitMSACalldata",
                    [cfg_t + "[]", cfg_t + "[]", cfg_t, cfg_t + "[]"],
                    [
                        [(legacy_root, raw(addr_of(legacy_k)))],
                        [(legacy_exec, b"")],
                        (legacy_hook, b""),
                        [(legacy_fb, legacy_ping_sel + b"\x00")],
                    ],
                ),
                ["bytes"],
            )[0]
            init = fn_call("initializeAccount", ["bytes"], [init_msa])
            acc = chain.deploy("MSAProxy.sol/MSAProxy.json", ["address", "bytes"], [msa_impl, init])
            chain.rpc("anvil_setBalance", acc, hex(5 * 10**18))
            chain.deposit(acc)
            return acc

        def kernel_cutover_cd(acc: str, val_init_data: bytes) -> bytes:
            set_root_cd = fn_call(
                "setRoot",
                ["(uint256,address,bytes,bytes)[]", "bool", "bytes"],
                [[(1, mig_val, val_init_data, b"")], True, b""],
            )
            uninst_extra = fn_call(
                "uninstallModule", ["uint256", "address", "bytes"], [1, legacy_extra, encode(["bytes", "bytes"], [b"", b""])]
            )
            uninst_exec = fn_call(
                "uninstallModule", ["uint256", "address", "bytes"], [2, legacy_exec, encode(["bytes", "bytes"], [b"", b""])]
            )
            uninst_fb = fn_call(
                "uninstallModule",
                ["uint256", "address", "bytes"],
                [3, legacy_fb, encode(["bytes", "bytes"], [b"", legacy_ping_sel])],
            )
            calls = [(acc, 0, set_root_cd), (acc, 0, uninst_extra), (acc, 0, uninst_exec), (acc, 0, uninst_fb)]
            return fn_call("execute", ["bytes32", "bytes"], [BATCH_MODE, encode([CALLS_TYPE], [calls])])

        def msa_cutover_cd(acc: str, val_init_data: bytes) -> bytes:
            inst_mig = fn_call("installModule", ["uint256", "address", "bytes"], [1, mig_val, val_init_data])
            uninst_leg_val = fn_call(
                "uninstallModule",
                ["uint256", "address", "bytes"],
                [1, legacy_root, encode(["address", "bytes"], [mig_val, b""])],
            )
            uninst_exec = fn_call(
                "uninstallModule",
                ["uint256", "address", "bytes"],
                [2, legacy_exec, encode(["address", "bytes"], [SENTINEL, b""])],
            )
            uninst_fb = fn_call(
                "uninstallModule",
                ["uint256", "address", "bytes"],
                [3, legacy_fb, encode(["bytes4", "bytes"], [legacy_ping_sel, b""])],
            )
            uninst_hook = fn_call("uninstallModule", ["uint256", "address", "bytes"], [4, legacy_hook, b""])
            calls = [
                (acc, 0, inst_mig),
                (acc, 0, uninst_leg_val),
                (acc, 0, uninst_exec),
                (acc, 0, uninst_fb),
                (acc, 0, uninst_hook),
            ]
            return fn_call("execute", ["bytes32", "bytes"], [BATCH_MODE, encode([CALLS_TYPE], [calls])])

        def batch_transfer_cd() -> bytes:
            return fn_call("execute", ["bytes32", "bytes"], [BATCH_MODE, encode([CALLS_TYPE], [[(RECIPIENT, 1, b"")]])])

        def bunker_rot_cd(next_signer: str, calls: list[tuple[str, int, bytes]] = ()) -> bytes:
            return fn_call(
                "execute",
                ["bytes32", "bytes"],
                [BATCH_OPDATA_MODE, encode([CALLS_TYPE, "bytes"], [list(calls), raw(next_signer)])],
            )

        def bunker_to_pq_cd() -> bytes:
            return fn_call(
                "execute",
                ["bytes32", "bytes"],
                [BATCH_OPDATA_MODE, encode([CALLS_TYPE, "bytes"], [[], erc7913_cred])],
            )

        # Deploy 4 accounts: Kernel (Bunker->PQ, Direct->PQ) + MSA (Bunker->PQ, Direct->PQ)
        k_bunker = deploy_kernel_with_legacy()
        k_direct = deploy_kernel_with_legacy()
        m_bunker = deploy_msa_with_legacy()
        m_direct = deploy_msa_with_legacy()

        # Also deploy a read-only PQ probe account (or use k_direct once migrated) to test --safe-mode true!
        k_probe = deploy_kernel_with_legacy()
        # Migrate k_probe directly via EntryPoint? Better: deploy a fresh Kernel with MigrationValidator in PQ mode
        probe_init = fn_call("initialize", ["(uint256,address,bytes,bytes)[]"], [[(1, mig_val, erc7913_cred, b"")]])
        pq_probe_acc = chain.deploy("ERC1967Proxy.sol/ERC1967Proxy.json", ["address", "bytes"], [kernel_impl, probe_init])
        chain.rpc("anvil_setBalance", pq_probe_acc, hex(5 * 10**18))
        chain.deposit(pq_probe_acc)

        report: dict[str, Any] = {
            "chain": {"client": chain.client_version, "hardFork": "osaka", "chainId": chain.chain_id},
            "bundlerImage": ALTO_IMAGE,
            "entryPoint": EP_ADDR,
            "verifier": verifier,
            "migrationValidator": mig_val,
            "accounts": {
                "kernelBunker": k_bunker,
                "kernelDirect": k_direct,
                "msaBunker": m_bunker,
                "msaDirect": m_direct,
                "pqProbe": pq_probe_acc,
            },
            "canonicalSafeModeProbe": {},
            "pqEnabledFlows": {},
            "securityChecks": {},
        }

        # ------------------------------------------------------------------
        # Phase A: Test canonical --safe-mode true Alto on the 8,512B PQ op
        # ------------------------------------------------------------------
        with start_alto(anvil_port, safe_mode=True, supports_eip7623=True, tag="safe") as (safe_bundler, _):
            probe_cd = batch_transfer_cd()
            probe_nonce = chain.get_nonce(pq_probe_acc, 0)
            gas_price = int(chain.rpc("eth_gasPrice"), 16)
            probe_op = {
                "sender": pq_probe_acc,
                "nonce": hex(probe_nonce),
                "callData": hx(probe_cd),
                "callGasLimit": hex(200_000),
                "verificationGasLimit": hex(450_000),
                "preVerificationGas": hex(400_000),
                "maxFeePerGas": hex(max(gas_price * 3, 3 * GWEI)),
                "maxPriorityFeePerGas": hex(max(gas_price, GWEI)),
                "signature": hx(dummy_pq_sig),
            }
            est_safe = safe_bundler.rpc_raw("eth_estimateUserOperationGas", probe_op, EP_ADDR)
            # Also try eth_sendUserOperation with a real PQ signature!
            if "result" in est_safe:
                e = est_safe["result"]
                probe_op["callGasLimit"] = hex(max(int(e["callGasLimit"], 16) + 50_000, 120_000))
                probe_op["verificationGasLimit"] = hex(max(int(e["verificationGasLimit"], 16) + 50_000, 150_000))
                probe_op["preVerificationGas"] = hex(int(e["preVerificationGas"], 16) + 20_000)
            probe_hash = chain.get_user_op_hash(probe_op)
            probe_op["signature"] = hx(sign_pq(probe_hash))
            send_safe = safe_bundler.rpc_raw("eth_sendUserOperation", probe_op, EP_ADDR)
            rcpt_safe = None
            if "result" in send_safe:
                for _ in range(40):
                    r = safe_bundler.rpc_raw("eth_getUserOperationReceipt", send_safe["result"])
                    if r.get("result") is not None:
                        rcpt_safe = r["result"]
                        break
                    time.sleep(0.25)
            report["canonicalSafeModeProbe"] = {
                "safeModeFlag": True,
                "packedBytes": packed_userop_size(probe_op),
                "erc7562Lim010Limit": MAX_CANONICAL_USEROP_BYTES,
                "exceedsErc7562Lim010": packed_userop_size(probe_op) > MAX_CANONICAL_USEROP_BYTES,
                "estimateResponse": est_safe,
                "sendResponse": send_safe,
                "receiptIncluded": rcpt_safe is not None and rcpt_safe.get("success") is True,
                "receiptTxGasUsed": int(rcpt_safe["receipt"]["gasUsed"], 16) if rcpt_safe else None,
            }

        # ------------------------------------------------------------------
        # Phase B: PQ-enabled Alto (--safe-mode false --supports-eip7623 true)
        # ------------------------------------------------------------------
        with start_alto(anvil_port, safe_mode=False, supports_eip7623=True, tag="pq") as (pq_bundler, _):
            # 1) Kernel v4: Legacy -> Bunker -> leanSPHINCS
            k_b_steps: list[dict[str, Any]] = []
            # 1a. Legacy -> Bunker
            k_b_steps.append(
                submit_via_bundler(
                    chain,
                    pq_bundler,
                    k_bunker,
                    chain.get_nonce(k_bunker, 0),
                    kernel_cutover_cd(k_bunker, raw(addr_of(bunker_k0))),
                    dummy_ecdsa,
                    lambda h: sign_ecdsa(legacy_k, h),
                    "kernel_legacy_to_bunker",
                )
            )
            # 1b. Bunker rotation + addSignedHash (valid across migration + one we'll revoke)
            msg_survive = keccak(text="bunker-1271-survives-migration")
            msg_revoke = keccak(text="bunker-1271-revoked")
            msg_expired = keccak(text="bunker-1271-expired")
            add_calls = [
                (mig_val, 0, fn_call("addSignedHash", ["bytes32", "uint48"], [msg_survive, 1_900_000_000])),
                (mig_val, 0, fn_call("addSignedHash", ["bytes32", "uint48"], [msg_revoke, 1_900_000_000])),
                (mig_val, 0, fn_call("removeSignedHash", ["bytes32"], [msg_revoke])),
            ]
            k_b_steps.append(
                submit_via_bundler(
                    chain,
                    pq_bundler,
                    k_bunker,
                    chain.get_nonce(k_bunker, 0),
                    bunker_rot_cd(addr_of(bunker_k1), add_calls),
                    dummy_ecdsa,
                    lambda h: sign_ecdsa(bunker_k0, h),
                    "kernel_bunker_rotate_and_1271_setup",
                )
            )

            # Check ERC-1271 in Bunker mode through real Kernel v4 routing!
            # Kernel v4 isValidSignature wraps with EIP-712 Kernel(bytes32 hash) and expects sig prefixed with vId (0x01 || mig_val) or empty prefix?
            # Check how Kernel v4 routes root validator isValidSignature: signature = 0x00 || innerSig (for root validator) or validatorId(21B) || innerSig!
            # Actually in Kernel v4: if signature starts with 21-byte vId (0x01 || mig_val), Kernel routes to that validator!
            k_vid = b"\x00"
            k_survive_digest = kernel_v4_1271_digest(k_bunker, chain.chain_id, msg_survive)
            # Wait: MigrationValidator stores `addSignedHash(hash)` where `hash` is the digest passed to `isValidSignatureWithSender`!
            # Let's check what hash Kernel passes to MigrationValidator: Kernel passes `_toWrappedHash(hash)` = kernel_v4_1271_digest!
            # So approve the wrapped digest too in a quick rotation, OR test directly! Let's approve the wrapped digest right now!
            k_bunker_k2 = 0xB00003
            now_ts = int(chain.rpc("eth_getBlockByNumber", "latest", False)["timestamp"], 16)
            add_wrapped = [
                (mig_val, 0, fn_call("addSignedHash", ["bytes32", "uint48"], [k_survive_digest, now_ts + 3600])),
                (mig_val, 0, fn_call("addSignedHash", ["bytes32", "uint48"], [kernel_v4_1271_digest(k_bunker, chain.chain_id, msg_expired), now_ts + 300])),
            ]
            k_b_steps.append(
                submit_via_bundler(
                    chain,
                    pq_bundler,
                    k_bunker,
                    chain.get_nonce(k_bunker, 0),
                    bunker_rot_cd(addr_of(k_bunker_k2), add_wrapped),
                    dummy_ecdsa,
                    lambda h: sign_ecdsa(bunker_k1, h),
                    "kernel_bunker_rotate_approve_1271",
                )
            )
            k_1271_bunker_approved = chain.call_raw(
                k_bunker, fn_call("isValidSignature", ["bytes32", "bytes"], [msg_survive, k_vid])
            )[:10]
            k_1271_bunker_raw_ecdsa = chain.call_raw(
                k_bunker,
                fn_call(
                    "isValidSignature",
                    ["bytes32", "bytes"],
                    [msg_revoke, k_vid + sign_ecdsa(k_bunker_k2, kernel_v4_1271_digest(k_bunker, chain.chain_id, msg_revoke))],
                ),
            )[:10]

            # 1c. Wallet pre-flight PQ submission check BEFORE irreversible Bunker -> PQ cutover:
            # Verify bundler accepts eth_estimateUserOperationGas for a 7,740B PQ op (e.g. via pq_probe_acc or state-override).
            preflight_op = {
                "sender": pq_probe_acc,
                "nonce": hex(chain.get_nonce(pq_probe_acc, 0)),
                "callData": hx(batch_transfer_cd()),
                "callGasLimit": hex(200_000),
                "verificationGasLimit": hex(450_000),
                "preVerificationGas": hex(400_000),
                "maxFeePerGas": hex(3 * GWEI),
                "maxPriorityFeePerGas": hex(GWEI),
                "signature": hx(dummy_pq_sig),
            }
            preflight_est = pq_bundler.rpc_raw("eth_estimateUserOperationGas", preflight_op, EP_ADDR)
            assert "result" in preflight_est, f"PQ bundler preflight failed: {preflight_est}"

            # 1d. Dedicated terminal Bunker -> leanSPHINCS
            k_b_steps.append(
                submit_via_bundler(
                    chain,
                    pq_bundler,
                    k_bunker,
                    chain.get_nonce(k_bunker, 0),
                    bunker_to_pq_cd(),
                    dummy_ecdsa,
                    lambda h: sign_ecdsa(k_bunker_k2, h),
                    "kernel_bunker_to_pq",
                )
            )

            # 1e. First ordinary PQ transfer after cutover!
            bal_before = chain.balance(RECIPIENT)
            step = submit_via_bundler(
                chain,
                pq_bundler,
                k_bunker,
                chain.get_nonce(k_bunker, 0),
                batch_transfer_cd(),
                dummy_pq_sig,
                sign_pq,
                "kernel_first_pq_transfer_after_bunker",
            )
            assert step["stage"] == "included", f"kernel PQ transfer failed: {json.dumps(step, indent=2)}\nprev steps: {json.dumps(k_b_steps, indent=2)}"
            k_b_steps.append(step)
            assert chain.balance(RECIPIENT) == bal_before + 1

            # Verify post-PQ ERC-1271 + retired authorities on Kernel
            msg_pq_1271 = keccak(text="kernel-pq-1271-message")
            k_pq_1271_digest = kernel_v4_1271_digest(k_bunker, chain.chain_id, msg_pq_1271)
            k_1271_pq_valid = chain.call_raw(
                k_bunker,
                fn_call("isValidSignature", ["bytes32", "bytes"], [msg_pq_1271, k_vid + sign_pq(k_pq_1271_digest)]),
            )[:10]
            k_1271_pq_surviving_hash = chain.call_raw(
                k_bunker, fn_call("isValidSignature", ["bytes32", "bytes"], [msg_survive, k_vid])
            )[:10]
            k_1271_pq_old_ecdsa = chain.call_raw(
                k_bunker,
                fn_call("isValidSignature", ["bytes32", "bytes"], [msg_pq_1271, k_vid + sign_ecdsa(k_bunker_k2, k_pq_1271_digest)]),
            )[:10]

            # Verify retired ECDSA UserOp is rejected by bundler!
            retired_op = {
                "sender": k_bunker,
                "nonce": hex(chain.get_nonce(k_bunker, 0)),
                "callData": hx(batch_transfer_cd()),
                "callGasLimit": hex(200_000),
                "verificationGasLimit": hex(200_000),
                "preVerificationGas": hex(100_000),
                "maxFeePerGas": hex(3 * GWEI),
                "maxPriorityFeePerGas": hex(GWEI),
                "signature": hx(dummy_ecdsa),
            }
            retired_op["signature"] = hx(sign_ecdsa(k_bunker_k2, chain.get_user_op_hash(retired_op)))
            k_retired_bunker_resp = pq_bundler.rpc_raw("eth_sendUserOperation", retired_op, EP_ADDR)
            assert "error" in k_retired_bunker_resp, "retired Bunker ECDSA should be rejected!"

            # Check legacy modules uninstalled on k_bunker
            k_leg_root_installed = chain.call(k_bunker, fn_call("isModuleInstalled", ["uint256", "address", "bytes"], [1, legacy_root, b""]), ["bool"])[0]
            k_leg_extra_installed = chain.call(k_bunker, fn_call("isModuleInstalled", ["uint256", "address", "bytes"], [1, legacy_extra, b""]), ["bool"])[0]
            k_leg_exec_installed = chain.call(k_bunker, fn_call("isModuleInstalled", ["uint256", "address", "bytes"], [2, legacy_exec, b""]), ["bool"])[0]
            k_leg_fb_installed = chain.call(k_bunker, fn_call("isModuleInstalled", ["uint256", "address", "bytes"], [3, legacy_fb, legacy_ping_sel]), ["bool"])[0]

            # 2) Kernel v4: Legacy -> leanSPHINCS directly
            k_d_steps: list[dict[str, Any]] = []
            k_d_steps.append(
                submit_via_bundler(
                    chain,
                    pq_bundler,
                    k_direct,
                    chain.get_nonce(k_direct, 0),
                    kernel_cutover_cd(k_direct, erc7913_cred),
                    dummy_ecdsa,
                    lambda h: sign_ecdsa(legacy_k, h),
                    "kernel_legacy_to_pq_direct",
                )
            )
            bal_before = chain.balance(RECIPIENT)
            k_d_steps.append(
                submit_via_bundler(
                    chain,
                    pq_bundler,
                    k_direct,
                    chain.get_nonce(k_direct, 0),
                    batch_transfer_cd(),
                    dummy_pq_sig,
                    sign_pq,
                    "kernel_first_pq_transfer_direct",
                )
            )
            assert chain.balance(RECIPIENT) == bal_before + 1

            # 3) Portable MSAAdvancedV09: Legacy -> Bunker -> leanSPHINCS
            m_b_steps: list[dict[str, Any]] = []
            msa_leg_key = int(legacy_root, 16) << 32
            msa_mig_key = int(mig_val, 16) << 32
            m_b_steps.append(
                submit_via_bundler(
                    chain,
                    pq_bundler,
                    m_bunker,
                    chain.get_nonce(m_bunker, msa_leg_key),
                    msa_cutover_cd(m_bunker, raw(addr_of(bunker_k0))),
                    dummy_ecdsa,
                    lambda h: sign_ecdsa(legacy_k, h),
                    "msa_legacy_to_bunker",
                )
            )
            m_b_steps.append(
                submit_via_bundler(
                    chain,
                    pq_bundler,
                    m_bunker,
                    chain.get_nonce(m_bunker, msa_mig_key),
                    bunker_rot_cd(
                        addr_of(bunker_k1),
                        [(mig_val, 0, fn_call("addSignedHash", ["bytes32", "uint48"], [msg_survive, 1_900_000_000]))],
                    ),
                    dummy_ecdsa,
                    lambda h: sign_ecdsa(bunker_k0, h),
                    "msa_bunker_rotate",
                )
            )
            # MSA ERC-1271 prefix is 20-byte validator address (no type byte)
            m_1271_bunker_approved = chain.call_raw(
                m_bunker, fn_call("isValidSignature", ["bytes32", "bytes"], [msg_survive, raw(mig_val)])
            )[:10]
            m_1271_bunker_raw_ecdsa = chain.call_raw(
                m_bunker,
                fn_call("isValidSignature", ["bytes32", "bytes"], [msg_revoke, raw(mig_val) + sign_ecdsa(bunker_k1, msg_revoke)]),
            )[:10]

            m_b_steps.append(
                submit_via_bundler(
                    chain,
                    pq_bundler,
                    m_bunker,
                    chain.get_nonce(m_bunker, msa_mig_key),
                    bunker_to_pq_cd(),
                    dummy_ecdsa,
                    lambda h: sign_ecdsa(bunker_k1, h),
                    "msa_bunker_to_pq",
                )
            )
            bal_before = chain.balance(RECIPIENT)
            m_b_steps.append(
                submit_via_bundler(
                    chain,
                    pq_bundler,
                    m_bunker,
                    chain.get_nonce(m_bunker, msa_mig_key),
                    batch_transfer_cd(),
                    dummy_pq_sig,
                    sign_pq,
                    "msa_first_pq_transfer_after_bunker",
                )
            )
            assert chain.balance(RECIPIENT) == bal_before + 1

            m_1271_pq_valid = chain.call_raw(
                m_bunker, fn_call("isValidSignature", ["bytes32", "bytes"], [msg_pq_1271, raw(mig_val) + sign_pq(msg_pq_1271)])
            )[:10]
            m_1271_pq_surviving = chain.call_raw(
                m_bunker, fn_call("isValidSignature", ["bytes32", "bytes"], [msg_survive, raw(mig_val)])
            )[:10]
            m_1271_pq_old_ecdsa = chain.call_raw(
                m_bunker,
                fn_call("isValidSignature", ["bytes32", "bytes"], [msg_pq_1271, raw(mig_val) + sign_ecdsa(bunker_k1, msg_pq_1271)]),
            )[:10]

            m_leg_val_installed = chain.call(m_bunker, fn_call("isModuleInstalled", ["uint256", "address", "bytes"], [1, legacy_root, b""]), ["bool"])[0]
            m_leg_exec_installed = chain.call(m_bunker, fn_call("isModuleInstalled", ["uint256", "address", "bytes"], [2, legacy_exec, b""]), ["bool"])[0]
            m_leg_fb_installed = chain.call(
                m_bunker,
                fn_call("isModuleInstalled", ["uint256", "address", "bytes"], [3, legacy_fb, encode(["bytes4"], [legacy_ping_sel])]),
                ["bool"],
            )[0]
            m_leg_hook_installed = chain.call(m_bunker, fn_call("isModuleInstalled", ["uint256", "address", "bytes"], [4, legacy_hook, b""]), ["bool"])[0]

            # 4) Portable MSAAdvancedV09: Legacy -> leanSPHINCS directly
            m_d_steps: list[dict[str, Any]] = []
            m_d_steps.append(
                submit_via_bundler(
                    chain,
                    pq_bundler,
                    m_direct,
                    chain.get_nonce(m_direct, msa_leg_key),
                    msa_cutover_cd(m_direct, erc7913_cred),
                    dummy_ecdsa,
                    lambda h: sign_ecdsa(legacy_k, h),
                    "msa_legacy_to_pq_direct",
                )
            )
            bal_before = chain.balance(RECIPIENT)
            m_d_steps.append(
                submit_via_bundler(
                    chain,
                    pq_bundler,
                    m_direct,
                    chain.get_nonce(m_direct, msa_mig_key),
                    batch_transfer_cd(),
                    dummy_pq_sig,
                    sign_pq,
                    "msa_first_pq_transfer_direct",
                )
            )
            assert chain.balance(RECIPIENT) == bal_before + 1

            report["pqEnabledFlows"] = {
                "preflightEstimate": preflight_est,
                "kernelLegacyBunkerPQ": k_b_steps,
                "kernelLegacyDirectPQ": k_d_steps,
                "msaLegacyBunkerPQ": m_b_steps,
                "msaLegacyDirectPQ": m_d_steps,
            }
            report["securityChecks"] = {
                "kernel": {
                    "legacyRootStillInstalled": k_leg_root_installed,
                    "legacyExtraStillInstalled": k_leg_extra_installed,
                    "legacyExecutorStillInstalled": k_leg_exec_installed,
                    "legacyFallbackStillInstalled": k_leg_fb_installed,
                    "retiredBunkerUserOpRejected": "error" in k_retired_bunker_resp,
                    "retiredBunkerError": k_retired_bunker_resp.get("error"),
                    "erc1271BunkerApproved": k_1271_bunker_approved,
                    "erc1271BunkerRawEcdsa": k_1271_bunker_raw_ecdsa,
                    "erc1271PqValidSig": k_1271_pq_valid,
                    "erc1271PqSurvivingHash": k_1271_pq_surviving_hash,
                    "erc1271PqOldEcdsa": k_1271_pq_old_ecdsa,
                },
                "msa": {
                    "legacyValidatorStillInstalled": m_leg_val_installed,
                    "legacyExecutorStillInstalled": m_leg_exec_installed,
                    "legacyFallbackStillInstalled": m_leg_fb_installed,
                    "legacyHookStillInstalled": m_leg_hook_installed,
                    "erc1271BunkerApproved": m_1271_bunker_approved,
                    "erc1271BunkerRawEcdsa": m_1271_bunker_raw_ecdsa,
                    "erc1271PqValidSig": m_1271_pq_valid,
                    "erc1271PqSurvivingHash": m_1271_pq_surviving,
                    "erc1271PqOldEcdsa": m_1271_pq_old_ecdsa,
                },
            }

    out_path = ROOT / "reports" / "part2_bundler.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2) + "\n")

    print("=== PART 2 BUNDLER SUMMARY ===")
    sp = report["canonicalSafeModeProbe"]
    print(
        f"SAFE-MODE PROBE: packed={sp['packedBytes']}B (LIM-010={sp['erc7562Lim010Limit']}B) "
        f"estErr={'error' in sp['estimateResponse']} sendErr={'error' in sp['sendResponse']} "
        f"included={sp['receiptIncluded']}"
    )
    if "error" in sp["estimateResponse"]:
        print("  est error:", sp["estimateResponse"]["error"])
    if "error" in sp["sendResponse"]:
        print("  send error:", sp["sendResponse"]["error"])
    for flow, steps in report["pqEnabledFlows"].items():
        if flow == "preflightEstimate":
            continue
        print(f"FLOW {flow}:")
        for s in steps:
            print(
                f"  {s['label']:40s} stage={s['stage']} packed={s['packedBytes']}B "
                f"txGas={s.get('txGasUsed')} actualGas={s.get('actualGasUsed')}"
            )
    print("SECURITY CHECKS:", json.dumps(report["securityChecks"], indent=2))


if __name__ == "__main__":
    main()
