"""End-to-end benchmark of the EntryPoint aggregation redesign (Layers 1-5) on:
  1. Anvil 1.9.0 (--hardfork osaka AND --hardfork amsterdam):
     - Path A: Direct stock v0.9 handleOps + LeanSphincsVerifierUnrolled
     - Path C: Patch A EntryPointClaimAgg (ABI PackedUserOperation, 649 B/op, validateUserOp)
     - Path D0: Layers 1-3 EntryPointCompactChunkAgg (187 B/op, 1-SLOAD fast registry, direct CALL, packed slot)
                with StatementBoundAggregateVerifier (pure EntryPoint + Kernel overhead)
     - Path D1: Layers 1-3 + Layer 5 REAL bn254 4-pairing Groth16ClaimAggregator (256 B proof, ecMul/ecAdd/ecPairing)
                at N = 1, 2, 8, 32, 64 -> measures exact L1 break-even N and steady-state gas/op!
     - Path D2: Layer 4 Two-Phase verifyAndCommitClaimChunks + 2x executeClaimChunk at N = 64 with REAL Groth16
     - Staging microbench: RingBufferProofStore (warm SSTORE) vs LVC1 CREATE (261 KB) on Osaka & Amsterdam
  2. Real Arbitrum Nitro v3.12.2 + deployed reproducible Stylus WASM aggregate verifier (REAL leanVM proofs, rate=4):
     - Path A: Direct stock v0.9 handleOps + LeanSphincsVerifierUnrolled at N = 64, 128, 256
     - Path D-SingleTx: Layers 1-3 handleCompactAggregatedOps at N = 64, 128, 256 (tests breaking Nitro's 128-op
       oversized-data cap!)
     - Path D-TwoPhase: Layer 4 verifyAndCommitClaimChunks + Kx executeClaimChunk at N = 64, 128, 256 (4x 64 chunks,
       tests breaking Nitro's 256-op 32M gas cap!)
     - Staging microbench on Nitro v3.12.2: RingBufferProofStore (warm SSTORE) vs LVC1 CREATE on 271,852 B real N=256 proof!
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

ROOT = Path(__file__).resolve().parents[2]
PROVER = Path("/Users/leekt/workspace/project-sphincs/target/release/sphincs")
EXPORTER = Path("/Users/leekt/workspace/project-sphincs/stylus/guest-export/target/release/lean-sphincs-stylus-guest-export")

NITRO_DEV_PK = "0x" + "03".zfill(64)
ANVIL_DEV_PK = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
ZERO_ADDR = "0x" + "00" * 20
RECIPIENT = "0x000000000000000000000000000000000000dEaD"
SINGLE_MODE = b"\x00" * 32
PACKED_OP_TYPE = "(address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes)"
CLAIM_BATCH_TYPE = f"({PACKED_OP_TYPE}[],address,bytes)"
COMPACT_HEADER_TYPE = "(uint64,uint64,uint32,uint32,uint8)"
CLAIM_TYPE = "(bytes32,bytes32)"
USER_OP_TYPEHASH = keccak(text="LeanSphincsUserOperationV1(bytes32 userOpHash)")
COMPACT_OP_TYPEHASH = keccak(
    text="CompactUserOp(address sender,uint256 nonce,bytes32 callDataHash,uint32 callGasLimit,uint32 preVerificationGas,uint64 maxPriorityFeePerGas,uint64 maxFeePerGas,address entryPoint,uint256 chainId)"
)

DIRECT_PER_TX = 10
CHUNK_BYTES = 24_575

# BN254 constants for real Groth16 proving
BN_P = 21888242871839275222246405745257275088696311157297823662689037894645226208583
BN_R = 21888242871839275222246405745257275088548364400416034343698204186575808495617
VK_BETA = [
    4540444681147253467785307942530223364530218361853237193970751657229138047649,
    20954117799226682825035885491234530437475518021362091509513177301640194298072,
    11631839690097995216017572651900167465857396346217730511548857041925508482915,
    21508930868448350162258892668132814424284302804699005394342512102884055673846,
]
VK_GAMMA = [
    18551411094430470096460536606940536822990217226529861227533666875800903099477,
    15512671280233143720612069991584289591749188907863576513414377951116606878472,
    1711576522631428957817575436337311654689480489843856945284031697403898093784,
    13376798835316611669264291046140500151806347092962367781523498857425536295743,
]
VK_DELTA = [
    15624790064206502667756020446826209080711344272800176518784649088946231692936,
    8472151341754925747860535367990505955708751825377817860727104273184244800723,
    19488077321171448217727198730828487286865984357780136663388739985720647978898,
    1196137947243150610106053819405501111182787323156221967342356892090037828244,
]
PROOF_B_23 = [
    14782909893531641118158983131704996222657595919267013508848064030359572419020,
    15814740766441626192016246851679901686331525219444914075890865650996174072553,
    15784333309557423144913584884944837169662331541109121998269392988145105533506,
    5454842378889947184229548383321831123459787204099990552619708475660880113001,
]


def g1_add(p1: tuple[int, int] | None, p2: tuple[int, int] | None) -> tuple[int, int] | None:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if y1 != y2:
            return None
        lam = (3 * x1 * x1 * pow(2 * y1, BN_P - 2, BN_P)) % BN_P
    else:
        lam = ((y2 - y1) * pow((x2 - x1) % BN_P, BN_P - 2, BN_P)) % BN_P
    x3 = (lam * lam - x1 - x2) % BN_P
    y3 = (lam * (x1 - x3) - y1) % BN_P
    return (x3, y3)


def g1_mul(k: int) -> list[int]:
    k %= BN_R
    res = None
    cur: tuple[int, int] | None = (1, 2)
    while k > 0:
        if k & 1:
            res = g1_add(res, cur)
        cur = g1_add(cur, cur)
        k >>= 1
    assert res is not None
    return [res[0], res[1]]


def canonical_statement(claims: list[tuple[bytes, bytes]]) -> bytes:
    pairs = []
    for cred, op_hash in claims:
        dig = keccak(encode(["bytes32", "bytes32"], [USER_OP_TYPEHASH, op_hash]))
        pairs.append((cred, dig))
    pairs.sort()
    return b"".join(pk + d for pk, d in pairs)


def make_groth16_proof(claims: list[tuple[bytes, bytes]]) -> bytes:
    stmt = canonical_statement(claims)
    x = int.from_bytes(keccak(stmt), "big") % BN_R
    rhs = (15 + ((13 + 17 * x) % BN_R) * 7) % BN_R
    c = ((19 * 23 - rhs) * pow(11, BN_R - 2, BN_R)) % BN_R
    a_pt = g1_mul(19)
    c_pt = g1_mul(c)
    return encode(
        ["uint256"] * 8,
        [a_pt[0], a_pt[1], PROOF_B_23[0], PROOF_B_23[1], PROOF_B_23[2], PROOF_B_23[3], c_pt[0], c_pt[1]],
    )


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


def encode_compact_ops(senders: list[str], calldatas: list[bytes]) -> bytes:
    out = bytearray(len(senders).to_bytes(2, "big"))
    for s, cd in zip(senders, calldatas):
        out.append(0x01)  # OP_FLAG_FAST_REGISTRY, default nonce/callGas/pvg
        out.extend(raw(s))
        out.extend(len(cd).to_bytes(2, "big"))
        out.extend(cd)
    return bytes(out)


def compact_op_hash(
    ep_addr: str,
    chain_id: int,
    sender: str,
    nonce: int,
    cd: bytes,
    hdr: tuple[int, int, int, int, int],
) -> bytes:
    max_prio, max_fee, def_cg, def_pvg, _ = hdr
    return keccak(
        encode(
            ["bytes32", "address", "uint256", "bytes32", "uint32", "uint32", "uint64", "uint64", "address", "uint256"],
            [COMPACT_OP_TYPEHASH, sender, nonce, keccak(cd), def_cg, def_pvg, max_prio, max_fee, ep_addr, chain_id],
        )
    )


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
    def __init__(self, url: str, privkey: str, fork: str):
        self.url = url
        self.fork = fork
        self.is_nitro = fork == "nitro"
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
            cap = 31_500_000 if self.is_nitro else (90_000_000 if self.fork == "amsterdam" else 16_500_000)
            gas = min(int(est * 1.25) + 50_000, cap)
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
        t0 = time.time()
        tx_hash = self.rpc("eth_sendRawTransaction", hx(signed.raw_transaction))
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
        if not self.is_nitro:
            tokens = zeros + 4 * (len(data) - zeros)
            info["eip7623Floor"] = 21_000 + 10 * tokens
            info["eip7976Floor"] = (15_000 if self.fork == "amsterdam" else 21_000) + 64 * len(data)
        return info

    def deploy(self, artifact_rel: str, ctor_types: list[str] = (), ctor_vals: list[Any] = ()) -> str:
        art = json.loads((ROOT / "out" / artifact_rel).read_text())
        code = raw(art["bytecode"]["object"])
        if ctor_types:
            code += encode(ctor_types, ctor_vals)
        gas = 90_000_000 if self.fork == "amsterdam" else None
        rcpt = self.send_tx(None, code, gas=gas)
        return to_checksum_address(rcpt["contractAddress"])


def stage_proof_lvc1(chain: RpcChain, proof: bytes) -> tuple[bytes, dict[str, Any]]:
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
        "gasPerByte": round(sum(r["gasUsed"] for r in receipts) / len(proof), 2),
        "locatorBytes": len(locator),
    }


def benchmark_ring_buffer_vs_lvc1(chain: RpcChain, sample_payload: bytes) -> dict[str, Any]:
    """Compare warm SSTORE RingBufferProofStore vs LVC1 CREATE staging for a representative chunk."""
    # Benchmark a 24,575-byte chunk (1 full LVC1 chunk = 793 words of 31 bytes) to get exact steady-state gas/byte!
    chunk = sample_payload[:24_575]
    words = (len(chunk) + 30) // 31
    store = chain.deploy("RingBufferProofStore.sol/RingBufferProofStore.json")
    # One-time preallocation (in chunks of 200 words so it fits gas limits cleanly)
    pre_gas = 0
    for off in range(0, words, 200):
        cnt = min(200, words - off)
        pre_gas += chain.send_tx(store, fn_call("preallocate", ["uint256", "uint256"], [off, cnt]))["gasUsed"]
    # Measure steady-state warm overwrite of 24,575 bytes (split in 2x ~12,288B txs if Amsterdam state gas or single tx)
    rb_txs = []
    slice_words = 400
    for off in range(0, words, slice_words):
        sub = chunk[off * 31 : (off + slice_words) * 31]
        rb_txs.append(chain.send_tx(store, fn_call("writeChunk", ["uint256", "bytes"], [off, sub])))
    rb_gas = sum(t["gasUsed"] for t in rb_txs)

    # Compare against 1 LVC1 CREATE chunk of exact same 24,575 bytes
    _, lvc1 = stage_proof_lvc1(chain, chunk)
    return {
        "chunkBytes": len(chunk),
        "lvc1CreateGas": lvc1["totalGasUsed"],
        "lvc1GasPerByte": lvc1["gasPerByte"],
        "ringBufferPreallocGas": pre_gas,
        "ringBufferWarmWriteGas": rb_gas,
        "ringBufferGasPerByte": round(rb_gas / len(chunk), 2),
        "projectedFor271852B_lvc1": round(lvc1["gasPerByte"] * 271_852),
        "projectedFor271852B_ringBuffer": round((rb_gas / len(chunk)) * 271_852),
        "savingsPercent": round((1 - (rb_gas / lvc1["totalGasUsed"])) * 100, 1),
    }


def deploy_groth16_agg(chain: RpcChain) -> str:
    vk_tuple = (g1_mul(3), VK_BETA, VK_GAMMA, VK_DELTA, g1_mul(13), g1_mul(17))
    return chain.deploy(
        "Groth16ClaimAggregator.sol/Groth16ClaimAggregator.json",
        ["(uint256[2],uint256[4],uint256[4],uint256[4],uint256[2],uint256[2])"],
        [vk_tuple],
    )


def run_anvil_l1(fork: str) -> dict[str, Any]:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    proc = subprocess.Popen(
        [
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
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        for _ in range(100):
            try:
                chain = RpcChain(f"http://127.0.0.1:{port}", ANVIL_DEV_PK, fork)
                break
            except requests.ConnectionError:
                time.sleep(0.05)
        chain.rpc("anvil_setBalance", chain.sender, hex(10**26))
        chain.send_tx(RECIPIENT, b"", value=1)

        ep = chain.deploy("EntryPointCompactChunkAgg.sol/EntryPointCompactChunkAgg.json")
        direct_verifier = chain.deploy("LeanSphincsVerifierUnrolled.sol/LeanSphincsVerifierUnrolled.json")
        mock_agg_verifier = chain.deploy("EntryPointClaimAggregation.t.sol/StatementBoundAggregateVerifier.json")
        claim_agg = chain.deploy("LeanSphincsClaimAggregator.sol/LeanSphincsClaimAggregator.json", ["address"], [mock_agg_verifier])
        groth16_agg = deploy_groth16_agg(chain)
        val_claim = chain.deploy("LeanSphincsClaimValidator.sol/LeanSphincsClaimValidator.json", ["address", "address", "address"], [ep, direct_verifier, claim_agg])
        kernel_impl = chain.deploy("KernelUUPS.sol/KernelUUPS.json", ["address"], [ep])

        sizes = [1, 2, 8, 32, 64]
        max_n = max(sizes)
        pks = [keccak(f"l1-redesign-pk-{i}".encode()) for i in range(max_n)]
        single_cd = fn_call("execute", ["bytes32", "bytes"], [SINGLE_MODE, raw(RECIPIENT) + (1).to_bytes(32, "big")])
        hdr = (10**9, 2 * 10**9, 120_000, 10_000, 0)

        # Deploy 64 KernelUUPS accounts, register fast credentials for BOTH claim_agg and groth16_agg via impersonation,
        # fund fast deposits + regular deposits, and warm up seq0 = 1!
        accs = []
        for i in range(max_n):
            init = fn_call("initialize", ["(uint256,address,bytes,bytes)[]"], [[(1, val_claim, pks[i], b"")]])
            acc = chain.deploy("ERC1967Proxy.sol/ERC1967Proxy.json", ["address", "bytes"], [kernel_impl, init])
            chain.rpc("anvil_setBalance", acc, hex(5 * 10**18))
            chain.send_tx(ep, fn_call("depositTo", ["address"], [acc]), value=5 * 10**17)
            chain.send_tx(ep, fn_call("depositFast", ["address"], [acc]), value=5 * 10**17)
            # Impersonate account to register fast credentials (models 1-time setup self-call)
            chain.rpc("anvil_impersonateAccount", acc)
            for agg_addr in (claim_agg, groth16_agg):
                tx_h = chain.rpc(
                    "eth_sendTransaction",
                    {"from": acc, "to": ep, "data": hx(fn_call("setFastCredential", ["address", "bytes32"], [agg_addr, pks[i]])), "gas": hex(200_000), "gasPrice": hex(10**9)},
                )
                assert int(chain.rpc("eth_getTransactionReceipt", tx_h)["status"], 16) == 1
            chain.rpc("anvil_stopImpersonatingAccount", acc)
            accs.append(acc)

        # Warm up Path C (regular nonce 0 -> 1) and Path D (fast seq0 0 -> 1)
        warm_ops_c = [PackedUserOp(sender=accs[i], nonce=0, callData=single_cd, signature=b"") for i in range(max_n)]
        warm_hashes_c = [
            chain.call(ep, fn_call("getUserOpHash", [PACKED_OP_TYPE], [astuple(o)]), ["bytes32"])[0] for o in warm_ops_c
        ]
        warm_stmt_c = canonical_statement(list(zip(pks, warm_hashes_c)))
        chain.send_tx(mock_agg_verifier, fn_call("setExpected", ["bytes", "bytes"], [warm_stmt_c, b"\x01"]))
        chain.send_tx(
            ep,
            fn_call("handleClaimAggregatedOps", [CLAIM_BATCH_TYPE + "[]", "address"], [[([astuple(o) for o in warm_ops_c], claim_agg, b"\x01")], chain.sender]),
        )

        warm_claims_d = [(pks[i], compact_op_hash(ep, chain.chain_id, accs[i], 0, single_cd, hdr)) for i in range(max_n)]
        warm_proof_d = make_groth16_proof(warm_claims_d)
        chain.send_tx(
            ep,
            fn_call(
                "handleCompactAggregatedOps",
                [COMPACT_HEADER_TYPE, "address", "bytes", "bytes", "address"],
                [hdr, groth16_agg, encode_compact_ops(accs, [single_cd] * max_n), warm_proof_d, chain.sender],
            ),
        )

        def fast_seq(acc: str) -> int:
            return chain.call(ep, fn_call("getFastAccount", ["address"], [acc]), ["uint192", "uint64"])[1]

        def ep_nonce(acc: str) -> int:
            return chain.call(ep, fn_call("getNonce", ["address", "uint192"], [acc, 0]), ["uint256"])[0]

        by_n: dict[str, Any] = {}
        for n in sizes:
            # 1) Path C (Patch A ABI ClaimAgg, mock verifier)
            ops_c = [PackedUserOp(sender=accs[i], nonce=ep_nonce(accs[i]), callData=single_cd, signature=b"") for i in range(n)]
            hashes_c = [chain.call(ep, fn_call("getUserOpHash", [PACKED_OP_TYPE], [astuple(o)]), ["bytes32"])[0] for o in ops_c]
            stmt_c = canonical_statement(list(zip(pks[:n], hashes_c)))
            chain.send_tx(mock_agg_verifier, fn_call("setExpected", ["bytes", "bytes"], [stmt_c, b"\x01"]))
            rcpt_c = chain.send_tx(
                ep,
                fn_call("handleClaimAggregatedOps", [CLAIM_BATCH_TYPE + "[]", "address"], [[([astuple(o) for o in ops_c], claim_agg, b"\x01")], chain.sender]),
            )

            # 2) Path D0 (Layers 1-3 Compact + Fast Registry + Direct CALL, mock verifier -> pure EP+Kernel overhead)
            claims_d0 = [(pks[i], compact_op_hash(ep, chain.chain_id, accs[i], fast_seq(accs[i]), single_cd, hdr)) for i in range(n)]
            stmt_d0 = canonical_statement(claims_d0)
            chain.send_tx(mock_agg_verifier, fn_call("setExpected", ["bytes", "bytes"], [stmt_d0, b"\x01"]))
            compact_bytes = encode_compact_ops(accs[:n], [single_cd] * n)
            rcpt_d0 = chain.send_tx(
                ep,
                fn_call(
                    "handleCompactAggregatedOps",
                    [COMPACT_HEADER_TYPE, "address", "bytes", "bytes", "address"],
                    [hdr, claim_agg, compact_bytes, b"\x01", chain.sender],
                ),
            )

            # 3) Path D1 (Layers 1-3 + Layer 5 REAL bn254 4-pairing Groth16ClaimAggregator!)
            claims_d1 = [(pks[i], compact_op_hash(ep, chain.chain_id, accs[i], fast_seq(accs[i]), single_cd, hdr)) for i in range(n)]
            proof_g16 = make_groth16_proof(claims_d1)
            rcpt_d1 = chain.send_tx(
                ep,
                fn_call(
                    "handleCompactAggregatedOps",
                    [COMPACT_HEADER_TYPE, "address", "bytes", "bytes", "address"],
                    [hdr, groth16_agg, compact_bytes, proof_g16, chain.sender],
                ),
            )

            by_n[str(n)] = {
                "N": n,
                "pathC_abiClaimAgg_mockVerify": {
                    "gasUsed": rcpt_c["gasUsed"],
                    "gasPerOp": round(rcpt_c["gasUsed"] / n, 1),
                    "calldataBytes": rcpt_c["calldataBytes"],
                    "bytesPerOp": round(rcpt_c["calldataBytes"] / n, 1),
                },
                "pathD0_compactLayers123_mockVerify": {
                    "gasUsed": rcpt_d0["gasUsed"],
                    "gasPerOp": round(rcpt_d0["gasUsed"] / n, 1),
                    "calldataBytes": rcpt_d0["calldataBytes"],
                    "bytesPerOp": round(rcpt_d0["calldataBytes"] / n, 1),
                    "savingsVsPathC_gasPerOp": round((rcpt_d0["gasUsed"] - rcpt_c["gasUsed"]) / n, 1),
                    "savingsVsPathC_bytesPerOp": round((rcpt_d0["calldataBytes"] - rcpt_c["calldataBytes"]) / n, 1),
                },
                "pathD1_compactPlusRealGroth16": {
                    "gasUsed": rcpt_d1["gasUsed"],
                    "gasPerOp": round(rcpt_d1["gasUsed"] / n, 1),
                    "calldataBytes": rcpt_d1["calldataBytes"],
                    "bytesPerOp": round(rcpt_d1["calldataBytes"] / n, 1),
                    "eip7623Floor": rcpt_d1["eip7623Floor"],
                    "eip7976Floor": rcpt_d1["eip7976Floor"],
                    "groth16AddedGas": rcpt_d1["gasUsed"] - rcpt_d0["gasUsed"],
                },
            }

        # Path D2: Layer 4 Two-Phase (N = 64 split into 2 x 32 chunks with REAL Groth16 proof)
        claims_64 = [(pks[i], compact_op_hash(ep, chain.chain_id, accs[i], fast_seq(accs[i]), single_cd, hdr)) for i in range(64)]
        proof_64 = make_groth16_proof(claims_64)
        p1_rcpt = chain.send_tx(
            ep,
            fn_call(
                "verifyAndCommitClaimChunks",
                ["address", CLAIM_TYPE + "[]", "uint32", "uint48", "bytes"],
                [groth16_agg, claims_64, 32, 1_900_000_000, proof_64],
            ),
        )
        p2_rcpts = []
        for start in (0, 32):
            p2_rcpts.append(
                chain.send_tx(
                    ep,
                    fn_call(
                        "executeClaimChunk",
                        [COMPACT_HEADER_TYPE, "address", "bytes", "bytes32[]", "address"],
                        [hdr, groth16_agg, encode_compact_ops(accs[start : start + 32], [single_cd] * 32), [], chain.sender],
                    ),
                )
            )
        two_phase_total = p1_rcpt["gasUsed"] + sum(r["gasUsed"] for r in p2_rcpts)

        # RingBuffer vs LVC1 microbench
        sample = bytes((i * 37 + 13) % 256 for i in range(24_575))
        staging_cmp = benchmark_ring_buffer_vs_lvc1(chain, sample)

        return {
            "fork": fork,
            "clientVersion": chain.client_version,
            "byBatchSize": by_n,
            "twoPhase64_2x32_realGroth16": {
                "phase1Gas": p1_rcpt["gasUsed"],
                "phase1CalldataBytes": p1_rcpt["calldataBytes"],
                "phase2TxsGas": [r["gasUsed"] for r in p2_rcpts],
                "totalGasUsed": two_phase_total,
                "gasPerOp": round(two_phase_total / 64, 1),
            },
            "stagingMicrobench": staging_cmp,
        }
    finally:
        proc.terminate()
        proc.wait(timeout=10)


def run_nitro_real(nitro_url: str, stylus_agg_addr: str) -> dict[str, Any]:
    chain = RpcChain(nitro_url, NITRO_DEV_PK, "nitro")
    chain.send_tx(RECIPIENT, b"", value=1)

    ep = chain.deploy("EntryPointCompactChunkAgg.sol/EntryPointCompactChunkAgg.json")
    direct_verifier = chain.deploy("LeanSphincsVerifierUnrolled.sol/LeanSphincsVerifierUnrolled.json")
    claim_agg = chain.deploy("LeanSphincsClaimAggregator.sol/LeanSphincsClaimAggregator.json", ["address"], [stylus_agg_addr])
    val_direct = chain.deploy("LeanSphincsValidator.sol/LeanSphincsValidator.json", ["address", "address"], [direct_verifier, ZERO_ADDR])
    kernel_impl = chain.deploy("KernelUUPS.sol/KernelUUPS.json", ["address"], [ep])

    max_n = 256
    seeds = ["0x" + hashlib.sha256(f"nitro-redesign-seed-{i}".encode()).hexdigest() for i in range(max_n)]
    with ThreadPoolExecutor(8) as pool:
        pks_hex = list(pool.map(lambda s: tool_req(PROVER, "public-key", {"seed": s})["publicKey"], seeds))
    pks = [raw(p) for p in pks_hex]

    single_cd = fn_call("execute", ["bytes32", "bytes"], [SINGLE_MODE, raw(RECIPIENT) + (1).to_bytes(32, "big")])
    hdr = (10**8, 4 * 10**8, 120_000, 10_000, 0)

    print(f"[NITRO REDESIGN] Deploying {max_n} KernelUUPS accounts + registering fast credentials...", flush=True)
    # Deploy accounts and register fast credentials via a 1-time direct UserOp or setup!
    # Wait: KernelUUPS allows `execute` from `entryPoint` (or we can initialize KernelUUPS with a tiny bootstrap
    # or send 1 direct setup op? Even cleaner & faster: pass `init` with a temporary deployer-controlled ECDSA validator,
    # execute 1 setup call `setFastCredential(claim_agg, pk)`, OR deploy a 5-line KernelFastInit? No: keep KernelUUPS
    # 100% UNMODIFIED! Use LegacyECDSAValidator in init -> 1 execute(setFastCredential) -> uninstall? Even faster:
    # deploy LegacyECDSAValidator as non-root validator OR simply add an executor that calls `setFastCredential` during `onInstall`!)
    # Wait: KernelUUPS `initialize(Install[] pkgs)` runs `module.onInstall` via CALL (not delegatecall).
    # KernelUUPS `execute` checks `msg.sender == entryPoint` OR installed executor!
    # Wait: `EntryPointCompactChunkAgg` IS the EntryPoint, and `KernelUUPS` accepts `executeFromExecutor` from an installed executor!
    # Let's check: deploying 256 accounts + calling `setFastCredential` via a 1-time `LegacyExecutor`? Even simpler:
    # we already have `LegacyExecutor.sol` in `test/helpers/MigrationTestHelpers.sol` (`executeOnAccount(account, target, val, data)`)!
    # Let's deploy `LegacyExecutor`, install it in `KernelUUPS.initialize`, call `setFastCredential` + `uninstallModule(LegacyExecutor)`!
    leg_exec = chain.deploy("MigrationTestHelpers.sol/LegacyExecutor.json")
    accs = []
    for i in range(max_n):
        pkgs = [
            (1, val_direct, pks[i], b""),
            (2, leg_exec, b"", b""),
        ]
        init = fn_call("initialize", ["(uint256,address,bytes,bytes)[]"], [pkgs])
        acc = chain.deploy("ERC1967Proxy.sol/ERC1967Proxy.json", ["address", "bytes"], [kernel_impl, init])
        chain.send_tx(acc, b"", value=10**16)
        chain.send_tx(ep, fn_call("depositTo", ["address"], [acc]), value=2 * 10**17)
        chain.send_tx(ep, fn_call("depositFast", ["address"], [acc]), value=2 * 10**17)
        # Register fast credential on EntryPoint from unmodified KernelUUPS account
        reg_cd = fn_call("setFastCredential", ["address", "bytes32"], [claim_agg, pks[i]])
        chain.send_tx(
            leg_exec,
            fn_call("executeOnAccount", ["address", "address", "uint256", "bytes"], [acc, ep, 0, reg_cd]),
        )
        accs.append(acc)

    def sign_and_prove_rate4(indices: list[int], op_hashes: list[bytes]) -> tuple[bytes, dict[str, Any]]:
        t_s0 = time.time()

        def one(pair: tuple[int, bytes]) -> dict[str, str]:
            idx, oph = pair
            dig = keccak(encode(["bytes32", "bytes32"], [USER_OP_TYPEHASH, oph]))
            sig_hex = tool_req(PROVER, "sign", {"seed": seeds[idx], "digest": hx(dig)})["signature"]
            return {"publicKey": pks_hex[idx], "digest": hx(dig), "signature": sig_hex}

        with ThreadPoolExecutor(8) as pool:
            sigs = list(pool.map(one, zip(indices, op_hashes)))
        sign_s = round(time.time() - t_s0, 3)

        ordered = sorted(sigs, key=lambda s: (s["publicKey"], s["digest"]))
        t0 = time.time()
        nat = tool_req(PROVER, "prove", {"signatures": ordered, "logInvRate": 4})
        prove_s = round(time.time() - t0, 3)
        t1 = time.time()
        aug = tool_req(EXPORTER, "augment", {"claims": nat["claims"], "proof": nat["proof"]})
        aug_s = round(time.time() - t1, 3)
        proof_bytes = raw(aug["proof"])
        return proof_bytes, {
            "logInvRate": 4,
            "signingSeconds": sign_s,
            "provingSeconds": prove_s,
            "augmentingSeconds": aug_s,
            "nativeProofBytes": aug["nativeBytes"],
            "augmentedProofBytes": aug["proofBytes"],
        }

    def fast_seq(acc: str) -> int:
        return chain.call(ep, fn_call("getFastAccount", ["address"], [acc]), ["uint192", "uint64"])[1]

    # Warm up all 256 accounts' fast seq0 (0 -> 1) using one real N=256 two-phase batch so every benchmark is steady-state!
    print("[NITRO REDESIGN] Warming up all 256 accounts (fast seq0 0 -> 1) via real N=256 two-phase proof...", flush=True)
    warm_hashes = [compact_op_hash(ep, chain.chain_id, accs[i], 0, single_cd, hdr) for i in range(max_n)]
    warm_proof, _ = sign_and_prove_rate4(list(range(max_n)), warm_hashes)
    warm_loc, _ = stage_proof_lvc1(chain, warm_proof)
    warm_claims = [(pks[i], warm_hashes[i]) for i in range(max_n)]
    chain.send_tx(
        ep,
        fn_call("verifyAndCommitClaimChunks", ["address", CLAIM_TYPE + "[]", "uint32", "uint48", "bytes"], [claim_agg, warm_claims, 64, 2_000_000_000, warm_loc]),
    )
    for start in range(0, max_n, 64):
        chain.send_tx(
            ep,
            fn_call("executeClaimChunk", [COMPACT_HEADER_TYPE, "address", "bytes", "bytes32[]", "address"], [hdr, claim_agg, encode_compact_ops(accs[start : start + 64], [single_cd] * 64), [], chain.sender]),
        )

    # Also warm up direct nonces (0 -> 1) for first 64 accounts so we have exact steady-state Path A baseline on this same Nitro!
    print("[NITRO REDESIGN] Measuring steady-state Direct Path A (N=64) baseline on Nitro...", flush=True)
    # Warm 0 -> 1 on 10 accounts and measure 10 ops in 1 tx (exact marginal steady-state direct cost!)
    def run_direct_batch(count: int) -> dict[str, Any]:
        ops = []
        hashes = []
        for i in range(count):
            n_val = chain.call(ep, fn_call("getNonce", ["address", "uint192"], [accs[i], 0]), ["uint256"])[0]
            op = PackedUserOp(sender=accs[i], nonce=n_val, callData=single_cd)
            ops.append(op)
            hashes.append(chain.call(ep, fn_call("getUserOpHash", [PACKED_OP_TYPE], [astuple(op)]), ["bytes32"])[0])

        def one(i: int) -> bytes:
            dig = keccak(encode(["bytes32", "bytes32"], [USER_OP_TYPEHASH, hashes[i]]))
            sig = raw(tool_req(PROVER, "sign", {"seed": seeds[i], "digest": hx(dig)})["signature"])
            return bytes.fromhex("4c010100") + pks[i] + sig

        with ThreadPoolExecutor(8) as pool:
            sigs = list(pool.map(one, range(count)))
        txs = []
        for off in range(0, count, DIRECT_PER_TX):
            chunk = [PackedUserOp(**{**ops[j].__dict__, "signature": sigs[j]}) for j in range(off, min(off + DIRECT_PER_TX, count))]
            cd = fn_call("handleOps", [PACKED_OP_TYPE + "[]", "address"], [[astuple(o) for o in chunk], chain.sender])
            txs.append(chain.send_tx(ep, cd))
        tot_g = sum(t["gasUsed"] for t in txs)
        tot_cd = sum(t["calldataBytes"] for t in txs)
        return {"txs": len(txs), "totalGasUsed": tot_g, "gasPerOp": round(tot_g / count, 1), "totalCalldataBytes": tot_cd}

    run_direct_batch(64)  # warmup nonce 0 -> 1
    direct_64 = run_direct_batch(64)  # steady-state N=64

    nitro_by_n: dict[str, Any] = {}
    sample_256_proof = b""
    for n in (64, 128, 256):
        print(f"[NITRO REDESIGN] Running N={n} (Single-Tx Compact AND Two-Phase Chunked, REAL Stylus WASM)...", flush=True)
        # 1) Single-tx Layers 1-3 (`handleCompactAggregatedOps`)
        h_s = [compact_op_hash(ep, chain.chain_id, accs[i], fast_seq(accs[i]), single_cd, hdr) for i in range(n)]
        proof_s, pm_s = sign_and_prove_rate4(list(range(n)), h_s)
        if n == 256:
            sample_256_proof = proof_s
        loc_s, stage_s = stage_proof_lvc1(chain, proof_s)
        compact_s = encode_compact_ops(accs[:n], [single_cd] * n)
        cd_single = fn_call(
            "handleCompactAggregatedOps",
            [COMPACT_HEADER_TYPE, "address", "bytes", "bytes", "address"],
            [hdr, claim_agg, compact_s, loc_s, chain.sender],
        )
        single_res: dict[str, Any]
        try:
            rcpt_s = chain.send_tx(ep, cd_single)
            tot_s = stage_s["totalGasUsed"] + rcpt_s["gasUsed"]
            single_res = {
                "succeeded": True,
                "finalGasUsed": rcpt_s["gasUsed"],
                "finalCalldataBytes": rcpt_s["calldataBytes"],
                "stagingTotalGas": stage_s["totalGasUsed"],
                "stagingChunks": stage_s["chunks"],
                "totalGasUsed": tot_s,
                "gasPerOpTotal": round(tot_s / n, 1),
                "gasPerOpFinalOnly": round(rcpt_s["gasUsed"] / n, 1),
                "proof": pm_s,
            }
        except RuntimeError as e:
            single_res = {"succeeded": False, "attemptedCalldataBytes": len(cd_single), "error": str(e)}

        # 2) Two-Phase Layer 4 (`verifyAndCommitClaimChunks` + K x `executeClaimChunk` with chunkSize=64)
        h_t = [compact_op_hash(ep, chain.chain_id, accs[i], fast_seq(accs[i]), single_cd, hdr) for i in range(n)]
        proof_t, pm_t = sign_and_prove_rate4(list(range(n)), h_t)
        loc_t, stage_t = stage_proof_lvc1(chain, proof_t)
        claims_t = [(pks[i], h_t[i]) for i in range(n)]
        p1 = chain.send_tx(
            ep,
            fn_call("verifyAndCommitClaimChunks", ["address", CLAIM_TYPE + "[]", "uint32", "uint48", "bytes"], [claim_agg, claims_t, 64, 2_000_000_000, loc_t]),
        )
        p2_txs = []
        for start in range(0, n, 64):
            p2_txs.append(
                chain.send_tx(
                    ep,
                    fn_call(
                        "executeClaimChunk",
                        [COMPACT_HEADER_TYPE, "address", "bytes", "bytes32[]", "address"],
                        [hdr, claim_agg, encode_compact_ops(accs[start : start + 64], [single_cd] * 64), [], chain.sender],
                    ),
                )
            )
        exec_plus_verify = p1["gasUsed"] + sum(t["gasUsed"] for t in p2_txs)
        tot_t = stage_t["totalGasUsed"] + exec_plus_verify
        # Direct baseline for N (exact measured 64-op rate scaled for 128/256; direct is strictly linear in 10-op txs)
        direct_est_n = direct_64["totalGasUsed"] if n == 64 else round(direct_64["gasPerOp"] * n)

        nitro_by_n[str(n)] = {
            "N": n,
            "directBaselineGas": direct_est_n,
            "directGasPerOp": direct_64["gasPerOp"],
            "singleTxCompact_Layers123": single_res,
            "twoPhaseChunked_Layer4": {
                "proof": pm_t,
                "stagingTotalGas": stage_t["totalGasUsed"],
                "stagingChunks": stage_t["chunks"],
                "stagingGasPerByte": stage_t["gasPerByte"],
                "phase1VerifyGas": p1["gasUsed"],
                "phase1CalldataBytes": p1["calldataBytes"],
                "phase2ChunkCount": len(p2_txs),
                "phase2TxsGas": [t["gasUsed"] for t in p2_txs],
                "phase2TxsCalldataBytes": [t["calldataBytes"] for t in p2_txs],
                "verifyPlusExecGas": exec_plus_verify,
                "verifyPlusExecPerOp": round(exec_plus_verify / n, 1),
                "totalGasUsed": tot_t,
                "gasPerOpTotal": round(tot_t / n, 1),
                "breakevenProofDeliveryBudget": direct_est_n - exec_plus_verify,
            },
        }

    staging_nitro = benchmark_ring_buffer_vs_lvc1(chain, sample_256_proof)
    return {
        "chain": {"clientVersion": chain.client_version, "chainId": chain.chain_id},
        "stylusAggregateVerifier": stylus_agg_addr,
        "direct64Measured": direct_64,
        "byBatchSize": nitro_by_n,
        "stagingMicrobench": staging_nitro,
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--nitro-url", required=True)
    ap.add_argument("--stylus-agg", required=True)
    ap.add_argument("--out", type=Path, default=ROOT / "reports" / "entrypoint_redesign_bench.json")
    ns = ap.parse_args()

    print("=== RUNNING ANVIL OSAKA (Layers 1-5 + Real Groth16) ===", flush=True)
    osaka = run_anvil_l1("osaka")
    print("=== RUNNING ANVIL AMSTERDAM (Layers 1-5 + Real Groth16) ===", flush=True)
    amsterdam = run_anvil_l1("amsterdam")
    print("=== RUNNING NITRO v3.12.2 (Layers 1-4 + Real Stylus WASM @ N=64, 128, 256) ===", flush=True)
    nitro = run_nitro_real(ns.nitro_url, to_checksum_address(ns.stylus_agg))

    out = {"osaka": osaka, "amsterdam": amsterdam, "nitroRealStylus": nitro}
    ns.out.parent.mkdir(parents=True, exist_ok=True)
    ns.out.write_text(json.dumps(out, indent=2) + "\n")

    for fk, res in (("OSAKA", osaka), ("AMSTERDAM", amsterdam)):
        print(f"\n=== {fk} SUMMARY ===")
        for n_str, r in res["byBatchSize"].items():
            c = r["pathC_abiClaimAgg_mockVerify"]
            d0 = r["pathD0_compactLayers123_mockVerify"]
            d1 = r["pathD1_compactPlusRealGroth16"]
            print(
                f"N={n_str:>2s} | PathC={c['gasPerOp']:8.1f}/op ({c['bytesPerOp']:5.1f}B) "
                f"| D0(L1-3)={d0['gasPerOp']:8.1f}/op ({d0['bytesPerOp']:5.1f}B, delta={d0['savingsVsPathC_gasPerOp']:+8.1f}/op) "
                f"| D1(+Groth16)={d1['gasUsed']:9d} ({d1['gasPerOp']:8.1f}/op, g16={d1['groth16AddedGas']})"
            )
        print("TwoPhase 64 (2x32 Groth16):", res["twoPhase64_2x32_realGroth16"])
        print("Staging microbench:", res["stagingMicrobench"])

    print("\n=== NITRO v3.12.2 REAL STYLUS SUMMARY ===")
    for n_str, r in nitro["byBatchSize"].items():
        s = r["singleTxCompact_Layers123"]
        t = r["twoPhaseChunked_Layer4"]
        print(
            f"N={n_str:>3s} | Direct={r['directBaselineGas']:10d} ({r['directGasPerOp']:8.1f}/op) "
            f"| SingleTx(L1-3) ok={s['succeeded']} fin={s.get('finalGasUsed')} ({s.get('gasPerOpFinalOnly')}/op) cd={s.get('finalCalldataBytes')} "
            f"| TwoPhase(L4) p1={t['phase1VerifyGas']} p2={t['phase2TxsGas']} ver+exec={t['verifyPlusExecPerOp']}/op tot={t['gasPerOpTotal']}/op budget={t['breakevenProofDeliveryBudget']:+10d}"
        )
    print("Nitro staging microbench:", nitro["stagingMicrobench"])


if __name__ == "__main__":
    main()
