#!/usr/bin/env python3
"""
Deploy the EIP-170 modularized KoalaBear + Keccak240 + WHIR GroupedLogUp verifier
onto live Anvil (Osaka and Amsterdam hardforks) and measure exact tx gas receipts.
"""

import json
import os
import subprocess
import sys
import time
import urllib.request

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
PROOF_ABI_PATH = os.path.join(ROOT, "test", "fixtures", "koala_grouped_pow28t6_proof.abi")
SELECTOR = "5801ce09"  # verifyGroupedLogupV1((bytes,bytes,uint256[8],uint256[],uint256,uint256[],uint256,uint256))
EIP170_LIMIT = 24_576
EIP3860_LIMIT = 49_152

# Default Anvil account #0
ACCOUNT = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"


def rpc(url, method, params=None):
    payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or []}).encode()
    req = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        data = json.loads(resp.read().decode())
    if "error" in data:
        raise RuntimeError(f"RPC {method} error: {data['error']}")
    return data["result"]


def load_artifact(name):
    path = os.path.join(ROOT, "out", f"{name}.sol", f"{name}.json")
    with open(path) as f:
        d = json.load(f)
    initcode = d["bytecode"]["object"]
    runtime = d["deployedBytecode"]["object"]
    if initcode.startswith("0x"):
        initcode = initcode[2:]
    if runtime.startswith("0x"):
        runtime = runtime[2:]
    return initcode, runtime


def pad_addr(addr):
    return addr.lower().replace("0x", "").rjust(64, "0")


def wait_for_anvil(url, timeout=15):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            rpc(url, "eth_blockNumber")
            return
        except Exception:
            time.sleep(0.1)
    raise RuntimeError("Anvil failed to start")


def wait_receipt(url, tx_hash, timeout=15):
    deadline = time.time() + timeout
    while time.time() < deadline:
        r = rpc(url, "eth_getTransactionReceipt", [tx_hash])
        if r is not None:
            return r
        time.sleep(0.05)
    raise RuntimeError(f"Timeout waiting for receipt {tx_hash}")


def deploy(url, initcode_hex, constructor_args_hex="", gas_limit=None):
    data = "0x" + initcode_hex + constructor_args_hex
    tx = {"from": ACCOUNT, "data": data}
    if gas_limit is not None:
        tx["gas"] = hex(gas_limit)
    else:
        est = rpc(url, "eth_estimateGas", [tx])
        tx["gas"] = hex(int(est, 16) + 200_000)
    tx_hash = rpc(url, "eth_sendTransaction", [tx])
    receipt = wait_receipt(url, tx_hash)
    assert receipt["status"] == "0x1", f"Deploy failed (len={len(data)//2 - 1}): {receipt}"
    return receipt["contractAddress"], int(receipt["gasUsed"], 16)


def run_hardfork(hardfork, port):
    url = f"http://127.0.0.1:{port}"
    # Use a 60M block gas limit so EIP-8037 state-creation deploys succeed on Amsterdam;
    # the verification tx itself is strictly capped at EIP-7825 (16,777,216 gas).
    proc = subprocess.Popen(
        [
            "anvil",
            "--port",
            str(port),
            "--hardfork",
            hardfork,
            "--gas-limit",
            "60000000",
            "--silent",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    try:
        wait_for_anvil(url)
        m_init, m_rt = load_artifact("KoalaWhirMerkleEngine")
        a_init, a_rt = load_artifact("KoalaGroupedAirEngine")
        w_init, w_rt = load_artifact("KoalaWhirEngine")
        v_init, v_rt = load_artifact("KoalaGroupedTerminal_KeccakPow28T6")

        merkle_addr, merkle_deploy_gas = deploy(url, m_init)
        air_addr, air_deploy_gas = deploy(url, a_init)
        whir_addr, whir_deploy_gas = deploy(url, w_init, pad_addr(merkle_addr))
        verifier_addr, verifier_deploy_gas = deploy(
            url, v_init, pad_addr(air_addr) + pad_addr(whir_addr)
        )

        # Verify on-chain deployed code sizes strictly < EIP-170
        sizes = {}
        for label, addr in [
            ("KoalaWhirMerkleEngine", merkle_addr),
            ("KoalaGroupedAirEngine", air_addr),
            ("KoalaWhirEngine", whir_addr),
            ("KoalaGroupedTerminal_KeccakPow28T6", verifier_addr),
        ]:
            code = rpc(url, "eth_getCode", [addr, "latest"])
            sz = (len(code) - 2) // 2
            assert sz < EIP170_LIMIT, f"{label} exceeds EIP-170: {sz}"
            sizes[label] = sz

        with open(PROOF_ABI_PATH, "rb") as f:
            proof_abi = f.read()
        calldata_hex = "0x" + SELECTOR + proof_abi.hex()

        # First verify eth_call returns true
        call_ret = rpc(
            url,
            "eth_call",
            [{"from": ACCOUNT, "to": verifier_addr, "data": calldata_hex, "gas": hex(16_777_216)}, "latest"],
        )
        assert int(call_ret, 16) == 1, f"eth_call returned {call_ret}"

        # Send real transaction under EIP-7825 cap (16,777,216 gas)
        tx_hash = rpc(
            url,
            "eth_sendTransaction",
            [{"from": ACCOUNT, "to": verifier_addr, "data": calldata_hex, "gas": hex(16_777_216)}],
        )
        receipt = wait_receipt(url, tx_hash)
        assert receipt["status"] == "0x1", f"Tx failed on {hardfork}: {receipt}"
        tx_gas = int(receipt["gasUsed"], 16)

        return {
            "hardfork": hardfork,
            "sizes": sizes,
            "deploy_gas": {
                "KoalaWhirMerkleEngine": merkle_deploy_gas,
                "KoalaGroupedAirEngine": air_deploy_gas,
                "KoalaWhirEngine": whir_deploy_gas,
                "KoalaGroupedTerminal_KeccakPow28T6": verifier_deploy_gas,
            },
            "calldata_bytes": 4 + len(proof_abi),
            "tx_gas": tx_gas,
            "status": receipt["status"],
        }
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


def main():
    results = []
    for i, hf in enumerate(["osaka", "amsterdam"]):
        try:
            res = run_hardfork(hf, 18545 + i)
            results.append(res)
        except Exception as e:
            results.append({"hardfork": hf, "error": str(e)})
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
