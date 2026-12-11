#!/usr/bin/env python3
"""Generates `LeanSphincsAccountInlined.sol` by taking compiled `LeanSphincsAccount`
runtime bytecode, appending hand-assembled `ethereum/lean-sphincs@164608f` `core_verify`
(with 4x-unrolled looped FORS + 16-byte-stride computed-jump WOTS+C), and patching
`validateUserOp` to JUMP directly into `core_verify` (zero STATICCALL, zero 5,646B CALLDATACOPY).
"""

from __future__ import annotations

import json
from pathlib import Path

OP = {
    "STOP": 0x00, "ADD": 0x01, "MUL": 0x02, "SUB": 0x03, "LT": 0x10, "GT": 0x11,
    "EQ": 0x14, "ISZERO": 0x15, "AND": 0x16, "OR": 0x17, "XOR": 0x18, "NOT": 0x19,
    "BYTE": 0x1A, "SHL": 0x1B, "SHR": 0x1C, "KECCAK256": 0x20,
    "CALLDATALOAD": 0x35, "POP": 0x50, "MLOAD": 0x51, "MSTORE": 0x52, "MSTORE8": 0x53,
    "SLOAD": 0x54,
    "JUMP": 0x56, "JUMPI": 0x57, "JUMPDEST": 0x5B, "PUSH0": 0x5F,
    "RETURN": 0xF3,
}
for _i in range(1, 33):
    OP[f"PUSH{_i}"] = 0x5F + _i
for _i in range(1, 17):
    OP[f"DUP{_i}"] = 0x7F + _i
    OP[f"SWAP{_i}"] = 0x8F + _i


class Asm:
    def __init__(self, base_pc: int = 0):
        self.base_pc = base_pc
        self.items: list[tuple] = []
        self.labels: dict[str, int] = {}

    def op(self, name: str):
        self.items.append(("op", OP[name]))

    def push(self, val: int):
        if val == 0:
            self.op("PUSH0")
            return
        assert val > 0
        n = (val.bit_length() + 7) // 8
        assert 1 <= n <= 32
        self.items.append(("op", OP[f"PUSH{n}"]))
        self.items.append(("raw", val.to_bytes(n, "big")))

    def push_exact(self, n: int, val: int):
        assert 1 <= n <= 32
        assert 0 <= val < (1 << (8 * n))
        self.items.append(("op", OP[f"PUSH{n}"]))
        self.items.append(("raw", val.to_bytes(n, "big")))

    def label(self, name: str):
        self.items.append(("label", name))

    def jumpdest(self, name: str):
        self.label(name)
        self.op("JUMPDEST")

    def push_label(self, name: str):
        self.items.append(("push_label", name))

    def jumpi(self, name: str):
        self.push_label(name)
        self.op("JUMPI")

    def jump(self, name: str):
        self.push_label(name)
        self.op("JUMP")

    def assemble(self) -> bytes:
        pc = self.base_pc
        self.labels = {}
        for kind, val in self.items:
            if kind == "label":
                assert val not in self.labels, f"duplicate label {val}"
                self.labels[val] = pc
            elif kind == "op":
                pc += 1
            elif kind == "raw":
                pc += len(val)
            elif kind == "push_label":
                pc += 3
        assert pc <= 0xFFFF, f"code too large for PUSH2: {pc}"

        out = bytearray()
        for kind, val in self.items:
            if kind == "label":
                continue
            elif kind == "op":
                out.append(val)
            elif kind == "raw":
                out.extend(val)
            elif kind == "push_label":
                target = self.labels[val]
                out.append(OP["PUSH2"])
                out.extend(target.to_bytes(2, "big"))
        return bytes(out)


MEM_ROOT = 0x320
MASK18 = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF0000000000000000000000000000
CONTEXT_WORD_36 = 0x286C65616E535048494E43533A6E31383A68352E352E31383A6B3136613130
CONTEXT_WORD_40 = 0x4E43533A6E31383A68352E352E31383A6B313661313077313676333654333430

SWAR_MASK_NIB = 0x0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F
SWAR_MASK_BYTE = 0x00FF00FF00FF00FF00FF00FF00FF00FF00FF
SWAR_MUL_9_SHL112 = 0x000100010001000100010001000100010001 << 112


def emit_merkle_levels(a: Asm, prefix: str, p_dup: str, height: int, base_off: int, const_top_idx: int | None = 0):
    for lvl in range(1, height + 1):
        sib_off = base_off + 18 * (lvl - 1)
        is_last = lvl == height
        if is_last and const_top_idx is not None:
            a.push((lvl << 224) | (const_top_idx << 192))
            a.push(0x20)
            a.op("MSTORE")
        else:
            a.op("DUP2")
            a.push(192 - lvl)
            a.op("SHL")
            a.push(lvl << 224)
            a.op("OR")
            a.push(0x20)
            a.op("MSTORE")

        a.op(p_dup)
        if sib_off != 0:
            a.push(sib_off)
            a.op("ADD")
        a.op("CALLDATALOAD")
        a.op("DUP3")
        a.push(1 << (lvl - 1))
        a.op("AND")
        lbl_ns = f"{prefix}_ns_{lvl}"
        a.jumpi(lbl_ns)
        a.op("SWAP1")
        a.jumpdest(lbl_ns)
        a.push(0x28)
        a.op("MSTORE")
        a.push(0x3A)
        a.op("MSTORE")
        if is_last:
            a.op("POP")
        a.push(0x4C)
        a.push(0)
        a.op("KECCAK256")


def build_core_verify(base_pc: int) -> bytes:
    a = Asm(base_pc=base_pc)

    # Entry from LeanSphincsAccount.validateUserOp at PC=4714:
    # Entry from LeanSphincsAccount.validateUserOp at PC=4714:
    a.jumpdest("entry_inlined_verify")
    slot = 0x5c154150bdc851f1e8ca7c1dc5f340d0968b5acc2ed84b1317c8b76b9f372c00
    a.push(slot)
    a.op("SLOAD")  # [w0]
    a.op("DUP1")
    a.push(MASK18)
    a.op("AND")    # [pWord, w0]
    a.op("SWAP1")
    a.push(144)
    a.op("SHL")    # [w0<<144, pWord]
    a.push(slot + 1)
    a.op("SLOAD")
    a.push(48)
    a.op("SHR")
    a.push(0x0000000000000000000000000000ffffffff0000000000000000000000000000)
    a.op("AND")
    a.op("OR")     # [rootWord, pWord]
    a.op("SWAP1")  # [pWord, rootWord]

    # Compute p_sig = add(add(opBase, calldataload(add(opBase, 0x100))), 32)
    a.push(4)
    a.op("CALLDATALOAD")
    a.push(4)
    a.op("ADD")
    a.op("DUP1")
    a.push(0x100)
    a.op("ADD")
    a.op("CALLDATALOAD")
    a.op("ADD")
    a.push(32)
    a.op("ADD")
    # Stack: [p_sig, pWord, rootWord, ...]
    # Reorder to [rootWord, pWord, p_sig] -> wait core_verify expects [root, P, p_sig] (top=root)
    a.op("SWAP2") # [rootWord, pWord, p_sig, ...]
    # Wait: core_verify expects top=[root, P, p_sig]
    # Let's check: DUP1 -> MEM_ROOT (root); DUP3 CALLDATALOAD (p_sig); DUP2 MSTORE(0x12) (P) -> YES! top=root, 2nd=P, 3rd=p_sig!

    # Write m0 = calldataload(0x24) at 0x60, m1 = 0 at 0x80
    a.push(0x24)
    a.op("CALLDATALOAD")
    a.push(0x60)
    a.op("MSTORE")
    a.push(0)
    a.push(0x80)
    a.op("MSTORE")

    # Core 164608f Verification (top=[root, P, p_sig])
    a.op("DUP1")
    a.push(MEM_ROOT)
    a.op("MSTORE")
    a.op("DUP3")
    a.op("CALLDATALOAD")
    a.push(0)
    a.op("MSTORE")
    a.op("DUP2")
    a.push(0x12)
    a.op("MSTORE")
    a.push(0x24)
    a.op("MSTORE")
    a.push(CONTEXT_WORD_36)
    a.push(0x36)
    a.op("MSTORE")
    a.push(CONTEXT_WORD_40)
    a.push(0x40)
    a.op("MSTORE")
    a.push(0x84)
    a.push(0)
    a.op("KECCAK256")
    # Stack: [d0, P, p_sig, ...]

    a.op("SWAP1")
    a.op("DUP1")
    a.push(0)
    a.op("MSTORE")
    a.op("DUP1")
    a.push(0x60)
    a.op("MSTORE")
    a.push(112)
    a.op("SHR")
    a.push(176)
    a.op("SHL")
    a.op("SWAP2")
    a.op("SWAP1")
    # Stack: [P_ignored? wait: d0, tail, p_sig]

    a.op("DUP1")
    a.push(72)
    a.op("SHR")
    a.push(0x7FFFFF)
    a.op("AND")
    a.op("SWAP2")
    a.op("SWAP1")
    # Stack: [d0, tree, tail, p_sig]

    a.op("DUP4")
    a.op("DUP4")
    a.push(104)
    a.op("SHL")
    a.op("OR")
    a.op("SWAP2")
    a.op("SWAP1")
    # Stack: [d0, lay, tree, tail, p_sig]

    a.op("DUP1")
    a.push(64)
    a.op("SHR")
    a.push(0x1F)
    a.op("AND")
    a.op("DUP4")
    a.op("DUP2")
    a.push(64)
    a.op("SHL")
    a.op("OR")

    a.op("DUP1")
    a.push(4 << 96)
    a.op("OR")
    a.push(0x68)
    a.op("MSTORE")

    a.push(3 << 96)
    a.op("OR")
    a.push(0x08)
    a.op("MSTORE")
    a.op("SWAP2")
    a.op("SWAP1")
    # Stack: [d0, leaf, lay, tree, tail, p_sig]

    # 4x-unrolled Looped FORS: 4 iterations of 4 trees
    # Memory: 0x340 = tree_base (0,4,8,12), 0x360 = out_base (0x88, 0xd0, ...), 0x380 = p_cur (p_sig + 18, + 792, ...)
    a.push(0)
    a.push(0x340)
    a.op("MSTORE")
    a.push(0x88)
    a.push(0x360)
    a.op("MSTORE")
    a.op("DUP2")
    a.push(18)
    a.op("ADD")
    a.push(0x380)
    a.op("MSTORE")
    # Stack: [d0_cur, p_sig, leaf, lay, tree, tail]

    a.jumpdest("fors_loop")
    for k in range(4):
        a.op("DUP1")
        a.push(246 - 10 * k)
        a.op("SHR")
        if k != 0:
            a.push(0x3FF)
            a.op("AND")
        a.push(0x340)
        a.op("MLOAD")
        if k != 0:
            a.push(k)
            a.op("ADD")
        a.push(10)
        a.op("SHL")
        a.op("OR")  # [t, d0_cur, ...]

        a.op("DUP1")
        a.push(192)
        a.op("SHL")
        a.push(0x20)
        a.op("MSTORE")
        a.push(0x380)
        a.op("MLOAD")  # [p_cur, t, d0_cur, ...]
        a.op("DUP1")
        if k != 0:
            a.push(198 * k)
            a.op("ADD")
        a.op("CALLDATALOAD")
        a.push(0x28)
        a.op("MSTORE")
        a.push(0x3A)
        a.push(0)
        a.op("KECCAK256")
        # Stack: [h, p_cur, t, d0_cur, ...]
        a.op("SWAP1")
        a.op("SWAP2")
        a.op("SWAP1")  # [h, t, p_cur, d0_cur, ...]
        emit_merkle_levels(a, f"fl{k}", "DUP3", 10, 18 + 198 * k, const_top_idx=None)
        # Stack: [h_root, p_cur, d0_cur, ...]
        a.push(0x360)
        a.op("MLOAD")
        if k != 0:
            a.push(18 * k)
            a.op("ADD")
        a.op("MSTORE")  # mstore(out_base + 18*k, h_root)
        a.op("POP")     # drop p_cur

    # Update p_cur += 792, out_base += 72, d0_cur <<= 40, tree_base += 4
    a.push(0x380)
    a.op("MLOAD")
    a.push(792)
    a.op("ADD")
    a.push(0x380)
    a.op("MSTORE")

    a.push(0x360)
    a.op("MLOAD")
    a.push(72)
    a.op("ADD")
    a.push(0x360)
    a.op("MSTORE")

    a.push(40)
    a.op("SHL")  # d0_cur <<= 40
    a.push(0x340)
    a.op("MLOAD")
    a.push(4)
    a.op("ADD")
    a.op("DUP1")
    a.push(0x340)
    a.op("MSTORE")
    a.push(16)
    a.op("GT")
    a.jumpi("fors_loop")
    a.op("POP")  # drop d0_cur
    # Stack: [leaf, lay, tree, tail, p_sig]

    a.push(328)
    a.push(0x60)
    a.op("KECCAK256")

    # Layer 0 WOTS
    a.push_label("wots_ret_0")
    a.op("SWAP1")
    a.op("DUP3")
    a.push(3186)
    a.op("ADD")
    a.op("SWAP1")
    a.op("DUP6")
    a.op("DUP6")
    a.push(64)
    a.op("SHL")
    a.op("OR")
    a.op("SWAP1")
    a.jump("sub_wots")
    a.jumpdest("wots_ret_0")

    # Layer 0 Path5
    a.op("SWAP3")
    a.push(2 << 96)
    a.op("OR")
    a.push(0x08)
    a.op("MSTORE")
    a.op("SWAP2")
    a.op("DUP3")
    a.push(3838)
    a.op("ADD")
    a.op("SWAP2")
    a.op("SWAP1")
    emit_merkle_levels(a, "p5_0", "DUP3", 5, 0, const_top_idx=0)
    a.op("SWAP1")
    a.op("POP")

    # Layer 1 setup
    a.op("SWAP2")
    a.op("DUP1")
    a.push(0x1F)
    a.op("AND")
    a.op("SWAP1")
    a.push(5)
    a.op("SHR")
    a.op("DUP1")
    a.push(104)
    a.op("SHL")
    a.op("DUP6")
    a.push(1 << 168)
    a.op("OR")
    a.op("OR")
    a.op("SWAP1")
    a.op("SWAP4")

    # Layer 1 WOTS
    a.push_label("wots_ret_1")
    a.op("SWAP1")
    a.op("DUP5")
    a.push(3928)
    a.op("ADD")
    a.op("SWAP1")
    a.op("DUP4")
    a.op("DUP6")
    a.push(64)
    a.op("SHL")
    a.op("OR")
    a.op("SWAP1")
    a.jump("sub_wots")
    a.jumpdest("wots_ret_1")

    # Layer 1 Path5
    a.op("SWAP1")
    a.push(2 << 96)
    a.op("OR")
    a.push(0x08)
    a.op("MSTORE")
    a.op("DUP3")
    a.push(4580)
    a.op("ADD")
    a.op("SWAP2")
    a.op("SWAP1")
    emit_merkle_levels(a, "p5_1", "DUP3", 5, 0, const_top_idx=0)
    a.op("SWAP1")
    a.op("POP")

    # Layer 2 setup
    a.op("SWAP3")
    a.push(2 << 168)
    a.op("OR")
    a.op("DUP3")
    a.push(18)
    a.op("SHR")
    a.push(104)
    a.op("SHL")
    a.op("OR")
    a.op("SWAP2")
    a.push(0x3FFFF)
    a.op("AND")
    a.op("SWAP1")
    a.op("SWAP3")

    # Layer 2 WOTS
    a.push_label("wots_ret_2")
    a.op("SWAP1")
    a.op("DUP5")
    a.push(4670)
    a.op("ADD")
    a.op("SWAP1")
    a.op("DUP5")
    a.op("DUP5")
    a.push(64)
    a.op("SHL")
    a.op("OR")
    a.op("SWAP1")
    a.jump("sub_wots")
    a.jumpdest("wots_ret_2")

    # Layer 2 Path18
    a.op("SWAP2")
    a.push(2 << 96)
    a.op("OR")
    a.push(0x08)
    a.op("MSTORE")
    a.op("SWAP1")
    a.op("SWAP2")
    a.push(5322)
    a.op("ADD")
    a.op("SWAP2")
    emit_merkle_levels(a, "p18", "DUP3", 18, 0, const_top_idx=0)
    a.op("SWAP1")
    a.op("POP")

    # Final check -> return 0 (SIG_VALIDATION_SUCCESS) or 1 (SIG_VALIDATION_FAILED)
    a.push(MASK18)
    a.op("AND")
    a.push(MEM_ROOT)
    a.op("MLOAD")
    a.op("EQ")
    a.op("ISZERO")
    a.push(0)
    a.op("MSTORE")
    a.push(32)
    a.push(0)
    a.op("RETURN")

    a.jumpdest("ret_fail")
    a.push(1)
    a.push(0)
    a.op("MSTORE")
    a.push(32)
    a.push(0)
    a.op("RETURN")

    # =========================================================================
    # Subroutine: sub_wots (36 inlined 16-byte-stride chains)
    # =========================================================================
    a.jumpdest("sub_wots")
    a.op("DUP2")
    a.push(7 << 96)
    a.op("OR")
    a.push(0x08)
    a.op("MSTORE")
    a.push(0x28)
    a.op("MSTORE")
    a.op("DUP2")
    a.op("CALLDATALOAD")
    a.push(0x3A)
    a.op("MSTORE")
    a.push(0x3E)
    a.push(0)
    a.op("KECCAK256")

    a.op("SWAP1")
    a.op("DUP1")
    a.push(1 << 96)
    a.op("OR")
    a.push(0x68)
    a.op("MSTORE")
    a.push(0x08)
    a.op("MSTORE")

    a.push(112)
    a.op("SHR")
    a.op("DUP1")
    a.op("DUP1")
    a.push(SWAR_MASK_NIB)
    a.op("AND")
    a.op("SWAP1")
    a.push(4)
    a.op("SHR")
    a.push(SWAR_MASK_NIB)
    a.op("AND")
    a.op("ADD")
    a.op("DUP1")
    a.push(SWAR_MASK_BYTE)
    a.op("AND")
    a.op("SWAP1")
    a.push(8)
    a.op("SHR")
    a.push(SWAR_MASK_BYTE)
    a.op("AND")
    a.op("ADD")
    a.push(SWAR_MUL_9_SHL112)
    a.op("MUL")
    a.push(240)
    a.op("SHR")
    a.push(340)
    a.op("EQ")
    a.op("ISZERO")
    a.jumpi("ret_fail")

    def emit_inlined_chain_body_16(chain_idx: int):
        for step in range(15):
            a.jumpdest(f"c{chain_idx}_s{step}")
            if step == 0:
                a.op("PUSH0")
                a.push_exact(3, 0x27)
            else:
                a.push_exact(1, step)
                a.push_exact(2, 0x27)
            a.op("MSTORE8")
            a.push_exact(2, 0x28)
            a.op("MSTORE")
            a.push_exact(2, 0x3A)
            a.op("PUSH0")
            a.op("KECCAK256")
        a.jumpdest(f"c{chain_idx}_s15")
        a.push(0x88 + 18 * chain_idx)
        a.op("MSTORE")

    for i in range(36):
        if i != 0:
            a.push(i)
            a.push(0x23)
            a.op("MSTORE8")
        a.op("DUP2")
        a.push(4 + 18 * i)
        a.op("ADD")
        a.op("CALLDATALOAD")
        if i < 34:
            a.op("DUP2")
            a.push(136 - 4 * i)
            a.op("SHR")
            a.push(0xF0)
            a.op("AND")
        elif i == 34:
            a.op("DUP2")
            a.push(0xF0)
            a.op("AND")
        else:
            a.op("SWAP1")
            a.push(4)
            a.op("SHL")
            a.push(0xF0)
            a.op("AND")
        a.push_label(f"c{i}_s0")
        a.op("ADD")
        a.op("JUMP")
        emit_inlined_chain_body_16(i)

    a.op("POP")
    a.push(688)
    a.push(0x60)
    a.op("KECCAK256")
    a.op("SWAP1")
    a.op("JUMP")

    bytecode = a.assemble()
    for ci in range(36):
        b0 = a.labels[f"c{ci}_s0"]
        for s in range(16):
            assert a.labels[f"c{ci}_s{s}"] == b0 + 16 * s, f"stride mismatch c{ci}_s{s}"
    return bytecode


def main() -> None:
    root = Path(__file__).resolve().parents[2]
    acc_json = json.loads((root / "out/LeanSphincsAccount.sol/LeanSphincsAccount.json").read_text())
    base_bc = bytearray(bytes.fromhex(acc_json["deployedBytecode"]["object"].removeprefix("0x")))
    patch_off = base_bc.find(b"\x61\x16\x0e\x60\x24\x61\x16\xe4")
    assert patch_off != -1, "Could not locate validateUserOp staticcall site"

    entry_pc = len(base_bc)
    core_bc = build_core_verify(entry_pc)
    # Patch `PUSH2 0x160e; PUSH1 0x24` -> `PUSH2 <entry_pc>; JUMP; STOP`
    base_bc[patch_off : patch_off + 4] = b"\x61" + entry_pc.to_bytes(2, "big") + b"\x56"

    full_bc = bytes(base_bc) + core_bc
    assert len(full_bc) <= 24576, f"exceeds EIP-170: {len(full_bc)} > 24576"
    print(f"Assembled LeanSphincsAccountInlined runtime: {len(full_bc)} bytes (headroom: {24576 - len(full_bc)} B)")

    sol = f"""// SPDX-License-Identifier: MIT
// Auto-generated by scripts/experiments/generate_lean_sphincs_account_inlined.py
// Runtime bytecode size: {len(full_bc)} bytes (EIP-170 limit: 24,576 bytes, headroom: {24576 - len(full_bc)} B).
pragma solidity ^0.8.24;

contract LeanSphincsAccountInlined {{
    constructor() {{
        bytes memory runtime = hex"{full_bc.hex()}";
        assembly ("memory-safe") {{
            return(add(runtime, 32), mload(runtime))
        }}
    }}
}}
"""
    out_path = root / "src/experimental/LeanSphincsAccountInlined.sol"
    out_path.write_text(sol)
    print(f"Wrote {out_path}")


if __name__ == "__main__":
    main()
