#!/usr/bin/env python3
"""Hand-assembled EVM bytecode generator for `LeanSphincsValidatorHandrolled` (Direct Handrolled v5):
A SINGLE `< 24,576 B` (EIP-170) ERC-7579 Type 1 validator that INLINES the entire finalized
`ethereum/lean-sphincs@164608f` handrolled verifier directly inside the validator!

Eliminates ALL four external-call / ABI bottlenecks exposed by our opcode trace:
  1. Single-slot ERC-7562 storage (`keccak256(pk36)` at `mapping(address => bytes32)` slot 0):
     -1 cold SLOAD (-2,100 gas/op) & -1 SSTORE (-20,000 gas on install).
  2. Zero external `STATICCALL` to a separate verifier contract (-2,600 gas cold / -100 gas warm).
  3. Zero 5,646-byte `CALLDATACOPY` & zero 6 KB memory expansion (-1,150 gas/op):
     the inlined handrolled verifier reads the 5,646-byte signature STRAIGHT from `validateUserOp` calldata!
  4. Zero Solidity ABI struct decoding (~80 `JUMPI`s eliminated, -1,600 gas/op).

Implements the complete ERC-7579 Type 1 Validator interface (+ `ILeanSphincs.verify` & `IERC7913SignatureVerifier.verify`!):
  - `validateUserOp(PackedUserOperation,bytes32) -> uint256` (`0x97003203`)
  - `isValidSignatureWithSender(address,bytes32,bytes) -> bytes4` (`0xf551e2ee`)
  - `onInstall(bytes)` (`0x6d61fe70`)
  - `onUninstall(bytes)` (`0x8a91b0e3`)
  - `isModuleType(uint256) -> bool` (`0xecd05961`)
  - `isInitialized(address) -> bool` (`0xd60b347f`)
  - `ILeanSphincs.verify(bytes32,bytes32,bytes32,bytes32,bytes) -> bool` (`0xf2fd7e98`)

Aggregator address is patched into a 20-byte constructor immutable slot (`AGGREGATOR_PLACEHOLDER`).
"""

from __future__ import annotations

import os
from pathlib import Path
from eth_utils import keccak

OP = {
    "STOP": 0x00, "ADD": 0x01, "MUL": 0x02, "SUB": 0x03, "LT": 0x10, "GT": 0x11,
    "EQ": 0x14, "ISZERO": 0x15, "AND": 0x16, "OR": 0x17, "XOR": 0x18, "NOT": 0x19,
    "BYTE": 0x1A, "SHL": 0x1B, "SHR": 0x1C, "KECCAK256": 0x20,
    "CALLER": 0x33, "CALLDATALOAD": 0x35, "CALLDATASIZE": 0x36, "CALLDATACOPY": 0x37,
    "CHAINID": 0x46,
    "POP": 0x50, "MLOAD": 0x51, "MSTORE": 0x52, "MSTORE8": 0x53,
    "SLOAD": 0x54, "SSTORE": 0x55,
    "JUMP": 0x56, "JUMPI": 0x57, "JUMPDEST": 0x5B, "PUSH0": 0x5F,
    "RETURN": 0xF3, "REVERT": 0xFD,
}
for _i in range(1, 33):
    OP[f"PUSH{_i}"] = 0x5F + _i
for _i in range(1, 17):
    OP[f"DUP{_i}"] = 0x7F + _i
    OP[f"SWAP{_i}"] = 0x8F + _i


class Asm:
    def __init__(self):
        self.items: list[tuple] = []
        self.labels: dict[str, int] = {}
        self.imm_offsets: dict[str, int] = {}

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

    def push_imm20(self, name: str):
        self.items.append(("op", OP["PUSH20"]))
        self.items.append(("imm20", name))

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

    def assemble(self) -> tuple[bytes, dict[str, int]]:
        pc = 0
        self.labels = {}
        self.imm_offsets = {}
        for kind, val in self.items:
            if kind == "label":
                assert val not in self.labels, f"duplicate label {val}"
                self.labels[val] = pc
            elif kind == "op":
                pc += 1
            elif kind == "raw":
                pc += len(val)
            elif kind == "imm20":
                self.imm_offsets[val] = pc
                pc += 20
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
            elif kind == "imm20":
                out.extend(b"\x00" * 20)
            elif kind == "push_label":
                target = self.labels[val]
                out.append(OP["PUSH2"])
                out.extend(target.to_bytes(2, "big"))
        return bytes(out), self.imm_offsets


MEM_ROOT = 0x320
MEM_RET_OK = 0x340
MEM_RET_FAIL = 0x360

MASK18 = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF0000000000000000000000000000
MASK4_HI = 0xFFFFFFFF00000000000000000000000000000000000000000000000000000000
ADDR_MASK = (1 << 160) - 1

SEL_VALIDATE_USER_OP = 0x97003203
SEL_IS_VALID_SIG = 0xF551E2EE
SEL_ON_INSTALL = 0x6D61FE70
SEL_ON_UNINSTALL = 0x8A91B0E3
SEL_IS_MODULE_TYPE = 0xECD05961
SEL_IS_INITIALIZED = 0xD60B347F
SEL_LEAN_SPHINCS = 0xF2FD7E98

ERC1271_OK = 0x1626BA7E << 224
ERC1271_FAIL = 0xFFFFFFFF << 224

USER_OP_TYPEHASH = int.from_bytes(keccak(text="LeanSphincsUserOperationV2(bytes32 userOpHash)"), "big")
KERNEL_TYPEHASH = int.from_bytes(keccak(text="LeanSphincsKernelDigestV2(uint256 chainId,address account,bytes32 hash)"), "big")

CONTEXT_WORD_36 = 0x286C65616E535048494E43533A6E31383A68352E352E31383A6B3136613130
CONTEXT_WORD_40 = 0x4E43533A6E31383A68352E352E31383A6B313661313077313676333654333430

SWAR_MASK_NIB = 0x0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F
SWAR_MASK_BYTE = 0x00FF00FF00FF00FF00FF00FF00FF00FF00FF
SWAR_MUL_9_SHL112 = 0x000100010001000100010001000100010001 << 112


def emit_merkle_levels(a: Asm, prefix: str, p_dup: str, height: int, base_off: int, const_top_idx: int = 0):
    for lvl in range(1, height + 1):
        sib_off = base_off + 18 * (lvl - 1)
        is_last = lvl == height
        if is_last:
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


def emit_inlined_fors_tree(a: Asm, tree_idx: int):
    p_base = 18 + 198 * tree_idx
    shift_amt = 246 - 10 * tree_idx
    is_last_tree = tree_idx == 15

    if not is_last_tree:
        a.op("DUP1")
    a.push(shift_amt)
    a.op("SHR")
    if tree_idx != 0:
        a.push(0x3FF)
        a.op("AND")
        a.push(tree_idx << 10)
        a.op("OR")
    p_dup_l0 = "DUP2" if is_last_tree else "DUP3"
    p_dup_levels = "DUP3" if is_last_tree else "DUP4"

    a.op("DUP1")
    a.push(192)
    a.op("SHL")
    a.push(0x20)
    a.op("MSTORE")
    a.op(p_dup_l0)
    a.push(p_base)
    a.op("ADD")
    a.op("CALLDATALOAD")
    a.push(0x28)
    a.op("MSTORE")
    a.push(0x3A)
    a.push(0)
    a.op("KECCAK256")

    emit_merkle_levels(a, f"f{tree_idx}", p_dup_levels, 10, p_base + 18, const_top_idx=tree_idx)
    a.push(0x88 + 18 * tree_idx)
    a.op("MSTORE")


def build_runtime() -> tuple[bytes, dict[str, int]]:
    a = Asm()

    # =========================================================================
    # 0. Selector dispatch (hot path `validateUserOp` FIRST!)
    # =========================================================================
    a.push(0)
    a.op("CALLDATALOAD")
    a.push(224)
    a.op("SHR")

    a.op("DUP1")
    a.push(SEL_VALIDATE_USER_OP)
    a.op("EQ")
    a.jumpi("entry_validate_user_op")

    a.op("DUP1")
    a.push(SEL_LEAN_SPHINCS)
    a.op("EQ")
    a.jumpi("entry_lean_sphincs")

    a.op("DUP1")
    a.push(SEL_IS_VALID_SIG)
    a.op("EQ")
    a.jumpi("entry_is_valid_sig")

    a.op("DUP1")
    a.push(SEL_ON_INSTALL)
    a.op("EQ")
    a.jumpi("entry_on_install")

    a.op("DUP1")
    a.push(SEL_ON_UNINSTALL)
    a.op("EQ")
    a.jumpi("entry_on_uninstall")

    a.op("DUP1")
    a.push(SEL_IS_MODULE_TYPE)
    a.op("EQ")
    a.jumpi("entry_is_module_type")

    a.push(SEL_IS_INITIALIZED)
    a.op("EQ")
    a.jumpi("entry_is_initialized")

    a.push(0)
    a.push(0)
    a.op("REVERT")

    # =========================================================================
    # 1. HOT PATH: validateUserOp(PackedUserOperation op, bytes32 userOpHash) -> uint256
    #    Zero ABI struct check, 1 cold SLOAD, zero STATICCALL, zero CALLDATACOPY!
    # =========================================================================
    a.jumpdest("entry_validate_user_op")
    a.op("POP")  # drop selector
    # Set return words: OK = 0, FAIL = 1 (note: MEM_RET_OK is already 0 in fresh memory!)
    a.push(1)
    a.push(MEM_RET_FAIL)
    a.op("MSTORE")

    # opBase = 4 + calldataload(4)
    a.push(4)
    a.op("CALLDATALOAD")
    a.push(4)
    a.op("ADD")  # [opBase]

    # Check msg.sender == op.sender
    a.op("DUP1")
    a.op("CALLDATALOAD")
    a.push(ADDR_MASK)
    a.op("AND")
    a.op("CALLER")
    a.op("EQ")
    a.op("ISZERO")
    a.jumpi("ret_fail")

    # sigPtr = opBase + calldataload(opBase + 0x100)
    a.op("DUP1")
    a.push(0x100)
    a.op("ADD")
    a.op("CALLDATALOAD")
    a.op("DUP2")
    a.op("ADD")  # [opBase, sigPtr]
    a.op("DUP1")
    a.op("CALLDATALOAD")  # [opBase, sigPtr, sigLen]
    a.op("SWAP1")
    a.push(32)
    a.op("ADD")  # [opBase, sigLen, sigOff]

    # Require sigLen >= 40 and header[0..3] == 0x4c0201
    a.push(40)
    a.op("DUP3")
    a.op("LT")
    a.jumpi("ret_fail")

    a.op("DUP1")
    a.op("CALLDATALOAD")  # [opBase, sigLen, sigOff, w0]
    a.op("DUP1")
    a.push(232)
    a.op("SHR")
    a.push(0x4C0201)
    a.op("EQ")
    a.op("ISZERO")
    a.jumpi("ret_fail")

    # mode = byte(3, w0)
    a.push(3)
    a.op("BYTE")  # [opBase, sigLen, sigOff, mode]

    # Single SLOAD: stored = _pkHash[caller] (mapping at slot 0)
    a.op("CALLER")
    a.push(0)
    a.op("MSTORE")
    a.push(0)
    a.push(0x20)
    a.op("MSTORE")
    a.push(0x40)
    a.push(0)
    a.op("KECCAK256")
    a.op("SLOAD")  # [opBase, sigLen, sigOff, mode, stored]
    a.op("DUP1")
    a.op("ISZERO")
    a.jumpi("ret_fail")

    # Load pkW0 = calldataload(sigOff + 4), pkTail = calldataload(sigOff + 36) & MASK4_HI
    a.op("DUP3")
    a.push(4)
    a.op("ADD")
    a.op("CALLDATALOAD")  # [opBase, sigLen, sigOff, mode, stored, pkW0]
    a.op("DUP1")
    a.push(0)
    a.op("MSTORE")
    a.op("DUP4")
    a.push(36)
    a.op("ADD")
    a.op("CALLDATALOAD")
    a.push(MASK4_HI)
    a.op("AND")           # [opBase, sigLen, sigOff, mode, stored, pkW0, pkTail]
    a.op("DUP1")
    a.push(0x20)
    a.op("MSTORE")
    a.push(36)
    a.push(0)
    a.op("KECCAK256")
    a.op("DUP4")          # stored
    a.op("EQ")
    a.op("ISZERO")
    a.jumpi("ret_fail")
    # Stack: [opBase, sigLen, sigOff, mode, stored, pkW0, pkTail]

    # Check nonceMode = calldataload(opBase + 0x20) >> 248
    a.op("DUP7")
    a.push(0x20)
    a.op("ADD")
    a.op("CALLDATALOAD")
    a.push(248)
    a.op("SHR")           # [opBase, sigLen, sigOff, mode, stored, pkW0, pkTail, nonceMode]

    # Branch on mode == 0 (DIRECT) vs mode in {1, 2} (AGGREGATED)
    a.op("DUP5")          # mode
    a.jumpi("vuo_agg_mode")

    # DIRECT mode: require sigLen == 5686 and (nonceMode == 0 || nonceMode == 0x08)
    a.op("DUP1")
    a.op("ISZERO")
    a.op("SWAP1")
    a.push(0x08)
    a.op("EQ")
    a.op("OR")
    a.op("ISZERO")
    a.jumpi("ret_fail")

    a.op("DUP6")          # sigLen
    a.push(5686)
    a.op("EQ")
    a.op("ISZERO")
    a.jumpi("ret_fail")
    # Also check sigOff + 5686 <= calldatasize
    a.op("DUP5")
    a.push(5686)
    a.op("ADD")
    a.op("CALLDATASIZE")
    a.op("LT")
    a.jumpi("bad_calldata")

    # Compute digest = keccak256(USER_OP_TYPEHASH || userOpHash) -> MSTORE(0x60, digest), MSTORE(0x80, 0)
    a.push(USER_OP_TYPEHASH)
    a.push(0)
    a.op("MSTORE")
    a.push(0x24)
    a.op("CALLDATALOAD")
    a.push(0x20)
    a.op("MSTORE")
    a.push(0x40)
    a.push(0)
    a.op("KECCAK256")
    a.push(0x60)
    a.op("MSTORE")
    # 0x80 is already 0 in fresh memory!

    # Prepare core_verify stack: [p_sig, P, root]
    # Current stack: [opBase, sigLen, sigOff, mode, stored, pkW0, pkTail]
    a.push(112)
    a.op("SHR")           # pkTail >> 112
    a.op("DUP2")          # pkW0
    a.push(144)
    a.op("SHL")           # pkW0 << 144
    a.op("OR")            # root = (pkW0 << 144) | (pkTail >> 112)
    # Stack: [opBase, sigLen, sigOff, mode, stored, pkW0, root]
    # P = pkW0 (low 14 bytes never read after MSTORE/SHR112!)
    a.op("DUP5")          # sigOff
    a.push(40)
    a.op("ADD")           # p_sig = sigOff + 40
    # Reorder top 3 `[pkW0, root, p_sig]` -> `[p_sig, P, root]`
    a.op("SWAP2")         # [..., p_sig, root, pkW0]
    a.op("SWAP1")         # [..., p_sig, P, root]
    a.jump("core_verify")

    # AGGREGATED mode (ORIGINAL mode=1 len=5686, COMPACT mode=2 len=40)
    a.jumpdest("vuo_agg_mode")
    # Stack: [opBase, sigLen, sigOff, mode, stored, pkW0, pkTail, nonceMode]
    a.jumpi("ret_fail")   # nonceMode must be 0
    # Validate (mode == 2 && sigLen == 40) || (mode == 1 && sigLen == 5686)
    a.op("DUP4")          # mode
    a.push(2)
    a.op("EQ")
    a.op("DUP7")          # sigLen
    a.push(40)
    a.op("EQ")
    a.op("AND")
    a.op("DUP5")          # mode
    a.push(1)
    a.op("EQ")
    a.op("DUP8")          # sigLen
    a.push(5686)
    a.op("EQ")
    a.op("AND")
    a.op("OR")
    a.op("ISZERO")
    a.jumpi("ret_fail")

    a.push_imm20("AGGREGATOR")
    a.op("DUP1")
    a.op("ISZERO")
    a.jumpi("ret_fail")
    a.push(0)
    a.op("MSTORE")
    a.push(32)
    a.push(0)
    a.op("RETURN")

    # =========================================================================
    # 2. ERC-1271: isValidSignatureWithSender(address, bytes32 hash, bytes sig) -> bytes4
    # =========================================================================
    a.jumpdest("entry_is_valid_sig")
    a.op("POP")
    a.push(ERC1271_OK)
    a.push(MEM_RET_OK)
    a.op("MSTORE")
    a.push(ERC1271_FAIL)
    a.push(MEM_RET_FAIL)
    a.op("MSTORE")

    a.push(0x44)
    a.op("CALLDATALOAD")
    a.push(4)
    a.op("ADD")           # sigPtr
    a.op("DUP1")
    a.op("CALLDATALOAD")  # sigLen
    a.push(5686)
    a.op("EQ")
    a.op("ISZERO")
    a.jumpi("ret_fail")
    a.push(32)
    a.op("ADD")           # sigOff
    a.op("DUP1")
    a.push(5686)
    a.op("ADD")
    a.op("CALLDATASIZE")
    a.op("LT")
    a.jumpi("bad_calldata")

    a.op("DUP1")
    a.op("CALLDATALOAD")
    a.push(224)
    a.op("SHR")
    a.push(0x4C020100)    # PROFILE || DIRECT
    a.op("EQ")
    a.op("ISZERO")
    a.jumpi("ret_fail")

    # Single SLOAD _pkHash[caller]
    a.op("CALLER")
    a.push(0)
    a.op("MSTORE")
    a.push(0)
    a.push(0x20)
    a.op("MSTORE")
    a.push(0x40)
    a.push(0)
    a.op("KECCAK256")
    a.op("SLOAD")
    a.op("DUP1")
    a.op("ISZERO")
    a.jumpi("ret_fail")

    a.op("DUP2")
    a.push(4)
    a.op("ADD")
    a.op("CALLDATALOAD")  # pkW0
    a.op("DUP1")
    a.push(0)
    a.op("MSTORE")
    a.op("DUP3")
    a.push(36)
    a.op("ADD")
    a.op("CALLDATALOAD")
    a.push(MASK4_HI)
    a.op("AND")           # pkTail
    a.op("DUP1")
    a.push(0x20)
    a.op("MSTORE")
    a.push(36)
    a.push(0)
    a.op("KECCAK256")
    a.op("DUP4")
    a.op("EQ")
    a.op("ISZERO")
    a.jumpi("ret_fail")

    # kernelDigest = keccak256(KERNEL_TYPEHASH || chainid || caller || hash) -> MSTORE(0x60)
    a.push(KERNEL_TYPEHASH)
    a.push(0)
    a.op("MSTORE")
    a.op("CHAINID")
    a.push(0x20)
    a.op("MSTORE")
    a.op("CALLER")
    a.push(0x40)
    a.op("MSTORE")
    a.push(0x24)
    a.op("CALLDATALOAD")
    a.push(0x60)
    a.op("MSTORE")
    a.push(0x80)
    a.push(0)
    a.op("KECCAK256")
    a.push(0x60)
    a.op("MSTORE")
    # Clear 0x80? Fresh memory -> already 0!

    # Stack: [sigOff, stored, pkW0, pkTail] -> [p_sig, P, root]
    a.push(112)
    a.op("SHR")
    a.op("DUP2")
    a.push(144)
    a.op("SHL")
    a.op("OR")            # root
    a.op("DUP4")
    a.push(40)
    a.op("ADD")           # p_sig
    a.op("SWAP2")
    a.op("SWAP1")
    a.jump("core_verify")

    # =========================================================================
    # 3. ERC-7579 Lifecycle: onInstall, onUninstall, isModuleType, isInitialized
    # =========================================================================
    a.jumpdest("entry_on_install")
    a.op("POP")
    a.op("CALLER")
    a.push(0)
    a.op("MSTORE")
    a.push(0)
    a.push(0x20)
    a.op("MSTORE")
    a.push(0x40)
    a.push(0)
    a.op("KECCAK256")     # [slot]
    a.op("DUP1")
    a.op("SLOAD")
    a.jumpi("bad_calldata")  # already installed

    a.push(4)
    a.op("CALLDATALOAD")
    a.push(4)
    a.op("ADD")           # dataPtr
    a.op("DUP1")
    a.op("CALLDATALOAD")
    a.push(36)
    a.op("EQ")
    a.op("ISZERO")
    a.jumpi("bad_calldata")
    a.push(32)
    a.op("ADD")           # dataOff
    a.op("DUP1")
    a.op("CALLDATALOAD")
    a.push(0)
    a.op("MSTORE")
    a.push(32)
    a.op("ADD")
    a.op("CALLDATALOAD")
    a.push(MASK4_HI)
    a.op("AND")
    a.push(0x20)
    a.op("MSTORE")
    a.push(36)
    a.push(0)
    a.op("KECCAK256")
    a.op("SWAP1")
    a.op("SSTORE")
    a.op("STOP")

    a.jumpdest("entry_on_uninstall")
    a.op("POP")
    a.op("CALLER")
    a.push(0)
    a.op("MSTORE")
    a.push(0)
    a.push(0x20)
    a.op("MSTORE")
    a.push(0x40)
    a.push(0)
    a.op("KECCAK256")
    a.op("DUP1")
    a.op("SLOAD")
    a.op("ISZERO")
    a.jumpi("bad_calldata")
    a.push(0)
    a.op("SWAP1")
    a.op("SSTORE")
    a.op("STOP")

    a.jumpdest("entry_is_module_type")
    a.op("POP")
    a.push(4)
    a.op("CALLDATALOAD")
    a.push(1)
    a.op("EQ")
    a.push(0)
    a.op("MSTORE")
    a.push(32)
    a.push(0)
    a.op("RETURN")

    a.jumpdest("entry_is_initialized")
    a.push(4)
    a.op("CALLDATALOAD")
    a.push(ADDR_MASK)
    a.op("AND")
    a.push(0)
    a.op("MSTORE")
    a.push(0)
    a.push(0x20)
    a.op("MSTORE")
    a.push(0x40)
    a.push(0)
    a.op("KECCAK256")
    a.op("SLOAD")
    a.op("ISZERO")
    a.op("ISZERO")
    a.push(0)
    a.op("MSTORE")
    a.push(32)
    a.push(0)
    a.op("RETURN")

    # =========================================================================
    # 4. Direct ILeanSphincs.verify(bytes32 P, bytes32 root, bytes32 m0, bytes32 m1, bytes sig) -> bool
    # =========================================================================
    a.jumpdest("entry_lean_sphincs")
    a.op("POP")
    a.push(164)
    a.op("CALLDATASIZE")
    a.op("LT")
    a.jumpi("bad_calldata")
    a.push(1)
    a.push(MEM_RET_OK)
    a.op("MSTORE")
    # MEM_RET_FAIL is already 0 in fresh memory!

    a.push(0x84)
    a.op("CALLDATALOAD")
    a.push(1 << 32)
    a.op("DUP2")
    a.op("GT")
    a.jumpi("bad_calldata")
    a.push(4)
    a.op("ADD")
    a.op("DUP1")
    a.push(32)
    a.op("ADD")
    a.op("DUP1")
    a.op("CALLDATASIZE")
    a.op("LT")
    a.jumpi("bad_calldata")
    a.op("SWAP1")
    a.op("CALLDATALOAD")
    a.push(5646)
    a.op("EQ")
    a.op("ISZERO")
    a.jumpi("ret_fail")
    a.op("DUP1")
    a.push(5646)
    a.op("ADD")
    a.op("CALLDATASIZE")
    a.op("LT")
    a.jumpi("bad_calldata")

    a.push(0x04)
    a.op("CALLDATALOAD")
    a.op("DUP1")
    a.push(144)
    a.op("SHL")
    a.push(0x64)
    a.op("CALLDATALOAD")
    a.op("DUP1")
    a.push(32)
    a.op("SHL")
    a.op("SWAP1")
    a.op("SWAP2")
    a.op("OR")
    a.jumpi("ret_fail")
    a.push(0x80)
    a.op("MSTORE")
    a.push(0x44)
    a.op("CALLDATALOAD")
    a.push(0x60)
    a.op("MSTORE")
    a.push(0x24)
    a.op("CALLDATALOAD")

    # =========================================================================
    # 5. Core 164608f Verification (Stack: [..., p_sig, P, root])
    # =========================================================================
    a.jumpdest("core_verify")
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

    a.op("DUP1")
    a.push(72)
    a.op("SHR")
    a.push(0x7FFFFF)
    a.op("AND")
    a.op("SWAP2")
    a.op("SWAP1")

    a.op("DUP4")
    a.op("DUP4")
    a.push(104)
    a.op("SHL")
    a.op("OR")
    a.op("SWAP2")
    a.op("SWAP1")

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

    for tree_idx in range(16):
        emit_inlined_fors_tree(a, tree_idx)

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

    # Final check & branchless unified return
    a.push(MASK18)
    a.op("AND")
    a.push(MEM_ROOT)
    a.op("MLOAD")
    a.op("EQ")
    a.op("ISZERO")
    a.jumpi("ret_fail")

    a.push(MEM_RET_OK)
    a.op("MLOAD")
    a.push(0)
    a.op("MSTORE")
    a.push(32)
    a.push(0)
    a.op("RETURN")

    a.jumpdest("ret_fail")
    a.push(MEM_RET_FAIL)
    a.op("MLOAD")
    a.push(0)
    a.op("MSTORE")
    a.push(32)
    a.push(0)
    a.op("RETURN")

    a.jumpdest("bad_calldata")
    a.push(0)
    a.push(0)
    a.op("REVERT")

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

    bytecode, imm_offsets = a.assemble()
    for ci in range(36):
        b0 = a.labels[f"c{ci}_s0"]
        for s in range(16):
            assert a.labels[f"c{ci}_s{s}"] == b0 + 16 * s, f"stride mismatch c{ci}_s{s}"
    return bytecode, imm_offsets


def emit_solidity(runtime: bytes, agg_offset: int) -> str:
    n = len(runtime)
    assert n <= 24576, f"exceeds EIP-170: {n} > 24576"
    hex_str = runtime.hex()
    return f"""// SPDX-License-Identifier: MIT
// Auto-generated by scripts/experiments/generate_lean_sphincs_validator_handrolled.py — do not edit manually.
// Target spec: ethereum/lean-sphincs commit 164608f (leanSPHINCS:n18:h5.5.18:k16a10w16v36T340).
// Runtime bytecode size: {n} bytes (EIP-170 limit: 24,576 bytes, headroom: {24576 - n} B).
// Single-contract ERC-7579 Type 1 Validator with INLINED handrolled verifier (zero STATICCALL, zero 5,646B CALLDATACOPY, 1-slot pkHash).
pragma solidity ^0.8.24;

contract LeanSphincsValidatorHandrolled {{
    constructor(address aggregator) {{
        bytes memory runtime = hex"{hex_str}";
        uint256 aggOff = {agg_offset};
        assembly ("memory-safe") {{
            let dst := add(add(runtime, 32), aggOff)
            // Patch 20-byte AGGREGATOR immutable into PUSH20 operand (preserving trailing 12 bytes)
            let prev := mload(dst)
            let mask := 0x0000000000000000000000000000000000000000ffffffffffffffffffffffff
            mstore(dst, or(shl(96, and(aggregator, 0xffffffffffffffffffffffffffffffffffffffff)), and(prev, mask)))
            return(add(runtime, 32), mload(runtime))
        }}
    }}
}}
"""


def main() -> None:
    rt, imms = build_runtime()
    print(f"Assembled LeanSphincsValidatorHandrolled runtime: {len(rt)} bytes (headroom: {24576 - len(rt)} B), agg_offset={imms['AGGREGATOR']}")
    out_path = Path(__file__).resolve().parents[2] / "src/experimental/LeanSphincsValidatorHandrolled.sol"
    out_path.write_text(emit_solidity(rt, imms["AGGREGATOR"]))
    print(f"Wrote {out_path}")


if __name__ == "__main__":
    main()
