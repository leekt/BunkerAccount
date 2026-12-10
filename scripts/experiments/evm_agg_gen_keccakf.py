#!/usr/bin/env python3
"""
Hand-assembles ultra-optimized raw EVM bytecode for 24-round Keccak-f[1600]
(LeanVmKeccakFHandrolled.sol) using:
  - 14-gas 64-bit rotate-left via MUL((1<<(192+r)) | (1<<(128+r))) + SHR(192)
    (automatically produces clean 64-bit output with upper 192 bits zero, ZERO MASK64!)
  - 2-round ping-pong unrolled loop (fixed memory offsets A=0x000..0x300, B=0x320..0x620)
  - Fused Theta + Rho + Pi + Chi (ZERO intermediate B-buffer round-trips!)
  - Stack-resident constants (iters, rc_ptr, C_1, 192, d4..d0) with zero stack spills
  - Dual entrypoint:
      calldatasize == 800 : 1 permutation on 25x32B state, returns 800B
      calldatasize == 832 : `iters = calldataload(800)` permutations, returns 800B
"""

from pathlib import Path

KECCAK_RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]
KECCAK_RHO = [0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14]
KECCAK_PI = [i // 5 + 5 * ((2 * (i % 5) + 3 * (i // 5)) % 5) for i in range(25)]
# Inverse pi: for output position dst = x + 5*y, which src lane i maps to dst?
INV_PI = [0] * 25
for src_i, dst_i in enumerate(KECCAK_PI):
    INV_PI[dst_i] = src_i


class Asm:
    def __init__(self):
        self.code = bytearray()
        self.labels = {}
        self.fixups = []  # (pos, label_name, size_bytes)

    def op(self, b):
        self.code.append(b)

    def push_int(self, v):
        if v == 0:
            self.op(0x5F)  # PUSH0 (Cancun!)
            return
        nb = (v.bit_length() + 7) // 8
        assert 1 <= nb <= 32
        self.op(0x5F + nb)
        self.code.extend(v.to_bytes(nb, "big"))

    def push_label2(self, name):
        self.op(0x61)  # PUSH2
        self.fixups.append((len(self.code), name, 2))
        self.code.extend(b"\x00\x00")

    def label(self, name):
        self.labels[name] = len(self.code)
        self.op(0x5B)  # JUMPDEST

    def label_raw(self, name):
        self.labels[name] = len(self.code)

    def dup(self, n):
        assert 1 <= n <= 16
        self.op(0x7F + n)

    def swap(self, n):
        assert 1 <= n <= 16
        self.op(0x8F + n)

    def add(self): self.op(0x01)
    def mul(self): self.op(0x02)
    def sub(self): self.op(0x03)
    def lt(self): self.op(0x10)
    def eq(self): self.op(0x14)
    def iszero(self): self.op(0x15)
    def and_(self): self.op(0x16)
    def or_(self): self.op(0x17)
    def xor(self): self.op(0x18)
    def not_(self): self.op(0x19)
    def shl(self): self.op(0x1B)
    def shr(self): self.op(0x1C)
    def calldataload(self): self.op(0x35)
    def calldatasize(self): self.op(0x36)
    def calldatacopy(self): self.op(0x37)
    def codecopy(self): self.op(0x39)
    def pop(self): self.op(0x50)
    def mload(self): self.op(0x51)
    def mstore(self): self.op(0x52)
    def jump(self): self.op(0x56)
    def jumpi(self): self.op(0x57)
    def ret(self): self.op(0xF3)
    def revert(self): self.op(0xFD)

    def finalize(self) -> bytes:
        for pos, name, sz in self.fixups:
            target = self.labels[name]
            assert target < (1 << (8 * sz))
            self.code[pos : pos + sz] = target.to_bytes(sz, "big")
        return bytes(self.code)


def rot_const(r: int) -> int:
    assert 1 <= r <= 63
    return (1 << (192 + r)) | (1 << (128 + r))


def emit_round(a: Asm, src_base: int, dst_base: int, rc_offset: int):
    """
    Stack on entry:  [iters, rc_ptr, C_1, 192]   (top = 192)
    Stack on exit:   [iters, rc_ptr, C_1, 192]
    rc_offset is 0 for round 1 of pair, 0x20 for round 2 of pair.
    """
    # 1. Theta: compute c0, c1, c2, c3, c4 onto stack
    # After loop: [iters, rc_ptr, C_1, 192, c0, c1, c2, c3, c4] (top=c4)
    for x in range(5):
        a.push_int(src_base + 32 * x)
        a.mload()
        for y in range(1, 5):
            a.push_int(src_base + 32 * (x + 5 * y))
            a.mload()
            a.xor()

    # 2. Compute d0..d4 from c0..c4:
    # Current stack (depth 9):
    #   9:iters, 8:rc_ptr, 7:C_1, 6:192, 5:c0, 4:c1, 3:c2, 2:c3, 1:c4
    # We push d0, d1, d2, d3, d4 (depths grow 9 -> 14):
    #   d_x = c[(x+4)%5] ^ rotl1(c[(x+1)%5])
    for x in range(5):
        # Current stack has x elements above c4 (d0..d_{x-1})
        # Depth of c_k is (5 - k) + x
        # Depth of 192 is 6 + x; depth of C_1 is 7 + x
        c_next = (x + 1) % 5
        c_prev = (x + 4) % 5
        a.dup((5 - c_next) + x)      # +1 -> push c_next
        a.dup(7 + x + 1)             # +2 -> push C_1
        a.mul()                      # +1 -> c_next * C_1
        a.dup(6 + x + 1)             # +2 -> push 192
        a.shr()                      # +1 -> rotl1(c_next)
        a.dup((5 - c_prev) + x + 1)  # +2 -> push c_prev
        a.xor()                      # +1 -> d_x

    # Stack is now: [iters, rc_ptr, C_1, 192, c0, c1, c2, c3, c4, d0, d1, d2, d3, d4]
    # Replace c0..c4 with d4, d3, d2, d1, d0 and pop c0..c4!
    # Wait:
    #   SWAP9 -> [..., d4, c1, c2, c3, c4, d0, d1, d2, d3, c0]; POP
    #   SWAP7 -> [..., d4, d3, c2, c3, c4, d0, d1, d2, c1]; POP
    #   SWAP5 -> [..., d4, d3, d2, c3, c4, d0, d1, c2]; POP
    #   SWAP3 -> [..., d4, d3, d2, d1, c4, d0, c3]; POP
    #   SWAP1 -> [..., d4, d3, d2, d1, d0, c4]; POP
    for sw in (9, 7, 5, 3, 1):
        a.swap(sw)
        a.pop()

    # Stack is now (depth 9):
    #   9:iters, 8:rc_ptr, 7:C_1, 6:192, 5:d4, 4:d3, 3:d2, 2:d1, 1:d0
    # Depth of d_k = k + 1!

    # 3. Fused Rho + Pi + Chi for 5 rows y = 0..4
    for y in range(5):
        # Push b0, b1, b2, b3, b4 for row y
        for x in range(5):
            dst_idx = x + 5 * y
            src_idx = INV_PI[dst_idx]
            sx = src_idx % 5
            rho = KECCAK_RHO[src_idx]
            # Currently x elements (b0..b_{x-1}) above d0
            a.push_int(src_base + 32 * src_idx)  # +1
            a.mload()                            # +1
            a.dup((sx + 1) + x + 1)              # +2 (d_{sx})
            a.xor()                              # +1
            if rho != 0:
                a.push_int(rot_const(rho))       # +2
                a.mul()                          # +1
                a.dup(6 + x + 1)                 # +2 (192)
                a.shr()                          # +1
        # Stack is now (depth 14):
        #   14:iters, 13:rc_ptr, 12:C_1, 11:192, 10:d4, 9:d3, 8:d2, 7:d1, 6:d0,
        #   5:b0, 4:b1, 3:b2, 2:b3, 1:b4

        # Chi lane 0: a0 = b0 ^ (~b1 & b2) (^ rc if y == 0)
        a.dup(3)   # b2 (15)
        a.dup(5)   # b1 (16)
        a.not_()   # ~b1 (16)
        a.and_()   # ~b1 & b2 (15)
        a.dup(6)   # b0 (16)
        a.xor()    # a0 (15)
        if y == 0:
            a.dup(14)  # rc_ptr (16)
            if rc_offset != 0:
                # Wait: depth would hit 17 if we push rc_offset! Avoid by advancing rc_ptr before round 2!
                raise AssertionError("rc_offset must be 0")
            a.mload()  # rc (16)
            a.xor()    # a0 ^ rc (15)
        a.push_int(dst_base + 32 * (5 * y + 0))  # 16
        a.mstore()                               # 14

        # Chi lane 1: a1 = b1 ^ (~b2 & b3)
        a.dup(2)   # b3 (15)
        a.dup(4)   # b2 (16)
        a.not_()
        a.and_()   # (15)
        a.dup(5)   # b1 (16)
        a.xor()    # (15)
        a.push_int(dst_base + 32 * (5 * y + 1))
        a.mstore() # 14

        # Chi lane 2: a2 = b2 ^ (~b3 & b4)
        a.dup(1)   # b4 (15)
        a.dup(3)   # b3 (16)
        a.not_()
        a.and_()   # (15)
        a.dup(4)   # b2 (16)
        a.xor()    # (15)
        a.push_int(dst_base + 32 * (5 * y + 2))
        a.mstore() # 14

        # Chi lane 3: a3 = b3 ^ (~b4 & b0)
        a.dup(5)   # b0 (15)
        a.dup(2)   # b4 (16)
        a.not_()
        a.and_()   # (15)
        a.dup(3)   # b3 (16)
        a.xor()    # (15)
        a.push_int(dst_base + 32 * (5 * y + 3))
        a.mstore() # 14

        # Chi lane 4: a4 = b4 ^ (~b0 & b1), consuming b0..b4!
        # Stack top 5: [b0, b1, b2, b3, b4]
        a.swap(1); a.pop()  # [b0, b1, b2, b4]
        a.swap(1); a.pop()  # [b0, b1, b4]
        a.swap(2)           # [b4, b1, b0]
        a.not_()            # [b4, b1, ~b0]
        a.and_()            # [b4, ~b0 & b1]
        a.xor()             # [a4]
        a.push_int(dst_base + 32 * (5 * y + 4))
        a.mstore()          # depth 9!

    # Pop d0..d4 (back to [iters, rc_ptr, C_1, 192])
    for _ in range(5):
        a.pop()


def build_keccakf_runtime() -> bytes:
    a = Asm()

    # Check calldatasize: 800 (fast 1-iter) or 832 (multi-iter)
    a.calldatasize()
    a.dup(1)
    a.push_int(800)
    a.eq()
    a.push_label2("fast_one")
    a.jumpi()

    a.push_int(832)
    a.eq()
    a.push_label2("multi_iter")
    a.jumpi()
    a.push_int(0); a.push_int(0); a.revert()

    a.label("fast_one")
    a.pop()
    a.push_int(1)
    a.push_label2("start")
    a.jump()

    a.label("multi_iter")
    a.push_int(800)
    a.calldataload()  # iters
    a.dup(1)
    a.iszero()
    a.push_label2("zero_iters")
    a.jumpi()

    a.label("start")
    # Stack: [iters]
    # Copy 800B input state from calldata[0..800] -> mem[0..800]
    a.push_int(800)
    a.push_int(0)
    a.push_int(0)
    a.calldatacopy()

    # Copy 768B RC table from code[rc_table .. rc_table+768] -> mem[0x640 .. 0x940]
    a.push_int(768)
    a.push_label2("rc_table")
    a.push_int(0x640)
    a.codecopy()

    # Outer loop: stack [iters]
    a.label("iter_loop")
    # Push [rc_ptr=0x640, C_1, 192]
    a.push_int(0x640)
    a.push_int(rot_const(1))
    a.push_int(192)

    a.label("round_pair_loop")
    # Stack: [iters, rc_ptr, C_1, 192]
    # Round 1: A (0x000) -> B (0x320) using rc_ptr
    emit_round(a, 0x000, 0x320, 0)

    # Advance rc_ptr by 0x20: [iters, rc_ptr, C_1, 192] -> swap2, push 0x20, add, swap2
    a.swap(2)
    a.push_int(0x20)
    a.add()
    a.swap(2)

    # Round 2: B (0x320) -> A (0x000) using rc_ptr
    emit_round(a, 0x320, 0x000, 0)

    # Advance rc_ptr by 0x20 and check < 0x940
    a.swap(2)          # [iters, 192, C_1, rc_ptr]
    a.push_int(0x20)
    a.add()            # [iters, 192, C_1, rc_ptr']
    a.dup(1)           # [iters, 192, C_1, rc_ptr', rc_ptr']
    a.push_int(0x940)  # [iters, 192, C_1, rc_ptr', rc_ptr', 0x940]
    a.swap(1)          # [iters, 192, C_1, rc_ptr', 0x940, rc_ptr']
    a.lt()             # (rc_ptr' < 0x940) -> wait: LT pops a, b and computes a < b!
    # Wait: top is a=rc_ptr', second is b=0x940 -> LT computes rc_ptr' < 0x940!
    # Let's restore [iters, rc_ptr', C_1, 192] BEFORE jumpi?
    # Actually: swap1 puts rc_ptr' on top, 0x940 below -> LT gives (rc_ptr' < 0x940) on top, below is [iters, 192, C_1, rc_ptr']!
    # Put stack back to [iters, rc_ptr', C_1, 192] while preserving flag on top:
    # Easier: swap(2) BEFORE dup!
    # Let's redo cleanly: pop last 4 ops? No, just write it cleanly right here!
    # Let's trace:
    #   currently top = cond, below = [iters, 192, C_1, rc_ptr']
    #   Wait: swap(3) -> [iters, cond, C_1, rc_ptr', 192] -> no!
    # Let's just remove those lines and write it cleanly below!
    raise RuntimeError("placeholder")


def build_keccakf_runtime_clean() -> bytes:
    a = Asm()

    a.calldatasize()
    a.dup(1)
    a.push_int(800)
    a.eq()
    a.push_label2("fast_one")
    a.jumpi()

    a.push_int(832)
    a.eq()
    a.push_label2("multi_iter")
    a.jumpi()
    a.push_int(0); a.push_int(0); a.revert()

    a.label("fast_one")
    a.pop()
    a.push_int(1)
    a.push_label2("start")
    a.jump()

    a.label("multi_iter")
    a.push_int(800)
    a.calldataload()
    a.dup(1)
    a.iszero()
    a.push_label2("zero_iters")
    a.jumpi()

    a.label("start")
    a.push_int(800); a.push_int(0); a.push_int(0); a.calldatacopy()
    a.push_int(768); a.push_label2("rc_table"); a.push_int(0x640); a.codecopy()

    # Keep [iters, C_1, 192] across outer iterations!
    # Wait: put rc_ptr on TOP of those? No, emit_round expects [iters, rc_ptr, C_1, 192].
    a.label("iter_loop")
    a.push_int(0x640)
    a.push_int(rot_const(1))
    a.push_int(192)

    a.label("round_pair_loop")
    emit_round(a, 0x000, 0x320, 0)

    # rc_ptr += 0x20
    a.swap(2); a.push_int(0x20); a.add(); a.swap(2)

    emit_round(a, 0x320, 0x000, 0)

    # rc_ptr += 0x20, put back in slot 3, check rc_ptr < 0x940
    a.swap(2)            # [iters, 192, C_1, rc_ptr]
    a.push_int(0x20)
    a.add()              # [iters, 192, C_1, rc_ptr']
    a.swap(2)            # [iters, rc_ptr', C_1, 192]
    a.push_int(0x940)    # [iters, rc_ptr', C_1, 192, 0x940]
    a.dup(4)             # [iters, rc_ptr', C_1, 192, 0x940, rc_ptr']
    a.lt()               # [iters, rc_ptr', C_1, 192, (rc_ptr' < 0x940)]
    a.push_label2("round_pair_loop")
    a.jumpi()

    # Pop 192, C_1, rc_ptr
    a.pop(); a.pop(); a.pop()

    # iters -= 1; if iters != 0 goto iter_loop
    a.push_int(1)
    a.swap(1)
    a.sub()              # iters - 1
    a.dup(1)
    a.push_label2("iter_loop")
    a.jumpi()

    a.push_int(800); a.push_int(0); a.ret()

    a.label("zero_iters")
    a.push_int(800); a.push_int(0); a.push_int(0); a.calldatacopy()
    a.push_int(800); a.push_int(0); a.ret()

    a.label_raw("rc_table")
    for rc in KECCAK_RC:
        a.code.extend(rc.to_bytes(32, "big"))

    return a.finalize()


def main():
    runtime = build_keccakf_runtime_clean()
    print(f"LeanVmKeccakFHandrolled runtime bytecode size: {len(runtime)} bytes (EIP-170 limit: 24,576 B)")
    out_path = Path("src/experimental/leanvm_evm/LeanVmKeccakFHandrolled.sol")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    sol = f"""// SPDX-License-Identifier: MIT
// Auto-generated by scripts/experiments/evm_agg_gen_keccakf.py
// Runtime bytecode size: {len(runtime)} bytes (EIP-170 limit: 24,576 bytes).
// Ultra-optimized hand-assembled EVM bytecode for 24-round raw keccak_f[1600]:
//   - 14-gas rotate-left via MUL((1<<(192+r))|(1<<(128+r))) + SHR(192) (zero MASK64)
//   - Fused Theta + Rho + Pi + Chi (zero intermediate B-buffer memory round-trips)
//   - 2-round ping-pong loop (fixed memory offsets A=0x000..0x300, B=0x320..0x620)
//   - Raw fast path: calldatasize()==800 -> 1 perm in-place; calldatasize()==832 -> N perms
pragma solidity ^0.8.24;

contract LeanVmKeccakFHandrolled {{
    constructor() {{
        bytes memory runtime = hex"{runtime.hex()}";
        assembly ("memory-safe") {{
            return(add(runtime, 0x20), mload(runtime))
        }}
    }}
}}
"""
    out_path.write_text(sol)
    print(f"Wrote {out_path}")


if __name__ == "__main__":
    main()
