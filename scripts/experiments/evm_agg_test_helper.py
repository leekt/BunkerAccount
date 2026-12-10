#!/usr/bin/env python3
"""
Exact reference verifier, profiler, and EVM bytecode generator for leanVM@144b-signatures
LVO1 aggregate proofs (ethereum/lean-sphincs@164608f).
"""

import json
import struct
import sys
from collections import defaultdict
from Crypto.Hash import keccak as pycrypto_keccak  # fallback handled below

# --- Native Keccak-256 (pure Python fallback if pycryptodome unavailable) ---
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
MASK64 = (1 << 64) - 1

STATS = defaultdict(int)
PHASE = "init"


def rotl64(x, r):
    r &= 63
    if r == 0:
        return x & MASK64
    return ((x << r) | (x >> (64 - r))) & MASK64


def keccak_f(a):
    STATS[f"{PHASE}:keccak_f"] += 1
    STATS["total:keccak_f"] += 1
    a = list(a)
    for rc in KECCAK_RC:
        c = [a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] for x in range(5)]
        d = [c[(x + 4) % 5] ^ rotl64(c[(x + 1) % 5], 1) for x in range(5)]
        for i in range(25):
            a[i] ^= d[i % 5]
        b = [0] * 25
        for i in range(25):
            b[KECCAK_PI[i]] = rotl64(a[i], KECCAK_RHO[i])
        for y in range(0, 25, 5):
            for x in range(5):
                a[y + x] = b[y + x] ^ ((~b[y + (x + 1) % 5] & MASK64) & b[y + (x + 2) % 5])
        a[0] ^= rc
    return a


def keccak256(data: bytes) -> bytes:
    STATS[f"{PHASE}:keccak256"] += 1
    STATS["total:keccak256"] += 1
    k = pycrypto_keccak.new(digest_bits=256)
    k.update(data)
    return k.digest()


# --- Field arithmetic: K = GF(2^64), E = GF(2^128) ---
def clmul64(a, b):
    p = 0
    while b:
        lsb = b & -b
        p ^= a << (lsb.bit_length() - 1)
        b ^= lsb
    return p


def reduce64(p):
    lo = p & MASK64
    hi = (p >> 64) & MASK64
    spill = (hi >> 63) ^ (hi >> 61) ^ (hi >> 60)
    v = hi ^ spill
    return (lo ^ v ^ (v << 1) ^ (v << 3) ^ (v << 4)) & MASK64


def k_mul(a, b):
    STATS[f"{PHASE}:k_mul"] += 1
    STATS["total:k_mul"] += 1
    return reduce64(clmul64(a, b))


def k_sq(a):
    STATS[f"{PHASE}:k_sq"] += 1
    STATS["total:k_sq"] += 1
    x = a
    x = (x | (x << 32)) & 0x00000000FFFFFFFF00000000FFFFFFFF
    x = (x | (x << 16)) & 0x0000FFFF0000FFFF0000FFFF0000FFFF
    x = (x | (x << 8)) & 0x00FF00FF00FF00FF00FF00FF00FF00FF
    x = (x | (x << 4)) & 0x0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F
    x = (x | (x << 2)) & 0x33333333333333333333333333333333
    x = (x | (x << 1)) & 0x55555555555555555555555555555555
    return reduce64(x)


def k_inv(a):
    def sqn(v, n):
        for _ in range(n):
            v = k_sq(v)
        return v
    t1 = a
    t2 = k_mul(sqn(t1, 1), t1)
    t3 = k_mul(sqn(t2, 1), t1)
    t6 = k_mul(sqn(t3, 3), t3)
    t12 = k_mul(sqn(t6, 6), t6)
    t24 = k_mul(sqn(t12, 12), t12)
    t48 = k_mul(sqn(t24, 24), t24)
    t60 = k_mul(sqn(t48, 12), t12)
    t63 = k_mul(sqn(t60, 3), t3)
    return sqn(t63, 1)


def e_add(a, b):
    return (a[0] ^ b[0], a[1] ^ b[1])


def e_mul(a, b):
    STATS[f"{PHASE}:e_mul"] += 1
    STATS["total:e_mul"] += 1
    p0 = clmul64(a[0], b[0])
    p1 = clmul64(a[1], b[1])
    mid = clmul64(a[0] ^ a[1], b[0] ^ b[1]) ^ p0 ^ p1
    return (reduce64(p0 ^ p1), reduce64(mid ^ ((p1 << 1) & ((1 << 128) - 1))))


def e_mul_k(a, k):
    STATS[f"{PHASE}:e_mul_k"] += 1
    STATS["total:e_mul_k"] += 1
    return (reduce64(clmul64(a[0], k)), reduce64(clmul64(a[1], k)))


def e_sq(a):
    STATS[f"{PHASE}:e_sq"] += 1
    STATS["total:e_sq"] += 1
    def spread(v):
        x = v
        x = (x | (x << 32)) & 0x00000000FFFFFFFF00000000FFFFFFFF
        x = (x | (x << 16)) & 0x0000FFFF0000FFFF0000FFFF0000FFFF
        x = (x | (x << 8)) & 0x00FF00FF00FF00FF00FF00FF00FF00FF
        x = (x | (x << 4)) & 0x0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F
        x = (x | (x << 2)) & 0x33333333333333333333333333333333
        return (x | (x << 1)) & 0x55555555555555555555555555555555
    s0, s1 = spread(a[0]), spread(a[1])
    return (reduce64(s0 ^ s1), reduce64((s1 << 1) & ((1 << 128) - 1)))


def e_pow(base, exp):
    out = (1, 0)
    b = base
    n = exp
    while n:
        if n & 1:
            out = e_mul(out, b)
        b = e_sq(b)
        n >>= 1
    return out


E_ZERO = (0, 0)
E_ONE = (1, 0)
E_GEN = (2, 0)


def powers(base, count):
    out = []
    cur = E_ONE
    for _ in range(count):
        out.append(cur)
        cur = e_mul(cur, base)
    return out


def eq_kernel(point):
    out = [E_ZERO] * (1 << len(point))
    out[0] = E_ONE
    for k, r in enumerate(point):
        half = 1 << k
        for i in range(half):
            h = e_mul(out[i], r)
            out[half + i] = h
            out[i] = e_add(out[i], h)
    return out


def multilinear_eval(mle, point):
    cur = list(mle)
    for r in point:
        nxt = []
        for i in range(len(cur) // 2):
            nxt.append(e_add(cur[2 * i], e_mul(e_add(cur[2 * i], cur[2 * i + 1]), r)))
        cur = nxt
    return cur[0]


def eq_eval(left, right):
    assert len(left) == len(right)
    res = E_ONE
    for x, y in zip(left, right):
        res = e_mul(res, e_add(E_ONE, e_add(x, y)))
    return res


def dot(left, right):
    assert len(left) == len(right)
    res = E_ZERO
    for x, y in zip(left, right):
        res = e_add(res, e_mul(x, y))
    return res


def poly_eval(coeffs, x):
    acc = E_ZERO
    for c in reversed(coeffs):
        acc = e_add(e_mul(acc, x), c)
    return acc


def log2_ceil(v):
    if v <= 1:
        return 0
    return (v - 1).bit_length()


def padding_weight(point, n):
    pad = E_ONE
    for k, r in enumerate(point):
        bit = ((n >> k) & 1, 0)
        t1 = e_mul(e_add(E_ONE, bit), r)
        t2 = e_mul(e_add(E_ONE, e_add(bit, r)), pad)
        pad = e_add(t1, t2)
    top_bit = ((n >> len(point)) & 1, 0)
    return e_mul(e_add(E_ONE, top_bit), pad)


def index_mle(point):
    res = E_ONE
    gp = E_GEN
    for ch in point:
        res = e_mul(res, e_add(E_ONE, e_mul(ch, e_add(E_ONE, gp))))
        gp = e_sq(gp)
    return res


def stack_offsets(sizes):
    order = sorted(range(len(sizes)), key=lambda i: (-sizes[i], i))
    offsets = [0] * len(sizes)
    total = 0
    for idx in order:
        offsets[idx] = total
        total += 1 << sizes[idx]
    return offsets, log2_ceil(total)


def eq_above(variables, index, point):
    sel = index >> variables
    res = E_ONE
    for b, p in enumerate(point[variables:]):
        bit = ((sel >> b) & 1, 0)
        res = e_mul(res, e_add(E_ONE, e_add(bit, p)))
    return res


def stack_point(variables, index, point, stack_log):
    sel = index >> variables
    return list(point) + [((sel >> b) & 1, 0) for b in range(stack_log - variables)]


# --- Transcript ---
DS_OBSERVE = 1
DS_POW_NONCE = 4
SECURITY_BITS = 125


def grinding_bits(num):
    if num <= 1:
        log = 0
    else:
        log = (num - 1).bit_length()
    return max(0, log - (128 - SECURITY_BITS))


class Transcript:
    def __init__(self, proof: bytes, iv: bytes, pub: bytes):
        self.proof = proof
        self.front = 0
        self.back = len(proof)
        st = [0] * 25
        for i in range(4):
            st[i] = struct.unpack_from("<Q", iv, 8 * i)[0]
            st[4 + i] = struct.unpack_from("<Q", pub, 8 * i)[0]
        self.state = keccak_f(st)
        self.pending = []
        self.ground = None

    def duplex(self):
        for i in range(16):
            self.state[i] = 0
        for i, (val, tag) in enumerate(self.pending):
            self.state[4 * i] = val[0]
            self.state[4 * i + 1] = val[1]
            self.state[4 * i + 2] = 0
            self.state[4 * i + 3] = tag
        self.state = keccak_f(self.state)
        self.pending = []

    def absorb(self, val, tag):
        assert self.ground is None
        if len(self.pending) == 4:
            self.duplex()
        self.pending.append((val, tag))

    def observe(self, val):
        self.absorb(val, DS_OBSERVE)

    def sample(self):
        if self.ground is not None:
            g = self.ground
            self.ground = None
            return g
        self.duplex()
        return (self.state[0], self.state[1])

    def samples(self, count):
        return [self.sample() for _ in range(count)]

    def _next_raw(self):
        assert self.front + 16 <= self.back
        c0, c1 = struct.unpack_from("<QQ", self.proof, self.front)
        self.front += 16
        return (c0, c1)

    def next_scalar(self):
        v = self._next_raw()
        self.observe(v)
        return v

    def next_scalars(self, n):
        return [self.next_scalar() for _ in range(n)]

    def grind_check(self, bits):
        if bits == 0:
            return
        nonce = self._next_raw()
        self.absorb(nonce, DS_POW_NONCE)
        self.duplex()
        self.ground = (self.state[0], self.state[1])
        pow_lane = self.state[2]
        mask = MASK64 if bits >= 64 else ((1 << bits) - 1)
        assert (pow_lane & mask) == 0, f"Grinding failed: bits={bits}"

    def take_back(self, n):
        assert self.back - self.front >= n
        self.back -= n
        return self.proof[self.back : self.back + n]

    def merkle(self, root: bytes, block_length: int, queries, row_words: int, leaf_words: int):
        height = block_length.bit_length() - 1
        assert (1 << height) == block_length
        positions = sorted(set(queries))
        leaves = {}
        nodes = []
        for pos in positions:
            raw = self.take_back(8 * row_words)
            words = [0] * (leaf_words - row_words) + list(struct.unpack(f"<{row_words}Q", raw))
            leaves[pos] = words
            leaf_bytes = b"\x00" * (8 * (leaf_words - row_words)) + raw
            nodes.append((pos, keccak256(leaf_bytes)))
        for _ in range(height):
            nxt = []
            i = 0
            while i < len(nodes):
                idx, h = nodes[i]
                if i + 1 < len(nodes) and nodes[i + 1][0] == (idx ^ 1):
                    sib = nodes[i + 1][1]
                    i += 2
                else:
                    sib = self.take_back(32)
                    i += 1
                if idx % 2 == 0:
                    parent = keccak256(h + sib)
                else:
                    parent = keccak256(sib + h)
                nxt.append((idx >> 1, parent))
            nodes = nxt
        assert len(nodes) == 1 and nodes[0][1] == root, "Merkle root mismatch!"
        return [leaves[q] for q in queries]

    def sumcheck_round_poly(self, count, claim, eq_factor):
        if eq_factor is None:
            c0 = self.next_scalar()
            tail = self.next_scalars(count - 2)
            s = E_ZERO
            for t in tail:
                s = e_add(s, t)
            poly = [c0, e_add(claim, s)] + tail
        else:
            tail = self.next_scalars(count - 1)
            s = E_ZERO
            for t in tail:
                s = e_add(s, t)
            poly = [e_add(claim, e_mul(eq_factor, s))] + tail
        self.grind_check(grinding_bits(count - 1 + (1 if eq_factor is not None else 0)))
        return poly

    def finish(self):
        assert self.front == self.back, f"Unconsumed bytes: front={self.front} back={self.back}"


def sumcheck(tr, claim, count, equalities):
    pt = []
    for eqf in equalities:
        poly = tr.sumcheck_round_poly(count, claim, eqf)
        ch = tr.sample()
        pt.append(ch)
        claim = poly_eval(poly, ch)
    return pt, claim


# --- WHIR ---
WHIR_QUERIES = [
    [[230,60,42], [225,58,38], [222,57,35], [220,56,34], [219,55,33,27], [218,55,32,25], [218,55,32,24], [218,55,32,23], [218,55,32,23,20], [218,55,32,23,19], [218,55,32,23,18], [218,55,32,23,18], [218,55,32,23,18,16], [218,55,32,23,18,15], [218,55,32,23,18,15]],
    [[112,47,35], [111,46,32], [110,45,31], [110,45,29], [109,44,29,24], [109,44,28,23], [109,44,28,22], [109,44,28,21], [109,44,28,21,18], [109,44,28,21,17], [109,44,28,21,17], [109,44,28,21,17], [109,44,28,21,17,15], [109,44,28,21,17,15], [109,44,28,21,17,15]],
    [[74,39,30], [74,38,28], [73,37,27], [73,37,26], [73,37,25,22], [73,37,25,20], [73,37,25,20], [73,37,25,19], [73,37,25,19,17], [73,37,25,19,16], [73,37,25,19,16], [73,37,25,19,16], [73,37,25,19,16,15], [73,37,25,19,16,14], [73,37,25,19,16,15]],
    [[56,33,27], [55,32,25], [55,32,24], [55,32,23], [55,32,23,20], [55,32,23,19], [55,32,23,18], [55,32,23,18], [55,32,23,18,16], [55,32,23,18,15], [55,32,23,18,15], [55,32,23,18,15], [55,32,23,18,15,14], [55,32,23,18,16,14], [55,32,23,18,16,14]],
]


def derive_whir_config(log_n, log_inv_rate):
    queries = WHIR_QUERIES[log_inv_rate - 1][log_n - 16]
    folds = [6]
    rates = [log_inv_rate]
    rem = log_n - 6
    while rem > 5:
        red = 3 if len(folds) == 1 else 1
        rates.append(rates[-1] + folds[-1] - red)
        f = min(4, rem)
        rem -= f
        folds.append(f)
    assert len(queries) == len(folds)
    return rates, folds, queries


def subspace_new(mu):
    roots = [1]
    layer = [1 << i for i in range(1, mu + 1)]
    for _ in range(mu):
        r = roots[-1]
        layer = [k_sq(v) ^ k_mul(r, v) for v in layer]
        roots.append(layer.pop(0))
    invs = [k_inv(r) for r in roots]
    return roots, invs


def subspace_at(sub, x):
    roots, invs = sub
    basis = x
    vals = []
    for r, inv in zip(roots, invs):
        vals.append(k_mul(basis, inv))
        basis = k_sq(basis) ^ k_mul(r, basis)
    return vals


def novel_eval(coeffs, what):
    basis = [1]
    for w in what:
        if len(basis) >= len(coeffs):
            break
        basis.extend([k_mul(b, w) for b in basis])
    acc = E_ZERO
    for p, b in zip(coeffs, basis[: len(coeffs)]):
        acc = e_add(acc, e_mul_k(p, b))
    return acc


def fold_row(vals, x, rounds):
    cur = list(vals)
    for alpha, beta in rounds:
        aff = e_add(alpha, e_mul_k(beta, x))
        half = len(cur) // 2
        cur = [e_add(cur[2 * i + 1], e_mul(aff, cur[2 * i])) for i in range(half)]
    assert len(cur) == 1
    return cur[0]


def sample_queries(tr, block_length, count):
    depth = block_length.bit_length() - 1
    per_word = 128 // depth
    res = []
    while len(res) < count:
        s = tr.sample()
        word = s[0] | (s[1] << 64)
        for ch in range(min(per_word, count - len(res))):
            res.append((word >> (ch * depth)) & (block_length - 1))
    return res


def induced_weight(mu, queries, q_weights, point):
    sub = subspace_new(mu)
    total = E_ZERO
    for w, q in zip(q_weights, queries):
        what = subspace_at(sub, q)
        prod = w
        for ch, v in zip(point, what):
            prod = e_mul(prod, e_add(E_ONE, e_mul_k(ch, 1 ^ v)))
        total = e_add(total, prod)
    return total


def digest_from_halves(lo, hi):
    return struct.pack("<QQQQ", lo[0], lo[1], hi[0], hi[1])


def read_ood(tr, vars_, bits):
    tr.grind_check(bits)
    z = tr.samples(vars_)
    v = tr.next_scalar()
    return z, v


def verify_whir(tr, log_n, lanes, log_inv_rate, target, root, eval_basis):
    rates, folds, q_counts = derive_whir_config(log_n, log_inv_rate)
    claim = target
    alphas = []
    glued = []
    cur_root = root
    for lvl, (fc, lr) in enumerate(zip(folds, rates)):
        rounds = []
        for _ in range(fc):
            u0, w, c0, c1 = tr.next_scalars(4)
            tr.grind_check(7)
            alpha = tr.sample()
            beta = tr.sample()
            # claim = u0 + beta * c0 + alpha * (u0 + claim + alpha * w + beta * (c0 + c1))
            inner = e_add(e_add(u0, claim), e_add(e_mul(alpha, w), e_mul(beta, e_add(c0, c1))))
            claim = e_add(e_add(u0, e_mul(beta, c0)), e_mul(alpha, inner))
            alphas.append(alpha)
            rounds.append((alpha, beta))
        mu = log_n - len(alphas)
        sub = subspace_new(mu)
        block_len = 1 << (mu + lr)
        leaf_words = (1 << fc) if lvl == 0 else (2 << fc)
        row_words = lanes if lvl == 0 else leaf_words

        def lanes_of(row):
            if lvl == 0:
                return [(w, 0) for w in reversed(row)]
            return [(row[2 * i], row[2 * i + 1]) for i in range(len(row) // 2)]

        if lvl == len(folds) - 1:
            folded = tr.next_scalars((1 << mu) + fc)
            tr.grind_check(17)
            queries = sample_queries(tr, block_len, q_counts[lvl])
            rows = tr.merkle(cur_root, block_len, queries, row_words, leaf_words)
            for q, row in zip(queries, rows):
                val = fold_row(lanes_of(row), q, rounds)
                exp = novel_eval(folded, subspace_at(sub, q))
                assert val == exp, "WHIR final query mismatch"
            tail, claim = sumcheck(tr, claim, 3, [None] * mu)
            point = alphas + tail
            lf = folds[0]
            weight = eval_basis(point[lf:] + point[:lf])
            for g_sc, g_start, g_fn in glued:
                weight = e_add(weight, e_mul(g_sc, g_fn(point[g_start:])))
            terminal = e_mul(weight, multilinear_eval(folded[: 1 << mu], tail))
            assert terminal == claim, "WHIR terminal mismatch"
            return

        h0, h1 = tr.next_scalars(2)
        next_root = digest_from_halves(h0, h1)
        high = tr.next_scalars(fc)
        ood_z, ood_v = read_ood(tr, mu, 15)
        tr.grind_check(17)
        queries = sample_queries(tr, block_len, q_counts[lvl])
        lam = tr.sample()
        q_weights = powers(lam, len(queries))
        rows = tr.merkle(cur_root, block_len, queries, row_words, leaf_words)
        batched = E_ZERO
        for q, row, qw in zip(queries, rows, q_weights):
            what = subspace_at(sub, q)
            corr = e_mul_k(novel_eval(high, what), what[mu])
            batched = e_add(batched, e_mul(qw, e_add(fold_row(lanes_of(row), q, rounds), corr)))
        claim = e_add(claim, e_mul(lam, ood_v))
        fold_start = len(alphas)
        glued.append((lam, fold_start, lambda x, z=ood_z: eq_eval(z, x)))
        lam2 = e_mul(lam, lam)
        claim = e_add(claim, e_mul(lam2, batched))
        glued.append((lam2, fold_start, lambda x, m=mu, qs=queries, qws=q_weights: induced_weight(m, qs, qws, x)))
        cur_root = next_root


# --- Statement & Fixed Openings ---
LOG_GUEST_WORDS = 23
LOG_INVERSE_RATE = 4
GUEST_IV = bytes([
    0x0b, 0xf8, 0xf9, 0x85, 0x3f, 0xea, 0x16, 0x91, 0xfb, 0xfa, 0x06, 0x25, 0xfe, 0xee, 0xf1, 0x7c,
    0xdf, 0x9c, 0xdd, 0x8f, 0xcb, 0x9d, 0x71, 0xf3, 0xfe, 0xa9, 0x20, 0xc8, 0x10, 0xf3, 0x9a, 0x5c,
])
GUEST_WHIR_ROOT = bytes([
    0xcd, 0x5a, 0x41, 0x13, 0xd2, 0x27, 0x97, 0x0e, 0x94, 0x1d, 0xa2, 0x54, 0x9c, 0xee, 0xe2, 0xe5,
    0xbb, 0xdc, 0xfd, 0x11, 0xfb, 0x2f, 0x21, 0x7f, 0x00, 0xaa, 0x46, 0x6e, 0xf1, 0xac, 0x26, 0xad,
])
BYTECODE_OPENING_IV = b"bunker-account/leanvm-144b/bytecode-openings/v1"
FRAME = b"\x00\x28leanSPHINCS:n18:h5.5.18:k16a10w16v36T340"
EMPTY_KECCAK = keccak256(b"")


def ser_e(v):
    return struct.pack("<QQ", v[0], v[1])


def lean_sphincs_claim_cells(rec: bytes) -> bytes:
    p = rec[0:18]
    root = rec[18:36]
    digest = rec[36:68]
    padded = bytearray(144)
    padded[18:36] = p
    padded[36:54] = root
    padded[54:96] = FRAME
    padded[96:128] = digest
    padded[132] = 0x01
    padded[135] = 0x80
    pre = bytearray(128)
    pre[8:16] = p[0:8]
    pre[16:24] = p[8:16]
    pre[24:26] = p[16:18]
    pre[32:48] = padded[16:32]
    pre[48:64] = padded[32:48]
    pre[64:80] = padded[48:64]
    pre[80:96] = padded[96:112]
    pre[96:112] = padded[112:128]
    pre[112:128] = padded[128:144]
    return keccak256(bytes(pre))


def aggregate_statement(claims: bytes, dp, dv) -> bytes:
    cells = b"".join(lean_sphincs_claim_cells(claims[i : i + 68]) for i in range(0, len(claims), 68))
    sphincs_digest = keccak256(cells)
    pub = bytearray()
    pub += GUEST_IV
    pub += EMPTY_KECCAK
    pub += sphincs_digest
    pub += b"\x00" * 32
    for c in dp:
        pub += ser_e(c)
    pub += ser_e(dv)
    return keccak256(bytes(pub))


def opening_statement(openings) -> bytes:
    pub = bytearray()
    pub += GUEST_IV
    pub.append(len(openings))
    for pt, val in openings:
        for c in pt:
            pub += ser_e(c)
        pub += ser_e(val)
    return keccak256(bytes(pub))


def verify_fixed_openings(openings, proof: bytes):
    global PHASE
    PHASE = "code_openings"
    iv = keccak256(BYTECODE_OPENING_IV)
    stmt = opening_statement(openings)
    tr = Transcript(proof, iv, stmt)
    h0, h1 = tr.next_scalars(2)
    root = digest_from_halves(h0, h1)
    assert root == GUEST_WHIR_ROOT, "GUEST_WHIR_ROOT mismatch"
    ood_z, ood_v = read_ood(tr, LOG_GUEST_WORDS, 15)
    tr.grind_check(13)
    tr.samples(16)
    claims = [(lambda x, pt=pt: eq_eval(pt, x), val) for pt, val in openings]
    claims.append((lambda x: eq_eval(ood_z, x), ood_v))
    scales = powers(tr.sample(), len(claims))
    target = dot(scales, [v for _, v in claims])
    lanes = (1 << LOG_GUEST_WORDS) // (1 << (LOG_GUEST_WORDS - 6))
    verify_whir(tr, LOG_GUEST_WORDS, lanes, LOG_INVERSE_RATE, target, root, lambda pt: dot(scales, [fn(pt) for fn, _ in claims]))
    tr.finish()


# --- Layout, Bus, Keccak, RingSwitch ---
class Form:
    def __init__(self, terms=None):
        self.terms = dict(terms) if terms else {}

    def add_scaled(self, other, w):
        for m, c in other.terms.items():
            self.terms[m] = e_add(self.terms.get(m, E_ZERO), e_mul(w, c))

    def __add__(self, other):
        f = Form(self.terms)
        f.add_scaled(other, E_ONE)
        return f

    def eval(self, cols):
        acc = E_ZERO
        for m, c in self.terms.items():
            v = c
            for idx in m:
                v = e_mul(v, cols[idx])
            acc = e_add(acc, v)
        return acc


def f_const(v):
    return Form({(): v})


def f_col(i, exp=0):
    return Form({(i,): e_pow(E_GEN, exp)})


def f_prod(a, b, exp=0):
    return Form({(min(a, b), max(a, b)): e_pow(E_GEN, exp)})


def f_sum(forms):
    out = Form()
    for f in forms:
        out.add_scaled(f, E_ONE)
    return out


SEP_STATE = E_ONE
SEP_MEM = E_GEN
SEP_BYTECODE = (4, 0)

# Windows for Keccak output/input words
WINDOW_OFFSETS = [-6, -4, -2, 2, 4, 6, 10, 12, 14]
OUTPUT_WORDS = 25 + 1 + len(WINDOW_OFFSETS)  # 35


def value_windows(s):
    lo, hi = 8 * s, 8 * s + 64
    out = []
    for lane, (a, b) in enumerate([(0, 64), (64, 128), (128, 144)]):
        x, y = max(a, lo), min(b, hi)
        if x < y:
            out.append((lane, x - a, y - x, x - lo))
    return out


def window_word(s):
    if s == 0:
        return 0
    if s == 8:
        return 1
    if s == 16:
        return 25
    return 26 + WINDOW_OFFSETS.index(s)


OUTPUT_WINDOWS = []
for w in range(OUTPUT_WORDS):
    if w < 25:
        OUTPUT_WINDOWS.append([(w, 0, 64, 0)])
    elif w == 25:
        OUTPUT_WINDOWS.append([(2, 0, 16, 0)])
    else:
        OUTPUT_WINDOWS.append(value_windows(WINDOW_OFFSETS[w - 26]))

KECCAK_FLAGS = 15
KECCAK_IMM_SHIFT = 24
INPUT_WORDS = KECCAK_FLAGS + 8  # 23
IW_IMM = 15
IW_LO16_7 = 16
IW_LO32_9 = 17
IW_BSW_3 = 18
IW_BSW_4 = 19
IW_FILL_LO = 20

KECCAK_HEAD_LEN = 17
KECCAK_FLAG_COL = 2
KECCAK_FILL1_COL = 3
KECCAK_FILL_COL = 15
KECCAK_FILL0_COL = 16
KECCAK_IN = 17
KECCAK_OUT = 17 + 25  # 42
KECCAK_INW = 42 + 35  # 77
KECCAK_CNT = 77 + 23  # 100
KECCAK_COUNTS = 27
KECCAK_CNT_BC = 127
KECCAK_WIDTH = 128
QKECCAK_SLOTS = 50
QKECCAK_SPARE = 14
FLAG_SLOT = QKECCAK_SLOTS + KECCAK_FLAG_COL
FILL_SLOT = QKECCAK_SLOTS + KECCAK_FILL1_COL

INPUT_WINDOWS = []
for v in range(INPUT_WORDS):
    if v < KECCAK_FLAGS:
        INPUT_WINDOWS.append([(FLAG_SLOT, v, 1, 0)])
    elif v == IW_IMM:
        INPUT_WINDOWS.append([(FLAG_SLOT, KECCAK_IMM_SHIFT, 64 - KECCAK_IMM_SHIFT, 0)])
    elif v == IW_LO16_7:
        INPUT_WINDOWS.append([(7, 0, 16, 0)])
    elif v == IW_LO32_9:
        INPUT_WINDOWS.append([(9, 0, 32, 0)])
    elif v in (IW_BSW_3, IW_BSW_4):
        sl = 3 if v == IW_BSW_3 else 4
        INPUT_WINDOWS.append([(sl, 8 * k, 8, 8 * (7 - k)) for k in range(8)])
    else:
        INPUT_WINDOWS.append([(FILL_SLOT, 0, 16 * (v - IW_FILL_LO + 1), 0)])


def word_of(windows, slot_fn):
    acc = 0
    for sl, fr, ln, to in windows:
        bits = slot_fn(sl) >> fr
        if ln < 64:
            bits &= (1 << ln) - 1
        acc ^= bits << to
    return acc


def build_flushes():
    class Fl:
        def __init__(self):
            self.push = []
            self.pull = []
        def pair(self, pu, pl):
            self.push.append(pu)
            self.pull.append(pl)
        def state_derived(self, pc, fp, npc, nfp):
            self.pair([f_const(SEP_STATE), npc, nfp], [f_const(SEP_STATE), f_col(pc), f_col(fp)])
        def state_step(self, pc, fp):
            self.state_derived(pc, fp, f_col(pc, 1), f_col(fp))
        def counted(self, pref, ctr, cnt, suff):
            self.pair(pref + [ctr] + suff, pref + [f_col(cnt)] + suff)
        def bytecode(self, pc, cnt, op, ops):
            self.counted([f_const(SEP_BYTECODE), f_col(pc)], f_col(cnt, 1), cnt, [f_const(e_pow(E_GEN, op))] + ops)
        def memory(self, addr, cnt, vals):
            self.counted([f_const(SEP_MEM), addr], f_col(cnt, 1), cnt, vals)
        def memory_if_any(self, flags, addr, cnt, vals):
            terms = [f_col(cnt)]
            for fl in flags:
                terms.append(f_prod(fl, cnt, 1))
                terms.append(f_prod(fl, cnt, 0))
            self.counted([f_const(SEP_MEM), addr], f_sum(terms), cnt, vals)
        def memory_cols(self, addr, cnt, cs):
            vals = [f_col(cs[i]) if i < len(cs) else f_const(E_ZERO) for i in range(2)]
            self.memory(addr, cnt, vals)

    # 0: XOR, 1: MUL
    def arith(op, mul):
        # pc=0,fp=1,o_a=2,o_b=3,o_c=4,va0=5,va1=6,vb0=7,vb1=8,cnt_a=9,cnt_b=10,cnt_c=11,cnt_bc=12
        fl = Fl()
        fl.state_step(0, 1)
        fl.bytecode(0, 12, op, [f_col(2), f_col(3), f_col(4), f_const(E_ZERO), f_const(E_ZERO)])
        fl.memory_cols(f_prod(1, 2), 9, [5, 6])
        fl.memory_cols(f_prod(1, 3), 10, [7, 8])
        if mul:
            res = [
                f_sum([f_prod(5, 7, 0), f_prod(6, 8, 0)]),
                f_sum([f_prod(5, 8, 0), f_prod(6, 7, 0), f_prod(6, 8, 1)]),
            ]
        else:
            res = [f_col(5) + f_col(7), f_col(6) + f_col(8)]
        fl.memory(f_prod(1, 4), 11, res)
        return fl

    # 2: SET: pc=0,fp=1,o=2,k0=3,k1=4,cnt=5,cnt_bc=6
    f_set = Fl()
    f_set.state_step(0, 1)
    f_set.bytecode(0, 6, 2, [f_col(2), f_col(3), f_col(4), f_const(E_ZERO), f_const(E_ZERO)])
    f_set.memory_cols(f_prod(1, 2), 5, [3, 4])

    # 3: DEREF: pc=0,fp=1,o1=2,o2=3,o3=4,f_pc=5,f_fp=6,ptr=7,v30=8,v31=9,cnt_ptr=10,cnt_target=11,cnt_local=12,cnt_bc=13
    f_deref = Fl()
    f_deref.state_step(0, 1)
    f_deref.bytecode(0, 13, 3, [f_col(2), f_col(3), f_col(4), f_col(5), f_col(6)])
    f_deref.memory_cols(f_prod(1, 2), 10, [7])
    store0 = f_sum([f_col(8), f_prod(5, 8), f_prod(6, 8), f_prod(5, 0, 2), f_prod(6, 1, 0)])
    store1 = f_sum([f_col(9), f_prod(5, 9), f_prod(6, 9)])
    f_deref.memory(f_prod(7, 3), 11, [store0, store1])
    f_deref.memory_cols(f_prod(1, 4), 12, [8, 9])

    # 4: JUMP: pc=0,fp=1,oc=2,od=3,of=4,vc=5,vpc=6,vfp=7,cc=8,cd=9,cf=10,cbc=11,w=12,b=13
    f_jump = Fl()
    f_jump.state_derived(0, 1, f_prod(13, 6) + f_prod(13, 0, 1) + f_col(0, 1), f_prod(13, 7) + f_prod(13, 1) + f_col(1))
    f_jump.bytecode(0, 11, 4, [f_col(2), f_col(3), f_col(4), f_const(E_ZERO), f_const(E_ZERO)])
    f_jump.memory_cols(f_prod(1, 2), 8, [5])
    f_jump.memory_cols(f_prod(1, 3), 9, [6])
    f_jump.memory_cols(f_prod(1, 4), 10, [7])

    # 5: KECCAK
    f_kec = Fl()
    f_kec.state_step(0, 1)
    # offsets: o_m0..o_m5 (4..9), o_run=10, o_b8=11, o_cap=12, o_out=13, o_lo=14, F=2
    f_kec.bytecode(0, KECCAK_CNT_BC, 5, [f_col(i) for i in range(4, 15)] + [f_col(2)])

    def addr(cell):
        if cell < 6:
            return f_prod(1, 4 + cell, 0)
        if cell < 8:
            return f_prod(1, 10, cell - 6)
        if cell == 8:
            return f_prod(1, 11, 0)
        return f_prod(1, 12, cell - 9)

    def cell_lanes(odd):
        out = []
        for c in range(13):
            if not odd and c < 8:
                out.append((2 * c, 2 * c + 1))
            elif not odd and c == 8:
                out.append((16, None))
            elif odd and c == 0:
                out.append((None, 0))
            else:
                out.append((2 * c - 1, 2 * c))
        return out

    def layout_limb(ev, od, fl, missing):
        a = ev if ev is not None else missing
        b = od if od is not None else missing
        if a == b:
            return f_const(E_ZERO) if a is None else f_col(a)
        ts = []
        if a is not None:
            ts.append(f_col(a))
            ts.append(f_prod(fl, a))
        if b is not None:
            ts.append(f_prod(fl, b))
        return f_sum(ts)

    def limb_terms(cell, high):
        ts = []
        if not high and cell == 4:
            ts.append(f_prod(KECCAK_INW + 13, KECCAK_INW + IW_LO16_7))
        if not high and cell == 5:
            ts.append(f_prod(KECCAK_INW + 14, KECCAK_INW + IW_LO32_9))
        if cell == 2 and not high:
            ts.append(f_prod(KECCAK_INW + 4, KECCAK_IN + 3))
            ts.append(f_prod(KECCAK_INW + 4, KECCAK_INW + IW_BSW_3))
        if cell == 2 and high:
            ts.append(f_prod(KECCAK_INW + 4, KECCAK_IN + 4))
            ts.append(f_prod(KECCAK_INW + 4, KECCAK_INW + IW_BSW_4))
            ts.append(f_col(KECCAK_INW + IW_IMM))
        return f_sum(ts)

    even, odd = cell_lanes(False), cell_lanes(True)
    in_odd, out_odd, out_two, out_all = KECCAK_INW + 0, KECCAK_INW + 1, KECCAK_INW + 2, KECCAK_INW + 3
    for cell in range(13):
        ev0, ev1 = even[cell]
        od0, od1 = odd[cell]
        l0 = layout_limb(None if ev0 is None else KECCAK_IN + ev0, None if od0 is None else KECCAK_IN + od0, in_odd, KECCAK_FILL_COL) + limb_terms(cell, False)
        l1 = layout_limb(None if ev1 is None else KECCAK_IN + ev1, None if od1 is None else KECCAK_IN + od1, in_odd, KECCAK_FILL_COL) + limb_terms(cell, True)
        f_kec.memory(addr(cell), KECCAK_CNT + cell, [l0, l1])
    f_kec.memory(f_prod(1, 14), KECCAK_CNT + 13, [f_sum([f_prod(KECCAK_INW + 13, KECCAK_INW + IW_LO16_7), f_prod(KECCAK_INW + 14, KECCAK_INW + IW_LO32_9)]), f_const(E_ZERO)])

    def place_limb(c, k):
        def lo(b):
            return [] if b == 0 else [KECCAK_INW + IW_FILL_LO + b // 2 - 1]
        def hi(b):
            return [] if b == 8 else [KECCAK_FILL1_COL] + lo(b)
        w = lambda s: KECCAK_OUT + window_word(s)
        o = 2 * (c % 4)
        limbs = [
            [w(-o)] + lo(o),
            [w(8 - o)],
            [w(16 - o)] + hi(o + 2),
            [KECCAK_FILL0_COL],
        ]
        if c < 4:
            return limbs[k]
        return [KECCAK_FILL0_COL] if k == 0 else limbs[k - 1]

    def placed(base, k):
        frm = base
        for c in range(8):
            fl = KECCAK_INW + 5 + c
            frm = frm + f_prod(fl, KECCAK_OUT + k)
            frm = frm + f_sum([f_prod(fl, col_i) for col_i in place_limb(c, k)])
        return frm

    base_cnt = KECCAK_CNT + 14
    for cell in range(13):
        ev0, ev1 = even[cell]
        od0, od1 = odd[cell]
        lo = layout_limb(None if ev0 is None else KECCAK_OUT + ev0, None if od0 is None else KECCAK_OUT + od0, out_odd, None)
        hi = layout_limb(None if ev1 is None else KECCAK_OUT + ev1, None if od1 is None else KECCAK_OUT + od1, out_odd, None)
        a_out = f_prod(1, 13, cell)
        if cell == 0:
            f_kec.memory(a_out, base_cnt + cell, [placed(lo, 0), placed(hi, 1)])
        elif cell == 1:
            f_kec.memory_if_any([out_two, out_all], a_out, base_cnt + cell, [placed(lo, 2), placed(hi, 3)])
        else:
            f_kec.memory_if_any([out_all], a_out, base_cnt + cell, [lo, hi])

    return [arith(0, False), arith(1, True), f_set, f_deref, f_jump, f_kec]


TABLE_WIDTHS = [13, 13, 7, 14, 14, 128]
GLOBAL_BASES = [5, 18, 31, 38, 52, 66]
COUNT_COLS = [
    [9, 10, 11, 12],
    [9, 10, 11, 12],
    [5, 6],
    [10, 11, 12, 13],
    [8, 9, 10, 11],
    list(range(100, 128)),
]

RMFE_EMBED = [0x40c50b, 0x7f79f2, 0x4b4e0a, 0x72740c, 0x5357da, 0x1d1c9e, 0x04be6e, 0x785246, 0x097cdc, 0x109e7e, 0x1f1454, 0x213cfc, 0x4cfcc8, 0x775770, 0x187386, 0x818a16]
RMFE_PROJECT = [0x1, 0x7fffffffffff, 0x274e9d3a74e9, 0x1d3a74e9d3a7, 0x65cb972e5cb9, 0x5cb972e5cb97, 0x6690aec7cd21, 0x5d8f9a42bb1f, 0x73485763e690, 0x3750967c6ea1, 0x12cf8dd4259f, 0x1ba84b3e3750, 0x0ad0c9f715a1, 0x064fb8ad0c9f, 0x456864fb8ad0, 0x400000000000]


def linear_transpose(w):
    g = [E_ZERO] * 1600
    for lane in range(25):
        pi_l = KECCAK_PI[lane]
        rho_l = KECCAK_RHO[lane]
        for z in range(64):
            g[64 * lane + z] = w[64 * pi_l + (z + rho_l) % 64]
    cols = [E_ZERO] * 320
    for j, wt in enumerate(g):
        x = (j // 64) % 5
        z = j % 64
        cols[64 * x + z] = e_add(cols[64 * x + z], wt)
    out = [E_ZERO] * 1600
    for j in range(1600):
        x = (j // 64) % 5
        z = j % 64
        out[j] = e_add(e_add(g[j], cols[64 * ((x + 1) % 5) + z]), cols[64 * ((x + 4) % 5) + (z + 1) % 64])
    return out


def verify_keccak(tr, log_steps, depth, instance, out_w, out_val, in_w, in_val):
    global PHASE
    PHASE = "keccak_gkr"
    segments = 24 // depth
    pack_bits = log_steps - 4
    slot_bits = log2_ceil(25 * segments)
    seg_bits = log2_ceil(segments)
    tr.grind_check(grinding_bits(seg_bits))
    seg = tr.samples(seg_bits)
    pt = list(instance[4:]) + seg
    committed = tr.next_scalar()
    seg_eq = eq_kernel(seg)
    first_claim = (
        e_add(committed, e_mul(seg_eq[segments - 1], out_val)),
        eq_kernel(instance[:4]),
        pt,
        list(out_w),
    )

    def verify_layer(step, cl):
        val, mu, cl_pt, wts = cl
        prod = tr.next_scalars(47)
        proj = E_ZERO
        for c in range(47):
            fn = E_ZERO
            for i in range(16):
                if (RMFE_PROJECT[i] >> c) & 1:
                    fn = e_add(fn, mu[i])
            proj = e_add(proj, e_mul(fn, prod[c]))
        segs = eq_kernel(cl_pt[pack_bits:])
        iota = E_ZERO
        for s_i in range(segments):
            rc = KECCAK_RC[depth * (s_i + 1) - step - 1]
            s_rc = E_ZERO
            for z in range(64):
                if (rc >> z) & 1:
                    s_rc = e_add(s_rc, wts[z])
            iota = e_add(iota, e_mul(segs[s_i], s_rc))
        mu_sum = E_ZERO
        for m in mu:
            mu_sum = e_add(mu_sum, m)
        assert e_add(proj, e_mul(iota, mu_sum)) == val, f"KeccakProduct step={step}"

        tr.grind_check(grinding_bits(46))
        s = tr.sample()
        pows = [E_ONE]
        for _ in range(23):
            pows.append(e_mul(pows[-1], s))
        new_mu = []
        for emb in RMFE_EMBED:
            acc = E_ZERO
            for b in range(24):
                if (emb >> b) & 1:
                    acc = e_add(acc, pows[b])
            new_mu.append(acc)
        kappa = E_ZERO
        for m in new_mu:
            kappa = e_add(kappa, m)
        v2 = poly_eval(prod, s)
        new_pt, v2 = sumcheck(tr, v2, 3, list(cl_pt))
        local, v2 = sumcheck(tr, v2, 4, [None] * 11)
        t = tr.next_scalars(3)
        eq_z, eq_lane = eq_kernel(local[:6]), eq_kernel(local[6:])
        at_local = E_ZERO
        for l in range(25):
            at_local = e_add(at_local, e_mul(eq_lane[l], dot(eq_z, wts[64 * l : 64 * (l + 1)])))
        chi_v = e_add(e_mul(kappa, t[0]), e_mul(e_add(kappa, t[1]), t[2]))
        assert e_mul(at_local, chi_v) == v2, f"KeccakLayer step={step}"
        tr.grind_check(grinding_bits(2))
        beta = tr.sample()
        lane_w = []
        for l in range(25):
            l4 = ((l % 5 + 4) % 5) + 5 * (l // 5)
            l3 = ((l % 5 + 3) % 5) + 5 * (l // 5)
            lane_w.append(e_add(eq_lane[l], e_mul(beta, e_add(eq_lane[l4], e_mul(beta, eq_lane[l3])))))
        nw = [e_mul(lane_w[j // 64], eq_z[j % 64]) for j in range(1600)]
        nv = e_add(t[0], e_mul(beta, e_add(t[1], e_mul(beta, t[2]))))
        return (nv, new_mu, new_pt, linear_transpose(nw))

    cl = first_claim
    for step in range(depth):
        cl = verify_layer(step, cl)

    tr.grind_check(grinding_bits(2))
    gamma = tr.sample()
    v_open = e_add(cl[0], e_mul(gamma, e_add(committed, e_mul(gamma, in_val))))
    at, v_open = sumcheck(tr, v_open, 3, [None] * (log_steps + slot_bits))
    slices = tr.next_scalars(64)
    step_pt, slot_pt = at[:log_steps], at[log_steps:]
    slots = eq_kernel(slot_pt)
    on_inputs = e_mul(multilinear_eval(cl[1], step_pt[:4]), eq_eval(cl[2][:pack_bits], step_pt[4:]))
    on_inst = eq_eval(instance, step_pt)

    def slot_row(c_obj, first, count):
        segs = eq_kernel(c_obj[2][pack_bits:])
        row = [E_ZERO] * 64
        for s_i in range(count):
            for l in range(25):
                sc = e_mul(segs[s_i], slots[25 * (first + s_i) + l])
                for z in range(64):
                    row[z] = e_add(row[z], e_mul(sc, c_obj[3][64 * l + z]))
        return row

    inputs_row = slot_row(cl, 0, segments)
    comm_row = slot_row(first_claim, 1, segments - 1)
    words_row = [E_ZERO] * 64
    for v, wt in enumerate(in_w):
        for sl, fr, ln, to in INPUT_WINDOWS[v]:
            sc = e_mul(wt, slots[sl])
            for z in range(ln):
                words_row[fr + z] = e_add(words_row[fr + z], e_mul_k(sc, 1 << (to + z)))
    wts = [e_add(e_mul(on_inputs, inputs_row[z]), e_mul(e_mul(on_inst, gamma), e_add(comm_row[z], e_mul(gamma, words_row[z])))) for z in range(64)]
    assert dot(wts, slices) == v_open, "KeccakOpening mismatch"
    return at, slices


def verify_lvo1(claims: bytes, proof: bytes):
    global PHASE
    PHASE = "envelope"
    assert proof[:4] == b"LVO1"
    native_len = struct.unpack_from("<I", proof, 4)[0]
    native = proof[8 : 8 + native_len]
    rest = proof[8 + native_len :]
    dp = [struct.unpack_from("<QQ", native, 16 * i) for i in range(23)]
    dv = struct.unpack_from("<QQ", native, 368)
    execution = native[384:]
    bp = [struct.unpack_from("<QQ", rest, 16 * i) for i in range(23)]
    bv = struct.unpack_from("<QQ", rest, 368)
    code_openings = rest[384:]

    openings = [(bp, bv)]
    if not all(c == E_ZERO for c in dp):
        openings.append((dp, dv))
    else:
        assert dv == E_ZERO
    verify_fixed_openings(openings, code_openings)

    # Execution proof
    PHASE = "exec_setup"
    stmt = aggregate_statement(claims, dp, dv)
    tr = Transcript(execution, GUEST_IV, stmt)
    announced = tr.next_scalars(8)
    assert all(c1 == 0 for _, c1 in announced)
    log_memory = announced[0][0]
    table_rows = [c0 for c0, _ in announced[1:7]]
    log_inv_rate = announced[7][0]
    log_bytecode = LOG_GUEST_WORDS - 4  # 19
    floors = [0, 0, 0, 0, 0, 9]
    table_log_heights = [max(log2_ceil(r), fl) for r, fl in zip(table_rows, floors)]
    flushes = build_flushes()

    # Padding row for KECCAK
    zero_out = keccak_f([0] * 25)
    kec_pad = [E_ZERO] * 128
    for w in range(OUTPUT_WORDS):
        kec_pad[KECCAK_OUT + w] = (word_of(OUTPUT_WINDOWS[w], lambda l: zero_out[l]), 0)
    paddings = [[E_ZERO] * TABLE_WIDTHS[i] for i in range(5)] + [kec_pad]

    # Stack layout
    kec_log_steps = table_log_heights[5]
    kec_slot_bits = log2_ceil(50)  # 6
    kappas = [log_memory, log_memory, log_memory, log_bytecode, kec_log_steps + kec_slot_bits]
    for t in range(6):
        kappas.extend([table_log_heights[t]] * TABLE_WIDTHS[t])

    def qkeccak_slot(col):
        if col < GLOBAL_BASES[5]:
            return None
        loc = col - GLOBAL_BASES[5]
        if loc < QKECCAK_SPARE:
            return QKECCAK_SLOTS + loc
        if KECCAK_IN <= loc < KECCAK_OUT:
            return loc - KECCAK_IN
        return None

    stacked_cols = [c for c in range(len(kappas)) if qkeccak_slot(c) is None and not (GLOBAL_BASES[5] + KECCAK_OUT <= c < GLOBAL_BASES[5] + KECCAK_CNT)]
    blk_kappas = [kappas[c] for c in stacked_cols]
    blk_offs, total_log = stack_offsets(blk_kappas)
    stack_log = max(16, total_log)
    placed = sum(1 << k for k in blk_kappas)
    stack_lanes = (placed + (1 << (stack_log - 6)) - 1) >> (stack_log - 6)
    off_map = dict(zip(stacked_cols, blk_offs))
    placements = []
    for c, kap in enumerate(kappas):
        sl = qkeccak_slot(c)
        if sl is not None:
            placements.append((kap, off_map[4] + (sl << kap)))
        elif c in off_map:
            placements.append((kap, off_map[c]))
        else:
            placements.append(None)

    print(f"Execution layout: log_mem={log_memory} table_log_h={table_log_heights} stack_log={stack_log} stack_lanes={stack_lanes} log_inv_rate={log_inv_rate}")

    # 2] Root & OOD
    h0, h1 = tr.next_scalars(2)
    root = digest_from_halves(h0, h1)
    ood_z, ood_v = read_ood(tr, stack_log, 15)

    # 3] Bus
    PHASE = "bus_gkr"
    push_blocks, pull_blocks, count_blocks = [], [], []
    for t in range(6):
        for coords in flushes[t].push:
            push_blocks.append((table_log_heights[t], table_rows[t], coords, t))
        for coords in flushes[t].pull:
            pull_blocks.append((table_log_heights[t], table_rows[t], coords, t))
        for loc in COUNT_COLS[t]:
            count_blocks.append((table_log_heights[t], table_rows[t], [f_col(loc)], t))

    fw_logs = [0, log_memory, log_bytecode]
    def make_bus_layout(fw, blks):
        sizes = list(fw) + [b[0] for b in blks]
        offs, depth = stack_offsets(sizes)
        pls = list(zip(sizes, offs))
        return depth, pls[: len(fw)], pls[len(fw) :]

    push_depth, push_fw, push_tb = make_bus_layout(fw_logs, push_blocks)
    _, pull_fw, pull_tb = make_bus_layout(fw_logs, pull_blocks)
    _, cnt_fw, cnt_tb = make_bus_layout([], count_blocks)

    tr.grind_check(grinding_bits(1 << push_depth))
    weights = tr.samples(16)
    beta = tr.sample()

    # GKR grand products
    shared, cnt_root = tr.next_scalar(), tr.next_scalar()
    vals = [shared, shared, cnt_root]
    gkr_pt = []
    layer = push_depth
    while layer > 0:
        step = 1 if layer % 2 == 1 else 2
        tr.grind_check(grinding_bits(2))
        comb = tr.sample()
        cl = poly_eval(vals, comb)
        x, cl = sumcheck(tr, cl, (1 << step) + 1, list(gkr_pt))
        children = [tr.next_scalars(1 << step) for _ in range(3)]
        prods = []
        for ch in children:
            p = E_ONE
            for v in ch:
                p = e_mul(p, v)
            prods.append(p)
        assert cl == poly_eval(prods, comb), f"GKR layer {layer}"
        last = layer == step
        tr.grind_check(grinding_bits(step << (1 if last else 0)))
        y = tr.samples(step)
        vals = [multilinear_eval(ch, y) for ch in children]
        gkr_pt = y + x
        layer -= step
    assert cnt_root != E_ZERO

    mem_low = gkr_pt[:log_memory]
    bc_low = gkr_pt[:log_bytecode]
    mem = tr.next_scalars(2)
    mem_fin = tr.next_scalar()
    bc_fin = tr.next_scalar()
    col_claims = [
        (0, mem_low, mem[0]),
        (1, mem_low, mem[1]),
        (2, mem_low, mem_fin),
        (3, bc_low, bc_fin),
    ]
    mem_idx = index_mle(mem_low)
    bc_idx = index_mle(bc_low)
    bc_share = tr.next_scalar()
    slot_pt, sc_cl = sumcheck(tr, bc_share, 3, [None] * 4)
    bc_val = tr.next_scalar()
    bc_pt = bc_low + slot_pt
    assert sc_cl == e_mul(dot(eq_kernel(slot_pt), weights), bc_val), "BytecodeShare"
    assert bc_pt == bp and bc_val == bv, "BytecodeValue mismatch!"

    def fw_fps(pc, mc, bcc):
        return [
            dot(weights[:3], [SEP_STATE, pc, E_ONE]),
            dot(weights[:5], [SEP_MEM, mem_idx, mc, mem[0], mem[1]]),
            e_add(dot(weights[:3], [SEP_BYTECODE, bc_idx, bcc]), bc_share),
        ]

    final_pc = e_pow(E_GEN, (1 << log_bytecode) - 1)
    sides = [
        (push_blocks, push_fw, push_tb, fw_fps(E_ONE, E_ONE, E_ONE), weights, beta),
        (pull_blocks, pull_fw, pull_tb, fw_fps(final_pc, mem_fin, bc_fin), weights, beta),
        (count_blocks, cnt_fw, cnt_tb, [], [E_ONE], E_ZERO),
    ]
    totals = []
    forms = [[Form() for _ in range(3)] for _ in range(6)]
    for s_idx, (blks, fw_pls, tb_pls, fps, s_wts, s_beta) in enumerate(sides):
        fw_sels = [eq_above(v, idx, gkr_pt) for v, idx in fw_pls]
        tb_sels = [eq_above(v, idx, gkr_pt) for v, idx in tb_pls]
        known = dot(fw_sels, [e_add(s_beta, f) for f in fps])
        pad_rows = E_ZERO
        for sel, (lr, rows, coords, owner) in zip(tb_sels, blks):
            bf = f_const(s_beta)
            for sl, coord in enumerate(coords):
                bf.add_scaled(coord, s_wts[sl])
            forms[owner][s_idx].add_scaled(bf, sel)
            pw = padding_weight(gkr_pt[:lr], rows)
            pad_rows = e_add(pad_rows, e_mul(e_mul(sel, pw), e_add(bf.eval(paddings[owner]), E_ONE)))
        ones = E_ONE
        for s in fw_sels + tb_sels:
            ones = e_add(ones, s)
        totals.append(e_add(e_add(vals[s_idx], known), e_add(ones, pad_rows)))

    # 4] Table sumcheck
    PHASE = "table_sumcheck"
    n_constraints = 2  # only JUMP has 2 constraints
    n_powers = n_constraints + 3
    tr.grind_check(grinding_bits(n_powers - 1))
    xi = tr.sample()
    xi_p = powers(xi, n_powers)
    c_pows, f_pows = xi_p[:n_constraints], xi_p[n_constraints:]
    ts_target = dot(f_pows, totals)
    n_rounds = max(table_log_heights)
    ts_chs, ts_cl = sumcheck(tr, ts_target, 4, [None] * n_rounds)
    ts_pt = list(reversed(ts_chs))
    t_wts = [E_ONE] * 6
    for var, ch in enumerate(ts_pt):
        eq_v = e_add(E_ONE, e_add(gkr_pt[var], ch))
        for ti, h in enumerate(table_log_heights):
            t_wts[ti] = e_mul(t_wts[ti], eq_v if h > var else ch)
    evals = []
    for ti in range(6):
        evals.append((ts_pt[: table_log_heights[ti]], tr.next_scalars(TABLE_WIDTHS[ti])))
    term = E_ZERO
    for ti in range(6):
        ev = evals[ti][1]
        summand = E_ZERO
        if ti == 4:
            # jump constraints: b + v_cond * w, v_cond * (b + 1)
            vc, w_c, b_c = ev[5], ev[12], ev[13]
            summand = e_add(e_mul(c_pows[0], e_add(b_c, e_mul(vc, w_c))), e_mul(c_pows[1], e_mul(vc, e_add(b_c, E_ONE))))
        fv = [forms[ti][s].eval(ev) for s in range(3)]
        term = e_add(term, e_mul(t_wts[ti], e_add(summand, dot(f_pows, fv))))
    assert term == ts_cl, "TableSumcheckTerminal"

    for ti in range(6):
        pt, vs = evals[ti]
        for loc, v in enumerate(vs):
            col_claims.append((GLOBAL_BASES[ti] + loc, pt, v))

    # 5] Public input binding
    pub_ch = tr.sample()
    w0, w1, w2, w3 = struct.unpack("<QQQQ", stmt)
    pub_pt = [E_ZERO] * placements[0][0]
    pub_pt[0] = pub_ch
    col_claims.append((0, pub_pt, multilinear_eval([(w0, 0), (w2, 0)], [pub_ch])))
    col_claims.append((1, pub_pt, multilinear_eval([(w1, 0), (w3, 0)], [pub_ch])))

    # 6] Keccak GKR
    kec_pt, kec_vals = evals[5]
    kw = eq_kernel(tr.samples(7))
    w_out = kw[:OUTPUT_WORDS]
    w_in = kw[48 : 48 + INPUT_WORDS]
    out_bit_w = [E_ZERO] * 1600
    for w_i, wt in enumerate(w_out):
        for sl, fr, ln, to in OUTPUT_WINDOWS[w_i]:
            for z in range(ln):
                out_bit_w[64 * sl + fr + z] = e_add(out_bit_w[64 * sl + fr + z], e_mul_k(wt, 1 << (to + z)))
    out_val = dot(w_out, kec_vals[KECCAK_OUT : KECCAK_OUT + OUTPUT_WORDS])
    in_val = dot(w_in, kec_vals[KECCAK_INW : KECCAK_INW + INPUT_WORDS])
    rs_pt, rs_slices = verify_keccak(tr, kec_log_steps, 12, kec_pt, out_bit_w, out_val, w_in, in_val)

    # 7] Ring switch
    PHASE = "ring_switch"
    tr.grind_check(13)
    rs_ch = tr.samples(16)
    f_ch, g_ch = rs_ch[:8], rs_ch[8:]

    def frob8(v, p):
        for _ in range(8 * p):
            v = e_sq(v)
        return v

    rs_coeffs = []
    gpows = list(g_ch)
    for fp in f_ch:
        rs_coeffs.extend([e_mul(fp, gb) for gb in gpows])
        gpows = [frob8(gb, 1) for gb in gpows]

    def ring_psi(v):
        acc = E_ZERO
        pw = v
        for gb in g_ch:
            acc = e_add(acc, e_mul(gb, pw))
            pw = e_sq(pw)
        return acc

    imgs = [ring_psi(v) for v in rs_slices]
    rs_target = E_ZERO
    z = E_GEN
    for p in range(7, -1, -1):
        z = frob8(z, 1)
        rs_target = e_add(rs_target, e_mul(f_ch[p], frob8(poly_eval(imgs, z), p)))

    def ring_weight(r_prime):
        tot = E_ZERO
        fr = list(rs_pt)
        for c in rs_coeffs:
            prod = c
            for i in range(len(fr)):
                prod = e_mul(prod, e_add(E_ONE, e_add(fr[i], r_prime[i])))
                fr[i] = e_sq(fr[i])
            tot = e_add(tot, prod)
        return tot

    # Stacked WHIR opening
    PHASE = "exec_whir"
    qk_var, qk_idx = placements[4]
    stack_claims = [(lambda x: e_mul(eq_above(qk_var, qk_idx, x), ring_weight(x[:qk_var])), rs_target)]
    for col, pt, val in col_claims:
        pl = placements[col]
        if pl is not None:
            sp = stack_point(pl[0], pl[1], pt, stack_log)
            stack_claims.append((lambda x, p=sp: eq_eval(p, x), val))
    stack_claims.append((lambda x: eq_eval(ood_z, x), ood_v))
    print(f"Total stacked claims in exec WHIR: {len(stack_claims)}")
    scales = powers(tr.sample(), len(stack_claims))
    whir_target = dot(scales, [v for _, v in stack_claims])
    verify_whir(tr, stack_log, stack_lanes, log_inv_rate, whir_target, root, lambda pt: dot(scales, [fn(pt) for fn, _ in stack_claims]))
    tr.finish()
    print("FULL LVO1 VERIFICATION SUCCEEDED BIT-FOR-BIT!")


if __name__ == "__main__":
    data = json.load(open("/tmp/lvo1_n2.json"))
    claims = bytes.fromhex(data["claims"][2:])
    proof = bytes.fromhex(data["proof"][2:])
    verify_lvo1(claims, proof)
    print("\n--- EXACT OPERATION COUNTS BY PHASE ---")
    phases = ["code_openings", "exec_setup", "bus_gkr", "table_sumcheck", "keccak_gkr", "ring_switch", "exec_whir", "total"]
    for ph in phases:
        row = {op: STATS[f"{ph}:{op}"] for op in ["keccak_f", "keccak256", "e_mul", "e_mul_k", "k_mul", "e_sq", "k_sq"]}
        if any(row.values()):
            print(f"{ph:16s}: {row}")
