from snark_lib import *
from whir import *

# Version 1, fixed raw-mode geometry. No proof-dependent constants enter the program.
TRANSCRIPT_FE = 35096
PUBLIC_MEMORY_ADDR = 16384
CAPACITY_WORDS = [4932171, 1, 128, 32, 3840, 149, 100, 1]
ROTATIONS = [
    0,
    1,
    62,
    28,
    27,
    36,
    44,
    6,
    55,
    20,
    3,
    10,
    43,
    25,
    39,
    41,
    45,
    15,
    21,
    8,
    18,
    2,
    61,
    56,
    14,
]
IOTA_FLAGS = IOTA_FLAGS_PLACEHOLDER
IOTA_INDEX = IOTA_INDEX_PLACEHOLDER


# Use fixed offsets within each small chunk so a field operation maps to a VM precompile.
def fill_powers64(out, base):
    for j in unroll(0, 64):
        mul_extension(out + j * DIM, base, out + (j + 1) * DIM)
    return


def challenge_powers(base, count: Const):
    out = Array(count * DIM)
    set_to_one(out)
    for block in range(0, div_floor(count - 1, 64)):
        fill_powers64(out + block * 64 * DIM, base)
    tail = out + div_floor(count - 1, 64) * 64 * DIM
    for j in unroll(0, (count - 1) % 64):
        mul_extension(tail + j * DIM, base, tail + (j + 1) * DIM)
    return out


def absorb64(states, data):
    for j in unroll(0, 64):
        poseidon16_permute(states + j * 16, data + j * 8, states + (j + 1) * 16)
    return


def receive_long(fs, chunks: Const):
    data = fs[16]
    chain = Array(chunks * 16 + 1)
    poseidon16_permute(fs, data, chain)
    for i in range(0, div_floor(chunks - 1, 64)):
        absorb64(chain + i * 64 * 16, data + (1 + i * 64) * 8)
    for j in unroll(0, (chunks - 1) % 64):
        off = div_floor(chunks - 1, 64) * 64 + j
        poseidon16_permute(chain + off * 16, data + (1 + off) * 8, chain + (off + 1) * 16)
    chain[chunks * 16] = data + chunks * 8
    return chain + (chunks - 1) * 16, data


def chunk_dot(low, high, values, groups: Const):
    partial = Array(groups * DIM)
    for i in unroll(0, groups):
        dot_product_ee(low, values + i * 64 * DIM, partial + i * DIM, 64)
    res = Array(DIM)
    dot_product_ee(partial, high, res, groups)
    return res


def round_signs(row_eq, active):
    signs = Array(8)
    signs[0] = active
    for j in unroll(0, 7):
        bit: Mut = ZERO_VEC_PTR
        for t in unroll(0, 24):
            if IOTA_FLAGS[j][t] == 1:
                bit = add_extension_ret(bit, row_eq + (1 + t) * DIM)
        signs[j + 1] = sub_extension_ret(active, add_extension_ret(bit, bit))
    out = Array(64)
    for z in unroll(0, 64):
        out[z] = signs[IOTA_INDEX[z]]
    return out


# Flat columns 0:1600 state, 1600:1920 three-lane parity, 1920:2240
# five-lane parity, 2240:3840 absorbed/round/output signed bits.
def check_air(flat, shifted, r, randoms, last_sum):
    row_eq = compute_eq_mle_extension(r + 4 * DIM, 5)
    absorb = row_eq
    active = sum_continuous_ef(row_eq + DIM, 24)
    hold = sum_continuous_ef(row_eq + 25 * DIM, 6)
    output = row_eq + 25 * DIM
    signs = round_signs(row_eq, active)
    cs = Array(8384 * DIM)
    for i in range(0, 320):
        t = flat + (1600 + i) * DIM
        p = flat + (1920 + i) * DIM
        product3 = mul_extension_ret(
            mul_extension_ret(flat + i * DIM, flat + (320 + i) * DIM), flat + (640 + i) * DIM
        )
        sub_extension(t, product3, cs + 2 * i * DIM)
        product5 = mul_extension_ret(
            mul_extension_ret(t, flat + (960 + i) * DIM), flat + (1280 + i) * DIM
        )
        sub_extension(p, product5, cs + (2 * i + 1) * DIM)
    for lane in unroll(0, 25):
        air_lane(
            cs, flat, shifted, active, hold, absorb, output, signs, lane, lane % 5, (lane - lane % 5) / 5
        )
    # The final 1,088 padding constraints vanish identically in raw mode.
    low = challenge_powers(randoms, 65)
    high = challenge_powers(low + 64 * DIM, 131)
    folded = chunk_dot(low, high, cs, 131)
    equality = poly_eq_extension_dynamic_ret(r, randoms + DIM, 9)
    mul_extension(folded, equality, last_sum)
    return


def air_lane(cs, flat, shifted, active, hold, absorb, output, signs, lane: Const, x: Const, y: Const):
    dest = y + 5 * ((2 * x + 3 * y) % 5)
    # Prefix counts for the lane-wise constraints emitted by KeccakBatchAir::eval.
    stride: Imm
    offset: Imm
    if lane < 4:
        stride = 6
        offset = 640 + lane * 64 * 6
    elif lane < 17:
        stride = 5
        offset = 2176 + (lane - 4) * 64 * 5
    else:
        stride = 4
        offset = 6336 + (lane - 17) * 64 * 4
    for z in unroll(0, 64):
        i = lane * 64 + z
        s = flat + i * DIM
        nxt = shifted + i * DIM
        v = flat + (2240 + i) * DIM
        prev_z = (z + 63) % 64
        rot_z = (z + ROTATIONS[lane]) % 64
        left = flat + (1920 + ((x + 4) % 5) * 64 + z) * DIM
        right = flat + (1920 + ((x + 1) % 5) * 64 + prev_z) * DIM
        theta = mul_extension_ret(s, mul_extension_ret(left, right))
        perm = flat + (2240 + dest * 64 + rot_z) * DIM
        pos = cs + (offset + stride * z) * DIM
        mul_extension(active, sub_extension_ret(perm, theta), pos)
        a = flat + (2240 + 64 * (5 * y + (x + 1) % 5) + z) * DIM
        c = flat + (2240 + 64 * (5 * y + (x + 2) % 5) + z) * DIM
        sign: Imm
        if lane == 0:
            sign = signs[z]
        else:
            sign = active
        chi = sub_base_extension_ret(
            2, mul_extension_ret(add_base_extension_ret(1, a), one_minus_self_extension_ret(c))
        )
        sub_extension(
            mul_extension_ret(active, add_extension_ret(nxt, nxt)),
            mul_extension_ret(mul_extension_ret(sign, v), chi),
            pos + DIM,
        )
        mul_extension(absorb, sub_extension_base_ret(s, 1), pos + 2 * DIM)
        absorbed: Imm
        if lane < 17:
            absorbed = mul_extension_ret(s, v)
        else:
            absorbed = s
        transition = mul_extension_ret(absorb, sub_extension_ret(nxt, absorbed))
        add_ee(transition, mul_extension_ret(hold, sub_extension_ret(nxt, s)), pos + 3 * DIM)
        if lane < 17:
            mul_extension(absorb, sub_extension_base_ret(mul_extension_ret(v, v), 1), pos + 4 * DIM)
        if lane < 4:
            mul_extension(output, sub_extension_ret(v, s), pos + 5 * DIM)
    return


def check_horner(signed, coords, ab):
    bit_weights = Array(16)
    for b in unroll(0, 16):
        bit_weights[b] = 2**b
    limbs = Array(84 * DIM)
    for j in unroll(0, 84):
        v = Array(DIM)
        dot_product_be(bit_weights, signed + 16 * j * DIM, v, 16)
        copy_ef(sub_base_extension_ret(65535, v), limbs + j * DIM)
    weights = challenge_powers(ab, 84)
    twice_v = Array(DIM)
    dot_product_ee(weights, limbs, twice_v, 84)
    basis = Array(25)
    for i in unroll(0, 5):
        for j in unroll(0, 5):
            if i == j:
                basis[i * 5 + j] = 1
            else:
                basis[i * 5 + j] = 0
    current = Array(DIM)
    nxt = Array(DIM)
    dot_product_ee(coords, basis, current, 5)
    dot_product_ee(coords + 5 * DIM, basis, nxt, 5)
    transition = sub_extension_ret(nxt, mul_extension_ret(ab + DIM, current))
    add_ee(transition, transition, twice_v)
    return


def slice_point(theta, row: Const):
    p = Array(9 * DIM)
    for i in unroll(0, 4):
        copy_ef(theta + i * DIM, p + i * DIM)
    for i in unroll(0, 5):
        copy_ef(embed_in_ef(((row - row % (2 ** (4 - i))) / (2 ** (4 - i))) % 2), p + (4 + i) * DIM)
    return p


# For a selector interval aligned to 64, eq(j,s) factors into its high/low
# six-coordinate tables. Powers of g advance once per value in statement order.
def selector_interval(high_eq, low_sum, high, offset: Const, groups: Const, first: Const):
    high_sum = Array(DIM)
    dot_product_ee(high_eq + offset * DIM, high + first * DIM, high_sum, groups)
    return mul_extension_ret(high_sum, low_sum)


def open_trace(fs, root, oods, answer, r, flat, shifted, theta, signed):
    fresh: Mut = fs_duplex(fs)
    fresh, g = fs_sample_ef(fresh)
    low = challenge_powers(g, 65)
    high = challenge_powers(low + 64 * DIM, 106)
    f = chunk_dot(low, high, flat, 60)
    t = chunk_dot(low, high + 60 * DIM, shifted, 25)
    v = chunk_dot(low, high + 85 * DIM, signed, 21)
    claim = add_extension_ret(
        answer, mul_extension_ret(g, add_extension_ret(f, add_extension_ret(t, v)))
    )
    out, s, base_weight, final_value, end_sum = whir_open(fresh, 21, 1, root, oods, low, claim)
    high_eq = compute_eq_mle_extension(s, 6)
    low_eq = compute_eq_mle_extension(s + 6 * DIM, 6)
    low_sum = Array(DIM)
    dot_product_ee(low_eq, low, low_sum, 64)
    u = s + 12 * DIM
    w0 = mul_extension_ret(
        selector_interval(high_eq, low_sum, high, 0, 60, 0), poly_eq_extension_dynamic_ret(r, u, 9)
    )
    w1 = mul_extension_ret(selector_interval(high_eq, low_sum, high, 0, 25, 60), next_mle_const(r, u, 9))
    w2 = mul_extension_ret(
        selector_interval(high_eq, low_sum, high, 35, 17, 85),
        poly_eq_extension_dynamic_ret(slice_point(theta, 0), u, 9),
    )
    w3 = mul_extension_ret(
        selector_interval(high_eq, low_sum, high, 35, 4, 102),
        poly_eq_extension_dynamic_ret(slice_point(theta, 25), u, 9),
    )
    total = add_extension_ret(
        base_weight,
        mul_extension_ret(g, add_extension_ret(add_extension_ret(w0, w1), add_extension_ret(w2, w3))),
    )
    mul_extension(total, final_value, end_sum)
    return out


def open_acc(fs, root, oods, answer, end, theta, coords):
    fresh: Mut = fs_duplex(fs)
    fresh, g = fs_sample_ef(fresh)
    weights = challenge_powers(g, 21)
    endpoints = Array(DIM)
    dot_product_be(end, weights + 6 * DIM, endpoints, 5)
    evaluations = Array(DIM)
    dot_product_ee(coords, weights + 11 * DIM, evaluations, 10)
    claim = add_extension_ret(answer, add_extension_ret(endpoints, evaluations))
    out, s, base_weight, final_value, end_sum = whir_open(fresh, 12, 1, root, oods, weights, claim)
    sels = compute_eq_mle_extension(s, 3)
    u = s + 3 * DIM
    q = Array(9 * DIM)
    for j in unroll(0, 5):
        set_to_5_zeros(q + j * DIM)
    for j in unroll(0, 4):
        copy_ef(theta + j * DIM, q + (5 + j) * DIM)
    eq_end = Array(9)
    for j in unroll(0, 9):
        eq_end[j] = ((16 - 16 % (2 ** (8 - j))) / (2 ** (8 - j))) % 2
    inners = Array(4)
    inners[0] = poly_eq_base_extension(ZERO_VEC_PTR, u, 9)
    inners[1] = poly_eq_base_extension(eq_end, u, 9)
    inners[2] = poly_eq_extension_dynamic_ret(q, u, 9)
    inners[3] = next_mle_const(q, u, 9)
    total: Mut = base_weight
    for j in unroll(0, 4):
        w = Array(DIM)
        dot_product_ee(sels, weights + (1 + 5 * j) * DIM, w, 5)
        total = add_extension_ret(total, mul_extension_ret(inners[j], w))
    mul_extension(total, final_value, end_sum)
    return out


def main():
    build_preamble_memory()
    pub = 0
    assert pub[0] == 0
    assert pub[1] == 16
    assert pub[2] == 32
    for i in unroll(3, 8):
        assert pub[i] == 0
    mem = PUBLIC_MEMORY_ADDR
    for i in unroll(0, 16):
        mem[i] = 0
    io_ptr = mem + pub[1]
    endpoint_ptr = io_ptr + 8
    hint_witness("io", io_ptr)
    hint_witness("endpoint", endpoint_ptr)
    for i in unroll(29, 32):
        mem[i] = 0
    tape = Array(TRANSCRIPT_FE)
    hint_witness("transcript", tape)
    cap = Array(8)
    for i in unroll(0, 8):
        cap[i] = CAPACITY_WORDS[i]
    fs: Mut = fs_new(tape, cap)
    fs = fs_observe_chunks(fs, mem + 16, 1)
    count = Array(8)
    count[0] = pub[1]
    for i in unroll(1, 8):
        count[i] = 0
    fs = fs_observe_chunks(fs, count, 1)
    header = Array(8)
    header[0] = pub[0]
    header[1] = pub[1]
    for j in unroll(2, 8):
        header[j] = 0
    fs = fs_observe_chunks(fs, header, 1)
    fs, trace_root, trace_oods, trace_answer = parse_whir_commitment_const(fs, 1)
    fs = fs_duplex(fs)
    fs, ab = fs_sample_many_ef(fs, 2)
    fs = fs_observe_chunks(fs, mem + 24, 1)
    fs, end = fs_receive_ef_inlined(fs, 1)
    fs, acc_root, acc_oods, acc_answer = parse_whir_commitment_const(fs, 1)
    fs = fs_duplex(fs)
    fs, randoms = fs_sample_many_ef(fs, 10)
    fs, r, last_sum = sumcheck_verify(fs, 9, ZERO_VEC_PTR, 5)
    fs, flat = receive_long(fs, 2400)
    fs, shifted = receive_long(fs, 1000)
    check_air(flat, shifted, r, randoms, last_sum)
    fs = fs_duplex(fs)
    fs, theta = fs_sample_many_ef(fs, 4)
    fs, signed = receive_long(fs, 840)
    fs, coords = fs_receive_ef_inlined(fs, 10)
    check_horner(signed, coords, ab)
    fs = open_trace(fs, trace_root, trace_oods, trace_answer, r, flat, shifted, theta, signed)
    fs = open_acc(fs, acc_root, acc_oods, acc_answer, end, theta, coords)
    assert fs[16] == tape + TRANSCRIPT_FE
    for j in unroll(0, 5):
        assert end[j] == mem[24 + j]
    return
