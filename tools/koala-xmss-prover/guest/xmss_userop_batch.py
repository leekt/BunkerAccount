from snark_lib import *
from xmss_aggregate import *

PUBLIC_MEMORY_ADDR = PUBLIC_MEMORY_ADDR_PLACEHOLDER
CLAIM_STRIDE = 17  # 8 (pk: root[4] || pp[4]) + 9 (base-p injective message embedding)
DOMAINSEP_MESSAGE_HASH = 1004
TWEAK_TYPE_CHAIN = 0
TWEAK_TYPE_WOTS_PK = 1
TWEAK_TYPE_MERKLE = 2
TWEAK_TYPE_ENCODING = 3
TWEAK_TABLE_SIZE_FE_PADDED_C = TWEAK_TABLE_SIZE_FE_PADDED_PLACEHOLDER


@inline
def write_tweak_slot(dst, tw0, tw1):
    dst[0] = tw0
    dst[1] = tw1
    dst[2] = 0
    dst[3] = 0
    return


@inline
def build_slot_tables_in_circuit(slot, merkle_chunks):
    # Decompose 30-bit slot (< 2^30 < p = 2^31 - 2^24 + 1, so zero wrap-around mod p) into verified bits b[0..30]
    bits = Array(32)
    hint_witness("slot_bits", bits)
    slot_rebuilt: Mut = 0
    for i in unroll(0, 30):
        bi = bits[i]
        assert bi * (1 - bi) == 0
        slot_rebuilt += bi * (2**i)
    assert bits[30] == 0
    assert bits[31] == 0
    assert slot_rebuilt == slot

    # merkle_chunks[j] = 15 - nibble_j (matches xmss_merkle_verify convention: bit=1 => left child => slot_bit=0)
    for j in unroll(0, 8):
        nib = bits[4 * j] + 2 * bits[4 * j + 1] + 4 * bits[4 * j + 2] + 8 * bits[4 * j + 3]
        merkle_chunks[j] = 15 - nib

    index_lo: Mut = 0
    for i in unroll(0, 16):
        index_lo += bits[i] * (2**i)
    index_hi: Mut = 0
    for i in unroll(0, 16):
        index_hi += bits[16 + i] * (2**i)

    # 1) Encoding tweak: (type=3, sub=0, slot)
    t_enc = TWEAK_TABLE_ADDR + TWEAK_ENCODING_OFFSET
    write_tweak_slot(t_enc, (TWEAK_TYPE_ENCODING * (2**26)) + (index_hi * (2**10)), index_lo)

    # 2) Chain tweaks: (type=0, sub=i*8+s, slot)
    base_chain_hi = index_hi * (2**10)
    for idx in range(0, V * CHAIN_LENGTH):
        t_ch = TWEAK_TABLE_ADDR + TWEAK_CHAIN_OFFSET + idx * TWEAK_LEN
        write_tweak_slot(t_ch, base_chain_hi + idx, index_lo)

    # 3) WOTS_PK tweak: (type=1, sub=0, slot)
    t_wpk = TWEAK_TABLE_ADDR + TWEAK_WOTS_PK_OFFSET
    write_tweak_slot(t_wpk, (TWEAK_TYPE_WOTS_PK * (2**26)) + (index_hi * (2**10)), index_lo)

    # 4) Merkle tweaks: level l in 0..32 -> parent_index = slot >> (l + 1), sub = l + 1
    for l in unroll(0, 16):
        shift = l + 1
        p_lo: Mut = 0
        for rel in unroll(0, 16):
            p_lo += bits[shift + rel] * (2**rel)
        p_hi: Mut = 0
        for rel in unroll(0, 15 - l):
            p_hi += bits[shift + 16 + rel] * (2**rel)
        t_m = TWEAK_TABLE_ADDR + TWEAK_MERKLE_OFFSET + l * TWEAK_LEN
        write_tweak_slot(t_m, (TWEAK_TYPE_MERKLE * (2**26)) + (p_hi * (2**10)) + shift, p_lo)
    for l in unroll(16, 32):
        shift = l + 1
        p_lo: Mut = 0
        for rel in unroll(0, 31 - l):
            p_lo += bits[shift + rel] * (2**rel)
        t_m = TWEAK_TABLE_ADDR + TWEAK_MERKLE_OFFSET + l * TWEAK_LEN
        write_tweak_slot(t_m, (TWEAK_TYPE_MERKLE * (2**26)) + shift, p_lo)

    # Zero-pad tweak table tail
    tweak_table = TWEAK_TABLE_ADDR
    used_tweak_fe = N_TWEAKS * TWEAK_LEN
    for z in unroll(used_tweak_fe, TWEAK_TABLE_SIZE_FE_PADDED_C):
        tweak_table[z] = 0
    return


def main():
    build_preamble_memory()

    # public_input lives at memory[0..8]:
    #   [0] = n_sigs (number of distinct-message PQ XMSS UserOp signatures)
    #   [1] = slot (epoch/nonce slot, < 2^31)
    #   [2] = region_len (power-of-2 length of publicMemory at PUBLIC_MEMORY_ADDR)
    #   [3..8] = 0
    pub_in = 0
    n_sigs = pub_in[0]
    slot = pub_in[1]
    region_len = pub_in[2]
    assert n_sigs != 0

    merkle_chunks = Array(N_MERKLE_CHUNKS)
    build_slot_tables_in_circuit(slot, merkle_chunks)

    # Public memory region at PUBLIC_MEMORY_ADDR:
    #   [0..16]   = 0 (anchors pinned secondary fixed-program binding at offset 0)
    #   [16 + i*17 .. 16 + i*17 + 8]  = pk_i (8 KoalaBear words = 32 B)
    #   [16 + i*17 + 8 .. 16 + i*17 + 17] = msg_embed_i (9 KoalaBear words = base-p(userOpHash_i))
    #   [16 + n_sigs*17 .. region_len] = 0
    pub_mem = PUBLIC_MEMORY_ADDR
    for k in unroll(0, 16):
        pub_mem[k] = 0

    for i in range(0, n_sigs):
        base = pub_mem + 16 + i * CLAIM_STRIDE
        pk_ptr = base
        msg_embed_ptr = base + 8
        hint_witness("claim_pk", pk_ptr)
        hint_witness("claim_msg_embed", msg_embed_ptr)

        # Hash 9-FE base-p message embedding into 8-FE message digest in-circuit:
        # poseidon16_compress([DOMAINSEP_MESSAGE_HASH, msg_embed[0..9], 0, 0, 0, 0, 0, 0])
        msg_in_left = Array(DIGEST_LEN)
        msg_in_right = Array(DIGEST_LEN)
        msg_in_left[0] = DOMAINSEP_MESSAGE_HASH
        for j in unroll(0, 7):
            msg_in_left[1 + j] = msg_embed_ptr[j]
        msg_in_right[0] = msg_embed_ptr[7]
        msg_in_right[1] = msg_embed_ptr[8]
        for j in unroll(2, 8):
            msg_in_right[j] = 0

        msg_hash = Array(DIGEST_LEN)
        poseidon16_compress_half(msg_in_left, msg_in_right, msg_hash)

        xmss_verify(pk_ptr, msg_hash, merkle_chunks)

    used_pub = 16 + n_sigs * CLAIM_STRIDE
    for z in range(used_pub, region_len):
        pub_mem[z] = 0
    return
