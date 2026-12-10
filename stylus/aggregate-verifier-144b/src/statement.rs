// SPDX-License-Identifier: MIT OR Apache-2.0

use verifier::{Digest, E, keccak_hash};

/// Pinned leanEthereum/leanVM (`144b-signatures` @ `42a684c563a203069d3b2d79363fff0f1ec27186`) guest parameters.
pub const LOG_GUEST_WORDS: usize = 23;
pub const LOG_INVERSE_RATE: usize = 4;
pub const GUEST_IV: [u8; 32] = [
    0x0b, 0xf8, 0xf9, 0x85, 0x3f, 0xea, 0x16, 0x91, 0xfb, 0xfa, 0x06, 0x25, 0xfe, 0xee, 0xf1, 0x7c,
    0xdf, 0x9c, 0xdd, 0x8f, 0xcb, 0x9d, 0x71, 0xf3, 0xfe, 0xa9, 0x20, 0xc8, 0x10, 0xf3, 0x9a, 0x5c,
];
// Derived by `leanvm-144b-prover commitment` (WHIR root of the 2^23 stacked guest bytecode at log_inv_rate=4).
pub const GUEST_WHIR_ROOT: [u8; 32] = [
    0xcd, 0x5a, 0x41, 0x13, 0xd2, 0x27, 0x97, 0x0e, 0x94, 0x1d, 0xa2, 0x54, 0x9c, 0xee, 0xe2, 0xe5,
    0xbb, 0xdc, 0xfd, 0x11, 0xfb, 0x2f, 0x21, 0x7f, 0x00, 0xaa, 0x46, 0x6e, 0xf1, 0xac, 0x26, 0xad,
];

pub const MAX_USER_OPERATIONS: usize = 1024;
pub const MAX_PROOF_BYTES: usize = 1024 * 1024;
pub const CLAIM_BYTES: usize = 68; // pk(36) || digest(32)
pub const OPENING_ENVELOPE: &[u8; 4] = b"LVO1";
pub const BYTECODE_OPENING_IV: &[u8] = b"bunker-account/leanvm-144b/bytecode-openings/v1";
const SCALAR_SIZE: usize = 16;

/// FIPS 205 pure framing for finalized `ethereum/lean-sphincs@164608f`: `0x00 || 0x28 || CONTEXT(40)`.
const FRAME: [u8; 42] = *b"\x00\x28leanSPHINCS:n18:h5.5.18:k16a10w16v36T340";
const EMPTY_KECCAK: [u8; 32] = [
    0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c, 0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xc7, 0x03, 0xc0,
    0xe5, 0x00, 0xb6, 0x53, 0xca, 0x82, 0x27, 0x3b, 0x7b, 0xfa, 0xd8, 0x04, 0x5d, 0x85, 0xa4, 0x70,
];

pub type Point = [E; LOG_GUEST_WORDS];

pub fn serialize_scalar(value: E) -> [u8; SCALAR_SIZE] {
    let mut out = [0; SCALAR_SIZE];
    out[..8].copy_from_slice(&value.c0.to_le_bytes());
    out[8..].copy_from_slice(&value.c1.to_le_bytes());
    out
}

pub fn deserialize_scalar(bytes: &[u8; SCALAR_SIZE]) -> E {
    let (lo, hi) = bytes
        .split_first_chunk::<8>()
        .expect("both limbs are present");
    E::new(
        u64::from_le_bytes(*lo),
        u64::from_le_bytes(hi.try_into().expect("8-byte limb")),
    )
}

pub fn take_point(input: &[u8]) -> Option<(Point, &[u8])> {
    let (point, rest) = input.split_first_chunk::<{ SCALAR_SIZE * LOG_GUEST_WORDS }>()?;
    Some((
        core::array::from_fn(|i| deserialize_scalar(&point.as_chunks::<16>().0[i])),
        rest,
    ))
}

pub fn take_scalar(input: &[u8]) -> Option<(E, &[u8])> {
    let (bytes, rest) = input.split_first_chunk::<16>()?;
    Some((deserialize_scalar(bytes), rest))
}

/// Splits `leanVM@144b-signatures` native `AggregateProof::to_bytes()` into
/// `(deferred_point[23], deferred_value, execution_proof_bytes)`.
pub fn split_native_proof(proof: &[u8]) -> Option<(Point, E, &[u8])> {
    let (point, rest) = take_point(proof)?;
    let (value, execution) = take_scalar(rest)?;
    Some((point, value, execution))
}

/// Validates canonical sorted distinct 68-byte `(pk(36) || digest(32))` claims.
pub fn valid_claims(claims: &[u8]) -> bool {
    let (records, remainder) = claims.as_chunks::<CLAIM_BYTES>();
    remainder.is_empty()
        && (1..=MAX_USER_OPERATIONS).contains(&records.len())
        && records.windows(2).all(|pair| pair[0] < pair[1])
}

/// Computes `leanVM@144b-signatures` `lean_sphincs_claim_cells` for one 68-byte record
/// `(pk = P(18) || root(18), digest(32))` with 36-byte message `digest(32) || 0x00000000`.
fn lean_sphincs_claim_cells(record: &[u8; CLAIM_BYTES]) -> [u8; 32] {
    let p = &record[0..18];
    let root = &record[18..36];
    let digest = &record[36..68];

    // Build padded message-digest block: [0;18] || P(18) || root(18) || FRAME(42) || digest(32) || 0(4) || 0x01 || 0(2) || 0x80 || 0(8)
    let mut padded = [0u8; 144];
    padded[18..36].copy_from_slice(p);
    padded[36..54].copy_from_slice(root);
    padded[54..96].copy_from_slice(&FRAME);
    padded[96..128].copy_from_slice(digest);
    // bytes 128..132 are zero (4-byte zero suffix of 36-byte message)
    padded[132] = 0x01;
    padded[135] = 0x80;

    // 8 F128 cells = 128 bytes:
    // cell 0: (0, P[0..8])
    // cell 1: (P[8..16], P[16..18] || 0..0)
    // cell 2: lanes[2..4] = padded[16..32]
    // cell 3: lanes[4..6] = padded[32..48]
    // cell 4: lanes[6..8] = padded[48..64]
    // cell 5: lanes[12..14] = padded[96..112]
    // cell 6: lanes[14..16] = padded[112..128]
    // cell 7: lanes[16..18] = padded[128..144]
    let mut preimage = [0u8; 128];
    preimage[8..16].copy_from_slice(&p[0..8]);
    preimage[16..24].copy_from_slice(&p[8..16]);
    preimage[24..26].copy_from_slice(&p[16..18]);
    preimage[32..48].copy_from_slice(&padded[16..32]);
    preimage[48..64].copy_from_slice(&padded[32..48]);
    preimage[64..80].copy_from_slice(&padded[48..64]);
    preimage[80..96].copy_from_slice(&padded[96..112]);
    preimage[96..112].copy_from_slice(&padded[112..128]);
    preimage[112..128].copy_from_slice(&padded[128..144]);
    keccak_hash(&preimage).0
}

/// Computes `leanVM@144b-signatures` exact `statement_digest` for an array of 68-byte claims.
pub fn aggregate_statement(claims: &[u8], deferred_point: &Point, deferred_value: E) -> Digest {
    let (records, _) = claims.as_chunks::<CLAIM_BYTES>();
    let mut cell_list = Vec::with_capacity(records.len() * 32);
    for rec in records {
        cell_list.extend_from_slice(&lean_sphincs_claim_cells(rec));
    }
    let sphincs_digest = keccak_hash(&cell_list).0;

    let mut public = Vec::with_capacity(128 + (LOG_GUEST_WORDS + 1) * SCALAR_SIZE);
    public.extend_from_slice(&GUEST_IV);
    public.extend_from_slice(&EMPTY_KECCAK); // empty leanXMSS claim list
    public.extend_from_slice(&sphincs_digest);
    public.extend_from_slice(&[0u8; 32]); // None DA commitment
    for &coord in deferred_point {
        public.extend_from_slice(&serialize_scalar(coord));
    }
    public.extend_from_slice(&serialize_scalar(deferred_value));
    keccak_hash(&public)
}

pub fn opening_statement(openings: &[(&[E], E)]) -> Digest {
    let mut public = Vec::with_capacity(33 + openings.len() * (LOG_GUEST_WORDS + 1) * SCALAR_SIZE);
    public.extend_from_slice(&GUEST_IV);
    public.push(openings.len() as u8);
    for &(point, value) in openings {
        for &coord in point {
            public.extend_from_slice(&serialize_scalar(coord));
        }
        public.extend_from_slice(&serialize_scalar(value));
    }
    keccak_hash(&public)
}

pub fn verify_openings(
    openings: &[(&[E], E)],
    proof: &[u8],
) -> Result<(), verifier::VerifierError> {
    verifier::verify_fixed_openings(
        keccak_hash(BYTECODE_OPENING_IV),
        opening_statement(openings),
        Digest(GUEST_WHIR_ROOT),
        LOG_GUEST_WORDS,
        LOG_INVERSE_RATE,
        openings,
        proof,
    )
}
