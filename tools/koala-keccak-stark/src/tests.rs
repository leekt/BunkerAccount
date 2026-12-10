use super::*;
use crate::layout::{B, STATE, STRIDE};
use backend::*;
use tiny_keccak::{Hasher, Keccak};

type RawCase = (Vec<[u8; 136]>, Vec<[u8; 32]>, [F; 8], KeccakBatchProof);

fn raw_case(n: usize) -> RawCase {
    let inputs = (0..n)
        .map(|k| std::array::from_fn(|j| ((j * 37 + k * 13) % 256) as u8))
        .collect::<Vec<_>>();
    let l = raw(n).unwrap();
    let outs = trace::block_outputs(&l, &inputs);
    let io = io::commitment(&l, &inputs, &outs);
    let proof = prove_keccak_batch(&inputs, io).unwrap();
    (inputs, outs, io, proof)
}
#[test]
fn single_block() {
    let (inputs, outs, io, proof) = raw_case(1);
    let ab = keccak_binding_challenges(1, io, &proof).unwrap();
    let (_, h) = compute_io_commitment_and_rlc(&inputs, &outs, ab.alpha, ab.beta);
    verify_keccak_batch(1, io, h, &proof).unwrap();
}
#[test]
fn sixteen_blocks() {
    let (i, o, io, p) = raw_case(16);
    let r = keccak_binding_challenges(16, io, &p).unwrap();
    let (_, h) = compute_io_commitment_and_rlc(&i, &o, r.alpha, r.beta);
    verify_keccak_batch(16, io, h, &p).unwrap();
}
fn outer_reject(inputs: &[[u8; 136]], outputs: &[[u8; 32]], proof: &KeccakBatchProof) {
    let m = inputs.len();
    let (io, _) = compute_io_commitment_and_rlc(inputs, outputs, EF::ZERO, EF::ZERO);
    // Recompute the public claim with the modified outer witness, including its new challenges.
    let ab = keccak_binding_challenges(m, io, proof).unwrap();
    let (_, h) = compute_io_commitment_and_rlc(inputs, outputs, ab.alpha, ab.beta);
    let mut sent = proof.clone();
    sent.claimed_h = h;
    assert!(verify_keccak_batch(m, io, h, &sent).is_err());
}
#[test]
fn changed_input_output_commitment_endpoint_and_count() {
    let (inputs, outputs, io, p) = raw_case(2);
    let mut i = inputs.clone();
    i[0][111] ^= 4;
    outer_reject(&i, &outputs, &p);
    let mut o = outputs;
    o[1][31] ^= 128;
    outer_reject(&inputs, &o, &p);
    let mut changed = io;
    changed[3] += F::ONE;
    assert!(verify_keccak_batch(2, changed, p.claimed_h, &p).is_err());
    let mut wrong = p.clone();
    wrong.claimed_h += EF::ONE;
    assert!(verify_keccak_batch(2, io, wrong.claimed_h, &wrong).is_err());
    assert!(verify_keccak_batch(1, io, p.claimed_h, &p).is_err());
    assert!(verify_keccak_batch(0, io, p.claimed_h, &p).is_err());
    assert!(verify_keccak_batch(usize::MAX, io, p.claimed_h, &p).is_err());
}
#[test]
fn corrupted_whir_wire_byte_and_trailing_transcript() {
    let (_, _, io, p) = raw_case(1);
    let mut bytes = postcard::to_allocvec(&p).unwrap();
    // Last five scalar varints are the duplicated public endpoint. Change a low data bit
    // earlier in the last WHIR authentication path, preserving all varint lengths.
    let index = bytes.len() - 48;
    bytes[index] ^= 1;
    let changed: KeccakBatchProof = postcard::from_bytes(&bytes).unwrap();
    assert_ne!(p.transcript, changed.transcript);
    assert_eq!(p.claimed_h, changed.claimed_h);
    assert!(verify_keccak_batch(1, io, p.claimed_h, &changed).is_err());
    let mut json = serde_json::to_value(&p).unwrap();
    json["transcript"]["transcript"]
        .as_array_mut()
        .unwrap()
        .push(0.into());
    let extended = serde_json::from_value(json).unwrap();
    assert!(verify_keccak_batch(1, io, p.claimed_h, &extended).is_err());
}
fn reject_witness(
    layout: &Layout,
    blocks: &[[u8; 136]],
    make: impl Fn(&[layout::Block], &[[u8; 136]]) -> MleOwned<EF>,
) {
    let outs = trace::block_outputs(layout, blocks);
    let io = io::commitment(layout, blocks, &outs);
    // Commit the bad witness from scratch and run the real sumcheck and WHIR prover.
    let forged = protocol::prove_with(layout, blocks, io, make).unwrap();
    let err = protocol::verify(layout, io, forged.claimed_h, &forged)
        .unwrap_err()
        .to_string();
    assert!(err.contains("Keccak AIR terminal"), "{err}");
}
fn flip_column(
    shape: &[layout::Block],
    blocks: &[[u8; 136]],
    col: usize,
    row: usize,
) -> MleOwned<EF> {
    let mut p = trace::trace(shape, blocks);
    if let MleOwned::Base(ref mut data) = p {
        let i = col * layout::row_count(shape) + row;
        data[i] = -data[i];
    }
    p
}
#[test]
fn fresh_commitments_to_invalid_round_capacity_input_or_output() {
    let l = raw(1).unwrap();
    let b = [[0x53; 136]];
    for (col, row) in [(67, 13), (STATE - 1, 0), (B + 315, 0), (B + 17, 25)] {
        reject_witness(&l, &b, |s, i| flip_column(s, i, col, row));
    }
}
fn keccak(m: &[u8]) -> [u8; 32] {
    let mut h = Keccak::v256();
    h.update(m);
    let mut o = [0; 32];
    h.finalize(&mut o);
    o
}
#[test]
fn message_padding_boundaries_and_capacity_carry() {
    let msgs = [0, 1, 134, 135, 136, 137, 271, 272, 688]
        .map(|n| (0..n).map(|i| (i * 73) as u8).collect::<Vec<_>>());
    let lengths = msgs.each_ref().map(Vec::len);
    let outs = msgs.each_ref().map(|m| keccak(m));
    let (io, _) = compute_message_io_commitment_and_rlc(&msgs, &outs, EF::ZERO, EF::ZERO).unwrap();
    let p = prove_keccak_messages(&msgs, io).unwrap();
    let ab = message_binding_challenges(&lengths, io, &p).unwrap();
    let (_, h) = compute_message_io_commitment_and_rlc(&msgs, &outs, ab.alpha, ab.beta).unwrap();
    verify_keccak_messages(&lengths, io, h, &p).unwrap();
    let mut wrong = lengths;
    wrong[2] += 1;
    assert!(verify_keccak_messages(&wrong, io, h, &p).is_err());
    let two = Layout::new(&[137], true).unwrap();
    let mut blocks = layout::pad_messages(&[vec![0x34; 137]]);
    reject_witness(&two, &blocks, |s, i| flip_column(s, i, 17 * 64 + 4, STRIDE));
    reject_witness(&two, &blocks, |s, i| {
        let mut split = s.to_vec();
        split[1].first = true;
        trace::trace(&split, i)
    });
    blocks[1][135] ^= 0x80;
    reject_witness(&two, &blocks, trace::trace);
    blocks[1][135] ^= 0x80;
    blocks[1][1] ^= 1;
    reject_witness(&two, &blocks, trace::trace);
}
#[test]
fn pinned_signature_812_messages_829_permutations() {
    let mut bytes = include_bytes!("../fixtures/key0-0.calls").as_slice();
    let mut msgs = Vec::new();
    let mut outs = Vec::new();
    while !bytes.is_empty() {
        let n = u16::from_le_bytes(bytes[..2].try_into().unwrap()) as usize;
        let msg = bytes[2..n + 2].to_vec();
        let o: [u8; 32] = bytes[n + 2..n + 34].try_into().unwrap();
        assert_eq!(keccak(&msg), o);
        msgs.push(msg);
        outs.push(o);
        bytes = &bytes[n + 34..];
    }
    let lens = msgs.iter().map(Vec::len).collect::<Vec<_>>();
    assert_eq!(lens.len(), 812);
    assert_eq!(Layout::new(&lens, true).unwrap().m, 829);
    let (io, _) = compute_message_io_commitment_and_rlc(&msgs, &outs, EF::ZERO, EF::ZERO).unwrap();
    let p = prove_keccak_messages(&msgs, io).unwrap();
    let ab = message_binding_challenges(&lens, io, &p).unwrap();
    let (_, h) = compute_message_io_commitment_and_rlc(&msgs, &outs, ab.alpha, ab.beta).unwrap();
    let vector: serde_json::Value =
        serde_json::from_slice(include_bytes!("../fixtures/signature-binding.json")).unwrap();
    check_binding_vector(&vector, io, &ab, h);
    verify_keccak_messages(&lens, io, h, &p).unwrap();
}

#[test]
fn valid_keccak_trace_for_a_different_record_fails_the_horner_check() {
    let l = raw(3).unwrap();
    let blocks = [[0x98; 136]; 3];
    let outs = trace::block_outputs(&l, &blocks);
    let io = io::commitment(&l, &blocks, &outs);
    let forged = protocol::prove_with(&l, &blocks, io, |shape, inputs| {
        let mut other = inputs.to_vec();
        other[1][75] ^= 0x20;
        trace::trace(shape, &other)
    })
    .unwrap();
    let err = verify_keccak_batch(3, io, forged.claimed_h, &forged).unwrap_err();
    assert_eq!(err.to_string(), "Horner transition");
}

fn field_words(words: &serde_json::Value) -> Vec<F> {
    words
        .as_array()
        .unwrap()
        .iter()
        .map(|v| {
            let x = u32::try_from(v.as_u64().unwrap()).unwrap();
            assert!(x < F::ORDER_U32);
            F::from_u32(x)
        })
        .collect()
}
fn check_binding_vector(vector: &serde_json::Value, io: [F; 8], ab: &BindingChallenges, h: EF) {
    assert_eq!(field_words(&vector["public"]["io_commitment"]), io);
    for (label, value) in [("alpha", ab.alpha), ("beta", ab.beta)] {
        assert_eq!(
            field_words(&vector[label]),
            <EF as BasedVectorSpace<F>>::as_basis_coefficients_slice(&value)
        );
    }
    assert_eq!(
        field_words(&vector["public"]["claimed_h"]),
        <EF as BasedVectorSpace<F>>::as_basis_coefficients_slice(&h)
    );
    let roots = vector["trace_roots"].as_array().unwrap();
    assert_eq!(roots.len(), ab.trace_roots.len());
    for (root, expected) in ab.trace_roots.iter().zip(roots) {
        assert_eq!(field_words(expected), root);
    }
}
#[test]
fn portable_vector_replays_with_explicit_poseidon_permutations() {
    let vector: serde_json::Value =
        serde_json::from_slice(include_bytes!("../fixtures/port-vector-1/statement.json")).unwrap();
    let p: KeccakBatchProof =
        postcard::from_bytes(include_bytes!("../fixtures/port-vector-1/proof.bin")).unwrap();
    let input: [u8; 136] = std::array::from_fn(|i| (37 * i) as u8);
    let mut state = [0u64; 25];
    for (lane, bytes) in state.iter_mut().zip(input.chunks_exact(8)) {
        *lane = u64::from_le_bytes(bytes.try_into().unwrap());
    }
    tiny_keccak::keccakf(&mut state);
    let output: [u8; 32] = std::array::from_fn(|i| state[i / 8].to_le_bytes()[i % 8]);
    let limbs = input
        .chunks_exact(2)
        .chain(output.chunks_exact(2))
        .map(|bytes| F::from_u16(u16::from_le_bytes(bytes.try_into().unwrap())))
        .collect::<Vec<_>>();

    // Independent outer-side commitment using the permutation and explicit feed-forward.
    let mut io = [F::ZERO; 8];
    io[0] = F::from_u32(0x4b424b);
    io[1] = F::ONE;
    let mut stream = vec![F::ZERO, F::ONE, F::ONE];
    stream.extend(&limbs);
    stream.push(F::ONE);
    for chunk in stream.chunks(8) {
        let mut preimage = [F::ZERO; 16];
        preimage[..8].copy_from_slice(&io);
        preimage[8..8 + chunk.len()].copy_from_slice(chunk);
        let perm = poseidon16_permute(preimage);
        for i in 0..8 {
            io[i] += perm[i];
        }
    }
    let ab = keccak_binding_challenges(1, io, &p).unwrap();
    let h = limbs
        .into_iter()
        .zip(ab.alpha.powers())
        .map(|(v, w)| w * v)
        .sum();
    check_binding_vector(&vector, io, &ab, h);
    let checked = verify_and_expand(&raw(1).unwrap(), io, h, &p).unwrap();
    assert_eq!(
        field_words(&vector["accumulator_roots"][0]),
        checked.accumulator_roots[0]
    );

    // Replay the DSL's public-prefix operations against the canonical expanded witness.
    fn observe(state: &mut [F; 16], words: &[F]) {
        assert!(words.len() <= 8);
        state[8..].fill(F::ZERO);
        state[8..8 + words.len()].copy_from_slice(words);
        *state = poseidon16_permute(*state);
    }
    let mut fs = [F::ZERO; 16];
    fs[..8].copy_from_slice(&[0x4b424b, 1, 128, 32, 3840, 149, 100, 1].map(F::from_u32));
    observe(&mut fs, &io);
    observe(&mut fs, &[F::ONE]);
    observe(&mut fs, &[F::ZERO, F::ONE]);
    let raw = &checked.raw.transcript;
    assert_eq!(raw[..8], ab.trace_roots[0]);
    observe(&mut fs, &raw[..8]);
    // The root's rate supplies the single OOD point. Receiving its answer refreshes the state.
    assert_eq!(raw[13..16], [F::ZERO; 3]);
    observe(&mut fs, &raw[8..16]);
    observe(&mut fs, &[]);
    let mut words = fs[8..].to_vec();
    observe(&mut fs, &[]);
    words.extend_from_slice(&fs[8..10]);
    assert_eq!(
        EF::from_basis_coefficients_slice(&words[..5]).unwrap(),
        ab.alpha
    );
    assert_eq!(
        EF::from_basis_coefficients_slice(&words[5..]).unwrap(),
        ab.beta
    );
}
