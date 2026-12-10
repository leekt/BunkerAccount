//! Keccak batch argument for the KoalaBear LeanVM. See README.md for the public statement and transcript.
pub use backend::{KoalaBear as F, QuinticExtensionFieldKB as EF};
pub mod air;
pub mod io;
pub mod layout;
mod protocol;
mod trace;
use anyhow::{Result, ensure};
use backend::PrimeCharacteristicRing;
pub use io::compute_io_commitment_and_rlc;
use layout::{Layout, MAX_BLOCKS};
pub use protocol::{
    BindingChallenges, KeccakBatchProof, VerifiedTranscript, config as whir_config,
    verify_raw as verify_and_expand,
};
fn raw(m: usize) -> Result<Layout> {
    ensure!((1..=MAX_BLOCKS).contains(&m), "unsupported batch size");
    Layout::new(&vec![136; m], false)
}
/// Prove one raw Keccak-f permutation per already padded rate block, starting with zero capacity.
pub fn prove_keccak_batch(inputs: &[[u8; 136]], io_commitment: [F; 8]) -> Result<KeccakBatchProof> {
    protocol::prove_with(&raw(inputs.len())?, inputs, io_commitment, trace::trace)
}
/// Verify against the digest and challenge-dependent endpoint computed by the caller.
pub fn verify_keccak_batch(
    m: usize,
    io_commitment: [F; 8],
    claimed_h: EF,
    proof: &KeccakBatchProof,
) -> Result<()> {
    protocol::verify(&raw(m)?, io_commitment, claimed_h, proof)
}
/// Replay the commitment prefix. Full verification follows once the outer caller computes its endpoint.
pub fn keccak_binding_challenges(
    m: usize,
    io: [F; 8],
    proof: &KeccakBatchProof,
) -> Result<BindingChallenges> {
    protocol::binding_challenges(&raw(m)?, io, proof)
}
/// Replay the prefix for a batch of variable-length Ethereum Keccak-256 messages.
pub fn message_binding_challenges(
    lengths: &[usize],
    io: [F; 8],
    proof: &KeccakBatchProof,
) -> Result<BindingChallenges> {
    protocol::binding_challenges(&Layout::new(lengths, true)?, io, proof)
}
/// Pad messages, carry the entire sponge state between blocks, and prove the batch.
pub fn prove_keccak_messages(
    messages: &[Vec<u8>],
    io_commitment: [F; 8],
) -> Result<KeccakBatchProof> {
    let l = Layout::new(&messages.iter().map(Vec::len).collect::<Vec<_>>(), true)?;
    protocol::prove_with(
        &l,
        &layout::pad_messages(messages),
        io_commitment,
        trace::trace,
    )
}
/// Verify a message batch with the ordered public byte lengths.
pub fn verify_keccak_messages(
    lengths: &[usize],
    io_commitment: [F; 8],
    claimed_h: EF,
    proof: &KeccakBatchProof,
) -> Result<()> {
    protocol::verify(
        &Layout::new(lengths, true)?,
        io_commitment,
        claimed_h,
        proof,
    )
}
/// Compute the outer statement from messages and externally supplied final digests.
pub fn compute_message_io_commitment_and_rlc(
    messages: &[Vec<u8>],
    outputs: &[[u8; 32]],
    alpha: EF,
    beta: EF,
) -> Result<([F; 8], EF)> {
    ensure!(
        messages.len() == outputs.len(),
        "message/digest count mismatch"
    );
    let l = Layout::new(&messages.iter().map(Vec::len).collect::<Vec<_>>(), true)?;
    let blocks = layout::pad_messages(messages);
    let mut finals = outputs.iter();
    let masked = l
        .shards
        .iter()
        .flatten()
        .map(|b| {
            if b.last {
                *finals.next().unwrap()
            } else {
                [0; 32]
            }
        })
        .collect::<Vec<_>>();
    let h = blocks
        .iter()
        .zip(&masked)
        .fold(EF::ZERO, |h, (i, o)| h * beta + io::value(i, o, alpha));
    Ok((io::commitment(&l, &blocks, &masked), h))
}
#[cfg(test)]
mod tests;
