use crate::layout::Layout;
use crate::{EF, F};
use backend::*;

pub fn record(input: &[u8; 136], output: &[u8; 32]) -> [F; 84] {
    std::array::from_fn(|i| {
        let (bytes, j): (&[u8], usize) = if i < 68 { (input, i) } else { (output, i - 68) };
        F::from_u16(u16::from_le_bytes([bytes[2 * j], bytes[2 * j + 1]]))
    })
}
pub fn value(input: &[u8; 136], output: &[u8; 32], alpha: EF) -> EF {
    record(input, output)
        .into_iter()
        .rev()
        .fold(EF::ZERO, |v, x| v * alpha + x)
}
pub fn commitment(shape: &Layout, inputs: &[[u8; 136]], outputs: &[[u8; 32]]) -> [F; 8] {
    assert_eq!(shape.m, inputs.len());
    assert_eq!(shape.m, outputs.len());
    let mut digest = [F::ZERO; 8];
    digest[0] = F::from_u32(0x4b424b);
    digest[1] = F::ONE;
    let mut chunk = [F::ZERO; 8];
    let mut used = 0;
    let mut absorb = |x| {
        chunk[used] = x;
        used += 1;
        if used == 8 {
            digest = poseidon16_compress_pair(&digest, &chunk);
            used = 0;
            chunk = [F::ZERO; 8];
        }
    };
    for &x in &shape.header {
        absorb(x);
    }
    absorb(F::from_usize(shape.m));
    for (i, o) in inputs.iter().zip(outputs) {
        for x in record(i, o) {
            absorb(x);
        }
    }
    absorb(F::ONE);
    if used != 0 {
        digest = poseidon16_compress_pair(&digest, &chunk);
    }
    digest
}
/// Compute the raw-block statement in call order. Every digest corresponds to a single permutation.
///
/// # Panics
/// The arrays must have the same length in the supported range 1 through 65,536.
pub fn compute_io_commitment_and_rlc(
    inputs: &[[u8; 136]],
    outputs: &[[u8; 32]],
    alpha: EF,
    beta: EF,
) -> ([F; 8], EF) {
    let shape = Layout::new(&vec![136; inputs.len()], false).expect("invalid raw batch size");
    let digest = commitment(&shape, inputs, outputs);
    (
        digest,
        inputs
            .iter()
            .zip(outputs)
            .fold(EF::ZERO, |h, (i, o)| h * beta + value(i, o, alpha)),
    )
}
