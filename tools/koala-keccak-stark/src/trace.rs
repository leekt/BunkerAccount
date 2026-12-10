use crate::{
    EF, F,
    air::{ROT, dest},
    layout::*,
};
use backend::*;

/// Independent reference for the public I/O, including every capacity carry.
pub fn block_outputs(layout: &Layout, inputs: &[[u8; 136]]) -> Vec<[u8; 32]> {
    let mut state = [0u64; 25];
    layout
        .shards
        .iter()
        .flatten()
        .zip(inputs)
        .map(|(d, block)| {
            if d.first {
                state.fill(0);
            }
            for (lane, chunk) in state.iter_mut().zip(block.chunks_exact(8)) {
                *lane ^= u64::from_le_bytes(chunk.try_into().unwrap());
            }
            tiny_keccak::keccakf(&mut state);
            if d.last {
                std::array::from_fn(|j| state[j / 8].to_le_bytes()[j % 8])
            } else {
                [0; 32]
            }
        })
        .collect()
}

pub fn trace(shape: &[Block], inputs: &[[u8; 136]]) -> MleOwned<EF> {
    let rows = row_count(shape);
    let mut words = vec![[0u64; MAIN / 64]; rows];
    let mut s = [0u64; 25];
    for (k, group) in words.chunks_exact_mut(STRIDE).enumerate() {
        let d = descriptor(shape, k);
        if d.first {
            s.fill(0);
        }
        for (r, row) in group.iter_mut().enumerate() {
            row[..25].copy_from_slice(&s);
            let mut par = [0u64; 5];
            for x in 0..5 {
                let tri = s[x] ^ s[x + 5] ^ s[x + 10];
                par[x] = tri ^ s[x + 15] ^ s[x + 20];
                row[TRI / 64 + x] = tri;
                row[PAR / 64 + x] = par[x];
            }
            let b = &mut row[B / 64..];
            match r {
                0 => {
                    for (l, bytes) in inputs
                        .get(k)
                        .unwrap_or(&[0; 136])
                        .chunks_exact(8)
                        .enumerate()
                    {
                        b[l] = u64::from_le_bytes(bytes.try_into().unwrap());
                        s[l] ^= b[l];
                    }
                }
                1..=24 => {
                    for l in 0..25 {
                        let x = l % 5;
                        let y = l / 5;
                        b[dest(x, y)] = (s[l] ^ par[(x + 4) % 5] ^ par[(x + 1) % 5].rotate_left(1))
                            .rotate_left(ROT[l]);
                    }
                    for l in 0..25 {
                        let x = l % 5;
                        let base = l - x;
                        s[l] = b[l] ^ (!b[base + (x + 1) % 5] & b[base + (x + 2) % 5]);
                    }
                    s[0] ^= RC[r - 1];
                }
                25 if d.last => b[..4].copy_from_slice(&s[..4]),
                _ => {}
            }
        }
    }
    let mut data = ArenaVec::filled(F::ZERO, MAIN.next_power_of_two() * rows);
    for (i, col) in data.chunks_exact_mut(rows).take(MAIN).enumerate() {
        for (cell, row) in col.iter_mut().zip(&words) {
            *cell = if row[i / 64] >> (i % 64) & 1 == 0 {
                F::ONE
            } else {
                F::NEG_ONE
            };
        }
    }
    MleOwned::Base(data)
}

pub fn prove_air(
    fs: &mut impl FSProver<EF>,
    shape: &[Block],
    poly: &MleOwned<EF>,
    weights: &Vec<EF>,
    eq: Vec<EF>,
) -> (MultilinearPoint<EF>, Vec<EF>, Vec<EF>) {
    let rows = row_count(shape);
    let cols = poly.as_base().unwrap();
    let mut fixed = vec![F::ZERO; FIXED * rows];
    for r in 0..rows {
        selectors(shape, r, |s| fixed[s * rows + r] = F::ONE);
    }
    let mut shifted = vec![F::ZERO; STATE * rows];
    for (dest, src) in shifted.chunks_exact_mut(rows).zip(cols.chunks_exact(rows)) {
        dest[..rows - 1].copy_from_slice(&src[1..]);
        dest[rows - 1] = src[rows - 1];
    }
    let all = cols
        .chunks_exact(rows)
        .take(MAIN)
        .chain(fixed.chunks_exact(rows))
        .chain(shifted.chunks_exact(rows))
        .collect();
    let group = MleGroupRef::<EF>::Base(all);
    let (p, vals, _) = sumcheck_fold_and_prove(
        group.pack(),
        None,
        &crate::air::KeccakBatchAir,
        weights,
        Some(eq),
        fs,
        EF::ZERO,
        false,
    );
    (p, vals[..MAIN].to_vec(), vals[MAIN + FIXED..].to_vec())
}
