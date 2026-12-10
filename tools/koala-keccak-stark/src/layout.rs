//! Public geometry. Shards always end at message boundaries.
use crate::{EF, F};
use anyhow::{Result, ensure};
use backend::*;

pub const RATE: usize = 136;
pub const SHARD: usize = 128;
pub const MAX_BLOCKS: usize = 65536;
pub const STRIDE: usize = 32;
pub const MAIN: usize = 3840;
pub const STATE: usize = 1600;
pub const TRI: usize = 1600;
pub const PAR: usize = 1920;
pub const B: usize = 2240;
pub const PUB: usize = MAIN;
pub const ABS: usize = 0;
pub const FIRST: usize = 1;
pub const ROUND: usize = 2;
pub const HOLD: usize = 3;
pub const OUTPUT: usize = 4;
pub const FINAL: usize = 5;
pub const RC_FLAGS: usize = 6;
pub const PAD: usize = 13;
pub const FIXED: usize = PAD + 136;
pub const RC_BITS: [usize; 7] = [0, 1, 3, 7, 15, 31, 63];
pub(crate) const RC: [u64; 24] = [
    1u64,
    0x8082u64,
    0x800000000000808au64,
    0x8000000080008000u64,
    0x808bu64,
    0x80000001u64,
    0x8000000080008081u64,
    0x8000000000008009u64,
    0x8au64,
    0x88u64,
    0x80008009u64,
    0x8000000au64,
    0x8000808bu64,
    0x800000000000008bu64,
    0x8000000000008089u64,
    0x8000000000008003u64,
    0x8000000000008002u64,
    0x8000000000000080u64,
    0x800au64,
    0x800000008000000au64,
    0x8000000080008081u64,
    0x8000000000008080u64,
    0x80000001u64,
    0x8000000080008008u64,
];

#[derive(Clone, Copy, Debug)]
pub struct Block {
    pub first: bool,
    pub last: bool,
    pub pad: Option<usize>,
}
#[derive(Clone, Debug)]
pub struct Layout {
    pub(crate) shards: Vec<Vec<Block>>,
    pub(crate) header: Vec<F>,
    pub(crate) m: usize,
}

impl Layout {
    pub fn permutations(&self) -> usize {
        self.m
    }
    pub fn shards(&self) -> &[Vec<Block>] {
        &self.shards
    }
    pub fn new(lengths: &[usize], messages: bool) -> Result<Self> {
        ensure!(
            !lengths.is_empty() && lengths.len() <= MAX_BLOCKS,
            "unsupported message count"
        );
        let mut shards = Vec::new();
        let mut shard = Vec::new();
        let mut m = 0;
        let mut header = vec![F::from_bool(messages), F::from_usize(lengths.len())];
        for &len in lengths {
            let n = if messages {
                len / RATE + 1
            } else {
                ensure!(len == RATE, "invalid raw block length");
                1
            };
            ensure!(
                n <= SHARD && m + n <= MAX_BLOCKS,
                "batch exceeds supported geometry"
            );
            if !shard.is_empty() && shard.len() + n > SHARD {
                shards.push(std::mem::take(&mut shard));
            }
            for j in 0..n {
                shard.push(Block {
                    first: j == 0,
                    last: j + 1 == n,
                    pad: (messages && j + 1 == n).then_some(len % RATE),
                });
            }
            m += n;
            if messages {
                header.push(F::from_usize(len));
            }
        }
        shards.push(shard);
        Ok(Self { shards, header, m })
    }
}
pub fn row_count(shape: &[Block]) -> usize {
    shape.len().next_power_of_two() * STRIDE
}
pub fn descriptor(shape: &[Block], k: usize) -> Block {
    shape.get(k).copied().unwrap_or(Block {
        first: true,
        last: false,
        pad: None,
    })
}
/// Emit nonzero values in the public selector columns of one Boolean row.
pub fn selectors(shape: &[Block], row: usize, mut emit: impl FnMut(usize)) {
    let k = row / STRIDE;
    let r = row % STRIDE;
    let block = descriptor(shape, k);
    match r {
        0 => {
            emit(ABS);
            if block.first {
                emit(FIRST)
            }
            if let Some(b) = block.pad {
                emit(PAD + b)
            }
        }
        1..=24 => {
            emit(ROUND);
            for (i, z) in RC_BITS.iter().enumerate() {
                if RC[r - 1] >> z & 1 != 0 {
                    emit(RC_FLAGS + i)
                }
            }
        }
        25..=30 => {
            emit(HOLD);
            if r == 25 {
                emit(OUTPUT);
                if block.last {
                    emit(FINAL);
                }
            }
        }
        31 => {
            if k + 1 < shape.len() && !shape[k + 1].first {
                emit(HOLD);
            }
        }
        _ => unreachable!(),
    }
}
pub fn selector_evals(shape: &[Block], point: &[EF]) -> Vec<EF> {
    let eq = eval_eq_scaled(point, EF::ONE);
    let mut out = vec![EF::ZERO; FIXED];
    for (i, &w) in eq.iter().enumerate() {
        selectors(shape, i, |j| out[j] += w);
    }
    out
}
pub fn pad_messages(msgs: &[Vec<u8>]) -> Vec<[u8; RATE]> {
    let mut blocks = Vec::new();
    for msg in msgs {
        let mut chunks = msg.chunks_exact(RATE);
        blocks.extend(chunks.by_ref().map(|c| <[u8; RATE]>::try_from(c).unwrap()));
        let tail = chunks.remainder();
        let mut last = [0; RATE];
        last[..tail.len()].copy_from_slice(tail);
        last[tail.len()] = 1;
        last[RATE - 1] |= 0x80;
        blocks.push(last);
    }
    blocks
}
