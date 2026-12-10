use crate::{EF, layout::*};
use backend::*;

pub const ROT: [u32; 25] = [
    0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
];
pub fn dest(x: usize, y: usize) -> usize {
    y + 5 * ((2 * x + 3 * y) % 5)
}

/// Signed bit representation: bit 0 is +1, bit 1 is -1. XOR is multiplication.
pub struct KeccakBatchAir;
impl Air for KeccakBatchAir {
    type ExtraData = Vec<EF>;
    fn degree_air(&self) -> usize {
        4
    }
    fn n_columns(&self) -> usize {
        MAIN + FIXED
    }
    fn n_shift_columns(&self) -> usize {
        STATE
    }
    fn n_constraints(&self) -> usize {
        5 * 64 * 2 + 25 * 64 * 4 + 17 * 64 * 2 + 4 * 64
    }
    fn eval<AB: AirBuilder>(&self, b: &mut AB, _: &Vec<EF>) {
        let get = |b: &AB, i| b.flat()[i];
        let one = AB::IF::ONE;
        let q = |b: &AB, i| get(b, PUB + i);
        let active = q(b, ROUND);
        let absorb = q(b, ABS);
        let hold = q(b, HOLD);
        let first = q(b, FIRST);
        for x in 0..5 {
            for z in 0..64 {
                let i = x * 64 + z;
                let a = get(b, i) * get(b, i + 320) * get(b, i + 640);
                let t = get(b, TRI + i);
                let p = get(b, PAR + i);
                // Auxiliaries are generated for every row, even at the boundaries.
                b.assert_zero(t - a);
                b.assert_zero(p - t * get(b, i + 960) * get(b, i + 1280));
            }
        }
        for (l, &rotation) in ROT.iter().enumerate() {
            let x = l % 5;
            let y = l / 5;
            for z in 0..64 {
                let i = l * 64 + z;
                let s = get(b, i);
                let next = b.shift()[i];
                let v = get(b, B + i);
                let theta = s
                    * get(b, PAR + ((x + 4) % 5) * 64 + z)
                    * get(b, PAR + ((x + 1) % 5) * 64 + (z + 63) % 64);
                let perm = get(b, B + 64 * dest(x, y) + (z + rotation as usize) % 64);
                b.assert_zero(active * (perm - theta));
                let a = get(b, B + 64 * (5 * y + (x + 1) % 5) + z);
                let c = get(b, B + 64 * (5 * y + (x + 2) % 5) + z);
                let sign = if l == 0 {
                    RC_BITS
                        .iter()
                        .position(|&p| p == z)
                        .map_or(active, |j| active - q(b, RC_FLAGS + j).double())
                } else {
                    active
                };
                // Multiplication by two avoids division in the AIR.
                b.assert_zero(
                    active * next.double() - sign * v * (one.double() - (one + a) * (one - c)),
                );
                b.assert_zero(first * (s - one));
                let absorbed = if l < 17 { s * v } else { s };
                // Absorb, hold and boundary-copy selectors are mutually exclusive.
                b.assert_zero(absorb * (next - absorbed) + hold * (next - s));
                if l < 17 {
                    b.assert_zero(absorb * (v * v - one));
                }
                if l < 4 {
                    b.assert_zero(q(b, OUTPUT) * (v - one) - q(b, FINAL) * (s - one));
                }
            }
        }
        let mut tail = AB::IF::ZERO;
        for j in 0..136 {
            let start = q(b, PAD + j);
            tail += start;
            for bit in 0..8 {
                let mut d = tail * (get(b, B + j * 8 + bit) - one);
                if bit == 0 {
                    d += start.double();
                }
                if j == 135 && bit == 7 {
                    d += tail.double();
                }
                b.assert_zero(d);
            }
        }
    }
}
