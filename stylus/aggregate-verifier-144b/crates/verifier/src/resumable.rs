//! Resumable chunked-calldata verification for `leanVM` WHIR openings and execution proofs.
//!
//! Each step verifies a contiguous `(front_slice, back_slice)` pair directly from the exact
//! `LVO1` proof bytes and persists ONLY the compact intermediate verifier state (~0.9–4 KB),
//! never buffering the full proof in storage.

use crate::bus::{N_TREES, table_sumcheck, verify_bus_balance};
use crate::bytecode::Bytecode;
use crate::field::{E, K, powers};
use crate::hash::Digest;
use crate::keccak::{INPUT_WORDS, OUTPUT_WORDS, verify_keccak};
use crate::layout::{
    GLOBAL_COLUMN_BASES, KECCAK_INW, KECCAK_OUT, MEMORY_0, MEMORY_1, N_TABLES, OP_KECCAK, QKECCAK, build_layout,
    committed_lanes,
};
use crate::multilinear::{dot, eq_eval, multilinear_eval};
use crate::ring_switch::{ring_switch_parts, ring_weight};
use crate::transcript::{Sponge, Transcript, grinding_bits, sumcheck};
use crate::whir::{
    BATCH_GRINDING_BITS, FOLD_GRINDING_BITS, MAX_LOG_INV_RATE, MIN_LOG_INV_RATE, OOD_GRINDING_BITS,
    QUERY_GRINDING_BITS, Subspace, derive_config, ext_row, fold_row, induced_weight, novel_eval, sample_queries,
};
use crate::{MAX_STACKED_CLAIMS, MAX_STACKED_LOG, MIN_STACKED_LOG, VerifierError, keccak_claims, require};

fn write_e(out: &mut Vec<u8>, v: E) {
    out.extend_from_slice(&v.c0.to_le_bytes());
    out.extend_from_slice(&v.c1.to_le_bytes());
}

fn read_e(inp: &mut &[u8]) -> Option<E> {
    let (b0, r) = inp.split_first_chunk::<8>()?;
    let (b1, r) = r.split_first_chunk::<8>()?;
    *inp = r;
    Some(E::new(u64::from_le_bytes(*b0), u64::from_le_bytes(*b1)))
}

fn write_e_vec(out: &mut Vec<u8>, xs: &[E]) {
    out.extend_from_slice(&(xs.len() as u16).to_le_bytes());
    for &x in xs {
        write_e(out, x);
    }
}

fn read_e_vec(inp: &mut &[u8]) -> Option<Vec<E>> {
    let (len_b, r) = inp.split_first_chunk::<2>()?;
    *inp = r;
    let len = u16::from_le_bytes(*len_b) as usize;
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        out.push(read_e(inp)?);
    }
    Some(out)
}

#[derive(Clone, Debug)]
pub struct GluedOod {
    pub scalar: E,
    pub fold_start: u8,
    pub z: Vec<E>,
}

#[derive(Clone, Debug)]
pub struct GluedQuery {
    pub scalar: E,
    pub fold_start: u8,
    pub mu: u8,
    pub lambda: E,
    pub queries: Vec<u64>,
}

#[derive(Clone, Debug)]
pub struct WhirCheckpoint {
    pub log_n: u8,
    pub lanes: u16,
    pub log_inv_rate: u8,
    pub level: u8,
    pub claim: E,
    pub current_root: Digest,
    pub alphas: Vec<E>,
    pub glued_ood: Vec<GluedOod>,
    pub glued_queries: Vec<GluedQuery>,
    pub sponge: Sponge,
}

impl WhirCheckpoint {
    pub fn write_bytes(&self, out: &mut Vec<u8>) {
        out.push(self.log_n);
        out.extend_from_slice(&self.lanes.to_le_bytes());
        out.push(self.log_inv_rate);
        out.push(self.level);
        write_e(out, self.claim);
        out.extend_from_slice(&self.current_root.0);
        write_e_vec(out, &self.alphas);
        out.push(self.glued_ood.len() as u8);
        for g in &self.glued_ood {
            write_e(out, g.scalar);
            out.push(g.fold_start);
            write_e_vec(out, &g.z);
        }
        out.push(self.glued_queries.len() as u8);
        for g in &self.glued_queries {
            write_e(out, g.scalar);
            out.push(g.fold_start);
            out.push(g.mu);
            write_e(out, g.lambda);
            out.extend_from_slice(&(g.queries.len() as u16).to_le_bytes());
            for &q in &g.queries {
                out.extend_from_slice(&q.to_le_bytes());
            }
        }
        self.sponge.write_bytes(out);
    }

    pub fn read_bytes(inp: &mut &[u8]) -> Option<Self> {
        let (&log_n, r) = inp.split_first()?;
        let (lanes_b, r) = r.split_first_chunk::<2>()?;
        let (&log_inv_rate, r) = r.split_first()?;
        let (&level, r) = r.split_first()?;
        *inp = r;
        let claim = read_e(inp)?;
        let (root_b, r) = inp.split_first_chunk::<32>()?;
        *inp = r;
        let alphas = read_e_vec(inp)?;
        let (&n_ood, r) = inp.split_first()?;
        *inp = r;
        let mut glued_ood = Vec::with_capacity(n_ood as usize);
        for _ in 0..n_ood {
            let scalar = read_e(inp)?;
            let (&fold_start, r) = inp.split_first()?;
            *inp = r;
            let z = read_e_vec(inp)?;
            glued_ood.push(GluedOod { scalar, fold_start, z });
        }
        let (&n_q, r) = inp.split_first()?;
        *inp = r;
        let mut glued_queries = Vec::with_capacity(n_q as usize);
        for _ in 0..n_q {
            let scalar = read_e(inp)?;
            let (&fold_start, r) = inp.split_first()?;
            let (&mu, r) = r.split_first()?;
            *inp = r;
            let lambda = read_e(inp)?;
            let (qlen_b, r) = inp.split_first_chunk::<2>()?;
            *inp = r;
            let qlen = u16::from_le_bytes(*qlen_b) as usize;
            let mut queries = Vec::with_capacity(qlen);
            for _ in 0..qlen {
                let (qb, r) = inp.split_first_chunk::<8>()?;
                *inp = r;
                queries.push(u64::from_le_bytes(*qb));
            }
            glued_queries.push(GluedQuery {
                scalar,
                fold_start,
                mu,
                lambda,
                queries,
            });
        }
        let sponge = Sponge::read_bytes(inp)?;
        Some(Self {
            log_n,
            lanes: u16::from_le_bytes(*lanes_b),
            log_inv_rate,
            level,
            claim,
            current_root: Digest(*root_b),
            alphas,
            glued_ood,
            glued_queries,
            sponge,
        })
    }

    pub fn num_levels(&self) -> Result<usize, VerifierError> {
        Ok(derive_config(self.log_n as usize, self.log_inv_rate as usize)?.folds.len())
    }
}

/// Compact basis for `verify_fixed_openings` (at most 2 opening points + 1 OOD point + batching challenge).
#[derive(Clone, Debug)]
pub struct OpeningBasis {
    pub scale_challenge: E,
    pub points: Vec<Vec<E>>,
}

impl OpeningBasis {
    pub fn evaluate(&self, x: &[E]) -> E {
        let scales = powers(self.scale_challenge, self.points.len());
        let weights: Vec<E> = self.points.iter().map(|p| eq_eval(p, x)).collect();
        dot(&scales, &weights)
    }

    pub fn write_bytes(&self, out: &mut Vec<u8>) {
        write_e(out, self.scale_challenge);
        out.push(self.points.len() as u8);
        for p in &self.points {
            write_e_vec(out, p);
        }
    }

    pub fn read_bytes(inp: &mut &[u8]) -> Option<Self> {
        let scale_challenge = read_e(inp)?;
        let (&n, r) = inp.split_first()?;
        *inp = r;
        let mut points = Vec::with_capacity(n as usize);
        for _ in 0..n {
            points.push(read_e_vec(inp)?);
        }
        Some(Self { scale_challenge, points })
    }
}

/// Compact basis for `verify_execution`'s stacked WHIR opening (~2.8 KB total).
#[derive(Clone, Debug)]
pub struct ExecBasis {
    pub guest_iv: [u8; 32],
    pub log_guest_words: u8,
    pub log_memory: u64,
    pub table_rows: [u64; N_TABLES],
    pub bus_point: Vec<E>,
    pub table_point: Vec<E>,
    pub public_challenge: E,
    pub ood_z: Vec<E>,
    pub ring_point: Vec<E>,
    pub ring_coeffs: Vec<E>,
    pub scale_challenge: E,
}

impl ExecBasis {
    pub fn evaluate(&self, x: &[E]) -> Result<E, VerifierError> {
        let dummy_eval = |_pt: &[E]| Err(VerifierError::BytecodeValue);
        let bytecode = Bytecode::from_fixed_program(1usize << self.log_guest_words, self.guest_iv, &dummy_eval)?;
        let layout = build_layout(&bytecode, self.log_memory, &self.table_rows)?;

        let qkeccak = layout.placements[QKECCAK].ok_or(VerifierError::CommittedSize)?;
        let mut weights: Vec<E> = Vec::new();
        // 0: ring-switch claim on q_keccak
        weights.push(qkeccak.eq_above(x) * ring_weight(&self.ring_point, &x[..qkeccak.variables], &self.ring_coeffs));

        // 1..5: bus framework claims (MEMORY_0, MEMORY_1, MEMORY_FINAL_COUNTERS, BYTECODE_FINAL_COUNTERS)
        let memory_low = &self.bus_point[..layout.log_memory];
        let bytecode_low = &self.bus_point[..layout.log_bytecode];
        for (col, pt) in [
            (MEMORY_0, memory_low),
            (MEMORY_1, memory_low),
            (crate::layout::MEMORY_FINAL_COUNTERS, memory_low),
            (crate::layout::BYTECODE_FINAL_COUNTERS, bytecode_low),
        ] {
            if let Some(p) = layout.placements[col] {
                let sp = p.stack_point(pt, layout.stack_log);
                weights.push(eq_eval(&sp, x));
            }
        }

        // Table column claims from `table_sumcheck`
        for (t_idx, (base, table)) in GLOBAL_COLUMN_BASES.into_iter().zip(&layout.tables).enumerate() {
            let h = layout.table_log_heights[t_idx];
            let pt = &self.table_point[..h];
            for local in 0..table.width() {
                if let Some(p) = layout.placements[base + local] {
                    let sp = p.stack_point(pt, layout.stack_log);
                    weights.push(eq_eval(&sp, x));
                }
            }
        }

        // Public input claims (MEMORY_0, MEMORY_1)
        let mut public_point = vec![E::ZERO; layout.placements[MEMORY_0].ok_or(VerifierError::CommittedSize)?.variables];
        public_point[0] = self.public_challenge;
        for col in [MEMORY_0, MEMORY_1] {
            if let Some(p) = layout.placements[col] {
                let sp = p.stack_point(&public_point, layout.stack_log);
                weights.push(eq_eval(&sp, x));
            }
        }

        // Final OOD claim
        weights.push(eq_eval(&self.ood_z, x));

        let scales = powers(self.scale_challenge, weights.len());
        Ok(dot(&scales, &weights))
    }

    pub fn write_bytes(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.guest_iv);
        out.push(self.log_guest_words);
        out.extend_from_slice(&self.log_memory.to_le_bytes());
        for &r in &self.table_rows {
            out.extend_from_slice(&r.to_le_bytes());
        }
        write_e_vec(out, &self.bus_point);
        write_e_vec(out, &self.table_point);
        write_e(out, self.public_challenge);
        write_e_vec(out, &self.ood_z);
        write_e_vec(out, &self.ring_point);
        write_e_vec(out, &self.ring_coeffs);
        write_e(out, self.scale_challenge);
    }

    pub fn read_bytes(inp: &mut &[u8]) -> Option<Self> {
        let (iv, r) = inp.split_first_chunk::<32>()?;
        let (&log_guest_words, r) = r.split_first()?;
        let (lm, r) = r.split_first_chunk::<8>()?;
        *inp = r;
        let mut table_rows = [0u64; N_TABLES];
        for row in &mut table_rows {
            let (rb, r) = inp.split_first_chunk::<8>()?;
            *inp = r;
            *row = u64::from_le_bytes(*rb);
        }
        let bus_point = read_e_vec(inp)?;
        let table_point = read_e_vec(inp)?;
        let public_challenge = read_e(inp)?;
        let ood_z = read_e_vec(inp)?;
        let ring_point = read_e_vec(inp)?;
        let ring_coeffs = read_e_vec(inp)?;
        let scale_challenge = read_e(inp)?;
        Some(Self {
            guest_iv: *iv,
            log_guest_words,
            log_memory: u64::from_le_bytes(*lm),
            table_rows,
            bus_point,
            table_point,
            public_challenge,
            ood_z,
            ring_point,
            ring_coeffs,
            scale_challenge,
        })
    }
}

/// Initializes a resumable `verify_fixed_openings` session from its initial front prefix (root, OOD, batch grind),
/// and optionally advances `n_levels` WHIR levels in the same call.
pub fn init_opening_session(
    fiat_shamir_iv: Digest,
    statement: Digest,
    expected_root: Digest,
    log_len: usize,
    log_inv_rate: usize,
    openings: &[(&[E], E)],
    n_levels: usize,
    front_slice: &[u8],
    back_slice: &[u8],
) -> Result<(WhirCheckpoint, OpeningBasis, bool), VerifierError> {
    require(
        (1..=2).contains(&openings.len()) && openings.iter().all(|(point, _)| point.len() == log_len),
        VerifierError::BytecodeShape,
    )?;
    let sponge = Sponge::new(fiat_shamir_iv, statement);
    let mut transcript = Transcript::from_split(front_slice, back_slice, sponge);

    let halves = transcript.next_scalars(2)?;
    let root = Digest::from_halves(halves[0], halves[1]);
    require(root == expected_root, VerifierError::BytecodeValue)?;

    transcript.grind_check(OOD_GRINDING_BITS)?;
    let ood_z = transcript.samples(log_len);
    let ood_val = transcript.next_scalar()?;

    transcript.grind_check(BATCH_GRINDING_BITS)?;
    transcript.samples(16);

    let mut points: Vec<Vec<E>> = openings.iter().map(|(p, _)| p.to_vec()).collect();
    let mut values: Vec<E> = openings.iter().map(|&(_, v)| v).collect();
    points.push(ood_z);
    values.push(ood_val);

    require(values.len() <= MAX_STACKED_CLAIMS, VerifierError::StackedClaims)?;
    let scale_challenge = transcript.sample();
    let scales = powers(scale_challenge, values.len());
    let target = dot(&scales, &values);

    let lanes = committed_lanes(1u64 << log_len, log_len);
    let basis = OpeningBasis { scale_challenge, points };

    let mut ckpt = WhirCheckpoint {
        log_n: log_len as u8,
        lanes: lanes as u16,
        log_inv_rate: log_inv_rate as u8,
        level: 0,
        claim: target,
        current_root: root,
        alphas: Vec::new(),
        glued_ood: Vec::new(),
        glued_queries: Vec::new(),
        sponge: Sponge::new(Digest([0; 32]), Digest([0; 32])), // replaced below
    };

    let finished = advance_whir_in_transcript(&mut ckpt, n_levels, &mut transcript, &|x| Ok(basis.evaluate(x)))?;
    ckpt.sponge = transcript.into_sponge_checked()?;
    Ok((ckpt, basis, finished))
}

/// Continues an active WHIR checkpoint by `n_levels` levels using exact `(front_slice, back_slice)`.
pub fn step_whir_checkpoint(
    ckpt: &mut WhirCheckpoint,
    n_levels: usize,
    front_slice: &[u8],
    back_slice: &[u8],
    evaluate_basis: &dyn Fn(&[E]) -> Result<E, VerifierError>,
) -> Result<bool, VerifierError> {
    let sponge = ckpt.sponge.clone();
    let mut transcript = Transcript::from_split(front_slice, back_slice, sponge);
    let finished = advance_whir_in_transcript(ckpt, n_levels, &mut transcript, evaluate_basis)?;
    ckpt.sponge = transcript.into_sponge_checked()?;
    Ok(finished)
}

fn advance_whir_in_transcript(
    ckpt: &mut WhirCheckpoint,
    n_levels: usize,
    transcript: &mut Transcript,
    evaluate_basis: &dyn Fn(&[E]) -> Result<E, VerifierError>,
) -> Result<bool, VerifierError> {
    let config = derive_config(ckpt.log_n as usize, ckpt.log_inv_rate as usize)?;
    let levels = config.folds.len();
    require(n_levels > 0 && (ckpt.level as usize) + n_levels <= levels, VerifierError::WhirShape)?;

    for _ in 0..n_levels {
        let level = ckpt.level as usize;
        let fold_count = config.folds[level];
        let level_rate = config.log_inv_rates[level];
        let mut rounds = Vec::with_capacity(fold_count);
        for _ in 0..fold_count {
            let table = transcript.next_scalars(4)?;
            let (u0, w, c0, c1) = (table[0], table[1], table[2], table[3]);
            transcript.grind_check(FOLD_GRINDING_BITS)?;
            let alpha = transcript.sample();
            let beta = transcript.sample();
            ckpt.claim = u0 + beta * c0 + alpha * (u0 + ckpt.claim + alpha * w + beta * (c0 + c1));
            ckpt.alphas.push(alpha);
            rounds.push(crate::whir::FoldRound { alpha, beta });
        }

        let mu = (ckpt.log_n as usize) - ckpt.alphas.len();
        let final_level = level == levels - 1;
        let subspace = Subspace::new(mu);
        let block_length = 1u64 << (mu + level_rate);
        let leaf_words = if level == 0 { 1 << fold_count } else { 2 << fold_count };
        let row_words = if level == 0 { ckpt.lanes as usize } else { leaf_words };
        let lanes_of = |row: &[K]| -> Vec<E> {
            if level == 0 {
                row.iter().rev().map(|&word| E::from(word)).collect()
            } else {
                ext_row(row)
            }
        };

        if final_level {
            let folded = transcript.next_scalars((1 << mu) + fold_count)?;
            transcript.grind_check(QUERY_GRINDING_BITS)?;
            let queries = sample_queries(transcript, block_length, config.queries[level])?;
            let words = transcript.merkle(ckpt.current_root, block_length, &queries, row_words, leaf_words)?;
            for (&query, row) in queries.iter().zip(words) {
                let x = K(query);
                let value = fold_row(lanes_of(&row), x, &rounds);
                require(value == novel_eval(&folded, &subspace.at(x)), VerifierError::WhirFinalQuery)?;
            }
            let (tail, claim) = sumcheck(transcript, ckpt.claim, 3, &vec![None; mu])?;
            let point = [&ckpt.alphas[..], &tail].concat();
            let lane_folds = config.folds[0];
            let mut weight = evaluate_basis(&[&point[lane_folds..], &point[..lane_folds]].concat())?;
            for g in &ckpt.glued_ood {
                weight += g.scalar * eq_eval(&g.z, &point[g.fold_start as usize..]);
            }
            for g in &ckpt.glued_queries {
                let qw = powers(g.lambda, g.queries.len());
                weight += g.scalar * induced_weight(g.mu as usize, &g.queries, &qw, &point[g.fold_start as usize..])?;
            }
            let terminal = weight * multilinear_eval(&folded[..1 << mu], &tail)?;
            require(terminal == claim, VerifierError::WhirTerminal)?;
            ckpt.level += 1;
            return Ok(true);
        }

        let halves = transcript.next_scalars(2)?;
        let next_root = Digest::from_halves(halves[0], halves[1]);
        let high = transcript.next_scalars(fold_count)?;
        transcript.grind_check(OOD_GRINDING_BITS)?;
        let ood_z = transcript.samples(mu);
        let ood_value = transcript.next_scalar()?;

        transcript.grind_check(QUERY_GRINDING_BITS)?;
        let queries = sample_queries(transcript, block_length, config.queries[level])?;
        let lambda = transcript.sample();
        let query_weights = powers(lambda, queries.len());
        let words = transcript.merkle(ckpt.current_root, block_length, &queries, row_words, leaf_words)?;
        let mut batched = E::ZERO;
        for ((&query, row), &query_weight) in queries.iter().zip(words).zip(&query_weights) {
            let x = K(query);
            let what = subspace.at(x);
            let correction = novel_eval(&high, &what) * what[mu];
            batched += query_weight * (fold_row(lanes_of(&row), x, &rounds) + correction);
        }
        ckpt.claim += lambda * ood_value;
        ckpt.glued_ood.push(GluedOod {
            scalar: lambda,
            fold_start: ckpt.alphas.len() as u8,
            z: ood_z,
        });
        let lambda2 = lambda * lambda;
        ckpt.claim += lambda2 * batched;
        ckpt.glued_queries.push(GluedQuery {
            scalar: lambda2,
            fold_start: ckpt.alphas.len() as u8,
            mu: mu as u8,
            lambda,
            queries,
        });
        ckpt.current_root = next_root;
        ckpt.level += 1;
    }
    Ok(false)
}

/// Verifies the ENTIRE execution front-end (steps 1..7 before WHIR + step 8 bytecode match) from `front_slice`
/// and produces the compact `(WhirCheckpoint, ExecBasis)` ready for level-by-level execution WHIR steps.
pub fn verify_execution_front(
    log_guest_words: usize,
    guest_iv: [u8; 32],
    expected_bus_point: &[E],
    expected_bus_value: E,
    public_input: &[u8; 32],
    front_slice: &[u8],
) -> Result<(WhirCheckpoint, ExecBasis), VerifierError> {
    let evaluator = |point: &[E]| {
        if point == expected_bus_point {
            Ok(expected_bus_value)
        } else {
            Err(VerifierError::BytecodeValue)
        }
    };
    let bytecode = Bytecode::from_fixed_program(1usize << log_guest_words, guest_iv, &evaluator)?;
    let sponge = Sponge::new(Digest(guest_iv), Digest(*public_input));
    let mut transcript = Transcript::from_split(front_slice, &[], sponge);

    // 1] announced sizes
    let announced = transcript.next_scalars(2 + N_TABLES)?;
    require(announced.iter().all(|v| v.c1 == 0), VerifierError::AnnouncedHighLimb)?;
    let log_memory = announced[0].c0;
    let mut table_rows = [0u64; N_TABLES];
    for (i, dst) in table_rows.iter_mut().enumerate() {
        *dst = announced[1 + i].c0;
    }
    let log_inverse_rate = announced[1 + N_TABLES].c0;
    require(
        (MIN_LOG_INV_RATE as u64..=MAX_LOG_INV_RATE as u64).contains(&log_inverse_rate),
        VerifierError::PcsInverseRate,
    )?;
    let layout = build_layout(&bytecode, log_memory, &table_rows)?;
    require((MIN_STACKED_LOG..=MAX_STACKED_LOG).contains(&layout.stack_log), VerifierError::CommittedSize)?;

    // 2] WHIR root & OOD
    let halves = transcript.next_scalars(2)?;
    let root = Digest::from_halves(halves[0], halves[1]);
    transcript.grind_check(OOD_GRINDING_BITS)?;
    let ood_z = transcript.samples(layout.stack_log);
    let ood_val = transcript.next_scalar()?;

    // 3] Bus GKR + leaf decomposition + bytecode evaluation check (step 8 checked right here!)
    let bus = verify_bus_balance(&layout, &mut transcript)?;
    require(
        layout.bytecode.evaluate(&bus.bytecode_point)? == bus.bytecode_value,
        VerifierError::BytecodeValue,
    )?;

    // 4] Table sumcheck
    let n_constraints: usize = layout.tables.iter().map(|t| t.n_constraints()).sum();
    let n_powers = n_constraints + N_TREES;
    transcript.grind_check(grinding_bits(n_powers as u128 - 1))?;
    let xi = transcript.sample();
    let xi_powers = powers(xi, n_powers);
    let (constraint_powers, form_powers) = xi_powers.split_at(n_constraints);
    let target = dot(form_powers, &bus.totals);
    let evaluations = table_sumcheck(
        &layout.tables,
        &layout.table_log_heights,
        &bus.forms,
        constraint_powers,
        form_powers,
        &bus.point,
        target,
        &mut transcript,
    )?;

    // Collect stacked claim values in EXACT same order as `walk` / `ExecBasis::evaluate`
    let mut claim_values: Vec<E> = Vec::new();
    // Placeholder for index 0 (ring-switch target)
    claim_values.push(E::ZERO);

    // Bus framework claims
    for c in &bus.claims {
        if layout.placements[c.column].is_some() {
            claim_values.push(c.value);
        }
    }
    // Table column claims
    let mut max_h = 0usize;
    let mut max_t = 0usize;
    for (t_idx, (base, (pt, values))) in GLOBAL_COLUMN_BASES.into_iter().zip(&evaluations).enumerate() {
        if pt.len() >= max_h {
            max_h = pt.len();
            max_t = t_idx;
        }
        for (local, &val) in values.iter().enumerate() {
            if layout.placements[base + local].is_some() {
                claim_values.push(val);
            }
        }
    }
    let table_point = evaluations[max_t].0.clone();

    // 5] Public input claims
    let public_challenge = transcript.sample();
    let (first, second) = Digest(*public_input).halves();
    for (col, (low, high)) in [(MEMORY_0, (first.c0, second.c0)), (MEMORY_1, (first.c1, second.c1))] {
        if layout.placements[col].is_some() {
            claim_values.push(multilinear_eval(&[K(low), K(high)], &[public_challenge])?);
        }
    }

    // 6] Keccak GKR reduction
    let (point, values) = &evaluations[OP_KECCAK];
    let words = keccak_claims(
        &mut transcript,
        &values[KECCAK_OUT..KECCAK_OUT + OUTPUT_WORDS],
        &values[KECCAK_INW..KECCAK_INW + INPUT_WORDS],
    )?;
    let (opening, slices) = verify_keccak(
        &mut transcript,
        layout.keccak,
        point,
        (&words.output.0, words.output.1),
        (&words.inputs.0, words.inputs.1),
    )?;

    // 7] Ring switch + batching challenge
    let (ring_target, ring_point, ring_coeffs) = ring_switch_parts(opening, &slices, &mut transcript)?;
    claim_values[0] = ring_target;
    claim_values.push(ood_val);

    require(claim_values.len() <= MAX_STACKED_CLAIMS, VerifierError::StackedClaims)?;
    let scale_challenge = transcript.sample();
    let scales = powers(scale_challenge, claim_values.len());
    let whir_target = dot(&scales, &claim_values);

    let sponge = transcript.into_sponge_checked()?;
    let ckpt = WhirCheckpoint {
        log_n: layout.stack_log as u8,
        lanes: layout.stack_lanes as u16,
        log_inv_rate: log_inverse_rate as u8,
        level: 0,
        claim: whir_target,
        current_root: root,
        alphas: Vec::new(),
        glued_ood: Vec::new(),
        glued_queries: Vec::new(),
        sponge,
    };
    let basis = ExecBasis {
        guest_iv,
        log_guest_words: log_guest_words as u8,
        log_memory,
        table_rows,
        bus_point: bus.point,
        table_point,
        public_challenge,
        ood_z,
        ring_point,
        ring_coeffs,
        scale_challenge,
    };
    Ok((ckpt, basis))
}

/// Exact byte-range trace for one WHIR level (used by the prover to slice an existing `LVO1` proof cleanly).
#[derive(Clone, Debug)]
pub struct SliceRange {
    pub front_start: usize,
    pub front_end: usize,
    pub back_start: usize,
    pub back_end: usize,
}

/// Traces exact `(front_start..front_end, back_start..back_end)` byte ranges for `verify_fixed_openings`
/// across every WHIR level, guaranteeing contiguous coverage of the exact `code_openings` bytes.
pub fn trace_opening_level_ranges(
    fiat_shamir_iv: Digest,
    statement: Digest,
    expected_root: Digest,
    log_len: usize,
    log_inv_rate: usize,
    openings: &[(&[E], E)],
    proof: &[u8],
) -> Result<Vec<SliceRange>, VerifierError> {
    let mut transcript = Transcript::new(proof, fiat_shamir_iv, statement, true);
    let halves = transcript.next_scalars(2)?;
    let root = Digest::from_halves(halves[0], halves[1]);
    require(root == expected_root, VerifierError::BytecodeValue)?;
    transcript.grind_check(OOD_GRINDING_BITS)?;
    let ood_z = transcript.samples(log_len);
    let ood_val = transcript.next_scalar()?;
    transcript.grind_check(BATCH_GRINDING_BITS)?;
    transcript.samples(16);
    let mut points: Vec<Vec<E>> = openings.iter().map(|(p, _)| p.to_vec()).collect();
    let mut values: Vec<E> = openings.iter().map(|&(_, v)| v).collect();
    points.push(ood_z);
    values.push(ood_val);
    let scale_challenge = transcript.sample();
    let scales = powers(scale_challenge, values.len());
    let target = dot(&scales, &values);
    let basis = OpeningBasis { scale_challenge, points };
    let lanes = committed_lanes(1u64 << log_len, log_len);

    let mut ckpt = WhirCheckpoint {
        log_n: log_len as u8,
        lanes: lanes as u16,
        log_inv_rate: log_inv_rate as u8,
        level: 0,
        claim: target,
        current_root: root,
        alphas: Vec::new(),
        glued_ood: Vec::new(),
        glued_queries: Vec::new(),
        sponge: Sponge::new(Digest([0; 32]), Digest([0; 32])),
    };
    let n_levels = ckpt.num_levels()?;
    let mut ranges = Vec::with_capacity(n_levels);
    let total = proof.len();
    for lvl in 0..n_levels {
        let f_start = if lvl == 0 { 0 } else { transcript.front_consumed() };
        let b_end = total - transcript.back_consumed();
        advance_whir_in_transcript(&mut ckpt, 1, &mut transcript, &|x| Ok(basis.evaluate(x)))?;
        let f_end = transcript.front_consumed();
        let b_start = total - transcript.back_consumed();
        ranges.push(SliceRange {
            front_start: f_start,
            front_end: f_end,
            back_start: b_start,
            back_end: b_end,
        });
    }
    transcript.finish()?;
    Ok(ranges)
}

/// Traces exact byte ranges for `verify_execution`: returns `(front_end_before_whir, whir_level_ranges)`.
pub fn trace_execution_ranges(
    log_guest_words: usize,
    guest_iv: [u8; 32],
    expected_bus_point: &[E],
    expected_bus_value: E,
    public_input: &[u8; 32],
    execution_proof: &[u8],
) -> Result<(usize, Vec<SliceRange>), VerifierError> {
    let evaluator = |point: &[E]| {
        if point == expected_bus_point {
            Ok(expected_bus_value)
        } else {
            Err(VerifierError::BytecodeValue)
        }
    };
    let bytecode = Bytecode::from_fixed_program(1usize << log_guest_words, guest_iv, &evaluator)?;
    let mut transcript = Transcript::new(execution_proof, Digest(guest_iv), Digest(*public_input), true);

    let announced = transcript.next_scalars(2 + N_TABLES)?;
    let log_memory = announced[0].c0;
    let mut table_rows = [0u64; N_TABLES];
    for (i, dst) in table_rows.iter_mut().enumerate() {
        *dst = announced[1 + i].c0;
    }
    let log_inverse_rate = announced[1 + N_TABLES].c0;
    let layout = build_layout(&bytecode, log_memory, &table_rows)?;

    let halves = transcript.next_scalars(2)?;
    let root = Digest::from_halves(halves[0], halves[1]);
    transcript.grind_check(OOD_GRINDING_BITS)?;
    let ood_z = transcript.samples(layout.stack_log);
    let ood_val = transcript.next_scalar()?;

    let bus = verify_bus_balance(&layout, &mut transcript)?;
    require(
        layout.bytecode.evaluate(&bus.bytecode_point)? == bus.bytecode_value,
        VerifierError::BytecodeValue,
    )?;

    let n_constraints: usize = layout.tables.iter().map(|t| t.n_constraints()).sum();
    let n_powers = n_constraints + N_TREES;
    transcript.grind_check(grinding_bits(n_powers as u128 - 1))?;
    let xi = transcript.sample();
    let xi_powers = powers(xi, n_powers);
    let (constraint_powers, form_powers) = xi_powers.split_at(n_constraints);
    let target = dot(form_powers, &bus.totals);
    let evaluations = table_sumcheck(
        &layout.tables,
        &layout.table_log_heights,
        &bus.forms,
        constraint_powers,
        form_powers,
        &bus.point,
        target,
        &mut transcript,
    )?;

    let mut claim_values: Vec<E> = vec![E::ZERO];
    for c in &bus.claims {
        if layout.placements[c.column].is_some() {
            claim_values.push(c.value);
        }
    }
    let mut max_h = 0usize;
    let mut max_t = 0usize;
    for (t_idx, (base, (pt, values))) in GLOBAL_COLUMN_BASES.into_iter().zip(&evaluations).enumerate() {
        if pt.len() >= max_h {
            max_h = pt.len();
            max_t = t_idx;
        }
        for (local, &val) in values.iter().enumerate() {
            if layout.placements[base + local].is_some() {
                claim_values.push(val);
            }
        }
    }
    let table_point = evaluations[max_t].0.clone();

    let public_challenge = transcript.sample();
    let (first, second) = Digest(*public_input).halves();
    for (col, (low, high)) in [(MEMORY_0, (first.c0, second.c0)), (MEMORY_1, (first.c1, second.c1))] {
        if layout.placements[col].is_some() {
            claim_values.push(multilinear_eval(&[K(low), K(high)], &[public_challenge])?);
        }
    }

    let (point, values) = &evaluations[OP_KECCAK];
    let words = keccak_claims(
        &mut transcript,
        &values[KECCAK_OUT..KECCAK_OUT + OUTPUT_WORDS],
        &values[KECCAK_INW..KECCAK_INW + INPUT_WORDS],
    )?;
    let (opening, slices) = verify_keccak(
        &mut transcript,
        layout.keccak,
        point,
        (&words.output.0, words.output.1),
        (&words.inputs.0, words.inputs.1),
    )?;
    let (ring_target, ring_point, ring_coeffs) = ring_switch_parts(opening, &slices, &mut transcript)?;
    claim_values[0] = ring_target;
    claim_values.push(ood_val);

    let scale_challenge = transcript.sample();
    let scales = powers(scale_challenge, claim_values.len());
    let whir_target = dot(&scales, &claim_values);

    let front_before_whir = transcript.front_consumed();
    let basis = ExecBasis {
        guest_iv,
        log_guest_words: log_guest_words as u8,
        log_memory,
        table_rows,
        bus_point: bus.point,
        table_point,
        public_challenge,
        ood_z,
        ring_point,
        ring_coeffs,
        scale_challenge,
    };
    let mut ckpt = WhirCheckpoint {
        log_n: layout.stack_log as u8,
        lanes: layout.stack_lanes as u16,
        log_inv_rate: log_inverse_rate as u8,
        level: 0,
        claim: whir_target,
        current_root: root,
        alphas: Vec::new(),
        glued_ood: Vec::new(),
        glued_queries: Vec::new(),
        sponge: Sponge::new(Digest([0; 32]), Digest([0; 32])),
    };
    let n_levels = ckpt.num_levels()?;
    let mut ranges = Vec::with_capacity(n_levels);
    let total = execution_proof.len();
    for _ in 0..n_levels {
        let f_start = transcript.front_consumed();
        let b_end = total - transcript.back_consumed();
        advance_whir_in_transcript(&mut ckpt, 1, &mut transcript, &|x| basis.evaluate(x))?;
        let f_end = transcript.front_consumed();
        let b_start = total - transcript.back_consumed();
        ranges.push(SliceRange {
            front_start: f_start,
            front_end: f_end,
            back_start: b_start,
            back_end: b_end,
        });
    }
    transcript.finish()?;
    Ok((front_before_whir, ranges))
}
