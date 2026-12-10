use crate::{EF, F, air::KeccakBatchAir, io, layout::*, trace};
use anyhow::{Context, Result, ensure};
use backend::*;
use serde::{Deserialize, Serialize};
use whir::{
    FoldingFactor, ParsedCommitment, SecurityAssumption, SparseStatement, SparseValue, WhirConfig,
    WhirConfigBuilder,
};

pub(crate) type Reader = VerifierState<EF, Poseidon16>;
type Root = ParsedCommitment<F, EF>;
type Statement = SparseStatement<EF>;
const ACC_BITS: usize = 9; // Enough for all 128 rows plus the terminal boundary.
const ACC_VARS: usize = ACC_BITS + 3; // Five coefficient columns padded to eight.
const ACC_ROWS: usize = 1 << ACC_BITS;
pub const SECURITY_BITS: usize = 100;
pub fn config(vars: usize) -> WhirConfig<EF> {
    WhirConfig::new(
        &WhirConfigBuilder {
            security_level: SECURITY_BITS,
            pow_bits: 8,
            starting_log_inv_rate: 1,
            rs_domain_initial_reduction_factor: 4,
            max_num_variables_to_send_coeffs: 3,
            folding_factor: FoldingFactor::new(6, 3),
            soundness_type: SecurityAssumption::JohnsonBound,
        },
        vars,
    )
}
fn trace_vars(shape: &[Block]) -> usize {
    row_count(shape).ilog2() as usize + 12
}
fn domain() -> [F; 8] {
    [0x4b424b, 1, 128, 32, 3840, 149, 100, 1].map(F::from_u32)
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeccakBatchProof {
    pub transcript: Proof<F>,
    pub claimed_h: EF,
}
#[derive(Debug, Clone, Serialize)]
pub struct BindingChallenges {
    pub trace_roots: Vec<[F; 8]>,
    pub alpha: EF,
    pub beta: EF,
}
fn read_header(
    layout: &Layout,
    io: [F; 8],
    proof: &KeccakBatchProof,
) -> Result<(Reader, Vec<Root>, BindingChallenges)> {
    let mut fs = Reader::new_with_hash_profile(
        proof.transcript.clone(),
        get_poseidon16().clone(),
        domain(),
        ProofHashProfile::Poseidon1,
    )?;
    fs.observe_scalars(&io);
    fs.observe_scalars(&[F::from_usize(layout.m)]);
    fs.observe_scalars(&layout.header);
    let roots = layout
        .shards
        .iter()
        .map(|s| config(trace_vars(s)).parse_commitment::<F>(&mut fs))
        .collect::<ProofResult<Vec<_>>>()?;
    fs.duplex();
    let ab = fs.sample_vec(2);
    let challenges = BindingChallenges {
        alpha: ab[0],
        beta: ab[1],
        trace_roots: roots.iter().map(|c| c.root).collect(),
    };
    Ok((fs, roots, challenges))
}
pub fn binding_challenges(
    layout: &Layout,
    io: [F; 8],
    proof: &KeccakBatchProof,
) -> Result<BindingChallenges> {
    Ok(read_header(layout, io, proof)?.2)
}
fn air_randomness(fs: &mut impl ChallengeSampler<EF>, n: usize) -> (Vec<EF>, Vec<EF>) {
    let mut r = fs.sample_vec(n + 1);
    let gamma = r.remove(0);
    (
        gamma
            .powers()
            .take(KeccakBatchAir.n_constraints())
            .collect(),
        r,
    )
}
fn sparse(vars: usize, point: &[EF], offset: usize, values: &[EF], next: bool) -> Statement {
    let vals = values
        .iter()
        .enumerate()
        .map(|(j, &v)| SparseValue::new(j + offset, v))
        .collect();
    if next {
        Statement::new_next(vars, point.to_vec().into(), vals)
    } else {
        Statement::new(vars, point.to_vec().into(), vals)
    }
}
fn slice_point(theta: &[EF], row: usize) -> Vec<EF> {
    let mut p = theta.to_vec();
    p.extend(to_big_endian_in_field::<EF>(row, 5));
    p
}
fn trace_claims(
    vars: usize,
    point: &[EF],
    flat: &[EF],
    shift: &[EF],
    theta: &[EF],
    signed: &[EF],
) -> Vec<Statement> {
    vec![
        sparse(vars, point, 0, flat, false),
        sparse(vars, point, 0, shift, true),
        sparse(vars, &slice_point(theta, 0), B, &signed[..1088], false),
        sparse(vars, &slice_point(theta, 25), B, &signed[1088..], false),
    ]
}
fn endpoint(h: EF) -> Vec<EF> {
    <EF as BasedVectorSpace<F>>::as_basis_coefficients_slice(&h)
        .iter()
        .copied()
        .map(EF::from)
        .collect()
}
fn acc_point(theta: &[EF]) -> Vec<EF> {
    let mut p = vec![EF::ZERO; ACC_BITS - theta.len()];
    p.extend_from_slice(theta);
    p
}
fn acc_claims(n: usize, start: EF, end: EF, theta: &[EF], coordinates: &[EF]) -> Vec<Statement> {
    let p = acc_point(theta);
    vec![
        sparse(
            ACC_VARS,
            &to_big_endian_in_field::<EF>(0, ACC_BITS),
            0,
            &endpoint(start),
            false,
        ),
        sparse(
            ACC_VARS,
            &to_big_endian_in_field::<EF>(n, ACC_BITS),
            0,
            &endpoint(end),
            false,
        ),
        sparse(ACC_VARS, &p, 0, &coordinates[..5], false),
        sparse(ACC_VARS, &p, 0, &coordinates[5..], true),
    ]
}
fn reconstruct(coords: &[EF]) -> EF {
    coords
        .iter()
        .enumerate()
        .map(|(i, x)| {
            *x * <EF as BasedVectorSpace<F>>::from_basis_coefficients_fn(|j| F::from_bool(i == j))
        })
        .sum()
}
fn rlc_at_point(signed: &[EF], alpha: EF) -> EF {
    signed.chunks_exact(16).rev().fold(EF::ZERO, |h, limb| {
        let twice = limb
            .iter()
            .rev()
            .fold(EF::ZERO, |v, &s| v.double() + EF::ONE - s);
        h * alpha + twice.halve()
    })
}
fn acc_trace(
    shape: &[Block],
    blocks: &[[u8; 136]],
    outs: &[[u8; 32]],
    start: EF,
    alpha: EF,
    beta: EF,
) -> (MleOwned<EF>, EF) {
    let n = shape.len();
    let mut data = ArenaVec::filled(F::ZERO, 1 << ACC_VARS);
    let mut h = start;
    let mut end = start;
    for k in 0..=n.next_power_of_two() {
        if k == n {
            end = h;
        }
        for (j, &c) in <EF as BasedVectorSpace<F>>::as_basis_coefficients_slice(&h)
            .iter()
            .enumerate()
        {
            data[j * ACC_ROWS + k] = c;
        }
        if k < n {
            h = h * beta + io::value(&blocks[k], &outs[k], alpha);
        } else {
            h *= beta;
        }
    }
    (MleOwned::Base(data), end)
}
fn signed_openings(poly: &MleOwned<EF>, n: usize, theta: &[EF]) -> Vec<EF> {
    let weights = eval_eq_scaled(theta, EF::ONE);
    let data = poly.as_base().unwrap();
    let rows = n.next_power_of_two() * STRIDE;
    [(0, 1088), (25, 256)]
        .into_iter()
        .flat_map(|(row, count)| {
            let weights = &weights;
            (0..count).map(move |bit| {
                weights
                    .iter()
                    .enumerate()
                    .map(|(k, &w)| w * data[(B + bit) * rows + k * STRIDE + row])
                    .sum()
            })
        })
        .collect()
}
fn acc_openings(poly: &MleOwned<EF>, theta: &[EF]) -> Vec<EF> {
    let p = acc_point(theta);
    let data = poly.as_base().unwrap();
    let cur = eval_eq_scaled(&p, EF::ONE);
    let next = matrix_next_mle_folded(&p);
    [&cur, &next]
        .into_iter()
        .flat_map(|w| {
            data.chunks_exact(ACC_ROWS)
                .take(5)
                .map(move |c| c.iter().zip(w.iter()).map(|(&x, &y)| y * x).sum())
        })
        .collect()
}
pub(crate) fn prove_with(
    layout: &Layout,
    blocks: &[[u8; 136]],
    io_commitment: [F; 8],
    make_trace: impl Fn(&[Block], &[[u8; 136]]) -> MleOwned<EF>,
) -> Result<KeccakBatchProof> {
    let outputs = trace::block_outputs(layout, blocks);
    ensure!(
        io::commitment(layout, blocks, &outputs) == io_commitment,
        "I/O commitment mismatch"
    );
    let mut fs = ProverState::<EF, _>::new_with_hash_profile(
        get_poseidon16().clone(),
        domain(),
        ProofHashProfile::Poseidon1,
    );
    fs.observe_scalars(&io_commitment);
    fs.observe_scalars(&[F::from_usize(layout.m)]);
    fs.observe_scalars(&layout.header);
    let mut witnesses = Vec::new();
    let mut k = 0;
    for shape in &layout.shards {
        let p = make_trace(shape, &blocks[k..k + shape.len()]);
        k += shape.len();
        let mut w = config(trace_vars(shape)).commit(&mut fs, &p, MAIN * row_count(shape));
        let keep = layout.shards.len() == 1;
        if !keep {
            w.prover_data.discard_leaf();
        }
        witnesses.push((w, keep.then_some(p)));
    }
    fs.duplex();
    let ab = fs.sample_vec(2);
    let (alpha, beta) = (ab[0], ab[1]);
    let claimed_h = blocks
        .iter()
        .zip(&outputs)
        .fold(EF::ZERO, |h, (i, o)| h * beta + io::value(i, o, alpha));
    fs.observe_scalars(<EF as BasedVectorSpace<F>>::as_basis_coefficients_slice(
        &claimed_h,
    ));
    let mut start = EF::ZERO;
    k = 0;
    for (shape, (w, cached)) in layout.shards.iter().zip(witnesses) {
        let n = shape.len();
        let rows = row_count(shape);
        let vars = trace_vars(shape);
        let inputs = &blocks[k..k + n];
        let (acc, end) = acc_trace(shape, inputs, &outputs[k..k + n], start, alpha, beta);
        k += n;
        fs.add_extension_scalar(end);
        let ac = config(ACC_VARS);
        let aw = ac.commit(&mut fs, &acc, 5 * ACC_ROWS);
        fs.duplex();
        let (weights, eq) = air_randomness(&mut fs, rows.ilog2() as usize);
        let rebuilding = cached.is_none();
        let p = cached.unwrap_or_else(|| make_trace(shape, inputs));
        let (point, flat, shift) = trace::prove_air(&mut fs, shape, &p, &weights, eq);
        fs.add_extension_scalars(&flat);
        fs.add_extension_scalars(&shift);
        fs.duplex();
        let theta = fs.sample_vec(n.next_power_of_two().ilog2() as usize);
        let signed = signed_openings(&p, n, &theta);
        let coords = acc_openings(&acc, &theta);
        fs.add_extension_scalars(&signed);
        fs.add_extension_scalars(&coords);
        let tc = config(vars);
        let statements = trace_claims(vars, &point, &flat, &shift, &theta, &signed);
        if rebuilding {
            tc.prove_rebuilding_commitment_leaf(&mut fs, statements, w, p, MAIN * rows);
        } else {
            tc.prove(&mut fs, statements, w, &p.by_ref());
        }
        ac.prove(
            &mut fs,
            acc_claims(n, start, end, &theta, &coords),
            aw,
            &acc.by_ref(),
        );
        start = end;
    }
    Ok(KeccakBatchProof {
        transcript: fs.into_proof(),
        claimed_h,
    })
}
fn verify_air(
    fs: &mut Reader,
    shape: &[Block],
    weights: &Vec<EF>,
    eq: Vec<EF>,
) -> Result<(MultilinearPoint<EF>, Vec<EF>, Vec<EF>)> {
    let reduction = sumcheck_verify(
        fs,
        eq.len(),
        KeccakBatchAir.degree_air() + 1,
        EF::ZERO,
        Some(&eq),
    )?;
    let point = reduction.point;
    let mut flat = fs.next_extension_scalars_vec(MAIN)?;
    let shift = fs.next_extension_scalars_vec(STATE)?;
    flat.extend(selector_evals(shape, &point));
    let mut folder = ConstraintFolder::new(&flat, &shift, weights);
    KeccakBatchAir.eval(&mut folder, weights);
    ensure!(
        reduction.value == folder.accumulator * point.eq_poly_outside(&eq.into()),
        "Keccak AIR terminal evaluation"
    );
    flat.truncate(MAIN);
    Ok((point, flat, shift))
}
pub(crate) fn verify(
    layout: &Layout,
    io: [F; 8],
    claimed_h: EF,
    proof: &KeccakBatchProof,
) -> Result<()> {
    verify_raw(layout, io, claimed_h, proof).map(drop)
}
pub struct VerifiedTranscript {
    pub raw: RawProof<F>,
    pub accumulator_roots: Vec<[F; 8]>,
}
pub fn verify_raw(
    layout: &Layout,
    io: [F; 8],
    claimed_h: EF,
    proof: &KeccakBatchProof,
) -> Result<VerifiedTranscript> {
    ensure!(proof.claimed_h == claimed_h, "public Horner endpoint");
    let (mut fs, roots, ab) = read_header(layout, io, proof)?;
    fs.observe_scalars(<EF as BasedVectorSpace<F>>::as_basis_coefficients_slice(
        &claimed_h,
    ));
    let mut start = EF::ZERO;
    let mut accumulator_roots = Vec::new();
    for (shape, root) in layout.shards.iter().zip(roots) {
        let n = shape.len();
        let vars = trace_vars(shape);
        let end = fs.next_extension_scalar()?;
        let ac = config(ACC_VARS);
        let ar = ac.parse_commitment::<F>(&mut fs)?;
        accumulator_roots.push(ar.root);
        fs.duplex();
        let (weights, eq) = air_randomness(&mut fs, row_count(shape).ilog2() as usize);
        let (point, flat, shift) = verify_air(&mut fs, shape, &weights, eq)?;
        fs.duplex();
        let theta = fs.sample_vec(n.next_power_of_two().ilog2() as usize);
        let signed = fs.next_extension_scalars_vec(1088 + 256)?;
        let coords = fs.next_extension_scalars_vec(10)?;
        ensure!(
            reconstruct(&coords[5..]) - ab.beta * reconstruct(&coords[..5])
                == rlc_at_point(&signed, ab.alpha),
            "Horner transition"
        );
        config(vars)
            .verify::<F>(
                &mut fs,
                &root,
                trace_claims(vars, &point, &flat, &shift, &theta, &signed),
            )
            .context("Keccak trace opening")?;
        ac.verify::<F>(&mut fs, &ar, acc_claims(n, start, end, &theta, &coords))
            .context("accumulator opening")?;
        start = end;
    }
    ensure!(start == claimed_h, "final shard boundary");
    fs.check_fully_consumed()?;
    Ok(VerifiedTranscript {
        raw: fs.into_raw_proof(),
        accumulator_roots,
    })
}
