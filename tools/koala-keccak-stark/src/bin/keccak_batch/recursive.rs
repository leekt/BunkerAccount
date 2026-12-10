use anyhow::{Context, Result, ensure};
use backend::*;
use koala_keccak_stark::{
    KeccakBatchProof,
    layout::{Layout, RC_BITS, RC_FLAGS},
    verify_and_expand, whir_config,
};
use lean_compiler::{CompilationFlags, ProgramSource, compile_program_with_flags};
use lean_prover::{prove_execution::*, verify_execution::*, *};
use lean_vm::*;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    time::Instant,
};

const PUBLIC_MEMORY_OFFSET: usize = 16384;
const TRANSCRIPT_FE: usize = 35096;

fn compile() -> Bytecode {
    let mut replacements: BTreeMap<String, String> = BTreeMap::new();
    for (key, val) in [
        ("ZERO_VEC_LEN", 16),
        ("NUM_REPEATED_ONES", 32),
        ("UNIVARIATE_EVAL_HORNER", 0),
        ("EXTENSION_SUBTRACTIONS", 1),
        ("WHIR_INITIAL_FOLDING_FACTOR", 6),
        ("WHIR_SUBSEQUENT_FOLDING_FACTOR", 3),
        ("WHIR_FIRST_RS_REDUCTION_FACTOR", 4),
        ("WHIR_DOMAIN_REDUCTION", 6),
        ("MIN_WHIR_LOG_INV_RATE", 1),
        ("MAX_WHIR_LOG_INV_RATE", 1),
        ("MAX_NUM_VARIABLES_TO_SEND_COEFFS", 3),
        ("MIN_FINAL_WHIR_VARS", 3),
        ("MAX_FINAL_WHIR_VARS", 3),
        ("MIN_STACKED_N_VARS", 12),
    ] {
        replacements.insert(format!("{key}_PLACEHOLDER"), val.to_string());
    }
    for (key, value) in [
        ("MAX_STACKED_N_VARS_BY_RATE", "[21]"),
        ("WHIR_VALID_DIMENSIONS", "[[1,0,0,0,0,0,0,0,0,1]]"),
    ] {
        replacements.insert(format!("{key}_PLACEHOLDER"), value.to_owned());
    }
    let mut schedules: BTreeMap<&str, Vec<Vec<usize>>> = BTreeMap::new();
    let mut heights = BTreeSet::new();
    for n in 12..=21 {
        let cfg = whir_config(n);
        let rounds = &cfg.round_parameters;
        if n == 12 || n == 21 {
            heights.extend(
                rounds
                    .iter()
                    .chain([&cfg.final_round_config()])
                    .map(|r| r.domain_size.ilog2() as usize - r.folding_factor),
            );
        }
        for (key, values) in [
            (
                "NUM_QUERIES",
                rounds
                    .iter()
                    .map(|r| r.num_queries)
                    .chain([cfg.final_queries])
                    .collect(),
            ),
            (
                "QUERY_GRINDING",
                rounds
                    .iter()
                    .map(|r| r.query_pow_bits)
                    .chain([cfg.final_query_pow_bits])
                    .collect(),
            ),
            (
                "NUM_OODS",
                std::iter::once(cfg.commitment_ood_samples)
                    .chain(rounds.iter().map(|r| r.ood_samples))
                    .collect(),
            ),
            (
                "FOLDING_GRINDING",
                std::iter::once(cfg.starting_folding_pow_bits)
                    .chain(rounds.iter().map(|r| r.folding_pow_bits))
                    .collect(),
            ),
        ] {
            schedules.entry(key).or_default().push(values);
        }
    }
    for (key, v) in schedules {
        replacements.insert(
            format!("WHIR_ALL_POTENTIAL_{key}_PLACEHOLDER"),
            format!("[{v:?}]"),
        );
    }
    let mut dispatch = String::new();
    for h in heights {
        let branch = if dispatch.is_empty() {
            "if"
        } else {
            "\n    elif"
        };
        dispatch += &format!(
            "{branch} height == {h}:\n        decompose_and_verify_merkle_batch_with_height(num_queries, sampled, root, {h}, num_chunks, stir_points, answers)"
        );
    }
    dispatch += "\n    else:\n        assert False, \"unexpected Merkle height\"";
    replacements.insert("WHIR_MERKLE_HEIGHT_DISPATCH_PLACEHOLDER".into(), dispatch);
    // The selector schedule is public. Derive it from the same Rust layout as the native verifier.
    let shape = Layout::new(&[136; 16], false).unwrap();
    let shards = shape.shards();
    let flags: [[usize; 24]; 7] = std::array::from_fn(|bit| {
        std::array::from_fn(|round| {
            let mut flag = 0;
            koala_keccak_stark::layout::selectors(&shards[0], round + 1, |i| {
                if i == RC_FLAGS + bit {
                    flag = 1;
                }
            });
            flag
        })
    });
    let index = (0..64)
        .map(|z| RC_BITS.iter().position(|&v| v == z).map_or(0, |i| i + 1))
        .collect::<Vec<_>>();
    replacements.insert("IOTA_FLAGS_PLACEHOLDER".into(), format!("{flags:?}"));
    replacements.insert("IOTA_INDEX_PLACEHOLDER".into(), format!("{index:?}"));
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("zkdsl/verify_keccak_batch.py");
    compile_program_with_flags(
        &ProgramSource::Filepath(path.to_string_lossy().into_owned()),
        CompilationFlags { replacements },
    )
}

fn witness(bc: &Bytecode, raw: &RawProof<F>, io: &[F; 8], h: EF) -> ExecutionWitness {
    let (leaves, paths) = raw
        .merkle_openings
        .iter()
        .map(|o| {
            (
                ArenaVec::from_slice(&o.leaf_data),
                o.path.iter().flatten().copied().collect(),
            )
        })
        .unzip();
    let mut hints = Hints::default();
    hints.insert(bc, "merkle_leaf", leaves);
    hints.insert(bc, "merkle_path", paths);
    hints.insert(
        bc,
        "transcript",
        arena_vec![ArenaVec::from_slice(&raw.transcript)],
    );
    hints.insert(bc, "io", arena_vec![ArenaVec::from_slice(io)]);
    hints.insert(
        bc,
        "endpoint",
        arena_vec![ArenaVec::from_slice(h.as_basis_coefficients_slice())],
    );
    ExecutionWitness {
        preamble_memory_len: PUBLIC_MEMORY_OFFSET + 32,
        hints,
        ..Default::default()
    }
}

fn read_fixture(input: &Path) -> Result<([F; 8], EF, RawProof<F>)> {
    let meta: Value = serde_json::from_slice(&fs::read(input.join("statement.json"))?)?;
    let public: super::Public = serde_json::from_value(meta["public"].clone())?;
    ensure!(
        !public.messages && public.lengths == [136; 16],
        "expected 16 raw blocks"
    );
    ensure!(
        public
            .io_commitment
            .iter()
            .chain(&public.claimed_h)
            .all(|&v| v < F::ORDER_U32),
        "noncanonical public input"
    );
    ensure!(
        public.claimed_h.len() == 5,
        "expected five endpoint coefficients"
    );
    let io = public.io_commitment.map(F::from_u32);
    let h = EF::from_basis_coefficients_iter(public.claimed_h.into_iter().map(F::from_u32))
        .context("invalid endpoint")?;
    let input_bytes = fs::read(input.join("proof.bin"))?;
    let (inner, trailing): (KeccakBatchProof, _) = postcard::take_from_bytes(&input_bytes)?;
    ensure!(trailing.is_empty(), "trailing inner proof bytes");
    let raw = verify_and_expand(&Layout::new(&public.lengths, false)?, io, h, &inner)?.raw;
    ensure!(
        raw.transcript.len() == TRANSCRIPT_FE && raw.merkle_openings.len() == 583,
        "unexpected expanded proof geometry"
    );
    Ok((io, h, raw))
}

struct Geometry {
    n_vars: usize,
    cycles: usize,
    heights: BTreeMap<String, usize>,
}

pub(super) fn run(input: &Path, output: Option<&Path>) -> Result<()> {
    let (io, h, raw) = read_fixture(input)?;
    let bc = compile();
    eprintln!("compiled bytecode log_size={}", bc.log_size());
    let public_input = [0, 16, 32, 0, 0, 0, 0, 0].map(F::from_u32);
    let mut region_values = vec![F::ZERO; 32];
    region_values[16..24].copy_from_slice(&io);
    region_values[24..29].copy_from_slice(h.as_basis_coefficients_slice());
    let region = PublicMemoryRegion {
        start: PUBLIC_MEMORY_OFFSET,
        values: region_values,
    };
    let mut wit = witness(&bc, &raw, &io, h);
    let geometry = loop {
        let exec = try_execute_bytecode(&bc, &public_input, &wit, false)
            .map_err(|e| anyhow::anyhow!("guest execution: {e}"))?;
        eprintln!("{}", exec.metadata.display());
        let cycles = exec.n_cycles();
        let trace = get_execution_trace(&bc, exec, &wit.min_table_log_n_rows);
        let mem = trace
            .memory
            .len()
            .max(1 << MIN_LOG_MEMORY_SIZE)
            .max(1 << bc.log_size());
        let max_table = trace.traces.values().map(|t| t.log_n_rows).max().unwrap();
        let len = 2 * mem
            + (1 << bc.log_size().max(max_table))
            + trace
                .traces
                .iter()
                .map(|(t, tr)| t.n_columns() << tr.log_n_rows)
                .sum::<usize>();
        let n = log2_ceil_usize(len);
        eprintln!("stacked cells={len} memory={mem}");
        for (t, tr) in &trace.traces {
            eprintln!(
                "{t:?} columns={} actual log_n_rows={}",
                t.n_columns(),
                tr.log_n_rows
            );
        }
        let heights = trace
            .traces
            .iter()
            .map(|(t, tr)| (format!("{t:?}"), 1usize << tr.log_n_rows))
            .collect::<BTreeMap<_, _>>();
        if n >= bc.cumulated_n_vars() + 2 {
            break Geometry {
                n_vars: n,
                cycles,
                heights,
            };
        }
        wit.preamble_memory_len = mem + 1;
    };
    eprintln!(
        "guest passed cycles={} stacked_n_vars={} table_heights={:?}",
        geometry.cycles, geometry.n_vars, geometry.heights
    );
    // Change the public endpoint after expansion, while retaining the exact same inner proof.
    let bad = witness(&bc, &raw, &io, h + EF::ONE);
    expect_constraint_failure(&bc, &public_input, &bad)?;
    if let Some(dir) = output {
        export(&bc, &public_input, &wit, &region, geometry, dir)?;
    }
    Ok(())
}

fn expect_constraint_failure(bc: &Bytecode, public: &[F; 8], bad: &ExecutionWitness) -> Result<()> {
    match try_execute_bytecode(bc, public, bad, false) {
        Err(
            err @ (RunnerError::NotEqual(..)
            | RunnerError::MemoryAlreadySet { .. }
            | RunnerError::InvalidExtensionOp),
        ) => {
            eprintln!("guest rejected mutation: {err}");
            Ok(())
        }
        Err(err) => anyhow::bail!("expected an arithmetic constraint failure, got {err}"),
        Ok(_) => anyhow::bail!("guest accepted a mutated witness"),
    }
}

fn pack_limbs_30(limbs: &[F; 8]) -> [u8; 30] {
    // LeanVmTranscript.digest concatenates eight canonical 30-bit words, MSB first.
    let mut out = [0u8; 30];
    let mut bit = 0;
    for &f in limbs {
        let v = f.as_canonical_u32();
        assert!(v < (1u32 << 30), "digest limb >= 2^30");
        for shift in (0..30).rev() {
            out[bit / 8] |= (((v >> shift) & 1) as u8) << (7 - bit % 8);
            bit += 1;
        }
    }
    out
}

fn pack_ext5_hex(ef: EF) -> String {
    let c: &[F] = ef.as_basis_coefficients_slice();
    let mut bytes = [0u8; 32];
    for i in 0..5 {
        let v = c[i].as_canonical_u32().to_be_bytes();
        bytes[i * 4..(i + 1) * 4].copy_from_slice(&v);
    }
    format!("0x{}", hex::encode(bytes))
}

fn make_profile(
    pow_bits: usize,
    log_inv_rate: usize,
    security_bits: usize,
) -> WhirExecutionProfile {
    WhirExecutionProfile {
        security_bits,
        grinding_bits: pow_bits,
        first_folding_factor: 5,
        subsequent_folding_factor: 4,
        rs_domain_initial_reduction_factor: 1,
        max_num_variables_to_send_coeffs: 6,
        log_inv_rate,
    }
}

fn build_fixed_program_poly(bytecode: &Bytecode, n_vars: usize) -> (MleOwned<EF>, Vec<EF>) {
    let bc_vars = bytecode.cumulated_n_vars();
    // The grouped verifier places fixed bytecode at selector 3 in the high bits.
    let offset = 3usize << bc_vars;
    assert!(offset + bytecode.instructions_multilinear().len() <= (1usize << n_vars));
    let mut vals = ArenaVec::filled(F::ZERO, 1usize << n_vars);
    vals[offset..offset + bytecode.instructions_multilinear().len()]
        .copy_from_slice(bytecode.instructions_multilinear());
    // Big-endian prefix for selector 3.
    let pad = n_vars - bc_vars - 2;
    let mut prefix = vec![EF::ZERO; pad];
    prefix.push(EF::ONE);
    prefix.push(EF::ONE);
    (MleOwned::Base(vals), prefix)
}

fn encode_solidity_openings(
    proof: &Proof<F>,
    whir_cfg: &WhirConfig<EF>,
    first_fold: usize,
    next_fold: usize,
) -> Vec<u8> {
    let raw_postcard = postcard::to_allocvec(proof).expect("postcard proof");
    // Proof<F> serializes as (Vec<F>, Vec<PrunedMerklePaths<F, F>>) where PrunedMerklePaths serializes as (Vec<Vec<F>>, Vec<[F; 8]>)
    type OpeningGroup = (Vec<Vec<F>>, Vec<[F; 8]>);
    let (_transcript_c, groups): (Vec<F>, Vec<OpeningGroup>) =
        postcard::from_bytes(&raw_postcard).expect("decode postcard proof");

    let mut expected_widths = vec![1usize << first_fold; 3]; // primary, secondary, helper
    for _ in &whir_cfg.round_parameters[1..] {
        expected_widths.push(5usize << next_fold);
    }
    expected_widths.push(5usize << next_fold); // final round

    assert_eq!(
        groups.len(),
        expected_widths.len(),
        "opening group count {} != expected {}",
        groups.len(),
        expected_widths.len()
    );

    let mut out = Vec::new();
    for ((rows, siblings), &leaf_fields) in groups.iter().zip(expected_widths.iter()) {
        for row in rows {
            assert!(row.len() <= leaf_fields);
            for &f in row {
                out.extend_from_slice(&f.as_canonical_u32().to_be_bytes());
            }
            for _ in row.len()..leaf_fields {
                out.extend_from_slice(&0u32.to_be_bytes());
            }
        }
        for dig in siblings {
            out.extend_from_slice(&pack_limbs_30(dig));
        }
    }
    out
}

fn export(
    bc: &Bytecode,
    public_input: &[F; 8],
    witness: &ExecutionWitness,
    region: &PublicMemoryRegion,
    geometry: Geometry,
    output: &Path,
) -> Result<()> {
    let Geometry {
        n_vars,
        cycles,
        heights,
    } = geometry;
    let pow_bits = 28;
    let lir = match n_vars {
        0..=23 => 6,
        24 => 5,
        25 => 4,
        _ => anyhow::bail!("no approved Solidity rate for {n_vars} variables"),
    };
    let profile = make_profile(pow_bits, lir, 100);
    profile
        .validate_for_n_vars(n_vars)
        .map_err(anyhow::Error::msg)?;
    eprintln!("preprocessing fixed bytecode (Keccak240, rate={lir}, Pow28, folds 5/4)");
    let (fixed_poly, prefix) = build_fixed_program_poly(bc, n_vars);
    let prep = preprocess_two_commitment_whir_secondary(
        &fixed_poly,
        1usize << n_vars,
        &profile,
        ProofHashProfile::Keccak240,
    )
    .map_err(|err| anyhow::anyhow!("preprocess fixed program: {err:?}"))?;
    let secondary_root = prep.root;

    // The secondary group binds the zero anchor and the fixed program bytecode.
    let statements = vec![SparseStatement::unique_value(n_vars, 0, EF::ZERO)];
    let bindings = vec![TwoCommitmentWhirStatementBinding {
        public_memory_offset: 0,
        point_prefix: vec![],
    }];
    let prover_input = TwoCommitmentWhirProverInput {
        secondary_polynomial: fixed_poly,
        secondary_actual_data_len: 1usize << n_vars,
        secondary_commitment: prep,
        secondary_statements: statements.clone(),
        secondary_statement_public_memory_bindings: bindings.clone(),
        execution_bytecode_point_prefix: prefix.clone(),
        two_commitment_batching_pow_bits: TWO_COMMITMENT_WHIR_BATCHING_POW_BITS,
    };
    let verifier_input = TwoCommitmentWhirVerifierInput {
        secondary_num_variables: n_vars,
        secondary_actual_data_len: 1usize << n_vars,
        expected_secondary_root: secondary_root,
        secondary_statements: statements,
        secondary_statement_public_memory_bindings: bindings,
        execution_bytecode_point_prefix: prefix,
        two_commitment_batching_pow_bits: TWO_COMMITMENT_WHIR_BATCHING_POW_BITS,
    };

    eprintln!("proving grouped execution");
    let t0 = Instant::now();
    let exec_proof = prove_execution_with_grouped_logup(
        bc,
        public_input,
        witness,
        &profile,
        ProofHashProfile::Keccak240,
        Some(region),
        prover_input,
        false,
    )
    .map_err(|err| anyhow::anyhow!("prove grouped execution: {err:?}"))?;
    let prove_ms = t0.elapsed().as_millis();

    eprintln!("verifying grouped execution");
    let t1 = Instant::now();
    let (details, raw_proof) = verify_execution_with_grouped_logup(
        bc,
        public_input,
        exec_proof.proof.clone(),
        &profile,
        ProofHashProfile::Keccak240,
        Some(region),
        verifier_input.clone(),
    )
    .map_err(|err| anyhow::anyhow!("verify grouped execution: {err:?}"))?;
    let verify_ms = t1.elapsed().as_millis();

    // Encode Solidity `transcript` (LE u32 words) and `openings` (multiproof30)
    let mut transcript_bytes = Vec::with_capacity(raw_proof.transcript.len() * 4);
    for f in &raw_proof.transcript {
        transcript_bytes.extend_from_slice(&f.as_canonical_u32().to_le_bytes());
    }
    let whir_cfg = WhirConfig::<EF>::new(&profile.whir_config(), n_vars);
    let openings_bytes = encode_solidity_openings(
        &exec_proof.proof,
        &whir_cfg,
        profile.first_folding_factor,
        profile.subsequent_folding_factor,
    );
    let cap = two_commitment_fiat_shamir_domain_sep(
        &profile,
        bc,
        n_vars,
        1usize << n_vars,
        &verifier_input.secondary_statements,
        &verifier_input.secondary_statement_public_memory_bindings,
        &verifier_input.execution_bytecode_point_prefix,
        verifier_input.two_commitment_batching_pow_bits,
    );

    let out = serde_json::json!({
        "n": 16,
        "mode": 0,
        "regionLen": 32,
        "publicMemoryOffset": PUBLIC_MEMORY_OFFSET,
        "bytecodeLog": bc.log_size(),
        "endingPc": bc.ending_pc(),
        "nVars": n_vars,
        "cumulatedVars": bc.cumulated_n_vars(),
        "prefixLen": n_vars - bc.cumulated_n_vars(),
        "openingsFormat": "multiproof30",
        "stacked_n_vars": n_vars,
        "cycles": cycles, "tableHeights": heights,
        "rate": lir,
        "powBits": pow_bits,
        "securityBits": 100,
        "proveMs": prove_ms,
        "verifyMs": verify_ms,
        "transcriptBytes": transcript_bytes.len(),
        "openingsBytes": openings_bytes.len(),
        "totalProofBytes": transcript_bytes.len() + openings_bytes.len(),
        "transcriptHex": format!("0x{}", hex::encode(&transcript_bytes)),
        "openingsHex": format!("0x{}", hex::encode(&openings_bytes)),
        "fixedBytecodeValue": pack_ext5_hex(details.bytecode_evaluation.value),
        "publicInput": public_input.iter().map(|x| x.as_canonical_u32()).collect::<Vec<_>>(),
        "capacity": cap.iter().map(|x| x.as_canonical_u32()).collect::<Vec<_>>(),
        "expectedSecondaryRoot": secondary_root.iter().map(|x| x.as_canonical_u32()).collect::<Vec<_>>(),
        "publicMemory": region.values.iter().map(|v|v.as_canonical_u32()).collect::<Vec<_>>(),
        "whir": whir_json(&whir_cfg),
    });
    fs::create_dir_all(output)?;
    fs::write(output.join("proof.json"), serde_json::to_vec_pretty(&out)?)?;
    eprintln!(
        "Keccak240 proof verified. proveMs={prove_ms} verifyMs={verify_ms} totalProofBytes={}",
        transcript_bytes.len() + openings_bytes.len()
    );
    Ok(())
}
fn whir_json(cfg: &WhirConfig<EF>) -> Value {
    let round = |r: &RoundConfig<EF>| {
        json!({
            "num_variables": r.num_variables,
            "folding_factor": r.folding_factor,
            "domain_size": r.domain_size,
            "folded_domain_gen": r.folded_domain_gen.as_canonical_u32(),
            "num_queries": r.num_queries,
            "ood_samples": r.ood_samples,
            "query_pow_bits": r.query_pow_bits,
            "folding_pow_bits": r.folding_pow_bits,
        })
    };
    json!({
        "variables": cfg.num_variables,
        "firstFold": cfg.round_parameters[0].folding_factor,
        "nextFold": cfg.final_round_config().folding_factor,
        "commitmentOod": cfg.commitment_ood_samples,
        "firstPow": cfg.starting_folding_pow_bits,
        "finalRounds": cfg.final_sumcheck_rounds,
        "rounds": cfg.round_parameters.iter().map(round).collect::<Vec<_>>(),
        "finalRound": round(&cfg.final_round_config()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_vector_matches_pinned_records_and_guest_rejects_mutations() -> Result<()> {
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/port-vector");
        let (io, h, mut raw) = read_fixture(&fixture)?;
        let (messages, digests) =
            super::super::records(include_bytes!("../../../fixtures/key0-0.calls"))?;
        let inputs: Vec<_> = messages[..16]
            .iter()
            .map(|msg| {
                assert!(msg.len() < 136);
                let mut block = [0u8; 136];
                block[..msg.len()].copy_from_slice(msg);
                block[msg.len()] = 1;
                block[135] |= 0x80;
                block
            })
            .collect();
        let inner: KeccakBatchProof = postcard::from_bytes(&fs::read(fixture.join("proof.bin"))?)?;
        let challenges = koala_keccak_stark::keccak_binding_challenges(16, io, &inner)?;
        assert_eq!(
            (io, h),
            koala_keccak_stark::compute_io_commitment_and_rlc(
                &inputs,
                &digests[..16],
                challenges.alpha,
                challenges.beta
            )
        );

        let bc = compile();
        let public = [0, 16, 32, 0, 0, 0, 0, 0].map(F::from_u32);
        let good = witness(&bc, &raw, &io, h);
        let exec = try_execute_bytecode(&bc, &public, &good, false)
            .map_err(|err| anyhow::anyhow!("{err}"))?;
        assert_eq!(exec.n_cycles(), 235_898);
        let bad_endpoint = witness(&bc, &raw, &io, h + EF::ONE);
        expect_constraint_failure(&bc, &public, &bad_endpoint)?;
        raw.merkle_openings.last_mut().unwrap().path[0][0] += F::ONE;
        expect_constraint_failure(&bc, &public, &witness(&bc, &raw, &io, h))
    }
}
