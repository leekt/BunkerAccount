use std::collections::BTreeMap;
use std::io::Read;
use std::path::PathBuf;
use std::time::Instant;

use backend::*;
use lean_compiler::{CompilationFlags, ProgramSource, compile_program_with_flags};
use lean_prover::prove_execution::*;
use lean_prover::verify_execution::*;
use lean_prover::*;
use lean_vm::*;
use serde::{Deserialize, Serialize};
use whir::WhirConfig;
use xmss::{
    CHAIN_LENGTH, LOG_LIFETIME, MESSAGE_LEN_BYTES, PUB_KEY_FLAT_SIZE, PUBLIC_PARAM_LEN_FE,
    RANDOMNESS_LEN_FE, TARGET_SUM, V, W, WOTS_SIG_SIZE_FE, XMSS_DIGEST_LEN, XmssPublicKey,
    XmssSecretKey, XmssSignature, xmss_key_gen_from_seed, xmss_sign, xmss_verify,
};

const ZERO_VEC_LEN: usize = 16;
const NUM_REPEATED_ONES: usize = 32;
const N_TWEAKS: usize = 1 + V * CHAIN_LENGTH + 1 + LOG_LIFETIME;
const TWEAK_SLOT_SIZE: usize = 4;
const TWEAK_TABLE_SIZE_FE_PADDED: usize = (N_TWEAKS * TWEAK_SLOT_SIZE).next_multiple_of(DIGEST_LEN);
const PUBLIC_MEMORY_OFFSET: usize = 16_384; // 2^14: aligned for region_len up to 16,384 (<= 960 claims)
const CLAIM_STRIDE: usize = 17; // 8 (pk) + 9 (base-p injective message embedding)
const MERKLE_LEVELS_PER_CHUNK: usize = 4;

fn compile_xmss_batch_bytecode() -> Bytecode {
    let mut replacements = BTreeMap::new();
    replacements.insert("UNIVARIATE_EVAL_HORNER_PLACEHOLDER".into(), "0".into());
    replacements.insert("EXTENSION_SUBTRACTIONS_PLACEHOLDER".into(), "0".into());
    replacements.insert("ZERO_VEC_LEN_PLACEHOLDER".into(), ZERO_VEC_LEN.to_string());
    replacements.insert("NUM_REPEATED_ONES_PLACEHOLDER".into(), NUM_REPEATED_ONES.to_string());
    replacements.insert("V_PLACEHOLDER".into(), V.to_string());
    replacements.insert("W_PLACEHOLDER".into(), W.to_string());
    replacements.insert("TARGET_SUM_PLACEHOLDER".into(), TARGET_SUM.to_string());
    replacements.insert("LOG_LIFETIME_PLACEHOLDER".into(), LOG_LIFETIME.to_string());
    replacements.insert("MESSAGE_LEN_PLACEHOLDER".into(), DIGEST_LEN.to_string());
    replacements.insert("RANDOMNESS_LEN_PLACEHOLDER".into(), RANDOMNESS_LEN_FE.to_string());
    replacements.insert("PUBLIC_PARAM_LEN_FE_PLACEHOLDER".into(), PUBLIC_PARAM_LEN_FE.to_string());
    replacements.insert("XMSS_DIGEST_LEN_PLACEHOLDER".into(), XMSS_DIGEST_LEN.to_string());
    replacements.insert("MERKLE_LEVELS_PER_CHUNK_PLACEHOLDER".into(), MERKLE_LEVELS_PER_CHUNK.to_string());
    replacements.insert("INNER_PUBLIC_MEMORY_LOG_SIZE".into(), "3".into());
    replacements.insert("PUBLIC_MEMORY_ADDR_PLACEHOLDER".into(), PUBLIC_MEMORY_OFFSET.to_string());
    replacements.insert(
        "TWEAK_TABLE_SIZE_FE_PADDED_PLACEHOLDER".into(),
        TWEAK_TABLE_SIZE_FE_PADDED.to_string(),
    );

    let guest_path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("guest/xmss_userop_batch.py");
    let flags = CompilationFlags {
        replacements,
        ..Default::default()
    };
    compile_program_with_flags(&ProgramSource::Filepath(guest_path.to_string_lossy().into_owned()), flags)
}

/// Exact injective base-p embedding matching `xmss::encode_message` (9 KoalaBear elements).
fn encode_message_fe(message: &[u8; MESSAGE_LEN_BYTES]) -> [F; 9] {
    let p = u64::from(F::ORDER_U32);
    let mut words: [u32; 8] = std::array::from_fn(|i| {
        u32::from_le_bytes(message[4 * i..4 * (i + 1)].try_into().unwrap())
    });
    std::array::from_fn(|_| {
        let mut rem: u64 = 0;
        for word in words.iter_mut().rev() {
            let cur = (rem << 32) | u64::from(*word);
            *word = (cur / p) as u32;
            rem = cur % p;
        }
        F::from_u64(rem)
    })
}

fn encode_wots_signature(sig: &XmssSignature) -> ArenaVec<F> {
    let mut data = ArenaVec::with_capacity(WOTS_SIG_SIZE_FE);
    data.extend_from_slice(&sig.wots_signature.randomness);
    for digest in &sig.wots_signature.chain_tips {
        data.extend_from_slice(digest);
    }
    data
}

fn pack_limbs_30(limbs: &[F; 8]) -> [u8; 30] {
    // Same packing as LeanVmTranscript.digest: 8 x 30-bit limbs MSB-first into 240 bits = 30 bytes!
    let mut out = [0u8; 32];
    let mut bit_pos: usize = 0; // bit 0 is MSB of out[0]
    for &f in limbs {
        let v = f.as_canonical_u32();
        assert!(v < (1u32 << 30), "digest limb >= 2^30");
        for b in (0..30).rev() {
            if (v >> b) & 1 == 1 {
                out[bit_pos / 8] |= 1u8 << (7 - (bit_pos % 8));
            }
            bit_pos += 1;
        }
    }
    let mut res = [0u8; 30];
    res.copy_from_slice(&out[..30]);
    res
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

#[derive(Serialize, Deserialize)]
struct KeyEntry {
    pkHex: String,
    pkFields: Vec<u32>,
    skHex: String,
}

#[derive(Deserialize)]
struct ProveItem {
    skHex: String,
    digest: String, // 0x + 64 hex chars (32 bytes)
}

#[derive(Deserialize)]
struct ProveReq {
    slot: u32,
    items: Vec<ProveItem>,
    #[serde(default = "default_target_vars")]
    targetVars: usize,
}

fn default_target_vars() -> usize {
    21
}

fn make_profile(pow_bits: usize, log_inv_rate: usize, security_bits: usize) -> WhirExecutionProfile {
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

fn build_fixed_program_poly(bytecode: &Bytecode, target_vars: usize) -> (MleOwned<EF>, usize, Vec<EF>) {
    let bc_vars = bytecode.cumulated_n_vars();
    let n_vars = target_vars.max(bc_vars + 2);
    // Physical offset = 3 << bc_vars (matching LeanVmGroupedExecution.sol line 77: `fixedOffset = 3 << (bytecodeLog + 4)`)
    let offset = 3usize << bc_vars;
    assert!(offset + bytecode.instructions_multilinear().len() <= (1usize << n_vars));
    let mut vals = vec![F::ZERO; 1usize << n_vars];
    vals[offset..offset + bytecode.instructions_multilinear().len()]
        .copy_from_slice(bytecode.instructions_multilinear());
    // Prefix length = n_vars - bc_vars; offset = 3 << bc_vars -> top (n_vars - bc_vars - 2) zeros followed by [1, 1]
    let pad = n_vars - bc_vars - 2;
    let mut prefix = vec![EF::ZERO; pad];
    prefix.push(EF::ONE);
    prefix.push(EF::ONE);
    (MleOwned::Base(ArenaVec::from_iter(vals)), n_vars, prefix)
}

fn encode_solidity_openings(
    proof: &Proof<F>,
    whir_cfg: &WhirConfig<EF>,
    first_fold: usize,
    next_fold: usize,
) -> Vec<u8> {
    let raw_postcard = postcard::to_allocvec(proof).expect("postcard proof");
    // Proof<F> serializes as (Vec<F>, Vec<PrunedMerklePaths<F, F>>) where PrunedMerklePaths serializes as (Vec<Vec<F>>, Vec<[F; 8]>)
    let (_transcript_c, groups): (Vec<F>, Vec<(Vec<Vec<F>>, Vec<[F; 8]>)>) =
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

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("Usage: koala-xmss-prover <keygen COUNT SEED | config POW LIR VARS | prove POW LIR>");
        std::process::exit(1);
    }
    match args[1].as_str() {
        "keygen" => {
            let count: usize = args[2].parse().unwrap();
            let seed_tag: u64 = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(1);
            let mut entries = Vec::with_capacity(count);
            for i in 0..count {
                let mut seed = [0u8; 32];
                seed[0..8].copy_from_slice(&seed_tag.to_le_bytes());
                seed[8..16].copy_from_slice(&(i as u64).to_le_bytes());
                // Active range [0..16) -> instant keygen (~2ms/key), full LOG_LIFETIME=32 Merkle proofs!
                let (pk, sk) = xmss_key_gen_from_seed(seed, 0, 16).expect("keygen");
                let flat = pk.flatten();
                let mut pk_bytes = [0u8; 32];
                let mut pk_fields = Vec::with_capacity(PUB_KEY_FLAT_SIZE);
                for (j, f) in flat.iter().enumerate() {
                    let u = f.as_canonical_u32();
                    pk_fields.push(u);
                    pk_bytes[j * 4..(j + 1) * 4].copy_from_slice(&u.to_be_bytes());
                }
                let sk_bytes = postcard::to_allocvec(&sk).expect("sk serialize");
                entries.push(KeyEntry {
                    pkHex: format!("0x{}", hex::encode(pk_bytes)),
                    pkFields: pk_fields,
                    skHex: format!("0x{}", hex::encode(sk_bytes)),
                });
            }
            println!("{}", serde_json::to_string(&entries).unwrap());
        }
        "config" => {
            let pow_bits: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(24);
            let lir: usize = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(6);
            let target_vars: usize = args.get(4).and_then(|s| s.parse().ok()).unwrap_or(21);
            let bc = compile_xmss_batch_bytecode();
            let profile = make_profile(pow_bits, lir, 100);
            let (fixed_poly, n_vars, prefix) = build_fixed_program_poly(&bc, target_vars);
            let prep = preprocess_two_commitment_whir_secondary(
                &fixed_poly,
                1usize << n_vars,
                &profile,
                ProofHashProfile::Keccak240,
            )
            .expect("preprocess");
            let whir_cfg = WhirConfig::<EF>::new(&profile.whir_config(), n_vars);
            let statements = vec![SparseStatement::unique_value(n_vars, 0, EF::ZERO)];
            let bindings = vec![TwoCommitmentWhirStatementBinding {
                public_memory_offset: 0,
                point_prefix: vec![],
            }];
            let cap = two_commitment_fiat_shamir_domain_sep(
                &profile,
                &bc,
                n_vars,
                1usize << n_vars,
                &statements,
                &bindings,
                &prefix,
                TWO_COMMITMENT_WHIR_BATCHING_POW_BITS,
            );
            let rounds: Vec<serde_json::Value> = whir_cfg
                .round_parameters
                .iter()
                .map(|r| {
                    serde_json::json!({
                        "num_variables": r.num_variables,
                        "folding_factor": r.folding_factor,
                        "domain_size": r.domain_size,
                        "folded_domain_gen": r.folded_domain_gen.as_canonical_u32(),
                        "num_queries": r.num_queries,
                        "ood_samples": r.ood_samples,
                        "query_pow_bits": r.query_pow_bits,
                        "folding_pow_bits": r.folding_pow_bits,
                    })
                })
                .collect();
            let final_r = whir_cfg.final_round_config();
            let out = serde_json::json!({
                "bytecodeLog": bc.log_size(),
                "endingPc": bc.ending_pc(),
                "cumulatedVars": bc.cumulated_n_vars(),
                "nVars": n_vars,
                "rate": lir,
                "powBits": pow_bits,
                "securityBits": 100,
                "publicMemoryOffset": PUBLIC_MEMORY_OFFSET,
                "capacity": cap.iter().map(|x| x.as_canonical_u32()).collect::<Vec<_>>(),
                "expectedSecondaryRoot": prep.root.iter().map(|x| x.as_canonical_u32()).collect::<Vec<_>>(),
                "prefixLen": prefix.len(),
                "whir": {
                    "variables": n_vars,
                    "firstFold": profile.first_folding_factor,
                    "nextFold": profile.subsequent_folding_factor,
                    "commitmentOod": whir_cfg.commitment_ood_samples,
                    "firstPow": whir_cfg.starting_folding_pow_bits,
                    "finalRounds": whir_cfg.final_sumcheck_rounds,
                    "rounds": rounds,
                    "finalRound": {
                        "num_variables": final_r.num_variables,
                        "folding_factor": final_r.folding_factor,
                        "domain_size": final_r.domain_size,
                        "folded_domain_gen": final_r.folded_domain_gen.as_canonical_u32(),
                        "num_queries": final_r.num_queries,
                        "ood_samples": final_r.ood_samples,
                        "query_pow_bits": final_r.query_pow_bits,
                        "folding_pow_bits": final_r.folding_pow_bits,
                    }
                }
            });
            println!("{}", serde_json::to_string_pretty(&out).unwrap());
        }
        "prove" => {
            let pow_bits: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(24);
            let lir: usize = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(6);
            let mut input_str = String::new();
            std::io::stdin().read_to_string(&mut input_str).unwrap();
            let req: ProveReq = serde_json::from_str(&input_str).expect("parse ProveReq");
            let n = req.items.len();
            assert!(n > 0);
            assert!(req.slot < (1u32 << 30), "slot >= 2^30");

            let bc = compile_xmss_batch_bytecode();
            let region_len = (16 + n * CLAIM_STRIDE).next_power_of_two().max(32);
            assert!(
                PUBLIC_MEMORY_OFFSET % region_len == 0,
                "region_len {region_len} exceeds PUBLIC_MEMORY_OFFSET alignment {PUBLIC_MEMORY_OFFSET}"
            );

            // Sign all N distinct digests with real leanXMSS keys & verify each natively
            let mut pubkeys_flat: Vec<Vec<u32>> = Vec::with_capacity(n);
            let mut pk_blobs: ArenaVec<ArenaVec<F>> = ArenaVec::new();
            let mut msg_embed_blobs: ArenaVec<ArenaVec<F>> = ArenaVec::new();
            let mut wots_blobs: ArenaVec<ArenaVec<F>> = ArenaVec::new();
            let mut merkle_blobs: ArenaVec<ArenaVec<F>> = ArenaVec::new();
            let mut pub_mem_vals = vec![F::ZERO; region_len];

            for (i, item) in req.items.iter().enumerate() {
                let sk_bytes = hex::decode(item.skHex.trim_start_matches("0x")).expect("sk hex");
                let sk: XmssSecretKey = postcard::from_bytes(&sk_bytes).expect("sk decode");
                let pk: XmssPublicKey = sk.public_key();
                let dig_bytes = hex::decode(item.digest.trim_start_matches("0x")).expect("digest hex");
                assert_eq!(dig_bytes.len(), 32);
                let mut msg = [0u8; 32];
                msg.copy_from_slice(&dig_bytes);

                let sig = xmss_sign(&sk, req.slot, &msg).expect("xmss_sign");
                xmss_verify(&pk, req.slot, &msg, &sig).expect("native xmss_verify");

                let pk_f = pk.flatten();
                let msg_e = encode_message_fe(&msg);
                pubkeys_flat.push(pk_f.iter().map(|x| x.as_canonical_u32()).collect());

                let base = 16 + i * CLAIM_STRIDE;
                pub_mem_vals[base..base + 8].copy_from_slice(&pk_f);
                pub_mem_vals[base + 8..base + 17].copy_from_slice(&msg_e);

                pk_blobs.push(ArenaVec::from_slice(&pk_f));
                msg_embed_blobs.push(ArenaVec::from_slice(&msg_e));
                wots_blobs.push(encode_wots_signature(&sig));
                for d in &sig.merkle_proof {
                    merkle_blobs.push(ArenaVec::from_slice(d));
                }
            }

            let mut slot_bits = ArenaVec::with_capacity(32);
            for b in 0..32 {
                slot_bits.push(F::from_u32((req.slot >> b) & 1));
            }
            let mut hints = Hints::default();
            hints.insert(&bc, "slot_bits", arena_vec![slot_bits]);
            hints.insert(&bc, "claim_pk", pk_blobs);
            hints.insert(&bc, "claim_msg_embed", msg_embed_blobs);
            hints.insert(&bc, "wots", wots_blobs);
            hints.insert(&bc, "xmss_merkle_node", merkle_blobs);

            let mut public_input = [F::ZERO; PUBLIC_INPUT_LEN];
            public_input[0] = F::from_usize(n);
            public_input[1] = F::from_u32(req.slot);
            public_input[2] = F::from_usize(region_len);

            let region = PublicMemoryRegion {
                start: PUBLIC_MEMORY_OFFSET,
                values: pub_mem_vals,
            };
            let mut witness = ExecutionWitness {
                preamble_memory_len: PUBLIC_MEMORY_OFFSET + region_len,
                hints,
                ..Default::default()
            };

            // Determine exact primary stacked n_vars from execution trace and pad memory up to targetVars if needed!
            let calc_stacked = |w: &ExecutionWitness| -> (usize, usize) {
                let exec_res = try_execute_bytecode(&bc, &public_input, w, false).expect("execute guest");
                let trace = get_execution_trace(&bc, exec_res, &w.min_table_log_n_rows);
                let min_mem = (1usize << MIN_LOG_MEMORY_SIZE).max(1usize << bc.log_size());
                let mem_len = trace.memory.len().max(min_mem);
                let mem_log = log2_strict_usize(mem_len);
                let max_table = trace.traces.values().map(|tr| tr.log_n_rows).max().unwrap();
                let total_len = (2usize << mem_log)
                    + (1usize << bc.log_size().max(max_table))
                    + trace
                        .traces
                        .iter()
                        .map(|(t, tr)| t.n_columns() << tr.log_n_rows)
                        .sum::<usize>();
                let stacked = log2_ceil_usize(total_len);
                (stacked, mem_log)
            };
            let (mut primary_vars, mut mem_log) = calc_stacked(&witness);
            let min_n_vars = bc.cumulated_n_vars() + 2;
            let desired_vars = req.targetVars.max(primary_vars).max(min_n_vars);
            while primary_vars < desired_vars {
                mem_log += 1;
                witness.preamble_memory_len = (1usize << (mem_log - 1)) + 1;
                (primary_vars, mem_log) = calc_stacked(&witness);
            }
            let n_vars = primary_vars;

            let profile = make_profile(pow_bits, lir, 100);
            let (fixed_poly, n_vars, prefix) = build_fixed_program_poly(&bc, n_vars);
            let prep = preprocess_two_commitment_whir_secondary(
                &fixed_poly,
                1usize << n_vars,
                &profile,
                ProofHashProfile::Keccak240,
            )
            .expect("preprocess");

            // Single-program mode: zero secondary statements (groups[1] carries only fixed-program bytecode statement).
            let statements = vec![SparseStatement::unique_value(n_vars, 0, EF::ZERO)];
            let bindings = vec![TwoCommitmentWhirStatementBinding {
                public_memory_offset: 0,
                point_prefix: vec![],
            }];
            let prover_input = TwoCommitmentWhirProverInput {
                secondary_polynomial: fixed_poly,
                secondary_actual_data_len: 1usize << n_vars,
                secondary_commitment: prep.clone(),
                secondary_statements: statements.clone(),
                secondary_statement_public_memory_bindings: bindings.clone(),
                execution_bytecode_point_prefix: prefix.clone(),
                two_commitment_batching_pow_bits: TWO_COMMITMENT_WHIR_BATCHING_POW_BITS,
            };
            let verifier_input = TwoCommitmentWhirVerifierInput {
                secondary_num_variables: n_vars,
                secondary_actual_data_len: 1usize << n_vars,
                expected_secondary_root: prep.root,
                secondary_statements: statements,
                secondary_statement_public_memory_bindings: bindings,
                execution_bytecode_point_prefix: prefix,
                two_commitment_batching_pow_bits: TWO_COMMITMENT_WHIR_BATCHING_POW_BITS,
            };

            let t0 = Instant::now();
            let exec_proof = prove_execution_with_grouped_logup(
                &bc,
                &public_input,
                &witness,
                &profile,
                ProofHashProfile::Keccak240,
                Some(&region),
                prover_input,
                false,
            )
            .expect("prove_execution_with_grouped_logup");
            let prove_ms = t0.elapsed().as_millis();

            let t1 = Instant::now();
            let (details, raw_proof) = verify_execution_with_grouped_logup(
                &bc,
                &public_input,
                exec_proof.proof.clone(),
                &profile,
                ProofHashProfile::Keccak240,
                Some(&region),
                verifier_input.clone(),
            )
            .expect("native verify_execution_with_grouped_logup");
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
                &bc,
                n_vars,
                1usize << n_vars,
                &verifier_input.secondary_statements,
                &verifier_input.secondary_statement_public_memory_bindings,
                &verifier_input.execution_bytecode_point_prefix,
                verifier_input.two_commitment_batching_pow_bits,
            );

            let out = serde_json::json!({
                "n": n,
                "slot": req.slot,
                "regionLen": region_len,
                "publicMemoryOffset": PUBLIC_MEMORY_OFFSET,
                "bytecodeLog": bc.log_size(),
                "endingPc": bc.ending_pc(),
                "nVars": n_vars,
                "desiredVars": desired_vars,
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
                "expectedSecondaryRoot": prep.root.iter().map(|x| x.as_canonical_u32()).collect::<Vec<_>>(),
                "pubkeys": pubkeys_flat,
            });
            println!("{}", serde_json::to_string(&out).unwrap());
        }
        other => {
            eprintln!("Unknown subcommand: {other}");
            std::process::exit(1);
        }
    }
}
