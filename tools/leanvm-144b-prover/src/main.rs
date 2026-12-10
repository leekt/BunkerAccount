// SPDX-License-Identifier: MIT OR Apache-2.0
//! Native prover, signer, and LVO1 WHIR-opening augmenter for finalized
//! `ethereum/lean-sphincs@164608f` via pinned `leanEthereum/leanVM@42a684c5` (`144b-signatures`).

use std::io::{self, Read};
use std::time::Instant;

use lean_vm::lean_sphincs::{self, LeanSphincsPublicKey, LeanSphincsSignature};
use lean_vm::{OutputClaims, aggregate, setup};
use pcs::{RingSwitchOpen, StackClaim};
use primitives::field::{F64, F128};
use primitives::transcript::ProverState;
use serde::{Deserialize, Serialize};
use serde_json::json;
use verifier::{Bytecode, E, VerifierError, keccak_hash};

#[path = "../../../stylus/aggregate-verifier-144b/src/statement.rs"]
mod statement;
#[path = "../../../stylus/aggregate-verifier-144b/src/resumable_session.rs"]
mod resumable_session;
use resumable_session::*;
use statement::*;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Deserialize)]
struct SignItem {
    sk: String,
    digest: String,
}

#[derive(Serialize)]
struct SignedOut {
    pk: String,
    digest: String,
    sig: String,
}

#[derive(Deserialize)]
struct ProveItem {
    pk: String,
    digest: String,
    sig: String,
}

fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        Some("commitment") => cmd_commitment(),
        Some("keygen") => {
            let count: usize = args.next().ok_or("count")?.parse()?;
            let seed_tag: u64 = args.next().unwrap_or_else(|| "1".into()).parse()?;
            cmd_keygen(count, seed_tag)
        }
        Some("sign") => cmd_sign(),
        Some("prove-lvo1") => {
            let rate: usize = args.next().unwrap_or_else(|| "4".into()).parse()?;
            cmd_prove_lvo1(rate)
        }
        Some("split-lvr1") => {
            let max_chunk: usize = args.next().unwrap_or_else(|| "72000".into()).parse()?;
            cmd_split_lvr1(max_chunk)
        }
        _ => Err("usage: leanvm-144b-prover {commitment | keygen N [SEED_TAG] | sign | prove-lvo1 [RATE] | split-lvr1 [MAX_CHUNK]}".into()),
    }
}

fn decode_hex(s: &str) -> Result<Vec<u8>> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    Ok(hex::decode(s)?)
}

fn verified_stack(stack: &[u64], iv: [u8; 32]) -> Result<Vec<F64>> {
    if stack.len() != 1 << LOG_GUEST_WORDS || stack[0] != 0 || iv != GUEST_IV {
        return Err(format!(
            "guest mismatch: len={} iv=0x{}",
            stack.len(),
            hex::encode(iv)
        )
        .into());
    }
    Ok(stack.iter().copied().map(F64).collect())
}

fn cmd_commitment() -> Result<()> {
    setup(0);
    let program = aggregation::unified_guest();
    let iv = program.bytecode().fiat_shamir_iv();
    let words = verified_stack(program.stacked_bytecode(), iv)?;
    let mut ps = ProverState::new([0; 4], [0; 4]);
    let _committed = pcs::commit(&mut ps, &words, LOG_GUEST_WORDS, LOG_INVERSE_RATE);
    let proof_bytes = ps.into_proof();
    let root = &proof_bytes[..32];
    println!(
        "{}",
        json!({
            "logGuestWords": LOG_GUEST_WORDS,
            "logInvRate": LOG_INVERSE_RATE,
            "guestIv": format!("0x{}", hex::encode(iv)),
            "guestWhirRoot": format!("0x{}", hex::encode(root)),
        })
    );
    Ok(())
}

fn cmd_keygen(count: usize, seed_tag: u64) -> Result<()> {
    setup(0);
    let out = lean_vm::__map_collect(count, |i| {
        let mut sk = [0u8; 32];
        sk[0..8].copy_from_slice(&seed_tag.to_le_bytes());
        sk[8..16].copy_from_slice(&(i as u64).to_le_bytes());
        sk[31] = 0xA5;
        let pk = lean_sphincs::key_gen(&sk);
        json!({
            "index": i,
            "sk": format!("0x{}", hex::encode(sk)),
            "pk": format!("0x{}", hex::encode(pk.to_bytes())),
        })
    });
    println!("{}", serde_json::to_string(&out)?);
    Ok(())
}

fn cmd_sign() -> Result<()> {
    let mut input = String::new();
    io::stdin().read_to_string(&mut input)?;
    let items: Vec<SignItem> = serde_json::from_str(&input)?;
    let parsed: Vec<([u8; 32], [u8; 32])> = items
        .iter()
        .map(|item| {
            let sk: [u8; 32] = decode_hex(&item.sk)
                .unwrap()
                .try_into()
                .expect("sk must be 32 bytes");
            let dg: [u8; 32] = decode_hex(&item.digest)
                .unwrap()
                .try_into()
                .expect("digest must be 32 bytes");
            (sk, dg)
        })
        .collect();
    setup(0);
    let out = lean_vm::__map_collect(parsed.len(), |i| {
        let (sk_bytes, digest_bytes) = parsed[i];
        let mut msg = [0u8; 36];
        msg[..32].copy_from_slice(&digest_bytes);
        let pk = lean_sphincs::key_gen(&sk_bytes);
        let sig = lean_sphincs::sign(&sk_bytes, &msg);
        assert!(lean_sphincs::verify(&pk, &msg, &sig));
        SignedOut {
            pk: format!("0x{}", hex::encode(pk.to_bytes())),
            digest: format!("0x{}", hex::encode(digest_bytes)),
            sig: format!("0x{}", hex::encode(sig.to_bytes())),
        }
    });
    println!("{}", serde_json::to_string(&out)?);
    Ok(())
}

fn verify_lvo1_local(claims: &[u8], envelope: &[u8]) -> Result<()> {
    if envelope.len() > MAX_PROOF_BYTES || !valid_claims(claims) {
        return Err("invalid envelope/claims".into());
    }
    let header = envelope
        .strip_prefix(OPENING_ENVELOPE)
        .ok_or("missing LVO1 prefix")?;
    let (length, rest) = header.split_first_chunk::<4>().ok_or("short len")?;
    let (native, rest) = rest
        .split_at_checked(u32::from_le_bytes(*length) as usize)
        .ok_or("short native")?;
    let (deferred_point, deferred_value, execution) =
        split_native_proof(native).ok_or("bad native header")?;
    let (bus_point, rest) = take_point(rest).ok_or("bad bus_point")?;
    let (bus_value, code_openings) = take_scalar(rest).ok_or("bad bus_value")?;

    let mut openings: Vec<(&[E], E)> = vec![(&bus_point, bus_value)];
    if deferred_point.iter().all(|c| *c == E::ZERO) {
        if deferred_value != E::ZERO {
            return Err("nonzero deferred_value at zero point".into());
        }
    } else {
        openings.push((&deferred_point, deferred_value));
    }
    verify_openings(&openings, code_openings)?;

    let evaluator = |point: &[E]| {
        if point == bus_point {
            Ok(bus_value)
        } else {
            Err(VerifierError::BytecodeValue)
        }
    };
    let bytecode = Bytecode::from_fixed_program(1 << LOG_GUEST_WORDS, GUEST_IV, &evaluator)?;
    let stmt = aggregate_statement(claims, &deferred_point, deferred_value);
    verifier::verify_execution(&bytecode, &stmt.0, execution)?;
    Ok(())
}

fn cmd_prove_lvo1(rate: usize) -> Result<()> {
    let mut input = String::new();
    io::stdin().read_to_string(&mut input)?;
    let items: Vec<ProveItem> = serde_json::from_str(&input)?;
    if items.is_empty() || items.len() > MAX_USER_OPERATIONS {
        return Err("batch size out of range".into());
    }

    setup(0);
    let mut records: Vec<([u8; CLAIM_BYTES], LeanSphincsPublicKey, [u8; 36], LeanSphincsSignature)> =
        Vec::with_capacity(items.len());
    for item in items {
        let pk_bytes: [u8; 36] = decode_hex(&item.pk)?
            .try_into()
            .map_err(|_| "pk must be 36 bytes")?;
        let digest_bytes: [u8; 32] = decode_hex(&item.digest)?
            .try_into()
            .map_err(|_| "digest must be 32 bytes")?;
        let sig_bytes: [u8; 5646] = decode_hex(&item.sig)?
            .try_into()
            .map_err(|_| "sig must be 5646 bytes")?;
        let pk = LeanSphincsPublicKey::from_bytes(&pk_bytes);
        let mut msg = [0u8; 36];
        msg[..32].copy_from_slice(&digest_bytes);
        let sig = LeanSphincsSignature::from_bytes(&sig_bytes);
        if !lean_sphincs::verify(&pk, &msg, &sig) {
            return Err("invalid input leanSPHINCS signature".into());
        }
        let mut rec = [0u8; CLAIM_BYTES];
        rec[..36].copy_from_slice(&pk_bytes);
        rec[36..68].copy_from_slice(&digest_bytes);
        records.push((rec, pk, msg, sig));
    }
    records.sort_by(|a, b| a.0.cmp(&b.0));

    let mut claims_bytes = Vec::with_capacity(records.len() * CLAIM_BYTES);
    let mut prover_inputs = Vec::with_capacity(records.len());
    for (rec, pk, msg, sig) in records {
        claims_bytes.extend_from_slice(&rec);
        prover_inputs.push((pk, msg, sig));
    }
    if !valid_claims(&claims_bytes) {
        return Err("duplicate claims".into());
    }

    let t_prove = Instant::now();
    let (agg_claims, agg_proof) = aggregate(&[], vec![], prover_inputs, None, OutputClaims::All, rate)?;
    let prove_ms = t_prove.elapsed().as_millis();
    assert!(agg_proof.verify(&agg_claims));
    let native = agg_proof.to_bytes();

    // Augment with WHIR bytecode opening proof (LVO1)
    let t_aug = Instant::now();
    let program = aggregation::unified_guest();
    let bytecode = program.bytecode();
    let stack = verified_stack(program.stacked_bytecode(), bytecode.fiat_shamir_iv())?;

    let (deferred_point, deferred_value, execution) =
        split_native_proof(&native).ok_or("bad native header")?;
    let stmt = aggregate_statement(&claims_bytes, &deferred_point, deferred_value);
    let summary = upstream_verifier::verify_execution(bytecode, &stmt.0, execution)?;
    let bus_point_vec: Vec<E> = summary
        .bytecode_point
        .iter()
        .map(|x| E::new(x.c0, x.c1))
        .collect();
    let bus_point: Point = bus_point_vec
        .try_into()
        .map_err(|_| "bus_point len != LOG_GUEST_WORDS")?;
    let bus_val_u = bytecode.evaluate(&summary.bytecode_point)?;
    let bus_value = E::new(bus_val_u.c0, bus_val_u.c1);

    let mut openings: Vec<(&[E], E)> = vec![(&bus_point, bus_value)];
    let mut point_claims = vec![StackClaim {
        offset: 0,
        low_point: bus_point.iter().map(|x| F128::new(x.c0, x.c1)).collect(),
    }];
    if !deferred_point.iter().all(|c| *c == E::ZERO) {
        openings.push((&deferred_point, deferred_value));
        point_claims.push(StackClaim {
            offset: 0,
            low_point: deferred_point.iter().map(|x| F128::new(x.c0, x.c1)).collect(),
        });
    }

    let open_iv = keccak_hash(BYTECODE_OPENING_IV).0;
    let open_stmt = opening_statement(&openings).0;
    let to_u64x4 = |b: [u8; 32]| -> [u64; 4] {
        core::array::from_fn(|i| u64::from_le_bytes(b[8 * i..8 * (i + 1)].try_into().unwrap()))
    };
    let mut ps = ProverState::new(to_u64x4(open_iv), to_u64x4(open_stmt));
    let committed = pcs::commit(&mut ps, &stack, LOG_GUEST_WORDS, LOG_INVERSE_RATE);
    pcs::open(
        &mut ps,
        committed,
        stack,
        &point_claims,
        &RingSwitchOpen {
            offset: 0,
            points: vec![],
        },
    );
    let code_openings = ps.into_proof();

    let mut envelope = Vec::with_capacity(
        4 + 4 + native.len() + (LOG_GUEST_WORDS + 1) * 16 + code_openings.len(),
    );
    envelope.extend_from_slice(OPENING_ENVELOPE);
    envelope.extend_from_slice(&(native.len() as u32).to_le_bytes());
    envelope.extend_from_slice(&native);
    for &coord in &bus_point {
        envelope.extend_from_slice(&serialize_scalar(coord));
    }
    envelope.extend_from_slice(&serialize_scalar(bus_value));
    envelope.extend_from_slice(&code_openings);
    let augment_ms = t_aug.elapsed().as_millis();

    // Self-check with exact Stylus verifier logic BEFORE returning!
    verify_lvo1_local(&claims_bytes, &envelope)?;

    println!(
        "{}",
        json!({
            "claims": format!("0x{}", hex::encode(&claims_bytes)),
            "proof": format!("0x{}", hex::encode(&envelope)),
            "nativeBytes": native.len(),
            "whirOpeningBytes": code_openings.len(),
            "proofBytes": envelope.len(),
            "proveMs": prove_ms,
            "augmentMs": augment_ms,
            "rate": rate,
        })
    );
    Ok(())
}

#[derive(Deserialize)]
struct SplitInput {
    claims: String,
    proof: String,
}

fn group_ranges(ranges: &[verifier::resumable::SliceRange], max_chunk: usize) -> Vec<(usize, usize)> {
    // Returns Vec<(start_level, n_levels)> grouping contiguous WHIR levels within `max_chunk` bytes.
    let mut groups = Vec::new();
    let mut i = 0;
    while i < ranges.len() {
        let mut count = 1usize;
        let mut total = (ranges[i].front_end - ranges[i].front_start)
            + (ranges[i].back_end - ranges[i].back_start);
        while i + count < ranges.len() {
            let next_sz = (ranges[i + count].front_end - ranges[i + count].front_start)
                + (ranges[i + count].back_end - ranges[i + count].back_start);
            if total + next_sz <= max_chunk {
                total += next_sz;
                count += 1;
            } else {
                break;
            }
        }
        groups.push((i, count));
        i += count;
    }
    groups
}

fn cmd_split_lvr1(max_chunk: usize) -> Result<()> {
    let mut input = String::new();
    io::stdin().read_to_string(&mut input)?;
    let req: SplitInput = serde_json::from_str(&input)?;
    let claims = decode_hex(&req.claims)?;
    let envelope = decode_hex(&req.proof)?;

    verify_lvo1_local(&claims, &envelope)?;

    let rest = envelope.strip_prefix(OPENING_ENVELOPE).ok_or("bad prefix")?;
    let (nl_b, rest) = rest.split_first_chunk::<4>().ok_or("short nl")?;
    let native_len = u32::from_le_bytes(*nl_b) as usize;
    let (native, rest) = rest.split_at_checked(native_len).ok_or("short native")?;
    let (deferred_point, deferred_value, execution) = split_native_proof(native).ok_or("bad native")?;
    let (bus_point, rest) = take_point(rest).ok_or("bad bus_point")?;
    let (bus_value, code_openings) = take_scalar(rest).ok_or("bad bus_value")?;

    let mut header_and_points = Vec::with_capacity(8 + 384 + 384);
    header_and_points.extend_from_slice(&envelope[..8]);
    header_and_points.extend_from_slice(&native[..384]);
    for &c in &bus_point {
        header_and_points.extend_from_slice(&serialize_scalar(c));
    }
    header_and_points.extend_from_slice(&serialize_scalar(bus_value));

    let mut openings: Vec<(&[E], E)> = vec![(&bus_point, bus_value)];
    if !deferred_point.iter().all(|c| *c == E::ZERO) {
        openings.push((&deferred_point, deferred_value));
    }

    let open_ranges = verifier::resumable::trace_opening_level_ranges(
        keccak_hash(BYTECODE_OPENING_IV),
        opening_statement(&openings),
        verifier::Digest(GUEST_WHIR_ROOT),
        LOG_GUEST_WORDS,
        LOG_INVERSE_RATE,
        &openings,
        code_openings,
    )?;

    let stmt = aggregate_statement(&claims, &deferred_point, deferred_value);
    let (exec_front_end, exec_ranges) = verifier::resumable::trace_execution_ranges(
        LOG_GUEST_WORDS,
        GUEST_IV,
        &bus_point,
        bus_value,
        &stmt.0,
        execution,
    )?;

    let open_groups = group_ranges(&open_ranges, max_chunk);
    let exec_groups = group_ranges(&exec_ranges, max_chunk);

    // Build exact step list and deterministic running commitment
    let total_proof_len = envelope.len() as u32;
    let mut running = init_running_hash(total_proof_len, native_len as u32, &header_and_points);
    let mut step_idx: u8 = 0;

    struct StepRec {
        kind: &'static str,
        step_idx: u8,
        n_levels: u8,
        front: Vec<u8>,
        back: Vec<u8>,
    }
    let mut steps: Vec<StepRec> = Vec::new();

    for (start, cnt) in &open_groups {
        let f_start = open_ranges[*start].front_start;
        let f_end = open_ranges[start + cnt - 1].front_end;
        let b_start = open_ranges[start + cnt - 1].back_start;
        let b_end = open_ranges[*start].back_end;
        let front = code_openings[f_start..f_end].to_vec();
        let back = code_openings[b_start..b_end].to_vec();
        running = chain_step_hash(
            running,
            STEP_KIND_OPEN,
            step_idx,
            f_start as u32,
            front.len() as u32,
            b_start as u32,
            back.len() as u32,
            &front,
            &back,
        );
        steps.push(StepRec {
            kind: if step_idx == 0 { "init_open" } else { "step_open" },
            step_idx,
            n_levels: *cnt as u8,
            front,
            back,
        });
        step_idx += 1;
    }

    // Exec front step
    let exec_front_slice = execution[..exec_front_end].to_vec();
    running = chain_step_hash(
        running,
        STEP_KIND_EXEC_FRONT,
        step_idx,
        0,
        exec_front_slice.len() as u32,
        execution.len() as u32,
        0,
        &exec_front_slice,
        &[],
    );
    steps.push(StepRec {
        kind: "exec_front",
        step_idx,
        n_levels: 0,
        front: exec_front_slice,
        back: Vec::new(),
    });
    step_idx += 1;

    for (start, cnt) in &exec_groups {
        let f_start = exec_ranges[*start].front_start;
        let f_end = exec_ranges[start + cnt - 1].front_end;
        let b_start = exec_ranges[start + cnt - 1].back_start;
        let b_end = exec_ranges[*start].back_end;
        let front = execution[f_start..f_end].to_vec();
        let back = execution[b_start..b_end].to_vec();
        running = chain_step_hash(
            running,
            STEP_KIND_EXEC_WHIR,
            step_idx,
            f_start as u32,
            front.len() as u32,
            b_start as u32,
            back.len() as u32,
            &front,
            &back,
        );
        steps.push(StepRec {
            kind: "step_exec",
            step_idx,
            n_levels: *cnt as u8,
            front,
            back,
        });
        step_idx += 1;
    }

    let expected_commitment = running;
    let claims_hash = keccak_hash(&claims).0;

    // Self-verify full resumable walk with state round-trip serialization at every single step!
    let mut state = exec_init_open(
        claims_hash,
        total_proof_len,
        native_len as u32,
        expected_commitment,
        &header_and_points,
        steps[0].n_levels,
        &steps[0].front,
        &steps[0].back,
    )
    .ok_or("self-check init_open failed")?;

    let mut ckpt_sizes: Vec<usize> = vec![state.to_bytes().len()];
    let mut finished = false;
    for s in &steps[1..] {
        let raw = state.to_bytes();
        let reloaded = SessionState::from_bytes(&raw).ok_or("state reload failed")?;
        match s.kind {
            "step_open" => {
                state = exec_step_open(reloaded, s.step_idx, s.n_levels, &s.front, &s.back)
                    .ok_or("self-check step_open failed")?;
                ckpt_sizes.push(state.to_bytes().len());
            }
            "exec_front" => {
                state = exec_verify_front(reloaded, s.step_idx, &claims, &s.front)
                    .ok_or("self-check exec_front failed")?;
                ckpt_sizes.push(state.to_bytes().len());
            }
            "step_exec" => {
                let (next_opt, done) = exec_step_whir(reloaded, s.step_idx, s.n_levels, &s.front, &s.back)
                    .ok_or("self-check step_exec failed")?;
                if done {
                    finished = true;
                    ckpt_sizes.push(0);
                } else {
                    state = next_opt.ok_or("expected next state")?;
                    ckpt_sizes.push(state.to_bytes().len());
                }
            }
            _ => unreachable!(),
        }
    }
    if !finished {
        return Err("self-check did not reach verified terminal state".into());
    }

    let steps_json: Vec<_> = steps
        .iter()
        .enumerate()
        .map(|(idx, s)| {
            json!({
                "kind": s.kind,
                "stepIdx": s.step_idx,
                "nLevels": s.n_levels,
                "frontBytes": s.front.len(),
                "backBytes": s.back.len(),
                "checkpointBytesAfter": ckpt_sizes[idx],
                "frontSlice": format!("0x{}", hex::encode(&s.front)),
                "backSlice": format!("0x{}", hex::encode(&s.back)),
            })
        })
        .collect();

    println!(
        "{}",
        json!({
            "totalProofLen": total_proof_len,
            "nativeLen": native_len,
            "claimsHash": format!("0x{}", hex::encode(claims_hash)),
            "expectedCommitment": format!("0x{}", hex::encode(expected_commitment)),
            "headerAndPoints": format!("0x{}", hex::encode(&header_and_points)),
            "numSteps": steps.len(),
            "steps": steps_json,
        })
    );
    Ok(())
}
