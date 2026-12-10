#[path = "keccak_batch/recursive.rs"]
mod recursive;
use anyhow::{Context, Result, bail, ensure};
use backend::{BasedVectorSpace, PrimeCharacteristicRing, PrimeField32};
use koala_keccak_stark::{
    layout::{Layout, row_count},
    *,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{collections::BTreeSet, env, fs, path::Path, time::Instant};
use tiny_keccak::{Hasher, Keccak};

#[derive(Serialize, Deserialize)]
struct Public {
    messages: bool,
    lengths: Vec<usize>,
    io_commitment: [u32; 8],
    claimed_h: Vec<u32>,
}
fn canonical(x: EF) -> Vec<u32> {
    <EF as BasedVectorSpace<F>>::as_basis_coefficients_slice(&x)
        .iter()
        .map(PrimeField32::as_canonical_u32)
        .collect()
}
fn digest(m: &[u8]) -> [u8; 32] {
    let mut h = Keccak::v256();
    h.update(m);
    let mut out = [0; 32];
    h.finalize(&mut out);
    out
}
type MessageRecords = (Vec<Vec<u8>>, Vec<[u8; 32]>);

fn records(mut bytes: &[u8]) -> Result<MessageRecords> {
    let mut messages = Vec::new();
    let mut outputs = Vec::new();
    while !bytes.is_empty() {
        ensure!(bytes.len() >= 2, "truncated length");
        let n = u16::from_le_bytes(bytes[..2].try_into()?) as usize;
        ensure!(bytes.len() >= 2 + n + 32, "truncated hash record");
        let msg = &bytes[2..n + 2];
        let out: [u8; 32] = bytes[n + 2..n + 34].try_into()?;
        ensure!(digest(msg) == out, "fixture hash mismatch");
        messages.push(msg.to_vec());
        outputs.push(out);
        bytes = &bytes[n + 34..];
    }
    Ok((messages, outputs))
}
fn cfg_json(vars: usize) -> Value {
    let c = whir_config(vars);
    let rounds=c.round_parameters.iter().chain(std::iter::once(&c.final_round_config())).map(|r|json!({
        "query_pow_bits":r.query_pow_bits,"folding_pow_bits":r.folding_pow_bits,"num_queries":r.num_queries,
        "ood_samples":r.ood_samples,"log_inv_rate":r.log_inv_rate,"num_variables":r.num_variables,"folding_factor":r.folding_factor,
        "domain_size":r.domain_size,"folded_domain_gen":r.folded_domain_gen.as_canonical_u32()
    })).collect::<Vec<_>>();
    json!({"n_vars":vars,"security_level":100,"soundness_type":"JohnsonBound","pow_bits":8,"starting_log_inv_rate":c.starting_log_inv_rate,
        "folds":[6,3],"max_num_variables_to_send_coeffs":3,"rs_domain_initial_reduction_factor":c.rs_domain_initial_reduction_factor,
        "starting_folding_pow_bits":c.starting_folding_pow_bits,"commitment_ood_samples":c.commitment_ood_samples,
        "final_sumcheck_rounds":c.final_sumcheck_rounds,"final_log_inv_rate":c.final_log_inv_rate,"rounds_including_final":rounds})
}
fn bench(
    messages: bool,
    data: Vec<Vec<u8>>,
    outs: Vec<[u8; 32]>,
    dir: Option<&Path>,
) -> Result<()> {
    let lengths = data.iter().map(Vec::len).collect::<Vec<_>>();
    let l = Layout::new(&lengths, messages)?;
    let raw: Vec<[u8; 136]> = if messages {
        Vec::new()
    } else {
        data.iter()
            .map(|m| m.as_slice().try_into())
            .collect::<Result<_, _>>()?
    };
    let bind = |a, b| -> Result<([F; 8], EF)> {
        if messages {
            compute_message_io_commitment_and_rlc(&data, &outs, a, b)
        } else {
            Ok(compute_io_commitment_and_rlc(&raw, &outs, a, b))
        }
    };
    let (io, _) = bind(EF::ZERO, EF::ZERO)?;
    let start = Instant::now();
    let proof = if messages {
        prove_keccak_messages(&data, io)?
    } else {
        prove_keccak_batch(&raw, io)?
    };
    let prove_ns = start.elapsed().as_nanos() as u64;
    let challenges = if messages {
        message_binding_challenges(&lengths, io, &proof)?
    } else {
        keccak_binding_challenges(raw.len(), io, &proof)?
    };
    let (_, h) = bind(challenges.alpha, challenges.beta)?;
    let start = Instant::now();
    if messages {
        verify_keccak_messages(&lengths, io, h, &proof)?;
    } else {
        verify_keccak_batch(raw.len(), io, h, &proof)?;
    }
    let verify_ns = start.elapsed().as_nanos() as u64;
    let bytes = postcard::to_allocvec(&proof)?;
    let logs = l
        .shards()
        .iter()
        .map(|s| row_count(s).ilog2())
        .collect::<Vec<_>>();
    let vars = logs.iter().map(|r| r + 12).collect::<Vec<_>>();
    let sizes = l.shards().iter().map(Vec::len).collect::<Vec<_>>();
    let metrics = json!({"permutations":l.permutations(),"messages":if messages{Some(lengths.len())}else{None},"prove_ns":prove_ns,"verify_ns":verify_ns,
        "postcard_proof_bytes":bytes.len(),"proof_field_elements":proof.transcript.proof_size_fe(),"witness_columns":3840,
        "fixed_columns":149,"rows_per_permutation":32,"degree":4,"shard_sizes":sizes,"trace_log_n_rows":logs,"trace_whir_n_vars":vars,"accumulator_whir_n_vars":12});
    println!("{}", serde_json::to_string(&metrics)?);
    if let Some(dir) = dir {
        let expanded = verify_and_expand(&l, io, h, &proof)?;
        fs::create_dir_all(dir)?;
        fs::write(dir.join("proof.bin"), bytes)?;
        fs::write(dir.join("proof.monty.json"), serde_json::to_vec(&proof)?)?;
        let public = Public {
            messages,
            lengths,
            io_commitment: io.map(|x| x.as_canonical_u32()),
            claimed_h: canonical(h),
        };
        let metadata = json!({"public":public,"metrics":metrics,"alpha":canonical(challenges.alpha),"beta":canonical(challenges.beta),
        "accumulator_roots":expanded.accumulator_roots.iter().map(|r|r.map(|x|x.as_canonical_u32())).collect::<Vec<_>>(),
        "trace_roots":challenges.trace_roots.iter().map(|r|r.map(|x|x.as_canonical_u32())).collect::<Vec<_>>(),
        "whir":vars.into_iter().chain([12]).collect::<BTreeSet<_>>().into_iter().map(|v|cfg_json(v as usize)).collect::<Vec<_>>()});
        fs::write(
            dir.join("statement.json"),
            serde_json::to_vec_pretty(&metadata)?,
        )?;
        write_recursion(&dir.join("recursion.json"), &expanded)?;
    }
    Ok(())
}
fn write_recursion(path: &Path, expanded: &VerifiedTranscript) -> Result<()> {
    let openings = expanded
        .raw
        .merkle_openings
        .iter()
        .map(|opening| {
            let leaf = opening
                .leaf_data
                .iter()
                .map(PrimeField32::as_canonical_u32)
                .collect::<Vec<_>>();
            let siblings = opening
                .path
                .iter()
                .map(|r| r.map(|x| x.as_canonical_u32()))
                .collect::<Vec<_>>();
            json!({"leaf":leaf,"path":siblings})
        })
        .collect::<Vec<_>>();
    let transcript = expanded
        .raw
        .transcript
        .iter()
        .map(PrimeField32::as_canonical_u32)
        .collect::<Vec<_>>();
    let raw = json!({"transcript":transcript,"merkle_openings":openings});
    fs::write(path, serde_json::to_vec(&raw)?)?;
    Ok(())
}
fn verify(dir: &Path, use_json: bool, expand: Option<&Path>) -> Result<()> {
    let m: Value = serde_json::from_slice(&fs::read(dir.join("statement.json"))?)?;
    let p: Public = serde_json::from_value(m["public"].clone())?;
    ensure!(
        p.io_commitment
            .iter()
            .chain(&p.claimed_h)
            .all(|&x| x < F::ORDER_U32),
        "noncanonical public input"
    );
    let l = Layout::new(&p.lengths, p.messages)?;
    let proof = if use_json {
        serde_json::from_slice(&fs::read(dir.join("proof.monty.json"))?)?
    } else {
        let bytes = fs::read(dir.join("proof.bin"))?;
        let (proof, rest) = postcard::take_from_bytes(&bytes)?;
        ensure!(rest.is_empty(), "trailing proof bytes");
        proof
    };
    let h = EF::from_basis_coefficients_iter(p.claimed_h.into_iter().map(F::from_u32))
        .context("expected five coefficients")?;
    let expanded = verify_and_expand(&l, p.io_commitment.map(F::from_u32), h, &proof)?;
    if let Some(path) = expand {
        write_recursion(path, &expanded)?;
    }
    println!("verified");
    Ok(())
}
fn run() -> Result<()> {
    let args = env::args().skip(1).collect::<Vec<_>>();
    let usage = "keccak-batch bench 1|16|829|6632 [export-directory] | messages records.calls [export-directory] | blocks raw.bin [export-directory] | verify|verify-json export-directory | expand export-directory recursion.json | prove-recursive input-directory output-directory | check-recursive input-directory";
    ensure!((2..=3).contains(&args.len()), "{usage}");
    let dir = args.get(2).map(Path::new);
    match args[0].as_str() {
        "prove-recursive" if dir.is_some() => recursive::run(Path::new(&args[1]), dir),
        "check-recursive" if dir.is_none() => recursive::run(Path::new(&args[1]), None),
        "verify" | "verify-json" if dir.is_none() => {
            verify(Path::new(&args[1]), args[0] == "verify-json", None)
        }
        "expand" if dir.is_some() => verify(Path::new(&args[1]), false, dir),
        "messages" => {
            let (m, o) = records(&fs::read(&args[1])?)?;
            bench(true, m, o, dir)
        }
        "bench" if args[1] == "829" || args[1] == "6632" => {
            let mut bytes = include_bytes!("../../fixtures/key0-0.calls").to_vec();
            if args[1] == "6632" {
                bytes.extend(include_bytes!("../../fixtures/seven-more.calls"));
            }
            let (m, o) = records(&bytes)?;
            bench(true, m, o, dir)
        }
        "blocks" | "bench" => {
            let bytes = if args[0] == "blocks" {
                fs::read(&args[1])?
            } else {
                let n = args[1].parse::<usize>()?;
                ensure!(n == 1 || n == 16, "{usage}");
                (0..136 * n)
                    .map(|j| ((j * 37 + j / 136) % 256) as u8)
                    .collect()
            };
            ensure!(bytes.len().is_multiple_of(136), "partial raw block");
            let data = bytes
                .chunks_exact(136)
                .map(<[u8]>::to_vec)
                .collect::<Vec<_>>();
            let out = data
                .iter()
                .map(|b| {
                    let mut state = [0u64; 25];
                    for (v, c) in state.iter_mut().zip(b.chunks_exact(8)) {
                        *v = u64::from_le_bytes(c.try_into().unwrap());
                    }
                    tiny_keccak::keccakf(&mut state);
                    std::array::from_fn(|i| state[i / 8].to_le_bytes()[i % 8])
                })
                .collect();
            bench(false, data, out, dir)
        }
        _ => bail!("{usage}"),
    }
}
fn main() -> Result<()> {
    run()
}
