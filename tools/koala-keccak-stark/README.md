# KoalaBear Keccak batch proof

This crate proves ordered Keccak-f[1600] permutations for the KoalaBear LeanVM. The raw-block API takes 136 bytes per permutation and returns a proof against a caller-supplied I/O commitment. The message API additionally proves Ethereum Keccak-256 padding, full-state sponge chaining, and extraction of one digest per message. A valid leanSPHINCS signature at revision `164608f` uses 812 hashes and 829 permutations. Four hashes have multiple blocks. [Pinned verifier](https://github.com/ethereum/lean-sphincs/blob/164608f/evm/sphincs.py)

## Build and replay

The path dependencies point to `/tmp/csp-leanvm-rec`. The recorded backend revision is `fb0909d0dc3ab4cffd1910c065998effd44a5ee3`. The copied toolchain selects `nightly-2026-03-04`. Run in this crate directory.

```sh
cargo test --release
cargo run --release -- bench 16 exports/16
cargo run --release -- bench 829 exports/829
cargo run --release -- bench 6632 exports/6632
cargo run --release -- verify exports/16
cargo run --release -- verify-json exports/16
cargo run --release -- expand fixtures/port-vector exports/replayed.json
```

`blocks raw.bin [dir]` consumes concatenated 136-byte blocks. `messages records.calls [dir]` consumes repeated records consisting of a u16 little-endian byte length, that many message bytes, and the 32-byte expected digest. The CLI checks every supplied digest using tiny-keccak. A batch has 1 through 65,536 permutations. A message can occupy at most 128 blocks (17,407 message bytes) because the protocol keeps each message in one shard.

`proof.bin` is the postcard encoding of `KeccakBatchProof`. `proof.monty.json` encodes the same native proof using backend serde, which represents base fields as Montgomery u32s. `statement.json` uses canonical u32s for public fields, ordered trace and accumulator roots, binding challenges, and derived WHIR parameters. `recursion.json` supplies the backend's expanded transcript and per-query Merkle openings as canonical u32s. Its transcript includes reconstructed sumcheck coefficients and zero padding for each receive. Public observations come from the statement. Derive the verifier configuration from the protocol version and public shape. The exported configuration and roots are inspection data. The committed port vector contains the binary proof and its public statement. The `expand` command verifies it and emits its canonical recursion witness. [Native API](src/lib.rs) · [CLI](src/bin/keccak-batch.rs)

## Outer statement and byte order

The base field has modulus 2,130,706,433. The quintic basis is `1, X, X², X³, X⁴` with `X⁵ + X² − 1 = 0`. All 25 lanes are little-endian u64s in order `x + 5*y`. Every real permutation contributes one record of 84 field elements. The first 68 are little-endian u16s of the absorbed 136-byte block. The final 16 are little-endian u16s of the 32-byte digest at the end of a message, and all zero on a continuation's preceding blocks. Each raw block finishes its own call. The raw API accepts bytes with padding already supplied. The message API appends byte `01`, zero-fills to a rate boundary and sets bit 7 of the last byte. At remainder 135 the last byte is `81`. An exact multiple of 136 receives a full padding block.

Define `header = [0, M]` for raw blocks and `[1, message_count, len_0, ..., len_last]` for messages. Lengths are in bytes. Let `M` count real permutations, including padding blocks and excluding power-of-two trace padding.

1. Initialize an eight-word digest to `[0x4b424b, 1, 0, 0, 0, 0, 0, 0]`.
2. Stream `header || [M] || record_0 || ... || record_(M−1) || [1]`. Right-pad once with zeros to a multiple of eight words.
3. For each group `g`, update `digest = poseidon16_compress(digest || g)`. The backend takes the first eight words of the width-16 permutation with feed-forward, i.e. `digest + permute(digest || g)[0..8]`.
4. At the binding challenges from the proof prefix, compute `v_k = Σ record_k[j] α^j`, starting with the power one. Fold the real records in order from zero using `h = βh + v_k`.

The guest must derive both values from its signature-verification I/O and match the verifier's public digest and endpoint. The inner verifier takes the digest as a public input to Fiat–Shamir. The equality between its trace and those external records comes from the shared challenge-dependent endpoint. Native helpers implement both contracts. The `*_binding_challenges` functions read the prefix so callers can compute the endpoint before verifying. [I/O helper](src/io.rs) · [Message helper](src/lib.rs)

## AIR and table layout

A permutation uses 32 rows. Row 0 absorbs the block, rows 1–24 execute one full round each, row 25 exposes the output, and rows 25–30 copy the state forward. Row 31 copies all 1,600 bits into the next block when it continues the same message. At a message start all 25 pre-absorption lanes equal zero. Absorption XORs the 17 rate lanes and copies the eight capacity lanes. Shards greedily pack up to 128 permutations without splitting a message. Within a shard of size `n`, the trace has `32 * n.next_power_of_two()` rows.

| Witness columns | Count | Contents |
| --- | ---: | --- |
| 0–1599 | 1,600 | State bits `64*(x+5*y)+z` |
| 1600–1919 | 320 | Parity of the first three lanes in each theta column |
| 1920–2239 | 320 | Parity of all five lanes |
| 2240–3839 | 1,600 | Absorbed rate bits on row 0, rho/pi output on round rows, masked digest on row 25 |

Bits use +1 for zero and −1 for one, so multiplication implements XOR. The AIR checks Booleanity of the absorbed bits and fixes the starting state. The three-way and five-way parity constraints have degree three. Theta applies the left parity and the rotated right parity, then wires rho and pi by column index. For signed bits `v,a,c` in three consecutive chi lanes, twice the signed result before iota is `v * (2 − (1+a)*(1−c))`. The public round constant selects the sign. These operations propagate Booleanity through every live state. At the output, a final selector copies four lanes. The other records expose zero output bits. The public remainder selects every required padding byte on the final absorption row.

The AIR has **3,840 witness columns, 149 public selector columns, 1,600 next-row openings and 9,472 constraints**. Its maximum total degree is four, or five including the zerocheck equality factor. The trace commitment stacks the witness columns in column-major order and pads the count to 4,096. Fixed selector MLEs are evaluated from the public shape. Each accumulator has a separate commitment to five base coefficient columns with 512 rows, padded to eight columns. The AIR contains no Poseidon constraints. [Constraint order and formulas](src/air.rs) · [Public selectors](src/layout.rs) · [Witness generation](src/trace.rs)

## Track 2 verifier transcript, version 1

Use the pinned Poseidon1 width-16 permutation and `ProofHashProfile::Poseidon1`. Native `observe_scalars` absorbs eight base words per permutation and independently zero-pads each invocation. Flatten EF values in basis order. A duplex absorbs eight zero words. One `sample_vec(t)` consumes the first `5*t` contiguous base words across fresh eight-word rate chunks, duplexing between chunks. Discard unused tail words at the end of that invocation. A zero-length sample does nothing. Point coordinates and column selectors use big-endian index bits. Here `eq(x,y) = ∏ ((1−x_i)(1−y_i) + x_i*y_i)`. [Rust verifier](src/protocol.rs)

1. Validate the public shape and select raw or message mode. Initialize the capacity to `[0x4b424b,1,128,32,3840,149,100,1]` and the rate to zero. Observe the eight I/O digest words, then `[M]`, then the full header in three calls. For short public buffers, explicitly pad to eight words before `fs_observe_chunks`. The pinned DSL helper's empty-full-chunk path assumes a nonzero count.
2. In shard order, parse each trace WHIR commitment with `n_vars = 12 + log₂(rows)`. Receive its eight-word root, sample its configured out-of-domain points together, and receive the OOD answers together. Duplex once after the complete list. Sample two EFs in **one** call to obtain `α, β`. Check the outer I/O commitment and Horner endpoint as above. Observe the five basis coefficients of the public `claimed_h` in one call. Initialize `start = 0`. A native proof carries a duplicate endpoint that must equal the caller's value.
3. For each shard read one EF `end`, parse its 12-variable accumulator WHIR commitment with the standard OOD step, and duplex. Sample `1 + log₂(rows)` EFs together. The first is `γ`; the rest form the equality point `e`. Constraint weights in emission order are `1, γ, ..., γ^9471`.
4. Run equality-weighted sumcheck from sum zero for `log₂(rows)` rounds. The expanded representation has six EF coefficients per round for the degree-five polynomial. Check `g(0)+g(1)=previous_sum`, sample each folding coordinate after absorbing the polynomial, and evaluate it there. Native compressed proofs reconstruct the omitted constant of the bare degree-four polynomial as `previous_sum − e_i * sum(other_bare_coefficients)`, then multiply it by `(1−e_i)+(2e_i−1)X`. The resulting coordinates form `r`.
5. Receive 3,840 current EF evaluations together, then 1,600 shifted EF evaluations together. Compute each public selector at `r` by summing `eq(r,row)` over the Boolean rows where it is one. Evaluate the constraints in the precise loop order of `KeccakBatchAir::eval`. Require `last_sum = eq(e,r) * Σ γ^j C_j`.
6. Duplex and sample `log₂(n.next_power_of_two())` EFs together as `θ`. Read 1,344 signed-bit evaluations together, then ten accumulator-coordinate evaluations together. The first 1,088 bits evaluate columns 2240 onward at `θ || bits5(0)`. The next 256 evaluate columns 2240 onward at `θ || bits5(25)`. Convert each signed evaluation `s` with `(1−s)/2`, pack groups of 16 with little-endian bit weights and combine the 84 groups with ascending powers of `α`. Reconstruct `A_cur` and `A_next` from the first and second five coordinates using the quintic basis. Require `A_next − β*A_cur = v(θ)`. After fixing the challenges this transition is multilinear in the call index. One random-point identity test plus authenticated openings is its zerocheck. The prover fills the padded suffix too; the actual endpoint is at index `n`.
7. Verify the trace WHIR opening. In order, its four sparse statements are the 3,840 current columns at `r`, the first 1,600 columns with the **next** weight at `r`, the 1,088 absorption columns at the point in step 6, and the 256 output columns at the other point. Verify the separate accumulator WHIR opening. Its four statements each use selectors 0 through 4, in order. They open the coefficients of `start` at `bits9(0)`, of `end` at `bits9(n)`, the five current evaluations at `q = zero_prefix || θ` of total length nine, and the five shifted evaluations with next weight at `q`. The backend next operator maps the last row to itself. The 512-row accumulator leaves room for `A[n]` even when the shard is full.
8. For both WHIR openings, include standard commitment OOD statements first, then all supplied sparse values in order. Reuse the exported integer-round parameters, including positive grinding checks and the subsequent duplex. The first-round sparse weight for selector `j` at folding point `s` is `eq(bits(j), s_prefix) * eq(point,s_suffix)`; replace the second factor with `next_mle(point,s_suffix)` for a shifted statement. At the initial WHIR combination, duplex and sample one EF, then weight all OOD and sparse values with consecutive powers starting at one. Later WHIR combinations give the carried sum coefficient one and start the fresh OOD/STIR powers at the new challenge. Use the same powers for the sparse weight evaluations. The pinned DSL's `whir_open` returns `folding_randomness, eval_weights, final_value, end_sum` along with the new transcript state. Add the caller's sparse weight evaluations to its built-in OOD/STIR weight total, and enforce the returned terminal product identity for **each** opening.
9. Set `start = end` and continue. After the last shard require `start == claimed_h` and exact exhaustion of the transcript and Merkle openings.

WHIR uses the Johnson bound, security parameter 100, PoW budget 8, initial log inverse rate 1, folds 6 then 3, initial RS reduction 4 and final coefficient threshold 3. Exported per-dimension query counts, grinding schedules and generators come directly from `WhirConfig::new`. The format uses ordinary per-commitment WHIR openings. Reuse the supplied recursion files `whir.py` and `fiat_shamir.py` with these parameters.

## Track 2A recursive proof for 16 permutations

The zkDSL guest implements steps 1–9 above for one raw-block shard. Its trace has 21 WHIR variables and its accumulator has 12. The fixture contains the first 16 calls in `key0-0.calls`, in capture order, with Ethereum padding applied to each message. The release regression reconstructs those blocks and checks the public commitment and endpoint against the captured digests. The original one-permutation vector is in `fixtures/port-vector-1/`. [Guest](zkdsl/verify_keccak_batch.py) · [16-call inner statement](fixtures/port-vector/statement.json)

```sh
cargo run --release -- check-recursive fixtures/port-vector
cargo run --release -- prove-recursive fixtures/port-vector exports/recursive_16
```

The host expands the portable inner proof into 35,096 transcript words and 583 Merkle openings. The guest consumes these as private witness hints. It checks the AIR, Horner identity and both WHIR openings using the pinned recursion library. The grouped proof binds the eight public input words and a 32-word memory region at address 16,384. The input is `[0, 16, 32, 0, 0, 0, 0, 0]`. Memory words 0–15 are zero, 16–23 contain the I/O commitment, 24–28 contain the five basis coefficients of `claimed_h`, and 29–31 are zero. The caller supplies both values according to the outer statement above. [Rust host and mutation regression](src/bin/keccak_batch/recursive.rs)

| Committed Keccak240 proof | Measured value |
| --- | ---: |
| VM cycles | 235,898 |
| Bytecode log₂ size | 18 |
| Stacked cells / variables | 13,205,504 / 24 |
| Execution / extension / Poseidon padded table heights | 262,144 / 131,072 / 16,384 |
| Extension operations / Poseidon16 calls | 93,522 / 15,253 |
| Grouped prover / native verifier | 41,862 ms / 2 ms |
| Transcript / multiproof openings | 12,672 B / 101,516 B |
| Total Solidity proof payload | 114,188 B |

The outer WHIR profile uses log inverse rate 5, Pow28, first fold 5, subsequent folds 4 and security parameter 100. Proving time measures `prove_execution_with_grouped_logup` after fixed-program preprocessing. The full command also compiles and executes the guest, checks rejection of a changed endpoint, and calls `verify_execution_with_grouped_logup` before writing the export. Release tests also change a sibling in the final accumulator Merkle opening and require a VM arithmetic constraint failure.

**Solidity integration.** The export combines the XMSS prover’s config fields and proof fields in one JSON file. Decode `transcriptHex` as little-endian u32 words. Pass `openingsHex` directly as codec 1 (`multiproof30`), and use `fixedBytecodeValue` as the packed quintic-field word. Pin the exported capacity, secondary root, bytecode geometry and WHIR rounds in the application. Use the XMSS single-zero-anchor configuration with mode tag 844562433, batching PoW 2, program dimensions `[1, 0, 0]`, secondary actual data length `1 << 24`, an empty secondary point prefix and two packed EF ones as the execution bytecode prefix. The fixed group opens the anchor at index zero and the fixed bytecode. The generic `verifySingleProgramGroupedLogup` convenience wrapper requires zero secondary statements. The XMSS-style entry point calls `LeanVmGroupedExecution.verifyWithPublicMemory` and supports the required anchor. [Solidity fixture](exports/recursive_16/proof.json)

The exported proof returned true on local Anvil 1.9.0 with the Osaka and Amsterdam rules. The same test transaction used 9,235,188 and 9,230,388 gas respectively, including calldata and a test adapter that receives the verifier configuration as an argument. Both runs used the Osaka-deployed engine bytecode. Amsterdam started from its post-deployment snapshot. [Local transaction receipts](exports/recursive_16/anvil-receipts.json)

## Signature fixtures and security scope

`fixtures/capture.py` replays the pinned Python signature verifier on four distinct upstream EVM test signatures and four distinct repository signatures (known answer, two end-to-end messages, and ERC-1271). It captures the input and digest of every call to the verifier's reference Keccak function. The binary corpus is split after the first signature. Each signature has 616 messages of 58 bytes, three of 62, 188 of 76, one of 132, one of 328, and three of 688. The CLI independently checks all captured digests before benchmarking. Rebuild with `python3 fixtures/capture.py` and PyCryptodome installed. [Capture script](fixtures/capture.py) · [Upstream vectors](https://github.com/ethereum/lean-sphincs/blob/164608f/evm/test/LeanSphincs.t.sol)

The security setting of 100 parameterizes the pinned WHIR analysis. An end-to-end 100-bit post-quantum soundness claim remains unestablished for this interface. Eight KoalaBear digest elements carry about 247.91 bits. Generic quantum collision finding has a query exponent of about 82.64 for that range under the ideal-function model. A proof-security analysis must also account for the Fiat–Shamir transformation, RLC and zerocheck error, multiple openings, and all shards. A generic collision bound alone does not give a cost for forging a particular public statement. These proofs disclose polynomial evaluations and queried leaves and provide no witness-hiding guarantee. [Quantum collision query bound](https://arxiv.org/abs/quant-ph/9705002) · [Pinned backend security accounting](/tmp/csp-leanvm-rec/SECURITY_ACCOUNTING.md)

## Measured on Apple M1 Max

Each row measures one release run against the public Rust prover and verifier. The eight-signature run uses 6,496 messages from eight distinct verified signatures. Each accumulator WHIR polynomial has 12 variables. Sizes count serialized native proof bytes. Parallel nonce selection and Merkle path pruning can change the size between runs.

| Real permutations | Shards | Prove, seconds | Verify, seconds | Proof bytes | Trace log₂ rows | Trace WHIR variables |
| ---: | ---: | ---: | ---: | ---: | --- | --- |
| 16 | 1 | 0.143631916 | 0.040036417 | 361,896 | 9 | 21 |
| 829 | 7 | 5.248932708 | 0.311046291 | 2,881,734 | 12 × 6, 11 × 1 | 24 × 6, 23 × 1 |
| 6,632 | 52 | 63.206781709 | 2.920427833 | 21,473,305 | 12 × 52 | 24 × 52 |

The timing excludes the outer guest's I/O calculation, proof serialization, and file I/O. The benchmark receipt records the ordered shard geometry and SHA-256 of each exported proof. The one-signature binding vector gives canonical public fields and challenges for a Track 2 parity check. [Benchmark receipts](benchmarks.json) · [Signature binding vector](fixtures/signature-binding.json) · [Portable binary proof](fixtures/port-vector/proof.bin)
