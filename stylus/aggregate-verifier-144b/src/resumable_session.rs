// SPDX-License-Identifier: MIT OR Apache-2.0
//! Resumable chunked-calldata (`LVR1`) session state machine for `LVO1` proofs.
//!
//! Cryptographically binds every contiguous `(front_slice, back_slice)` chunk of the exact `LVO1`
//! proof bytes to `(verifier_address, chain_id, batch_id, claims_hash, proof_commitment)`, verifies
//! each slice's real WHIR / Bus-GKR / Table-Sumcheck / Keccak-GKR / Ring-Switch cryptography on the
//! fly, and persists ONLY the compact intermediate verifier state (~0.9–4 KB, never the full proof).

use crate::statement::*;
use verifier::resumable::{
    ExecBasis, OpeningBasis, WhirCheckpoint, init_opening_session, step_whir_checkpoint, verify_execution_front,
};
use verifier::{Digest, E, keccak_hash};

pub const RESUMABLE_ENVELOPE: &[u8; 4] = b"LVR1";

pub const PHASE_OPEN: u8 = 1;
pub const PHASE_EXEC_FRONT: u8 = 2;
pub const PHASE_EXEC_WHIR: u8 = 3;

pub const STEP_KIND_OPEN: u8 = 1;
pub const STEP_KIND_EXEC_FRONT: u8 = 2;
pub const STEP_KIND_EXEC_WHIR: u8 = 3;

/// Computes the domain-separated session ID binding verifier, chain, batch, claims, and proof commitment.
pub fn compute_session_id(
    verifier_addr: [u8; 20],
    chain_id: u64,
    batch_id: [u8; 32],
    claims_hash: [u8; 32],
    proof_commitment: [u8; 32],
) -> [u8; 32] {
    let mut pre = Vec::with_capacity(12 + 20 + 32 + 32 + 32 + 32);
    pre.extend_from_slice(b"LVR1-SESSION");
    pre.extend_from_slice(&verifier_addr);
    pre.extend_from_slice(&[0u8; 24]);
    pre.extend_from_slice(&chain_id.to_be_bytes());
    pre.extend_from_slice(&batch_id);
    pre.extend_from_slice(&claims_hash);
    pre.extend_from_slice(&proof_commitment);
    keccak_hash(&pre).0
}

pub fn init_running_hash(total_proof_len: u32, native_len: u32, header_and_points: &[u8]) -> [u8; 32] {
    let mut pre = Vec::with_capacity(8 + 4 + 4 + header_and_points.len());
    pre.extend_from_slice(b"LVR1-HDR");
    pre.extend_from_slice(&total_proof_len.to_le_bytes());
    pre.extend_from_slice(&native_len.to_le_bytes());
    pre.extend_from_slice(header_and_points);
    keccak_hash(&pre).0
}

pub fn chain_step_hash(
    prev: [u8; 32],
    step_kind: u8,
    step_idx: u8,
    front_off: u32,
    front_len: u32,
    back_off: u32,
    back_len: u32,
    front_slice: &[u8],
    back_slice: &[u8],
) -> [u8; 32] {
    let fh = keccak_hash(front_slice).0;
    let bh = keccak_hash(back_slice).0;
    let mut pre = Vec::with_capacity(32 + 2 + 16 + 64);
    pre.extend_from_slice(&prev);
    pre.push(step_kind);
    pre.push(step_idx);
    pre.extend_from_slice(&front_off.to_le_bytes());
    pre.extend_from_slice(&front_len.to_le_bytes());
    pre.extend_from_slice(&back_off.to_le_bytes());
    pre.extend_from_slice(&back_len.to_le_bytes());
    pre.extend_from_slice(&fh);
    pre.extend_from_slice(&bh);
    keccak_hash(&pre).0
}

#[derive(Clone, Debug)]
pub struct SessionState {
    pub phase: u8,
    pub step_idx: u8,
    pub claims_hash: [u8; 32],
    pub expected_commitment: [u8; 32],
    pub running_hash: [u8; 32],
    pub total_proof_len: u32,
    pub native_len: u32,
    pub open_len: u32,
    pub exec_len: u32,
    pub cur_front: u32,
    pub cur_back: u32,
    pub total_consumed: u32,
    pub deferred_point: Point,
    pub deferred_value: E,
    pub bus_point: Point,
    pub bus_value: E,
    pub whir_ckpt: Option<WhirCheckpoint>,
    pub open_basis: Option<OpeningBasis>,
    pub exec_basis: Option<ExecBasis>,
}

impl SessionState {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(2048);
        out.push(self.phase);
        out.push(self.step_idx);
        out.extend_from_slice(&self.claims_hash);
        out.extend_from_slice(&self.expected_commitment);
        out.extend_from_slice(&self.running_hash);
        out.extend_from_slice(&self.total_proof_len.to_le_bytes());
        out.extend_from_slice(&self.native_len.to_le_bytes());
        out.extend_from_slice(&self.open_len.to_le_bytes());
        out.extend_from_slice(&self.exec_len.to_le_bytes());
        out.extend_from_slice(&self.cur_front.to_le_bytes());
        out.extend_from_slice(&self.cur_back.to_le_bytes());
        out.extend_from_slice(&self.total_consumed.to_le_bytes());
        for &c in &self.deferred_point {
            out.extend_from_slice(&serialize_scalar(c));
        }
        out.extend_from_slice(&serialize_scalar(self.deferred_value));
        for &c in &self.bus_point {
            out.extend_from_slice(&serialize_scalar(c));
        }
        out.extend_from_slice(&serialize_scalar(self.bus_value));
        match &self.whir_ckpt {
            Some(c) => {
                out.push(1);
                c.write_bytes(&mut out);
            }
            None => out.push(0),
        }
        match &self.open_basis {
            Some(b) => {
                out.push(1);
                b.write_bytes(&mut out);
            }
            None => out.push(0),
        }
        match &self.exec_basis {
            Some(b) => {
                out.push(1);
                b.write_bytes(&mut out);
            }
            None => out.push(0),
        }
        out
    }

    pub fn from_bytes(mut inp: &[u8]) -> Option<Self> {
        let (&phase, r) = inp.split_first()?;
        let (&step_idx, r) = r.split_first()?;
        let (claims_hash, r) = r.split_first_chunk::<32>()?;
        let (expected_commitment, r) = r.split_first_chunk::<32>()?;
        let (running_hash, r) = r.split_first_chunk::<32>()?;
        let (total_proof_len, r) = r.split_first_chunk::<4>()?;
        let (native_len, r) = r.split_first_chunk::<4>()?;
        let (open_len, r) = r.split_first_chunk::<4>()?;
        let (exec_len, r) = r.split_first_chunk::<4>()?;
        let (cur_front, r) = r.split_first_chunk::<4>()?;
        let (cur_back, r) = r.split_first_chunk::<4>()?;
        let (total_consumed, r) = r.split_first_chunk::<4>()?;
        let (deferred_point, r) = take_point(r)?;
        let (deferred_value, r) = take_scalar(r)?;
        let (bus_point, r) = take_point(r)?;
        let (bus_value, r) = take_scalar(r)?;
        inp = r;

        let (&has_ckpt, r) = inp.split_first()?;
        inp = r;
        let whir_ckpt = if has_ckpt == 1 {
            Some(WhirCheckpoint::read_bytes(&mut inp)?)
        } else if has_ckpt == 0 {
            None
        } else {
            return None;
        };

        let (&has_ob, r) = inp.split_first()?;
        inp = r;
        let open_basis = if has_ob == 1 {
            Some(OpeningBasis::read_bytes(&mut inp)?)
        } else if has_ob == 0 {
            None
        } else {
            return None;
        };

        let (&has_eb, r) = inp.split_first()?;
        inp = r;
        let exec_basis = if has_eb == 1 {
            Some(ExecBasis::read_bytes(&mut inp)?)
        } else if has_eb == 0 {
            None
        } else {
            return None;
        };

        if !inp.is_empty() {
            return None;
        }
        Some(Self {
            phase,
            step_idx,
            claims_hash: *claims_hash,
            expected_commitment: *expected_commitment,
            running_hash: *running_hash,
            total_proof_len: u32::from_le_bytes(*total_proof_len),
            native_len: u32::from_le_bytes(*native_len),
            open_len: u32::from_le_bytes(*open_len),
            exec_len: u32::from_le_bytes(*exec_len),
            cur_front: u32::from_le_bytes(*cur_front),
            cur_back: u32::from_le_bytes(*cur_back),
            total_consumed: u32::from_le_bytes(*total_consumed),
            deferred_point,
            deferred_value,
            bus_point,
            bus_value,
            whir_ckpt,
            open_basis,
            exec_basis,
        })
    }
}

/// Step 0: Initializes a resumable `LVR1` session from the exact `LVO1` 776-byte header/points
/// (`"LVO1" || native_len(4) || deferred_point(368) || deferred_value(16) || bus_point(368) || bus_value(16)`)
/// and verifies the first `n_levels` WHIR bytecode-opening levels directly from `(front_slice, back_slice)`.
pub fn exec_init_open(
    claims_hash: [u8; 32],
    total_proof_len: u32,
    native_len: u32,
    expected_commitment: [u8; 32],
    header_and_points: &[u8],
    n_levels: u8,
    front_slice: &[u8],
    back_slice: &[u8],
) -> Option<SessionState> {
    if (total_proof_len as usize) > MAX_PROOF_BYTES || header_and_points.len() != 8 + 384 + 384 {
        return None;
    }
    let rest = header_and_points.strip_prefix(OPENING_ENVELOPE)?;
    let (nl_bytes, rest) = rest.split_first_chunk::<4>()?;
    if u32::from_le_bytes(*nl_bytes) != native_len {
        return None;
    }
    let exec_len = native_len.checked_sub(384)?;
    let open_len = total_proof_len.checked_sub(8 + native_len + 384)?;
    if exec_len == 0 || open_len == 0 {
        return None;
    }

    let (deferred_point, rest) = take_point(rest)?;
    let (deferred_value, rest) = take_scalar(rest)?;
    let (bus_point, rest) = take_point(rest)?;
    let (bus_value, rest) = take_scalar(rest)?;
    if !rest.is_empty() {
        return None;
    }

    let mut openings: Vec<(&[E], E)> = vec![(&bus_point, bus_value)];
    if deferred_point.iter().all(|c| *c == E::ZERO) {
        if deferred_value != E::ZERO {
            return None;
        }
    } else {
        openings.push((&deferred_point, deferred_value));
    }

    let (ckpt, basis, finished) = init_opening_session(
        keccak_hash(BYTECODE_OPENING_IV),
        opening_statement(&openings),
        Digest(GUEST_WHIR_ROOT),
        LOG_GUEST_WORDS,
        LOG_INVERSE_RATE,
        &openings,
        n_levels as usize,
        front_slice,
        back_slice,
    )
    .ok()?;

    let f_len = front_slice.len() as u32;
    let b_len = back_slice.len() as u32;
    if f_len + b_len > open_len {
        return None;
    }
    let back_off = open_len - b_len;
    let h0 = init_running_hash(total_proof_len, native_len, header_and_points);
    let h1 = chain_step_hash(h0, STEP_KIND_OPEN, 0, 0, f_len, back_off, b_len, front_slice, back_slice);

    let total_consumed = (header_and_points.len() as u32) + f_len + b_len;
    if finished {
        if f_len != back_off {
            return None;
        }
        return Some(SessionState {
            phase: PHASE_EXEC_FRONT,
            step_idx: 1,
            claims_hash,
            expected_commitment,
            running_hash: h1,
            total_proof_len,
            native_len,
            open_len,
            exec_len,
            cur_front: 0,
            cur_back: exec_len,
            total_consumed,
            deferred_point,
            deferred_value,
            bus_point,
            bus_value,
            whir_ckpt: None,
            open_basis: None,
            exec_basis: None,
        });
    }

    Some(SessionState {
        phase: PHASE_OPEN,
        step_idx: 1,
        claims_hash,
        expected_commitment,
        running_hash: h1,
        total_proof_len,
        native_len,
        open_len,
        exec_len,
        cur_front: f_len,
        cur_back: back_off,
        total_consumed,
        deferred_point,
        deferred_value,
        bus_point,
        bus_value,
        whir_ckpt: Some(ckpt),
        open_basis: Some(basis),
        exec_basis: None,
    })
}

/// Continues WHIR bytecode-opening verification by `n_levels` levels on exact `(front_slice, back_slice)`.
pub fn exec_step_open(
    mut state: SessionState,
    expected_step: u8,
    n_levels: u8,
    front_slice: &[u8],
    back_slice: &[u8],
) -> Option<SessionState> {
    if state.phase != PHASE_OPEN || state.step_idx != expected_step {
        return None;
    }
    let f_len = front_slice.len() as u32;
    let b_len = back_slice.len() as u32;
    let new_front = state.cur_front.checked_add(f_len)?;
    let new_back = state.cur_back.checked_sub(b_len)?;
    if new_front > new_back {
        return None;
    }

    let mut ckpt = state.whir_ckpt.take()?;
    let basis = state.open_basis.take()?;
    let finished = step_whir_checkpoint(&mut ckpt, n_levels as usize, front_slice, back_slice, &|x| {
        Ok(basis.evaluate(x))
    })
    .ok()?;

    state.running_hash = chain_step_hash(
        state.running_hash,
        STEP_KIND_OPEN,
        state.step_idx,
        state.cur_front,
        f_len,
        new_back,
        b_len,
        front_slice,
        back_slice,
    );
    state.step_idx = state.step_idx.checked_add(1)?;
    state.total_consumed = state.total_consumed.checked_add(f_len + b_len)?;

    if finished {
        if new_front != new_back {
            return None;
        }
        state.phase = PHASE_EXEC_FRONT;
        state.cur_front = 0;
        state.cur_back = state.exec_len;
        state.whir_ckpt = None;
        state.open_basis = None;
    } else {
        state.cur_front = new_front;
        state.cur_back = new_back;
        state.whir_ckpt = Some(ckpt);
        state.open_basis = Some(basis);
    }
    Some(state)
}

/// Verifies the full execution front-end (announced + bus GKR + table sumcheck + Keccak GKR + ring switch
/// + bytecode evaluation match) directly from `front_slice` and `claims`.
pub fn exec_verify_front(
    mut state: SessionState,
    expected_step: u8,
    claims: &[u8],
    front_slice: &[u8],
) -> Option<SessionState> {
    if state.phase != PHASE_EXEC_FRONT || state.step_idx != expected_step {
        return None;
    }
    if !valid_claims(claims) || keccak_hash(claims).0 != state.claims_hash {
        return None;
    }
    let f_len = front_slice.len() as u32;
    if f_len > state.exec_len {
        return None;
    }

    let stmt = aggregate_statement(claims, &state.deferred_point, state.deferred_value);
    let (ckpt, basis) = verify_execution_front(
        LOG_GUEST_WORDS,
        GUEST_IV,
        &state.bus_point,
        state.bus_value,
        &stmt.0,
        front_slice,
    )
    .ok()?;

    state.running_hash = chain_step_hash(
        state.running_hash,
        STEP_KIND_EXEC_FRONT,
        state.step_idx,
        0,
        f_len,
        state.exec_len,
        0,
        front_slice,
        &[],
    );
    state.step_idx = state.step_idx.checked_add(1)?;
    state.cur_front = f_len;
    state.cur_back = state.exec_len;
    state.total_consumed = state.total_consumed.checked_add(f_len)?;
    state.phase = PHASE_EXEC_WHIR;
    state.whir_ckpt = Some(ckpt);
    state.exec_basis = Some(basis);
    Some(state)
}

/// Continues execution WHIR verification by `n_levels` levels; returns `(Some(next_state), false)` if
/// more levels remain, or `(None, true)` when 100% of the proof is verified and commitment matches!
pub fn exec_step_whir(
    mut state: SessionState,
    expected_step: u8,
    n_levels: u8,
    front_slice: &[u8],
    back_slice: &[u8],
) -> Option<(Option<SessionState>, bool)> {
    if state.phase != PHASE_EXEC_WHIR || state.step_idx != expected_step {
        return None;
    }
    let f_len = front_slice.len() as u32;
    let b_len = back_slice.len() as u32;
    let new_front = state.cur_front.checked_add(f_len)?;
    let new_back = state.cur_back.checked_sub(b_len)?;
    if new_front > new_back {
        return None;
    }

    let mut ckpt = state.whir_ckpt.take()?;
    let basis = state.exec_basis.take()?;
    let finished = step_whir_checkpoint(&mut ckpt, n_levels as usize, front_slice, back_slice, &|x| {
        basis.evaluate(x)
    })
    .ok()?;

    state.running_hash = chain_step_hash(
        state.running_hash,
        STEP_KIND_EXEC_WHIR,
        state.step_idx,
        state.cur_front,
        f_len,
        new_back,
        b_len,
        front_slice,
        back_slice,
    );
    state.step_idx = state.step_idx.checked_add(1)?;
    state.total_consumed = state.total_consumed.checked_add(f_len + b_len)?;

    if finished {
        if new_front != new_back
            || state.total_consumed != state.total_proof_len
            || state.running_hash != state.expected_commitment
        {
            return None;
        }
        return Some((None, true));
    }

    state.cur_front = new_front;
    state.cur_back = new_back;
    state.whir_ckpt = Some(ckpt);
    state.exec_basis = Some(basis);
    Some((Some(state), false))
}
