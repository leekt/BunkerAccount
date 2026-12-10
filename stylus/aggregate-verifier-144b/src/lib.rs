// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg_attr(target_arch = "wasm32", no_main)]

#[cfg(target_arch = "wasm32")]
extern crate alloc;

#[cfg(any(test, target_arch = "wasm32"))]
pub mod resumable_session;
#[cfg(any(test, target_arch = "wasm32"))]
pub mod statement;

#[cfg(target_arch = "wasm32")]
mod transport;

#[cfg(any(test, target_arch = "wasm32"))]
use resumable_session::*;
#[cfg(any(test, target_arch = "wasm32"))]
use statement::*;
#[cfg(target_arch = "wasm32")]
use stylus_sdk::{
    abi::Bytes,
    alloy_primitives::FixedBytes,
    prelude::*,
    storage::{StorageBool, StorageBytes, StorageMap},
};
#[cfg(any(test, target_arch = "wasm32"))]
use verifier::{Bytecode, E, VerifierError, keccak_hash};

#[cfg(target_arch = "wasm32")]
#[storage]
#[entrypoint]
pub struct LeanSphincsAggregateVerifier144bStylus {
    verified_sessions: StorageMap<FixedBytes<32>, StorageBool>,
    session_states: StorageMap<FixedBytes<32>, StorageBytes>,
}

#[cfg(target_arch = "wasm32")]
#[public]
impl LeanSphincsAggregateVerifier144bStylus {
    /// Unified `ILeanSphincsAggregateVerifier.verifyAggregate(bytes,bytes)` supporting ALL 3 delivery modes:
    /// - `LVO1`: Inline calldata full proof verification
    /// - `LVC1`: Code-storage (`host.code` / `EXTCODECOPY`) full proof verification
    /// - `LVR1`: Resumable chunked-calldata verification session check (`LVR1 || batchId(32) || commitment(32)`)
    pub fn verify_aggregate(&self, claims: Bytes, proof: Bytes) -> bool {
        if proof.0.starts_with(RESUMABLE_ENVELOPE) {
            if proof.0.len() != 68 || !valid_claims(&claims.0) {
                return false;
            }
            let batch_id: [u8; 32] = proof.0[4..36].try_into().unwrap();
            let commitment: [u8; 32] = proof.0[36..68].try_into().unwrap();
            let claims_hash = self.vm().native_keccak256(&claims.0).0;
            let sid = compute_session_id(
                self.vm().contract_address().0.0,
                self.vm().chain_id(),
                batch_id,
                claims_hash,
                commitment,
            );
            return self.verified_sessions.get(FixedBytes::from(sid));
        }
        if proof.0.starts_with(transport::EXTERNAL_ENVELOPE) {
            return transport::read_proof(self.vm(), &proof.0)
                .is_some_and(|envelope| verify(&claims.0, &envelope).is_some());
        }
        verify(&claims.0, &proof.0).is_some()
    }

    /// Resumable Step 0: initialize session and verify first `n_levels` WHIR bytecode-opening levels.
    pub fn lvr1_init_open(
        &mut self,
        batch_id: FixedBytes<32>,
        claims_hash: FixedBytes<32>,
        total_proof_len: u32,
        native_len: u32,
        expected_commitment: FixedBytes<32>,
        header_and_points: Bytes,
        n_levels: u8,
        front_slice: Bytes,
        back_slice: Bytes,
    ) -> Result<FixedBytes<32>, Vec<u8>> {
        let sid = FixedBytes::from(compute_session_id(
            self.vm().contract_address().0.0,
            self.vm().chain_id(),
            batch_id.0,
            claims_hash.0,
            expected_commitment.0,
        ));
        if self.verified_sessions.get(sid) || !self.session_states.get(sid).is_empty() {
            return Err(b"LVR1_DUP".to_vec());
        }
        let state = exec_init_open(
            claims_hash.0,
            total_proof_len,
            native_len,
            expected_commitment.0,
            &header_and_points.0,
            n_levels,
            &front_slice.0,
            &back_slice.0,
        )
        .ok_or_else(|| b"LVR1_INIT_FAIL".to_vec())?;
        self.session_states.setter(sid).set_bytes(state.to_bytes());
        Ok(sid)
    }

    /// Resumable Step (Open): advance bytecode-opening WHIR by `n_levels` levels.
    pub fn lvr1_step_open(
        &mut self,
        session_id: FixedBytes<32>,
        expected_step: u8,
        n_levels: u8,
        front_slice: Bytes,
        back_slice: Bytes,
    ) -> Result<(), Vec<u8>> {
        let raw = self.session_states.get(session_id).get_bytes();
        let state = SessionState::from_bytes(&raw).ok_or_else(|| b"LVR1_NO_SESSION".to_vec())?;
        let next = exec_step_open(state, expected_step, n_levels, &front_slice.0, &back_slice.0)
            .ok_or_else(|| b"LVR1_OPEN_FAIL".to_vec())?;
        self.session_states.setter(session_id).set_bytes(next.to_bytes());
        Ok(())
    }

    /// Resumable Step (Exec Front): verify execution front-end (Bus GKR, Table Sumcheck, Keccak GKR, Ring-Switch).
    pub fn lvr1_exec_front(
        &mut self,
        session_id: FixedBytes<32>,
        expected_step: u8,
        claims: Bytes,
        front_slice: Bytes,
    ) -> Result<(), Vec<u8>> {
        let raw = self.session_states.get(session_id).get_bytes();
        let state = SessionState::from_bytes(&raw).ok_or_else(|| b"LVR1_NO_SESSION".to_vec())?;
        let next = exec_verify_front(state, expected_step, &claims.0, &front_slice.0)
            .ok_or_else(|| b"LVR1_FRONT_FAIL".to_vec())?;
        self.session_states.setter(session_id).set_bytes(next.to_bytes());
        Ok(())
    }

    /// Resumable Step (Exec WHIR): advance execution WHIR by `n_levels` levels; final step marks session verified.
    pub fn lvr1_step_exec(
        &mut self,
        session_id: FixedBytes<32>,
        expected_step: u8,
        n_levels: u8,
        front_slice: Bytes,
        back_slice: Bytes,
    ) -> Result<bool, Vec<u8>> {
        let raw = self.session_states.get(session_id).get_bytes();
        let state = SessionState::from_bytes(&raw).ok_or_else(|| b"LVR1_NO_SESSION".to_vec())?;
        let (next_opt, done) = exec_step_whir(state, expected_step, n_levels, &front_slice.0, &back_slice.0)
            .ok_or_else(|| b"LVR1_EXEC_FAIL".to_vec())?;
        if done {
            self.session_states.setter(session_id).erase();
            self.verified_sessions.setter(session_id).set(true);
            return Ok(true);
        }
        let next = next_opt.ok_or_else(|| b"LVR1_INTERNAL".to_vec())?;
        self.session_states.setter(session_id).set_bytes(next.to_bytes());
        Ok(false)
    }

    pub fn is_session_verified(&self, session_id: FixedBytes<32>) -> bool {
        self.verified_sessions.get(session_id)
    }
}

#[cfg(any(test, target_arch = "wasm32"))]
pub fn verify(claims: &[u8], envelope: &[u8]) -> Option<()> {
    if envelope.len() > MAX_PROOF_BYTES || !valid_claims(claims) {
        return None;
    }
    let header = envelope.strip_prefix(OPENING_ENVELOPE)?;
    let (length, rest) = header.split_first_chunk::<4>()?;
    let (native, rest) = rest.split_at_checked(u32::from_le_bytes(*length) as usize)?;
    let (deferred_point, deferred_value, execution) = split_native_proof(native)?;
    let (bus_point, rest) = take_point(rest)?;
    let (bus_value, code_openings) = take_scalar(rest)?;

    let mut openings: Vec<(&[E], E)> = vec![(&bus_point, bus_value)];
    if deferred_point.iter().all(|c| *c == E::ZERO) {
        if deferred_value != E::ZERO {
            return None;
        }
    } else {
        openings.push((&deferred_point, deferred_value));
    }
    verify_openings(&openings, code_openings).ok()?;

    let evaluator = |point: &[E]| {
        if point == bus_point {
            Ok(bus_value)
        } else {
            Err(VerifierError::BytecodeValue)
        }
    };
    let bytecode = Bytecode::from_fixed_program(1 << LOG_GUEST_WORDS, GUEST_IV, &evaluator).ok()?;
    let stmt = aggregate_statement(claims, &deferred_point, deferred_value);
    verifier::verify_execution(&bytecode, &stmt.0, execution).ok()?;
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_claim_layouts_fail_before_proof_parsing() {
        let mut claims = [0u8; 136];
        assert!(!valid_claims(&claims));
        claims[135] = 1;
        assert!(valid_claims(&claims));
        assert!(!valid_claims(&claims[1..]));
        assert!(verify(&claims, &[]).is_none());
    }
}
