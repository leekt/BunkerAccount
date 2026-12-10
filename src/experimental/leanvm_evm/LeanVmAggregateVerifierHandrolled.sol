// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {LeanVmAggregateVerifierBase} from "./LeanVmAggregateVerifierBase.sol";

/// @notice Ultra-Optimized Handrolled EVM LVO1/LVC1/LVR1 Aggregate Verifier for finalized ethereum/lean-sphincs (164608f)
/// (leanVM 144b-signatures). Composes modular Handrolled EVM compute engines (40.4k-gas raw bytecode keccak_f[1600]
/// + 1,568-gas 256-bit SIMD GF(2^128) E::mul + 422-gas E::square) & DELEGATECALL LVR1 facets,
/// with EVERY deployed contract strictly < 24,576 B (EIP-170).
contract LeanVmAggregateVerifierHandrolled is LeanVmAggregateVerifierBase {
    constructor(VerifierModules memory m) LeanVmAggregateVerifierBase(m) {}
}
