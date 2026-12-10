// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {LeanVmAggregateVerifierBase} from "./LeanVmAggregateVerifierBase.sol";

/// @notice Pure Solidity LVO1/LVC1/LVR1 Aggregate Verifier for finalized ethereum/lean-sphincs (164608f)
/// (leanVM 144b-signatures). Composes modular pure-Solidity compute engines & DELEGATECALL LVR1 facets,
/// with EVERY deployed contract strictly < 24,576 B (EIP-170).
contract LeanVmAggregateVerifierSolidity is LeanVmAggregateVerifierBase {
    constructor(VerifierModules memory m) LeanVmAggregateVerifierBase(m) {}
}
