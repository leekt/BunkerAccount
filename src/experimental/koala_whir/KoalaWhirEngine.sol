// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import { LeanVmTranscript as Transcript } from "./leanvm/LeanVmTranscript.sol";
import { LeanVmWhir as Whir } from "./leanvm/LeanVmWhir.sol";
import { IKoalaWhirMerkleEngine } from "./KoalaWhirMerkleEngine.sol";

interface IKoalaWhirEngine {
    function verifyThreeCommitments(
        Transcript.State calldata state,
        bytes calldata transcript,
        bytes calldata openings,
        Whir.Config calldata config,
        uint256 batchingPowBits,
        Whir.Commitment[3] calldata commitments,
        Whir.Statement[][3] calldata groups
    ) external view returns (bool);
}

/// @notice Pure/view external 3-commitment WHIR verification engine for EIP-170 modularization.
contract KoalaWhirEngine is IKoalaWhirEngine {
    IKoalaWhirMerkleEngine public immutable merkleEngine;

    constructor(address merkleEngine_) {
        require(merkleEngine_ != address(0), "ZERO_MERKLE_ENGINE");
        merkleEngine = IKoalaWhirMerkleEngine(merkleEngine_);
    }

    function verifyThreeCommitments(
        Transcript.State calldata state,
        bytes calldata transcript,
        bytes calldata openings,
        Whir.Config calldata config,
        uint256 batchingPowBits,
        Whir.Commitment[3] calldata commitments,
        Whir.Statement[][3] calldata groups
    ) external view override returns (bool) {
        Transcript.State memory stateMem = state;
        Whir.Cursor memory cursor;
        Whir.verifyThreeCommitments(
            merkleEngine,
            stateMem,
            transcript,
            openings,
            cursor,
            config,
            batchingPowBits,
            commitments,
            groups
        );
        return true;
    }
}
