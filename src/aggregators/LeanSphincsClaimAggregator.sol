// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {LibSort} from "solady/utils/LibSort.sol";
import {ILeanSphincsAggregateVerifier} from "kernel-7579-plugins/interfaces/ILeanSphincsAggregateVerifier.sol";
import {LeanSphincsEncoding as Encoding} from "kernel-7579-plugins/utils/LeanSphincsEncoding.sol";
import {AuthenticatedClaim, IClaimAggregator} from "../interfaces/IClaimAggregator.sol";

/// @notice Claim-based leanSPHINCS aggregator for EntryPoint v0.9 Patch A (`handleClaimAggregatedOps`).
/// @dev Uses the EXACT SAME `ILeanSphincsAggregateVerifier` and canonical 64-byte sorted `(publicKey || digest)`
/// statement format as stock `LeanSphincsAggregator`, but receives EntryPoint-authenticated `(credential, userOpHash)`
/// claims directly—avoiding forwarding full `PackedUserOperation[]` and eliminating duplicate `getUserOpHash` calls.
contract LeanSphincsClaimAggregator is IClaimAggregator {
    uint256 public constant MAX_BATCH = 256;
    uint256 public constant MAX_PROOF_BYTES = 1024 * 1024;

    ILeanSphincsAggregateVerifier public immutable AGGREGATE_VERIFIER;

    error InvalidConfiguration();
    error InvalidBatch();
    error DuplicateOperation();
    error InvalidProof();

    constructor(ILeanSphincsAggregateVerifier aggregateVerifier) {
        if (address(aggregateVerifier).code.length == 0) revert InvalidConfiguration();
        AGGREGATE_VERIFIER = aggregateVerifier;
    }

    /// @inheritdoc IClaimAggregator
    function validateClaims(AuthenticatedClaim[] calldata claims, bytes calldata proof) external view override {
        if (proof.length == 0 || proof.length > MAX_PROOF_BYTES) revert InvalidProof();
        if (!AGGREGATE_VERIFIER.verifyAggregate(statementFor(claims), proof)) revert InvalidProof();
    }

    /// @notice Canonical 64-byte-per-claim sorted verifier statement reconstructed solely from authenticated claims.
    function statementFor(AuthenticatedClaim[] calldata claims) public pure returns (bytes memory statement) {
        uint256 count = claims.length;
        if (count == 0 || count > MAX_BATCH) revert InvalidBatch();

        AuthenticatedClaim[] memory sorted = new AuthenticatedClaim[](count);
        bytes32[] memory digests = new bytes32[](count);
        for (uint256 i; i < count; ++i) {
            bytes32 digest = Encoding.userOpDigest(claims[i].userOpHash);
            digests[i] = digest;
            sorted[i] = AuthenticatedClaim({credential: claims[i].credential, userOpHash: digest});
        }
        if (LibSort.hasDuplicate(digests)) revert DuplicateOperation();

        // Heap sort yields the exact lexicographic `(publicKey, digest)` order expected by the leanVM guest.
        for (uint256 i = count / 2; i > 0; --i) {
            _siftDown(sorted, i - 1, count);
        }
        for (uint256 end = count - 1; end > 0; --end) {
            (sorted[0], sorted[end]) = (sorted[end], sorted[0]);
            _siftDown(sorted, 0, end);
        }

        statement = new bytes(64 * count);
        for (uint256 i; i < count; ++i) {
            bytes32 publicKey = sorted[i].credential;
            bytes32 digest = sorted[i].userOpHash;
            assembly ("memory-safe") {
                let record := add(add(statement, 32), mul(i, 64))
                mstore(record, publicKey)
                mstore(add(record, 32), digest)
            }
        }
    }

    function _siftDown(AuthenticatedClaim[] memory claims, uint256 parent, uint256 end) private pure {
        for (uint256 child = 2 * parent + 1; child < end; child = 2 * parent + 1) {
            if (child + 1 < end && _less(claims[child], claims[child + 1])) ++child;
            if (!_less(claims[parent], claims[child])) return;
            (claims[parent], claims[child]) = (claims[child], claims[parent]);
            parent = child;
        }
    }

    function _less(AuthenticatedClaim memory a, AuthenticatedClaim memory b) private pure returns (bool) {
        return a.credential == b.credential ? a.userOpHash < b.userOpHash : a.credential < b.credential;
    }
}
