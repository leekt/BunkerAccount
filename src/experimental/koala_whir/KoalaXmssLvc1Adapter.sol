// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import { ILeanSphincsAggregateVerifier } from
    "kernel-7579-plugins/interfaces/ILeanSphincsAggregateVerifier.sol";

/// @notice Thin LVC1 code-storage adapter (< 2 KB runtime, EIP-170) for `KoalaXmssBatchVerifier`.
/// @dev Enables chains with tight per-tx calldata caps (e.g. Arbitrum Nitro 95 KB) to deliver
///      `KoalaXmssBatchVerifier` proofs (~92–115 KB) as `K` deployed code chunks (`0x00 || bytes`),
///      reconstruct the exact proof in memory via `EXTCODECOPY`, and invoke the canonical
///      `KoalaXmssBatchVerifier.verifyAggregate(statement, proof)` verbatim.
///      Locator wire format (`proof` calldata):
///        `uint32 totalLen || uint8 chunkCount || address[chunkCount]` (each 20 B)
contract KoalaXmssLvc1Adapter is ILeanSphincsAggregateVerifier {
    ILeanSphincsAggregateVerifier public immutable INNER;

    error InvalidLocator();
    error InvalidChunkCode();

    constructor(ILeanSphincsAggregateVerifier inner_) {
        require(address(inner_).code.length != 0, "ZERO_INNER");
        INNER = inner_;
    }

    function verifyAggregate(bytes calldata statement, bytes calldata locator)
        external
        view
        override
        returns (bool)
    {
        if (locator.length < 5) revert InvalidLocator();
        uint256 totalLen;
        uint256 count;
        assembly ("memory-safe") {
            let w := calldataload(locator.offset)
            totalLen := shr(224, w)
            count := and(shr(216, w), 0xff)
        }
        if (count == 0 || locator.length != 5 + count * 20) revert InvalidLocator();

        bytes memory proof = new bytes(totalLen);
        uint256 dst;
        assembly ("memory-safe") {
            dst := add(proof, 32)
        }
        uint256 copied;
        for (uint256 i; i < count; ++i) {
            address chunk;
            assembly ("memory-safe") {
                chunk := shr(96, calldataload(add(locator.offset, add(5, mul(i, 20)))))
            }
            uint256 csize;
            assembly ("memory-safe") {
                csize := extcodesize(chunk)
            }
            if (csize <= 1) revert InvalidChunkCode();
            uint256 payloadLen = csize - 1;
            if (copied + payloadLen > totalLen) revert InvalidLocator();
            assembly ("memory-safe") {
                extcodecopy(chunk, add(dst, copied), 1, payloadLen)
            }
            copied += payloadLen;
        }
        if (copied != totalLen) revert InvalidLocator();

        return INNER.verifyAggregate(statement, proof);
    }
}
