// SPDX-License-Identifier: GPL-3.0
pragma solidity ^0.8.28;

import {EntryPointClaimAgg} from "./EntryPointClaimAgg.sol";
import {AuthenticatedClaim, IClaimAggregator} from "../interfaces/IClaimAggregator.sol";

/// @notice Optional aggregator interface for pre-hashed multi-chunk roots (unlocks N = 1,024+ in one proof).
interface IChunkRootAggregator {
    function validateChunkRoots(bytes32[] calldata chunkHashes, bytes calldata proof) external view;
}

/// @notice Redesigned EntryPoint v0.9 aggregation extension implementing all four EntryPoint-side layers:
/// - Layer 1: Compact binary batch wire format (`~187 B/op` for unmodified Kernel `execute`, vs `649 B/op` ABI).
/// - Layer 2: EntryPoint-native credential registry (`fastCredential[aggregator][sender]`, 1 SLOAD) that skips
///            `validateUserOp` and all cross-contract validation hops for opted-in steady-state accounts.
/// - Layer 3: Single-slot packed `(uint192 deposit | uint64 seq0)`, direct in-loop `call()` (eliminating
///            `this.innerHandleOp` self-calls when paymaster is absent), and single `CompactBatchExecuted` event.
/// - Layer 4: Decoupled two-phase multi-tx proof amortization (`verifyAndCommitClaimChunks` / `verifyAndCommitChunkRoots`
///            followed by `K` signature-free `executeClaimChunk` txs with per-op no-DoS skip on mid-flight key change).
contract EntryPointCompactChunkAgg is EntryPointClaimAgg {
    bytes32 public constant COMPACT_OP_TYPEHASH = keccak256(
        "CompactUserOp(address sender,uint256 nonce,bytes32 callDataHash,uint32 callGasLimit,uint32 preVerificationGas,uint64 maxPriorityFeePerGas,uint64 maxFeePerGas,address entryPoint,uint256 chainId)"
    );

    uint8 public constant OP_FLAG_FAST_REGISTRY = 0x01;
    uint8 public constant OP_FLAG_CUSTOM_NONCE = 0x02;
    uint8 public constant OP_FLAG_CUSTOM_CALL_GAS = 0x04;
    uint8 public constant OP_FLAG_CUSTOM_PVG = 0x08;

    uint8 public constant BATCH_FLAG_EMIT_PER_OP_EVENTS = 0x01;

    /// @dev Shared gas header carried once per compact batch (24 bytes packed in calldata struct).
    struct CompactBatchHeader {
        uint64 maxPriorityFeePerGas;
        uint64 maxFeePerGas;
        uint32 defaultCallGasLimit;
        uint32 defaultPreVerificationGas;
        uint8 batchFlags;
    }

    /// @dev Single-slot packed account state for fast-path aggregated operations (exact 256 bits).
    struct FastAccountState {
        uint192 deposit;
        uint64 seq0;
    }

    /// @dev Decoded in-memory compact operation.
    struct DecodedOp {
        uint8 flags;
        address sender;
        uint256 nonce;
        uint32 callGasLimit;
        uint32 preVerificationGas;
        uint256 cdOffset;
        uint256 cdLen;
        bytes32 opHash;
        bytes32 credential;
        uint256 maxCost;
        bool eligible;
    }

    /// @dev Layer 2: 1-slot check of BOTH aggregator authorization and active credential (`cred != 0` opts in).
    mapping(address aggregator => mapping(address account => bytes32 credential)) public fastCredential;

    /// @dev Layer 3: Single-slot packed `(uint192 deposit | uint64 seq0)` for common `nonceKey == 0` fast ops.
    mapping(address account => FastAccountState) public fastAccount;

    /// @dev Layer 4: Approved claim-chunk hashes (`keccak256(abi.encodePacked(chunkClaims))`) with `validUntil`.
    mapping(address aggregator => mapping(bytes32 chunkHash => uint48 validUntil)) public approvedChunks;

    error InvalidCompactBatch();
    error InvalidCompactRecord();
    error FastCredentialNotRegistered(uint256 opIndex, address sender);
    error InsufficientFastDeposit(uint256 opIndex, address sender);
    error InvalidFastNonce(uint256 opIndex, address sender);
    error InvalidChunkParameters();
    error ChunkAlreadyApproved(bytes32 chunkHash);
    error ChunkNotApprovedOrExpired(bytes32 chunkHash);
    error BeneficiaryTransferFailed();

    event FastCredentialSet(address indexed account, address indexed aggregator, bytes32 credential);
    event FastDeposited(address indexed account, uint192 newDeposit);
    event FastWithdrawn(address indexed account, address indexed to, uint192 amount);
    event ClaimChunksCommitted(address indexed aggregator, uint256 chunkCount, uint48 validUntil);
    event CompactBatchExecuted(
        address indexed aggregator,
        bytes32 indexed batchHash,
        uint32 opCount,
        uint256 successBitmap,
        uint256 skippedBitmap
    );
    event CompactOpExecuted(address indexed sender, uint256 indexed nonce, bool success, uint256 actualGasCost);

    // =========================================================================
    // Layer 2 & 3: Account Registry & Packed Deposit Management
    // =========================================================================

    /// @notice Opts `msg.sender` into (or updates / revokes via `bytes32(0)`) the validation-skip fast path
    /// for `aggregator`. Only callable by the account itself (e.g., via self-call during setup or key rotation).
    function setFastCredential(address aggregator, bytes32 credential) external {
        require(aggregator != address(0), InvalidCompactBatch());
        fastCredential[aggregator][msg.sender] = credential;
        emit FastCredentialSet(msg.sender, aggregator, credential);
    }

    /// @notice Deposits ETH into `account`'s single-slot packed `(deposit, seq0)` balance.
    function depositFast(address account) external payable {
        require(account != address(0) && msg.value <= type(uint192).max, InvalidCompactBatch());
        FastAccountState storage st = fastAccount[account];
        uint192 nextDeposit = st.deposit + uint192(msg.value);
        st.deposit = nextDeposit;
        emit FastDeposited(account, nextDeposit);
    }

    /// @notice Withdraws ETH from `msg.sender`'s packed fast deposit.
    function withdrawFast(address payable to, uint192 amount) external {
        require(to != address(0), InvalidBeneficiary(to));
        FastAccountState storage st = fastAccount[msg.sender];
        require(st.deposit >= amount, InsufficientFastDeposit(0, msg.sender));
        unchecked {
            st.deposit -= amount;
        }
        (bool ok,) = to.call{value: amount}("");
        require(ok, BeneficiaryTransferFailed());
        emit FastWithdrawn(msg.sender, to, amount);
    }

    /// @notice Returns `(deposit, seq0)` from the single packed slot.
    function getFastAccount(address account) external view returns (uint192 deposit, uint64 seq0) {
        FastAccountState storage st = fastAccount[account];
        return (st.deposit, st.seq0);
    }

    // =========================================================================
    // Layer 1 + 2 + 3: Single-Tx Compact Aggregated Batch Execution
    // =========================================================================

    /// @notice Canonical compact UserOp hash bound to `(sender, nonce, callData, gas params, entryPoint, chainId)`.
    function getCompactUserOpHash(
        address sender,
        uint256 nonce,
        bytes32 callDataHash,
        uint32 callGasLimit,
        uint32 preVerificationGas,
        uint64 maxPriorityFeePerGas,
        uint64 maxFeePerGas
    ) public view returns (bytes32) {
        return keccak256(
            abi.encode(
                COMPACT_OP_TYPEHASH,
                sender,
                nonce,
                callDataHash,
                callGasLimit,
                preVerificationGas,
                maxPriorityFeePerGas,
                maxFeePerGas,
                address(this),
                block.chainid
            )
        );
    }

    /// @notice Single-transaction compact aggregated execution combining Layers 1, 2, and 3.
    /// @dev Decodes compact binary records, reads `fastCredential[aggregator][sender]` (1 SLOAD/op, skipping
    /// `validateUserOp`), verifies the single aggregate proof before executing any op, then executes directly
    /// in-loop via `call()` without `this.innerHandleOp` self-calls.
    function handleCompactAggregatedOps(
        CompactBatchHeader calldata header,
        IClaimAggregator aggregator,
        bytes calldata compactOps,
        bytes calldata proof,
        address payable beneficiary
    ) external nonReentrant {
        require(beneficiary != address(0), InvalidBeneficiary(beneficiary));
        require(address(aggregator) != address(0), InvalidCompactBatch());

        uint256 gasPrice = _effectiveGasPrice(header.maxFeePerGas, header.maxPriorityFeePerGas);
        (DecodedOp[] memory ops, AuthenticatedClaim[] memory claims) =
            _decodeAndPrepareCompactOps(header, address(aggregator), compactOps, gasPrice, true, new bytes32[](0));

        // Verify the single group proof BEFORE any execution.
        aggregator.validateClaims(claims, proof);

        bytes32 batchHash = keccak256(abi.encode(address(aggregator), claims));
        (uint256 collected, uint256 successBitmap, uint256 skippedBitmap) =
            _executeCompactOps(header, address(aggregator), compactOps, ops, gasPrice, false);

        if (collected != 0) {
            (bool paid,) = beneficiary.call{value: collected}("");
            require(paid, BeneficiaryTransferFailed());
        }

        emit CompactBatchExecuted(address(aggregator), batchHash, uint32(ops.length), successBitmap, skippedBitmap);
    }

    // =========================================================================
    // Layer 4: Two-Phase Multi-Tx Proof Amortization
    // =========================================================================

    /// @notice Phase 1A (works with unmodified Stylus WASM aggregate verifier up to `N = 256` claims):
    /// Verifies ONE aggregate proof over `claims[]` (only `64 * N` bytes, zero `callData` or execution!) and commits
    /// `ceil(N / chunkSize)` chunk hashes into `approvedChunks` for independent Phase 2 execution transactions.
    function verifyAndCommitClaimChunks(
        IClaimAggregator aggregator,
        AuthenticatedClaim[] calldata claims,
        uint32 chunkSize,
        uint48 validUntil,
        bytes calldata proof
    ) external nonReentrant returns (bytes32[] memory chunkHashes) {
        uint256 total = claims.length;
        require(
            address(aggregator) != address(0) && total != 0 && chunkSize != 0 && validUntil >= block.timestamp,
            InvalidChunkParameters()
        );

        // Authenticate the entire batch of N claims with a single proof verification.
        aggregator.validateClaims(claims, proof);

        uint256 chunkCount = (total + chunkSize - 1) / chunkSize;
        chunkHashes = new bytes32[](chunkCount);

        for (uint256 c; c < chunkCount; ++c) {
            uint256 start = c * chunkSize;
            uint256 end = start + chunkSize;
            if (end > total) end = total;

            bytes32 chunkHash = _hashClaimSliceCalldata(claims, start, end);
            require(approvedChunks[address(aggregator)][chunkHash] == 0, ChunkAlreadyApproved(chunkHash));
            approvedChunks[address(aggregator)][chunkHash] = validUntil;
            chunkHashes[c] = chunkHash;
        }

        emit ClaimChunksCommitted(address(aggregator), chunkCount, validUntil);
    }

    /// @notice Phase 1B (for pre-hashed chunk-root aggregators, unlocking `N = 1,024+` ops in one proof):
    /// Verifies ONE proof over `32 * K` bytes of chunk hashes and commits them to `approvedChunks`.
    function verifyAndCommitChunkRoots(
        IChunkRootAggregator aggregator,
        bytes32[] calldata chunkHashes,
        uint48 validUntil,
        bytes calldata proof
    ) external nonReentrant {
        uint256 chunkCount = chunkHashes.length;
        require(
            address(aggregator) != address(0) && chunkCount != 0 && validUntil >= block.timestamp,
            InvalidChunkParameters()
        );

        aggregator.validateChunkRoots(chunkHashes, proof);

        for (uint256 c; c < chunkCount; ++c) {
            bytes32 h = chunkHashes[c];
            require(h != bytes32(0), InvalidChunkParameters());
            require(approvedChunks[address(aggregator)][h] == 0, ChunkAlreadyApproved(h));
            approvedChunks[address(aggregator)][h] = validUntil;
        }

        emit ClaimChunksCommitted(address(aggregator), chunkCount, validUntil);
    }

    /// @notice Phase 2: Executes one pre-verified chunk of compact ops with ZERO signatures and ZERO proof bytes.
    /// @dev Reconstructs the chunk's `AuthenticatedClaim[]` hash in memory, verifies & deletes `approvedChunks[agg][h]`
    /// (preventing replay and earning SSTORE refund), then executes each op. If an individual op's active credential,
    /// nonce, or deposit changed between Phase 1 and Phase 2, ONLY that op is skipped (`skippedBitmap`) — preventing
    /// any single account from DoS-ing the rest of the chunk!
    /// @param expectedCredentials Optional override array (pass empty `[]` in the common case where no account rotated
    /// between Phase 1 and Phase 2; pass `expectedCredentials[i]` if account `i` rotated mid-flight so the chunk hash
    /// still matches Phase 1 and account `i` is cleanly skipped).
    function executeClaimChunk(
        CompactBatchHeader calldata header,
        address aggregator,
        bytes calldata compactOps,
        bytes32[] calldata expectedCredentials,
        address payable beneficiary
    ) external nonReentrant {
        require(beneficiary != address(0), InvalidBeneficiary(beneficiary));
        require(aggregator != address(0), InvalidCompactBatch());

        uint256 gasPrice = _effectiveGasPrice(header.maxFeePerGas, header.maxPriorityFeePerGas);
        (DecodedOp[] memory ops, AuthenticatedClaim[] memory claims) =
            _decodeAndPrepareCompactOps(header, aggregator, compactOps, gasPrice, false, expectedCredentials);

        bytes32 chunkHash = _hashClaimsMemory(claims);
        uint48 validUntil = approvedChunks[aggregator][chunkHash];
        require(validUntil != 0 && validUntil >= block.timestamp, ChunkNotApprovedOrExpired(chunkHash));

        // Consume chunk atomically before executing any external call (prevents replay + reclaims storage refund).
        delete approvedChunks[aggregator][chunkHash];

        (uint256 collected, uint256 successBitmap, uint256 skippedBitmap) =
            _executeCompactOps(header, aggregator, compactOps, ops, gasPrice, true);

        if (collected != 0) {
            (bool paid,) = beneficiary.call{value: collected}("");
            require(paid, BeneficiaryTransferFailed());
        }

        emit CompactBatchExecuted(aggregator, chunkHash, uint32(ops.length), successBitmap, skippedBitmap);
    }

    /// @notice Helper view for off-chain bundlers / provers to compute the exact chunk hash for a claim slice.
    function computeChunkHash(AuthenticatedClaim[] calldata claims) external pure returns (bytes32) {
        return _hashClaimSliceCalldata(claims, 0, claims.length);
    }

    // =========================================================================
    // Internal Compact Decoder & Fast-Path Executor
    // =========================================================================

    function _effectiveGasPrice(uint64 maxFeePerGas, uint64 maxPriorityFeePerGas) internal view returns (uint256) {
        uint256 prio = uint256(maxPriorityFeePerGas);
        uint256 maxFee = uint256(maxFeePerGas);
        uint256 basePlusPrio = block.basefee + prio;
        return maxFee < basePlusPrio ? maxFee : basePlusPrio;
    }

    function _decodeAndPrepareCompactOps(
        CompactBatchHeader calldata header,
        address aggregator,
        bytes calldata compactOps,
        uint256 gasPrice,
        bool strictChecks,
        bytes32[] memory expectedCredentials
    ) internal view returns (DecodedOp[] memory ops, AuthenticatedClaim[] memory claims) {
        uint256 len = compactOps.length;
        require(len >= 2, InvalidCompactBatch());

        // First 2 bytes: big-endian uint16 opCount (supports up to 65,535; bitmap covers first 256 per chunk).
        uint256 count = (uint256(uint8(compactOps[0])) << 8) | uint256(uint8(compactOps[1]));
        require(count != 0 && count <= 256, InvalidCompactBatch());
        if (expectedCredentials.length != 0) {
            require(expectedCredentials.length == count, InvalidCompactBatch());
        }

        ops = new DecodedOp[](count);
        claims = new AuthenticatedClaim[](count);

        uint256 cursor = 2;
        uint256 baseCdOffset;
        assembly ("memory-safe") {
            baseCdOffset := compactOps.offset
        }

        for (uint256 i; i < count; ++i) {
            require(cursor + 23 <= len, InvalidCompactRecord());
            uint8 flags = uint8(compactOps[cursor]);
            require((flags & OP_FLAG_FAST_REGISTRY) != 0, InvalidCompactRecord());

            address sender;
            assembly ("memory-safe") {
                sender := shr(96, calldataload(add(baseCdOffset, add(cursor, 1))))
            }
            cursor += 21;

            FastAccountState storage st = fastAccount[sender];
            uint192 dep = st.deposit;
            uint64 currentSeq = st.seq0;

            uint256 nonce;
            bool nonceOk;
            if ((flags & OP_FLAG_CUSTOM_NONCE) != 0) {
                require(cursor + 32 <= len, InvalidCompactRecord());
                assembly ("memory-safe") {
                    nonce := calldataload(add(baseCdOffset, cursor))
                }
                cursor += 32;
                nonceOk = (nonce >> 64) == 0 && uint64(nonce) == currentSeq;
            } else {
                nonce = uint256(currentSeq);
                nonceOk = true;
            }

            uint32 callGasLimit = header.defaultCallGasLimit;
            if ((flags & OP_FLAG_CUSTOM_CALL_GAS) != 0) {
                require(cursor + 4 <= len, InvalidCompactRecord());
                assembly ("memory-safe") {
                    callGasLimit := shr(224, calldataload(add(baseCdOffset, cursor)))
                }
                cursor += 4;
            }

            uint32 pvg = header.defaultPreVerificationGas;
            if ((flags & OP_FLAG_CUSTOM_PVG) != 0) {
                require(cursor + 4 <= len, InvalidCompactRecord());
                assembly ("memory-safe") {
                    pvg := shr(224, calldataload(add(baseCdOffset, cursor)))
                }
                cursor += 4;
            }

            require(cursor + 2 <= len, InvalidCompactRecord());
            uint256 cdLen = (uint256(uint8(compactOps[cursor])) << 8) | uint256(uint8(compactOps[cursor + 1]));
            cursor += 2;
            require(cursor + cdLen <= len, InvalidCompactRecord());
            uint256 cdOffset = cursor;
            cursor += cdLen;

            bytes32 callDataHash;
            assembly ("memory-safe") {
                let ptr := mload(0x40)
                calldatacopy(ptr, add(baseCdOffset, cdOffset), cdLen)
                callDataHash := keccak256(ptr, cdLen)
            }

            bytes32 opHash = getCompactUserOpHash(
                sender, nonce, callDataHash, callGasLimit, pvg, header.maxPriorityFeePerGas, header.maxFeePerGas
            );

            // Layer 2: Single SLOAD reads active registered credential for (aggregator, sender).
            bytes32 activeCred = fastCredential[aggregator][sender];
            bytes32 claimCred = expectedCredentials.length != 0 ? expectedCredentials[i] : activeCred;
            uint256 maxCost = (uint256(callGasLimit) + uint256(pvg) + 15_000) * gasPrice;

            bool eligible = true;
            if (strictChecks) {
                require(activeCred != bytes32(0), FastCredentialNotRegistered(i, sender));
                require(nonceOk, InvalidFastNonce(i, sender));
                require(uint256(dep) >= maxCost, InsufficientFastDeposit(i, sender));
            } else {
                if (activeCred == bytes32(0) || activeCred != claimCred || !nonceOk || uint256(dep) < maxCost) {
                    eligible = false;
                }
            }

            ops[i] = DecodedOp({
                flags: flags,
                sender: sender,
                nonce: nonce,
                callGasLimit: callGasLimit,
                preVerificationGas: pvg,
                cdOffset: cdOffset,
                cdLen: cdLen,
                opHash: opHash,
                credential: claimCred,
                maxCost: maxCost,
                eligible: eligible
            });
            claims[i] = AuthenticatedClaim({credential: claimCred, userOpHash: opHash});
        }

        require(cursor == len, InvalidCompactRecord());
    }

    function _executeCompactOps(
        CompactBatchHeader calldata header,
        address aggregator,
        bytes calldata compactOps,
        DecodedOp[] memory ops,
        uint256 gasPrice,
        bool allowSkip
    ) internal returns (uint256 totalCollected, uint256 successBitmap, uint256 skippedBitmap) {
        uint256 count = ops.length;
        bool emitPerOp = (header.batchFlags & BATCH_FLAG_EMIT_PER_OP_EVENTS) != 0;

        uint256 baseCdOffset;
        assembly ("memory-safe") {
            baseCdOffset := compactOps.offset
        }

        for (uint256 i; i < count; ++i) {
            DecodedOp memory op = ops[i];
            FastAccountState storage st = fastAccount[op.sender];

            // Re-verify live state in case an earlier op in the same chunk belonged to the same sender or rotated keys.
            uint192 dep = st.deposit;
            uint64 currentSeq = st.seq0;
            bool liveValid = op.eligible && fastCredential[aggregator][op.sender] == op.credential
                && uint64(op.nonce) == currentSeq && uint256(dep) >= op.maxCost;

            if (!liveValid) {
                if (allowSkip) {
                    skippedBitmap |= (uint256(1) << i);
                    continue;
                }
                if (fastCredential[aggregator][op.sender] != op.credential) {
                    revert FastCredentialNotRegistered(i, op.sender);
                }
                if (uint64(op.nonce) != currentSeq) {
                    revert InvalidFastNonce(i, op.sender);
                }
                revert InsufficientFastDeposit(i, op.sender);
            }

            // Layer 3: Direct in-loop `call()` without `this.innerHandleOp` self-call.
            uint256 preGas = gasleft();
            bool callSuccess;
            address sender = op.sender;
            uint256 callGas = op.callGasLimit;
            uint256 cdOff = op.cdOffset;
            uint256 cdLen = op.cdLen;
            assembly ("memory-safe") {
                let ptr := mload(0x40)
                calldatacopy(ptr, add(baseCdOffset, cdOff), cdLen)
                callSuccess := call(callGas, sender, 0, ptr, cdLen, 0, 0)
            }
            uint256 execGasUsed;
            unchecked {
                execGasUsed = preGas - gasleft();
            }

            uint256 actualCost = (execGasUsed + uint256(op.preVerificationGas) + 6_500) * gasPrice;
            if (actualCost > op.maxCost) actualCost = op.maxCost;

            // Single-slot packed update: deduct gas + increment seq0 in ONE SSTORE!
            unchecked {
                // Re-read deposit in case the account itself called depositFast/withdrawFast during execution.
                uint192 liveDep = st.deposit;
                uint192 charge = actualCost > liveDep ? liveDep : uint192(actualCost);
                st.deposit = liveDep - charge;
                st.seq0 = currentSeq + 1;
                totalCollected += charge;
            }

            if (callSuccess) {
                successBitmap |= (uint256(1) << i);
            }
            if (emitPerOp) {
                emit CompactOpExecuted(op.sender, op.nonce, callSuccess, actualCost);
            }
        }
    }

    function _hashClaimSliceCalldata(AuthenticatedClaim[] calldata claims, uint256 start, uint256 end)
        internal
        pure
        returns (bytes32 h)
    {
        uint256 count = end - start;
        bytes memory buf = new bytes(count * 64);
        for (uint256 i; i < count; ++i) {
            bytes32 cred = claims[start + i].credential;
            bytes32 opHash = claims[start + i].userOpHash;
            assembly ("memory-safe") {
                let dst := add(add(buf, 32), mul(i, 64))
                mstore(dst, cred)
                mstore(add(dst, 32), opHash)
            }
        }
        h = keccak256(buf);
    }

    function _hashClaimsMemory(AuthenticatedClaim[] memory claims) internal pure returns (bytes32 h) {
        uint256 count = claims.length;
        bytes memory buf = new bytes(count * 64);
        for (uint256 i; i < count; ++i) {
            bytes32 cred = claims[i].credential;
            bytes32 opHash = claims[i].userOpHash;
            assembly ("memory-safe") {
                let dst := add(add(buf, 32), mul(i, 64))
                mstore(dst, cred)
                mstore(add(dst, 32), opHash)
            }
        }
        h = keccak256(buf);
    }
}
