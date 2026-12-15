// SPDX-License-Identifier: GPL-3.0
pragma solidity ^0.8.28;

import {EntryPoint} from "account-abstraction/core/EntryPoint.sol";
import {AuthenticatedClaim, IClaimAggregator} from "../interfaces/IClaimAggregator.sol";

/// @notice Optional aggregator interface for pre-hashed multi-chunk roots (unlocks N = 1,024+ in one proof).
interface IChunkRootAggregator {
    function validateChunkRoots(bytes32[] calldata chunkHashes, bytes calldata proof) external view;
}

/// @notice Redesigned EntryPoint v0.9 extension supporting BOTH symmetric Path C (`handleCompactDirectOps`)
/// and Path D (`handleCompactAggregatedOps` + Layer 4 two-phase `verifyAndCommitClaimChunks`/`executeClaimChunk`)
/// for the finalized 36-byte `ethereum/lean-sphincs` (commit `164608f`) public key format:
/// - Layer 1: Compact binary batch wire format (`~127–187 B/op` for unmodified Kernel `execute`, vs `649 B/op` ABI).
/// - Layer 2: EntryPoint-native 36-byte credential registry (`fastCredential[authority][sender]`) that skips
///            `validateUserOp` and all cross-contract validation hops for opted-in steady-state accounts.
/// - Layer 3: Single-slot packed `(uint192 deposit | uint64 seq0)`, direct in-loop `call()` (eliminating
///            `this.innerHandleOp` self-calls when paymaster is absent), and single `CompactBatchExecuted` event.
/// - Layer 4: Decoupled two-phase multi-tx proof amortization (`verifyAndCommitClaimChunks` / `verifyAndCommitChunkRoots`
///            followed by `K` signature-free `executeClaimChunk` txs with per-op no-DoS skip on mid-flight key change).
contract EntryPointCompactChunkAgg is EntryPoint {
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

    /// @dev 2-slot registered 36-byte public key for the validation-skip fast path.
    struct FastCredential {
        bytes32 pkWord0;
        bytes4 pkTail;
        bool registered;
    }

    /// @dev Layer 2: Registered 36-byte credential for `(aggregator, account)` (`registered == true` opts in).
    mapping(address aggregator => mapping(address account => FastCredential)) public fastCredential;

    /// @dev Layer 3: Single-slot packed `(uint192 deposit | uint64 seq0)` for common `nonceKey == 0` fast ops.
    mapping(address account => FastAccountState) public fastAccount;

    /// @dev Layer 4: Approved claim-chunk hashes (`keccak256(abi.encodePacked(chunkClaims68))`) with `validUntil`.
    mapping(address aggregator => mapping(bytes32 chunkHash => uint48 validUntil)) public approvedChunks;

    /// @dev Transient counter incremented on `setFastCredential` so `_executeCompactOps` can skip redundant
    /// `fastCredential` re-reads when no earlier op in the batch mutated any credential.
    /// @notice Transient mutation counter bumped on `setFastCredential`, `depositFast`, or `withdrawFast`
    /// so `_executeCompactOpsFlat` can skip both post-call `sload(stSlot)` and per-op credential re-reads
    /// whenever no mid-batch mutation occurred.
    uint256 private transient _fastMutationCount;

    error InvalidCompactBatch();
    error InvalidCompactRecord();
    error InvalidDirectSignature(uint256 opIndex, address sender);
    error FastCredentialNotRegistered(uint256 opIndex, address sender);
    error InsufficientFastDeposit(uint256 opIndex, address sender);
    error InvalidFastNonce(uint256 opIndex, address sender);
    error InvalidChunkParameters();
    error ChunkAlreadyApproved(bytes32 chunkHash);
    error ChunkNotApprovedOrExpired(bytes32 chunkHash);
    error BeneficiaryTransferFailed();

    bytes32 private constant LEAN_SPHINCS_USER_OP_TYPEHASH =
        keccak256("LeanSphincsUserOperationV2(bytes32 userOpHash)");
    bytes4 private constant LEAN_SPHINCS_VERIFY_SELECTOR = 0xf2fd7e98; // verify(bytes32,bytes32,bytes32,bytes32,bytes)
    uint256 private constant LEAN_SPHINCS_SIG_SIZE = 5646;

    event FastCredentialSet(address indexed account, address indexed aggregator, bytes32 pkWord0, bytes4 pkTail);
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

    /// @notice Opts `msg.sender` into (or updates / revokes via `(0, 0)`) the validation-skip fast path
    /// for `aggregator`. Only callable by the account itself (e.g., via self-call during setup or key rotation).
    function setFastCredential(address aggregator, bytes32 pkWord0, bytes4 pkTail) external {
        require(aggregator != address(0), InvalidCompactBatch());
        bool isActive = (pkWord0 != bytes32(0) || pkTail != bytes4(0));
        fastCredential[aggregator][msg.sender] =
            FastCredential({pkWord0: pkWord0, pkTail: pkTail, registered: isActive});
        unchecked {
            ++_fastMutationCount;
        }
        emit FastCredentialSet(msg.sender, aggregator, pkWord0, pkTail);
    }

    /// @notice Deposits ETH into `account`'s single-slot packed `(deposit, seq0)` balance.
    function depositFast(address account) external payable {
        require(account != address(0) && msg.value <= type(uint192).max, InvalidCompactBatch());
        FastAccountState storage st = fastAccount[account];
        uint192 nextDeposit = st.deposit + uint192(msg.value);
        st.deposit = nextDeposit;
        unchecked {
            ++_fastMutationCount;
        }
        emit FastDeposited(account, nextDeposit);
    }

    /// @notice Withdraws ETH from `msg.sender`'s packed fast deposit.
    function withdrawFast(address payable to, uint192 amount) external {
        require(to != address(0), InvalidBeneficiary(to));
        FastAccountState storage st = fastAccount[msg.sender];
        require(st.deposit >= amount, InsufficientFastDeposit(0, msg.sender));
        unchecked {
            st.deposit -= amount;
            ++_fastMutationCount;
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
    ) public view returns (bytes32 h) {
        bytes32 typeHash = COMPACT_OP_TYPEHASH;
        assembly ("memory-safe") {
            let p := mload(0x40)
            mstore(p, typeHash)
            mstore(add(p, 0x20), and(sender, 0xffffffffffffffffffffffffffffffffffffffff))
            mstore(add(p, 0x40), nonce)
            mstore(add(p, 0x60), callDataHash)
            mstore(add(p, 0x80), and(callGasLimit, 0xffffffff))
            mstore(add(p, 0xa0), and(preVerificationGas, 0xffffffff))
            mstore(add(p, 0xc0), and(maxPriorityFeePerGas, 0xffffffffffffffff))
            mstore(add(p, 0xe0), and(maxFeePerGas, 0xffffffffffffffff))
            mstore(add(p, 0x100), address())
            mstore(add(p, 0x120), chainid())
            h := keccak256(p, 0x140)
        }
    }

    uint8 public constant COMPACT_MODE_AGGREGATED = 0;
    uint8 public constant COMPACT_MODE_DIRECT = 1;
    uint8 public constant COMPACT_MODE_APPROVED_CHUNK = 2;

    /// @notice Unified symmetric compact batch entrypoint supporting ALL THREE compact execution modes on the
    /// exact same compact wire format, 36-byte `fastCredential` registry, `getCompactUserOpHash` digest,
    /// single-slot `(deposit, seq0)` accounting, direct `call()` execution, fee settlement, and event path:
    /// - `mode == 0` (`COMPACT_MODE_AGGREGATED`, Path D): verifies 1 aggregate proof via `IClaimAggregator(authority)`.
    /// - `mode == 1` (`COMPACT_MODE_DIRECT`, Path C): verifies N real 5,646-byte signatures via `ILeanSphincs(authority)`.
    /// - `mode == 2` (`COMPACT_MODE_APPROVED_CHUNK`, Layer 4 Phase 2): executes a pre-approved claim chunk (`authData = expectedCredentials`).
    function handleCompactBatch(
        CompactBatchHeader calldata header,
        address authority,
        bytes calldata compactOps,
        bytes calldata authData,
        address payable beneficiary,
        uint8 mode
    ) external nonReentrant {
        require(beneficiary != address(0), InvalidBeneficiary(beneficiary));
        require(authority != address(0) && mode <= 2, InvalidCompactBatch());

        uint256 aOff;
        uint256 aLen;
        assembly ("memory-safe") {
            aOff := authData.offset
            aLen := authData.length
        }

        uint256 gasPrice = _effectiveGasPrice(header.maxFeePerGas, header.maxPriorityFeePerGas);
        bool isChunk = (mode == COMPACT_MODE_APPROVED_CHUNK);
        uint256 count;
        uint256 callBuf;
        uint256 claimsBase;
        uint256 opsBase;
        uint256 firstPackedState;
        (count, callBuf, claimsBase, opsBase, firstPackedState) = _decodeAndPrepareCompactOpsFlat(
            header, authority, compactOps, gasPrice, !isChunk, isChunk ? aOff : 0, isChunk ? aLen : 0
        );

        bytes32 batchHash;
        if (isChunk) {
            batchHash = _hashFlatClaims(claimsBase, count);
            uint48 validUntil = approvedChunks[authority][batchHash];
            require(validUntil != 0 && validUntil >= block.timestamp, ChunkNotApprovedOrExpired(batchHash));
            delete approvedChunks[authority][batchHash];
        } else {
            if (mode == COMPACT_MODE_DIRECT) {
                _verifyDirectSignaturesFlat(authority, opsBase, claimsBase, count, aOff, aLen);
            } else {
                bytes4 validateSel = IClaimAggregator.validateClaims.selector;
                assembly ("memory-safe") {
                    let claimsBytes := mul(count, 96)
                    let paddedPr := and(add(aLen, 31), not(31))
                    mstore(callBuf, validateSel)
                    mstore(add(callBuf, 0x04), 0x40)
                    mstore(add(callBuf, 0x24), add(0x60, claimsBytes))
                    mstore(add(callBuf, 0x44), count)
                    let prLenPos := add(claimsBase, claimsBytes)
                    mstore(prLenPos, aLen)
                    let prDst := add(prLenPos, 0x20)
                    let prRem := and(aLen, 31)
                    if prRem { mstore(add(prDst, sub(aLen, prRem)), 0) }
                    calldatacopy(prDst, aOff, aLen)
                    let ok := staticcall(gas(), authority, callBuf, add(add(0x84, claimsBytes), paddedPr), 0, 0)
                    if iszero(ok) {
                        returndatacopy(0, 0, returndatasize())
                        revert(0, returndatasize())
                    }
                }
            }
            bytes32 claimsHash = _hashFlatClaims(claimsBase, count);
            assembly ("memory-safe") {
                mstore(0x00, shl(96, authority))
                mstore(0x14, claimsHash)
                batchHash := keccak256(0x00, 0x34)
            }
        }

        (uint256 collected, uint256 successBitmap, uint256 skippedBitmap) =
            _executeCompactOpsFlat(header, authority, opsBase, claimsBase, count, gasPrice, isChunk, firstPackedState);

        if (collected != 0) {
            (bool paid,) = beneficiary.call{value: collected}("");
            require(paid, BeneficiaryTransferFailed());
        }

        emit CompactBatchExecuted(authority, batchHash, uint32(count), successBitmap, skippedBitmap);
    }

    function _verifyDirectSignaturesFlat(
        address directVerifier,
        uint256 opsBase,
        uint256 claimsBase,
        uint256 count,
        uint256 sigBase,
        uint256 sigBytesLen
    ) internal view {
        require(sigBytesLen == count * LEAN_SPHINCS_SIG_SIZE, InvalidCompactBatch());

        bytes32 typeHash = LEAN_SPHINCS_USER_OP_TYPEHASH;
        bytes4 verifySel = LEAN_SPHINCS_VERIFY_SELECTOR;
        for (uint256 i; i < count; ++i) {
            bool ok;
            address sender;
            assembly ("memory-safe") {
                let opPtr := add(opsBase, shl(7, i))
                sender := mload(opPtr)
                let cPtr := add(claimsBase, mul(i, 96))
                let w0 := mload(cPtr)
                let tail := mload(add(cPtr, 32))
                let opHash := mload(add(cPtr, 64))
                mstore(0x00, typeHash)
                mstore(0x20, opHash)
                let digest := keccak256(0x00, 0x40)

                let mask18 := 0xffffffffffffffffffffffffffffffffffff0000000000000000000000000000
                let pWord := and(w0, mask18)
                let rootWord := or(shl(144, w0), shr(112, tail))

                let ptr := mload(0x40)
                mstore(ptr, verifySel)
                mstore(add(ptr, 0x04), pWord)
                mstore(add(ptr, 0x24), rootWord)
                mstore(add(ptr, 0x44), digest)
                mstore(add(ptr, 0x64), 0)
                mstore(add(ptr, 0x84), 0xa0)
                mstore(add(ptr, 0xa4), 5646)
                mstore(add(ptr, 0x16c4), 0)
                calldatacopy(add(ptr, 0xc4), add(sigBase, mul(i, 5646)), 5646)

                let callOk := staticcall(gas(), directVerifier, ptr, 0x16e4, 0x00, 0x20)
                ok := and(and(callOk, iszero(lt(returndatasize(), 0x20))), eq(mload(0x00), 1))
            }
            if (!ok) revert InvalidDirectSignature(i, sender);
        }
    }

    // =========================================================================
    // Layer 4: Two-Phase Multi-Tx Proof Amortization
    // =========================================================================

    /// @notice Phase 1A: Verifies ONE aggregate proof over `claims[]` (zero `callData` or execution!) and commits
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

    /// @notice Phase 1B: Verifies ONE proof over `32 * K` bytes of chunk hashes and commits them to `approvedChunks`.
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

    function _decodeAndPrepareCompactOpsFlat(
        CompactBatchHeader calldata header,
        address aggregator,
        bytes calldata compactOps,
        uint256 gasPrice,
        bool strictChecks,
        uint256 expOff,
        uint256 expLen
    )
        internal
        view
        returns (uint256 count, uint256 callBuf, uint256 claimsBase, uint256 opsBase, uint256 firstPackedState)
    {
        uint256 len = compactOps.length;
        require(len >= 2, InvalidCompactBatch());

        assembly ("memory-safe") {
            count := shr(240, calldataload(compactOps.offset))
        }
        require(count != 0 && count <= 256, InvalidCompactBatch());
        if (expLen != 0) {
            require(expLen == count * 36, InvalidCompactBatch());
        }

        uint256 cursor = 2;
        uint256 baseCdOffset;
        uint256 hashBuf;
        bytes32 typeHash = COMPACT_OP_TYPEHASH;
        uint64 hdrMaxPrio = header.maxPriorityFeePerGas;
        uint64 hdrMaxFee = header.maxFeePerGas;
        uint32 defaultCallGas = header.defaultCallGasLimit;
        uint32 defaultPvg = header.defaultPreVerificationGas;
        uint256 defaultMaxCost = (uint256(defaultCallGas) + uint256(defaultPvg) + 15_000) * gasPrice;
        assembly ("memory-safe") {
            baseCdOffset := compactOps.offset
            opsBase := mload(0x40)
            callBuf := add(opsBase, shl(7, count))
            claimsBase := add(callBuf, 0x64)
            hashBuf := add(claimsBase, mul(count, 96))
            mstore(0x40, add(hashBuf, 0x140))
            mstore(hashBuf, typeHash)
            mstore(add(hashBuf, 0xc0), and(hdrMaxPrio, 0xffffffffffffffff))
            mstore(add(hashBuf, 0xe0), and(hdrMaxFee, 0xffffffffffffffff))
            mstore(add(hashBuf, 0x100), address())
            mstore(add(hashBuf, 0x120), chainid())
        }

        uint256 cPtr = claimsBase;
        uint256 oPtr = opsBase;
        uint256 credOuterSlot;
        uint256 fastAccMapSlot;
        assembly ("memory-safe") {
            mstore(0x00, aggregator)
            mstore(0x20, fastCredential.slot)
            credOuterSlot := keccak256(0x00, 0x40)
            fastAccMapSlot := fastAccount.slot
        }

        for (uint256 i; i < count;) {
            uint8 flags;
            address sender;
            assembly ("memory-safe") {
                let recStart := add(baseCdOffset, cursor)
                let w := calldataload(recStart)
                flags := shr(248, w)
                sender := and(shr(88, w), 0xffffffffffffffffffffffffffffffffffffffff)
            }
            unchecked {
                if (cursor + 23 > len || (flags & OP_FLAG_FAST_REGISTRY) == 0) revert InvalidCompactRecord();
                cursor += 21;
            }

            uint256 stSlot;
            uint256 packedState;
            bytes32 activeW0;
            bytes4 activeTail;
            bool activeReg;
            assembly ("memory-safe") {
                mstore(0x00, sender)
                mstore(0x20, fastAccMapSlot)
                stSlot := keccak256(0x00, 0x40)
                packedState := sload(stSlot)
                mstore(0x20, credOuterSlot)
                let cSlot := keccak256(0x00, 0x40)
                activeW0 := sload(cSlot)
                let slot1 := sload(add(cSlot, 1))
                activeTail := shl(224, slot1)
                activeReg := iszero(iszero(and(shr(32, slot1), 0xff)))
            }
            if (i == 0) firstPackedState = packedState;
            uint192 dep = uint192(packedState);
            uint64 currentSeq = uint64(packedState >> 192);

            uint256 nonce = uint256(currentSeq);
            bool nonceOk = true;
            uint32 callGasLimit = defaultCallGas;
            uint32 pvg = defaultPvg;
            uint256 maxCost = defaultMaxCost;
            unchecked {
                if ((flags & (OP_FLAG_CUSTOM_NONCE | OP_FLAG_CUSTOM_CALL_GAS | OP_FLAG_CUSTOM_PVG)) != 0) {
                    if ((flags & OP_FLAG_CUSTOM_NONCE) != 0) {
                        if (cursor + 32 > len) revert InvalidCompactRecord();
                        assembly ("memory-safe") {
                            nonce := calldataload(add(baseCdOffset, cursor))
                        }
                        cursor += 32;
                        nonceOk = (nonce >> 64) == 0 && uint64(nonce) == currentSeq;
                    }
                    if ((flags & OP_FLAG_CUSTOM_CALL_GAS) != 0) {
                        if (cursor + 4 > len) revert InvalidCompactRecord();
                        assembly ("memory-safe") {
                            callGasLimit := shr(224, calldataload(add(baseCdOffset, cursor)))
                        }
                        cursor += 4;
                    }
                    if ((flags & OP_FLAG_CUSTOM_PVG) != 0) {
                        if (cursor + 4 > len) revert InvalidCompactRecord();
                        assembly ("memory-safe") {
                            pvg := shr(224, calldataload(add(baseCdOffset, cursor)))
                        }
                        cursor += 4;
                    }
                    maxCost = (uint256(callGasLimit) + uint256(pvg) + 15_000) * gasPrice;
                }
            }

            uint256 cdLen;
            assembly ("memory-safe") {
                cdLen := shr(240, calldataload(add(baseCdOffset, cursor)))
            }
            uint256 absCdOff;
            unchecked {
                if (cursor + 2 > len || cursor + 2 + cdLen > len) revert InvalidCompactRecord();
                uint256 cdOffset = cursor + 2;
                absCdOff = baseCdOffset + cdOffset;
                cursor = cdOffset + cdLen;
            }

            bytes32 opHash;
            assembly ("memory-safe") {
                let ptr := mload(0x40)
                calldatacopy(ptr, absCdOff, cdLen)
                let callDataHash := keccak256(ptr, cdLen)
                mstore(add(hashBuf, 0x20), sender)
                mstore(add(hashBuf, 0x40), nonce)
                mstore(add(hashBuf, 0x60), callDataHash)
                mstore(add(hashBuf, 0x80), and(callGasLimit, 0xffffffff))
                mstore(add(hashBuf, 0xa0), and(pvg, 0xffffffff))
                opHash := keccak256(hashBuf, 0x140)
            }

            bytes32 claimW0 = activeW0;
            bytes4 claimTail = activeTail;
            if (expLen != 0) {
                assembly ("memory-safe") {
                    let p := add(expOff, mul(i, 36))
                    claimW0 := calldataload(p)
                    claimTail := and(
                        calldataload(add(p, 32)),
                        0xffffffff00000000000000000000000000000000000000000000000000000000
                    )
                }
            }
            uint256 stSlotOrZero = stSlot;
            if (strictChecks) {
                require(activeReg, FastCredentialNotRegistered(i, sender));
                require(nonceOk, InvalidFastNonce(i, sender));
                require(uint256(dep) >= maxCost, InsufficientFastDeposit(i, sender));
            } else {
                if (!activeReg || activeW0 != claimW0 || activeTail != claimTail || !nonceOk || uint256(dep) < maxCost)
                {
                    stSlotOrZero = 0;
                }
            }

            assembly ("memory-safe") {
                mstore(cPtr, claimW0)
                mstore(add(cPtr, 32), claimTail)
                mstore(add(cPtr, 64), opHash)

                let meta :=
                    or(
                        or(and(nonce, 0xffffffffffffffff), shl(64, and(callGasLimit, 0xffffffff))),
                        or(
                            shl(96, add(and(pvg, 0xffffffff), 6500)),
                            or(shl(136, absCdOff), shl(168, cdLen))
                        )
                    )
                mstore(oPtr, sender)
                mstore(add(oPtr, 32), meta)
                mstore(add(oPtr, 64), maxCost)
                mstore(add(oPtr, 96), stSlotOrZero)
            }
            unchecked {
                cPtr += 96;
                oPtr += 128;
                ++i;
            }
        }

        require(cursor == len, InvalidCompactRecord());
        assembly ("memory-safe") {
            mstore(0x40, hashBuf)
        }
    }

    function _executeCompactOpsFlat(
        CompactBatchHeader calldata header,
        address aggregator,
        uint256 opsBase,
        uint256 claimsBase,
        uint256 count,
        uint256 gasPrice,
        bool allowSkip,
        uint256 firstPackedState
    ) internal returns (uint256 totalCollected, uint256 successBitmap, uint256 skippedBitmap) {
        bool emitPerOp = (header.batchFlags & BATCH_FLAG_EMIT_PER_OP_EVENTS) != 0;

        uint256 mutCount = _fastMutationCount;
        bool credDirty = allowSkip;
        uint256 oPtr = opsBase;
        for (uint256 i; i < count;) {
            address sender;
            uint256 stSlot;
            uint256 absCdOff;
            uint256 cdLen;
            uint256 callGas;
            uint256 nonce;
            uint256 maxCost;
            uint256 pvg;
            assembly ("memory-safe") {
                sender := mload(oPtr)
                let meta := mload(add(oPtr, 32))
                maxCost := mload(add(oPtr, 64))
                stSlot := mload(add(oPtr, 96))
                nonce := and(meta, 0xffffffffffffffff)
                callGas := and(shr(64, meta), 0xffffffff)
                pvg := and(shr(96, meta), 0xffffffffff)
                absCdOff := and(shr(136, meta), 0xffffffff)
                cdLen := shr(168, meta)
            }

            if (stSlot == 0) {
                skippedBitmap |= (uint256(1) << i);
                unchecked {
                    oPtr += 128;
                    ++i;
                }
                continue;
            }

            uint256 packedState;
            if (i == 0) {
                packedState = firstPackedState;
            } else {
                assembly ("memory-safe") {
                    packedState := sload(stSlot)
                }
            }
            uint192 dep = uint192(packedState);
            uint64 currentSeq = uint64(packedState >> 192);

            bool credMatches = true;
            if (credDirty) {
                FastCredential storage credSlot = fastCredential[aggregator][sender];
                assembly ("memory-safe") {
                    let cPtr := add(claimsBase, mul(i, 96))
                    let s1 := sload(add(credSlot.slot, 1))
                    credMatches :=
                        and(
                            and(iszero(iszero(and(shr(32, s1), 0xff))), eq(sload(credSlot.slot), mload(cPtr))),
                            eq(shl(224, s1), mload(add(cPtr, 32)))
                        )
                }
            }
            bool liveValid = credMatches && uint64(nonce) == currentSeq && uint256(dep) >= maxCost;

            if (!liveValid) {
                if (allowSkip) {
                    skippedBitmap |= (uint256(1) << i);
                    unchecked {
                        oPtr += 128;
                        ++i;
                    }
                    continue;
                }
                if (!credMatches) revert FastCredentialNotRegistered(i, sender);
                if (uint64(nonce) != currentSeq) revert InvalidFastNonce(i, sender);
                revert InsufficientFastDeposit(i, sender);
            }

            // Layer 3: Direct in-loop `call()` without `this.innerHandleOp` self-call.
            uint256 preGas = gasleft();
            bool callSuccess;
            assembly ("memory-safe") {
                let ptr := mload(0x40)
                calldatacopy(ptr, absCdOff, cdLen)
                callSuccess := call(callGas, sender, 0, ptr, cdLen, 0, 0)
            }

            uint256 actualCost;
            unchecked {
                uint256 execGasUsed = preGas - gasleft();
                actualCost = (execGasUsed + pvg) * gasPrice;
                if (actualCost > maxCost) actualCost = maxCost;

                uint192 liveDep = dep;
                uint256 newMut = _fastMutationCount;
                if (newMut != mutCount) {
                    mutCount = newMut;
                    credDirty = true;
                    uint256 postState;
                    assembly ("memory-safe") {
                        postState := sload(stSlot)
                    }
                    liveDep = uint192(postState);
                }
                uint192 charge = actualCost > liveDep ? liveDep : uint192(actualCost);
                uint256 nextPacked = (uint256(currentSeq + 1) << 192) | uint256(liveDep - charge);
                assembly ("memory-safe") {
                    sstore(stSlot, nextPacked)
                }
                totalCollected += charge;
            }

            assembly ("memory-safe") {
                successBitmap := or(successBitmap, shl(i, callSuccess))
            }
            if (emitPerOp) {
                emit CompactOpExecuted(sender, nonce, callSuccess, actualCost);
            }
            unchecked {
                oPtr += 128;
                ++i;
            }
        }
    }

    function _hashClaimSliceCalldata(AuthenticatedClaim[] calldata claims, uint256 start, uint256 end)
        internal
        pure
        returns (bytes32 h)
    {
        assembly ("memory-safe") {
            let count := sub(end, start)
            let p := mload(0x40)
            let dst := p
            let src := add(claims.offset, mul(start, 0x60))
            for { let i := 0 } lt(i, count) { i := add(i, 1) } {
                mstore(dst, calldataload(src))
                mstore(add(dst, 32), calldataload(add(src, 0x20)))
                mstore(add(dst, 36), calldataload(add(src, 0x40)))
                dst := add(dst, 68)
                src := add(src, 0x60)
            }
            h := keccak256(p, mul(count, 68))
        }
    }

    function _hashFlatClaims(uint256 claimsBase, uint256 count) internal pure returns (bytes32 h) {
        assembly ("memory-safe") {
            let p := mload(0x40)
            let dst := p
            let src := claimsBase
            let srcEnd := add(claimsBase, mul(count, 96))
            for {} lt(src, srcEnd) {
                src := add(src, 96)
                dst := add(dst, 68)
            } {
                mstore(dst, mload(src))
                mstore(add(dst, 32), mload(add(src, 32)))
                mstore(add(dst, 36), mload(add(src, 64)))
            }
            h := keccak256(p, sub(dst, p))
        }
    }
}
