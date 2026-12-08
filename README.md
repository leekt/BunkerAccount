# BunkerAccount

Minimal ERC-4337 (v0.9) + ERC-7821 smart account in **ECDSA Bunker Mode**: every ECDSA rotation consumes EntryPoint sequence `0` under the **incoming signer's** 2D nonce key—enforcing on-chain one-time ECDSA key admission without a per-key account storage mapping—while letting the user migrate later at the same account address to an **ERC-7913** credential (`verifier(20) || non-empty key`, e.g. a PQ verifier or any algorithm-agnostic `IERC7913SignatureVerifier`) without upgrading the implementation.

## Architecture & Wire Format (Wallet Integration)

### Shared Dual-Mode Base (`src/AccountBase.sol`)
Both `BunkerAccount` and `LeanSphincsAccount` inherit [`AccountBase`](src/AccountBase.sol) (`OnchainSignature` + `ERC7821` + `Initializable` + `UUPSUpgradeable`), which defines the dual authentication mode (`authMode()`):
- **`AuthMode.Primary`** (`postBunkerSigner.length == 0`): delegates UserOp validation to `_validatePrimaryUserOp` and raw signature validation to `_validatePrimarySignature` (`BunkerAccount`: rotating Bunker ECDSA + hash-only ERC-1271; `LeanSphincsAccount`: direct `ILeanSphincsVerifier`).
- **`AuthMode.ERC7913`** (`postBunkerSigner.length > 20`): delegates both UserOp validation (over bare `userOpHash`) and ERC-1271 message verification exclusively to `postBunkerSigner` (`verifier(20) || non-empty key`) stored in ERC-7201 `ACCOUNT_BASE_STORAGE_SLOT` via OpenZeppelin `SignatureChecker.isValidSignatureNow`.

### Execution Calldata (`UserOp.callData`)
- `UserOp.callData` is for **execution only**—ordinary ERC-7821 `execute(BATCH_MODE, abi.encode(calls))` (`BATCH_MODE = 0x0100000000000000000000000000000000000000000000000000000000000000`), direct self-calls (e.g., `addSignedHash`), or empty calldata.
- There is no `opData` mode, no custom execution wrapper, and no duplicate transition copy in `callData`.

### Bunker Mode Signature & EIP-712 Digest
In Bunker Mode (`postBunkerSigner.length == 0`), `userOp.signature` has the exact wire format:

```text
userOp.signature = ecdsaSignature[65] || nextAuth
```

The current ECDSA signer signs the EIP-712 typed-data digest (`EIP712Domain(name="BunkerAccount", version="1", chainId, verifyingContract=account)`) of:

```solidity
BunkerAuthorization(bytes32 userOpHash,bytes nextAuth)
```

where `userOpHash` is the EntryPoint-supplied canonical `UserOperation` hash (`entryPoint.getUserOpHash(userOp)`) and `nextAuth` is hashed with standard EIP-712 dynamic-bytes encoding (`keccak256(nextAuth)`). Signing the bare `userOpHash` is rejected; modifying `nextAuth` invalidates the signature.

### `nextAuth` Interpretation & EntryPoint 2D Nonces

`nextAuth` is interpreted strictly by length (no mode byte or extra tag):

| `nextAuth.length` | Meaning | Required `userOp.nonce` | Effect during `validateUserOp` |
| --- | --- | --- | --- |
| **`< 20` bytes** | Invalid | — | Reverts `InvalidNextAuth()` (if ECDSA sig valid); dummy `< 65`-byte or bad sigs return `SIG_VALIDATION_FAILED` |
| **`== 20` bytes** | Ordinary Bunker rotation to ECDSA `address(bytes20(nextAuth))` | `nonceKey = uint192(uint160(nextAddr))`, `seq = 0` | Rejects `0`, current `signer`, and `bootstrapSigner`; sets `signer = nextAddr`; EntryPoint v0.9 consumes sequence `0` for `nextAddr` |
| **`> 20` bytes** | Terminal Bunker-to-ERC-7913 transition (`verifier(20) \|\| non-empty key`) | `nonceKey = MIGRATION_NONCE_KEY` (`1 << 191`), `seq = 0` | Requires `verifier != address(0)` with deployed code and non-empty key (`length > 20`); installs `postBunkerSigner` and sets `signer = address(0)` |

### Post-Bunker Mode (`postBunkerSigner`) & `updatePostBunkerSigner()` Boundary
- ERC-7913 is algorithm-agnostic; once migrated, the account enters **post-Bunker mode** (which becomes PQ-authenticated when the configured verifier implements a PQ scheme).
- After migration (`postBunkerSigner.length > 20`), `userOp.signature` is an **ordinary verifier-defined signature over bare `userOpHash`**—no Bunker suffix parsing or EIP-712 wrapper is applied.
- The account stores `bytes postBunkerSigner` (`verifier(20) || non-empty key`) in ERC-7201 storage (`ACCOUNT_BASE_STORAGE_SLOT`).
- Both post-Bunker `validateUserOp` and ERC-1271 `isValidSignature` verify against `postBunkerSigner` via OpenZeppelin's `SignatureChecker.isValidSignatureNow(bytes, bytes32, bytes)`.
- Post-Bunker credentials must have `length > 20` and a deployed `verifier` at both installation and every subsequent update—rejecting 20-byte empty-key credentials so post-Bunker mode never falls back to an address-based (EOA or ERC-1271) signer, and there is **no ECDSA fallback**.
- There is only **one** Bunker-to-7913 entry path (the `nextAuth.length > 20` transition on `MIGRATION_NONCE_KEY`).
- `updatePostBunkerSigner(bytes calldata newPostBunkerSigner)` is strictly for **post-Bunker** credential updates. Because EntryPoint v0.9 validates all UserOps in a bundle before executing any of them, checking `postBunkerSigner.length > 20` during execution is not sufficient to prove which signer authorized the executing operation. Instead:
  1. `_validateUserOp` records `userOpHash` in account-local EIP-1153 transient storage **only** when authenticated by the active post-Bunker verifier.
  2. `updatePostBunkerSigner` requires `onlyEntryPointOrSelf`, `postBunkerSigner.length > 20`, and `_isPostBunkerAuthorized(entryPoint.getCurrentUserOpHash())`.
  3. Neither a Bunker rotation bundled ahead of migration nor the migration op itself can call `updatePostBunkerSigner`, while a subsequent post-Bunker op in the same bundle can.

## On-Chain Key-Retirement Invariant & Proof Sketch

**Scope**: Holds for a `BunkerAccount` instance initialized under this implementation, pinned to EntryPoint v0.9 (`0x433709009B8330FDa32311DF1C2AFA402eD8D009`), and across any future implementation that preserves these rules. It makes **no retroactive claim** for older accounts whose prior signers were not admitted through this nonce rule, and an **arbitrary authorized UUPS upgrade** (`upgradeToAndCall`) is outside this invariant.

**Invariant**: For any address `a != address(0)`, once `a` has been installed as `signer` in a settled state of the account, `a` can never be installed as `signer` again by any future settled Bunker rotation.

**Proof sketch**:
1. **Base case (`initialize`)**: `initialize(s0)` runs at most once (`initializer`), requires `s0 != address(0)`, sets `bootstrapSigner = s0`, and sets `signer = s0`. No other function modifies `bootstrapSigner`.
2. **Induction (admission via EntryPoint v0.9)**: The only other path that sets `signer = a` (`a != address(0)`) is a 20-byte `nextAuth` Bunker rotation inside `_validateUserOp`, reachable only from `EntryPoint.handleOps` (`onlyEntryPoint`) while `postBunkerSigner.length == 0`:
   - If `a == bootstrapSigner`, `_validateUserOp` reverts with `InvalidNewSigner()`, so `s0` can never be re-admitted.
   - Otherwise, `_validateUserOp` requires `uint192(userOp.nonce >> 64) == uint192(uint160(a))` and `uint64(userOp.nonce) == 0`.
   - Immediately after `validateUserOp` returns, `EntryPoint._validatePrepayment` invokes `NonceManager._validateAndUpdateNonce(account, userOp.nonce)`, which checks `nonceSequenceNumber[account][uint192(uint160(a))] == 0` and increments it to `1`. If that check fails, `EntryPoint` reverts `AA25`, rolling back the entire `handleOps` transaction (including the `signer = a` write).
   - `NonceManager.nonceSequenceNumber[account][k]` is monotonically non-decreasing (only incremented by `_validateAndUpdateNonce` or `incrementNonce`, never decremented or reset). Thus once a bundle admitting `a` settles, `nonceSequenceNumber[account][uint192(uint160(a))] >= 1` forever.
   - Any future attempt to admit `a` with `seq == 0` fails EntryPoint's `AA25` check (rolling back `signer`); any attempt with `seq != 0` reverts `InvalidNonce()` inside `_validateUserOp`.
   - The terminal migration lane uses `MIGRATION_NONCE_KEY = 1 << 191`, strictly disjoint from all 160-bit addresses (`uint192(uint160(a)) < 2^160 < 2^191`), and clears `signer = address(0)` permanently.
3. **Execution revert vs. bundle revert**: Neither rotation nor migration depends on application execution succeeding. If application execution (`account.execute`) reverts inside a settling `handleOps` call, EntryPoint catches the inner revert, settles the bundle, and preserves both the state transition and the incremented nonce (`0 -> 1`). If validation or the bundle reverts, EVM transaction atomicity rolls back both.

*(Note: The unit and EntryPoint v0.9 integration tests exercise these properties empirically; they are tests, not formal verification.)*

## ERC-1271 Policy (`OnchainSignature`)

- **Bunker Mode**: `isValidSignature` accepts **only** hashes explicitly approved on-chain via `addSignedHash(hash, validUntil)` whose `validUntil != 0 && validUntil >= block.timestamp` and that have not been revoked via `removeSignedHash(hash)`. Off-chain ECDSA signatures from the rotating Bunker signer are always rejected so off-chain signing cannot leak the active key's public key.
- **Migration survival**: Existing on-chain hash approvals **survive migration to post-Bunker mode** until they expire or are revoked via `removeSignedHash`.
- **Post-Bunker Mode**: Non-empty signatures for hashes not approved on-chain fall back to `SignatureChecker.isValidSignatureNow(postBunkerSigner, hash, signature)` using the same registered ERC-7913 credential.

## Native Frames (EIP-8141) Non-Goals & Future Migration Path

- This patch intentionally omits draft EIP-8141 opcodes, generic `delegatecall` hooks, and signature aggregation.
- Credential state (`postBunkerSigner` in ERC-7201 `AccountBaseStorage`) is stored independently of ERC-4337 transaction transport so a future audited Frames adapter can reuse the exact same ERC-7913 credential.
- **Important**: ERC-7913 standardizes the credential encoding (`verifier || key`) and verifier call (`IERC7913SignatureVerifier.verify`); it does **not** provide a native Frames validation entrypoint. The upgrade-free Bunker-to-7913 transition covers authentication under ERC-4337 v0.9 only—migrating to native EIP-8141 Frames once finalized will still require an audited UUPS implementation upgrade (`upgradeToAndCall`) that implements the finalized Frames entrypoint while reading `AccountBaseStorage.postBunkerSigner`.

## Standalone `LeanSphincsAccount` & Verifiers

Alongside `BunkerAccount`, this repo includes a standalone post-quantum account built on the same [`AccountBase`](src/AccountBase.sol) and the Keccak-256 **leanSPHINCS** (7,740-byte signature, 32-byte public key) verifiers adapted from [`zerodevapp/kernel-7579-plugins` PR #65](https://github.com/zerodevapp/kernel-7579-plugins/pull/65):

- [`src/LeanSphincsAccount.sol`](src/LeanSphincsAccount.sol): Inherits `AccountBase`, storing `(bytes32 publicKey, ILeanSphincsVerifier verifier)` in ERC-7201 storage (`LEAN_SPHINCS_ACCOUNT_STORAGE_SLOT`), with `updatePublicKey`, `updateVerifier`, and `migrateToERC7913` (`onlyEntryPointOrSelf`). Signs canonical EntryPoint `userOpHash` and ERC-1271 message hashes directly in `AuthMode.Primary`, and can transition to `AuthMode.ERC7913` without upgrading the implementation.
- [`src/interfaces/ILeanSphincsVerifier.sol`](src/interfaces/ILeanSphincsVerifier.sol): Direct verifier interface `verify(bytes32 publicKey, bytes32 digest, bytes calldata signature) returns (bool)`.
- [`src/verifiers/LeanSphincsVerifierUnrolled.sol`](src/verifiers/LeanSphincsVerifierUnrolled.sol): Unrolled Solidity verifier (~80k gas per `verify`).
- [`src/verifiers/LeanSphincsVerifierEVM.sol`](src/verifiers/LeanSphincsVerifierEVM.sol): Compact reference Solidity verifier (~152k gas per `verify`).
- [`src/verifiers/ERC7913LeanSphincsVerifier.sol`](src/verifiers/ERC7913LeanSphincsVerifier.sol): `IERC7913SignatureVerifier` adapter wrapping any `ILeanSphincsVerifier` so `BunkerAccount` (or `LeanSphincsAccount`) can migrate to leanSPHINCS via `abi.encodePacked(address(erc7913Verifier), publicKey)` (52 bytes).

## Gas Benchmarks (Like-for-Like on Real EntryPoint v0.9)

Measured on real EntryPoint v0.9 (`solc 0.8.34`, `evm_version = "cancun"`, `optimizer = true`, `optimizer_runs = 200`; steady-state `handleOps` transferring 1 wei to a warm recipient via plain ERC-7821 `BATCH_MODE`, excluding outer tx intrinsic calldata gas):

### Bunker Rotation: EntryPoint 2D Nonce vs. Local Account Mapping
From [`test_gasBenchmark_entryPointNonceVsLocalMapping`](test/BunkerAccountEntryPoint.t.sol):

| Implementation | Steady-state `handleOps` gas | Notes |
| --- | ---: | --- |
| `BunkerAccount` (EntryPoint 2D incoming-signer nonce key) | **129,932** | Cold EntryPoint nonce slot (`0 -> 1`); no account-local mapping; also reads `postBunkerSigner` + `bootstrapSigner` |
| `LocalMappingBunkerAccount` (account `mapping(address => bool)` + EP seq key `0`) | **129,693** | Cold account mapping slot (`0 -> 1`) + warm EntryPoint nonce slot (`1 -> 2`) |

A fresh EntryPoint 2D nonce slot still pays the cold `0 -> 1` state write, so runtime gas is effectively parity (+239 gas, ~0.18%) rather than cheaper; the benefit is eliminating per-key account storage and anchoring admission directly to EntryPoint nonce consumption.

### Bunker Mode vs. Plain `LeanSphincsAccount` vs. Migrated `BunkerAccount`
From [`test_gasBenchmark_bunkerVsPlainLeanSphincsVsMigratedBunker`](test/LeanSphincsEntryPoint.t.sol) (real 7,740-byte leanSPHINCS signatures):

| Account / Auth Path | Steady-state `handleOps` gas | Notes |
| --- | ---: | --- |
| `BunkerAccount` (ECDSA Bunker rotation) | **129,937** | Cold EntryPoint 2D nonce slot (`0 -> 1`) |
| `LeanSphincsAccount` (`LeanSphincsVerifierUnrolled`) | **315,108** | Direct `ILeanSphincsVerifier` call; warm seq nonce `key = 0` (0 new slots) |
| `BunkerAccount` post-migration (`ERC7913LeanSphincsVerifier` + unrolled) | **346,593** | Adds ERC-7913 adapter hop + `SignatureChecker` memory copy of 7,740B sig |
| `LeanSphincsAccount` (`LeanSphincsVerifierEVM`) | **394,534** | Loop-based reference verifier |

## Intentional Differences from Yoav's Design (Follow-Ups) & Operational Notes

The following capabilities are intentionally left as named follow-ups rather than adding extra authority in this patch:

1. **No independent cold emergency key**: There is no out-of-band guardian or cold recovery signer.
2. **No self-submission tool**: No CLI/relayer helper for submitting `handleOps` directly without a hosted bundler.
3. **No fresh-device recovery & HD derivation spec**: Wallet-side deterministic derivation and chain-scanning recovery are not specified here.
4. **Ordinary UserOp replacement**: Replacing a pending Bunker UserOp (e.g., fee bump) must keep the **same** `nextAuth` (`nextSigner`) and `userOp.nonce` (`uint256(uint160(nextSigner)) << 64`), re-signing the updated `BunkerAuthorization(userOpHash, nextAuth)` digest with the current signer.
5. **Limits of the on-chain invariant**:
   - The on-chain invariant cannot detect keys exposed **off-chain**, on **another chain**, or in a **dropped/unfinalized** UserOp or transaction.
   - **Note (multichain)**: Wallets must derive disjoint signer streams per `chainId` (e.g., include `chainId` in the HD path). Spending a key on one chain exposes its public key on every other chain still using that signer.
   - **Fast CRQC mempool window**: Rotating ECDSA keys protects against at-rest exposure and slow *harvest-now, crack-later* adversaries, not a fast CRQC able to recover a private key within mempool/block-inclusion latency.

## Usage

```shell
forge soldeer install
forge fmt --check
forge build --sizes
forge test -vvv
```
