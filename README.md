# BunkerAccount

Minimal ERC-4337 (v0.9) + ERC-7821 smart account suite built on a shared dual-mode [`AccountBase`](src/AccountBase.sol):
- **[`BunkerAccount`](src/BunkerAccount.sol)**: Rotating ECDSA Bunker Mode where every rotation consumes EntryPoint sequence `0` under the **incoming signer's** 2D nonce key—enforcing on-chain one-time ECDSA key admission without a per-key account storage mapping—with an optional bundler-free cold `emergencySigner` and upgrade-free terminal migration to **ERC-7913** (`verifier(20) || non-empty key`).
- **[`MerkleBunkerAccount`](src/MerkleBunkerAccount.sol)**: Glamsterdam / EIP-8037-friendly ordered Merkle-tree rotating ECDSA variant that pays **zero new storage slots per transaction** (warm `nextLeafIndex++` + warm EntryPoint seq nonce `key = 0`) with the same cold emergency recovery and ERC-7913 migration path.
- **[`LeanSphincsAccount`](src/LeanSphincsAccount.sol)**: Standalone direct post-quantum account backed by Keccak-256 **leanSPHINCS** verifiers (`LeanSphincsVerifierUnrolled`, `LeanSphincsVerifierEVM`, and `ERC7913LeanSphincsVerifier`).

## Architecture & Wire Format (Wallet Integration)

### Shared Dual-Mode Base (`src/AccountBase.sol`)
`BunkerAccount`, `MerkleBunkerAccount`, and `LeanSphincsAccount` all inherit [`AccountBase`](src/AccountBase.sol) (`OnchainSignature` + `ERC7821` + `ERC721Holder` + `ERC1155Holder` + `Initializable` + `UUPSUpgradeable`), which defines:
- **Dual authentication mode (`authMode()`)**:
  - **`AuthMode.Primary`** (`postBunkerSigner.length == 0`): delegates UserOp validation to `_validatePrimaryUserOp` and raw signature validation to `_validatePrimarySignature`.
  - **`AuthMode.ERC7913`** (`postBunkerSigner.length > 20`): delegates both UserOp validation (over bare `userOpHash`) and ERC-1271 message verification exclusively to `postBunkerSigner` (`verifier(20) || non-empty key`) stored in ERC-7201 `ACCOUNT_BASE_STORAGE_SLOT` via a single-copy low-level `staticcall` to `IERC7913SignatureVerifier.verify` (avoiding redundant memory copies on multi-kB PQ signatures while strictly requiring `returndatasize >= 32` and exact right-padded `verify.selector`).
- **EIP-7702 initialization guard (`_checkInitializer()`)**: `initialize(...)` permits atomic proxy construction (`address(this).code.length == 0`) and EIP-7702 self-initialization (`msg.sender == address(this)`), blocking external front-running once code is present on an account.
- **Token receiver & ERC-165 support**: inherits `ERC721Holder` and `ERC1155Holder` and advertises `IERC165`, `IERC721Receiver`, `IERC1155Receiver`, `IERC1271`, and `IERC7821`.

### Execution Calldata (`UserOp.callData`) & `opData`
- **EntryPoint surface**: `validateUserOp` and ERC-7821 `execute(bytes32,bytes)` (`0xe9ae5c53`) are the **only two functions** the EntryPoint can call on the account. All UserOps validated by [`AccountBase`](src/AccountBase.sol) (both `AuthMode.Primary` and `AuthMode.ERC7913`) must start with `ERC7821.execute.selector` (otherwise `validateUserOp` reverts `InvalidCallData()`), and all admin/self-call functions (`updatePostBunkerSigner`, `addSignedHash`, `removeSignedHash`, `setEmergencySigner`, `updateMerkleRoot`, `updatePublicKey`, `updateVerifier`, `migrateToERC7913`, `_authorizeUpgrade`) are restricted to `onlySelf` (`msg.sender == address(this)`), reachable only via an ERC-7821 batch entry targeting `address(this)` (or `address(0)`).
- `BunkerAccount` supports both ERC-7821 single-batch modes:
  - `BATCH_MODE = 0x0100000000000000000000000000000000000000000000000000000000000000` (`abi.encode(Execution[] calls)`)
  - `BATCH_OPDATA_MODE = 0x0100000000007821000100000000000000000000000000000000000000000000` (`abi.encode(Execution[] calls, bytes opData)`)
- In **Bunker Mode** (`postBunkerSigner.length == 0`), `userOp.callData` **must** be the canonical ERC-7821 `execute(BATCH_OPDATA_MODE, abi.encode(calls, opData))` call. Validation and execution share the same **zero-copy canonical calldata validator** (`_extractCanonicalOpData`), rejecting non-canonical ABI offsets, dirty upper address bits, overlapping slices, non-zero padding, or trailing bytes without allocating memory or hashing `calls`.
- In **Post-Bunker Mode** (`postBunkerSigner.length > 20`), `userOp.callData` uses ERC-7821 `execute` with either `BATCH_MODE` or `BATCH_OPDATA_MODE`.

### Signature Format (`UserOp.signature`)
`userOp.signature` stays a **pure signature** over the canonical EntryPoint v0.9 `userOpHash` (`entryPoint.getUserOpHash(userOp)`), with no Bunker-specific EIP-712 wrapper:
- **`BunkerAccount` (Bunker Mode)**: raw 65-byte ECDSA signature (`r || s || v`) from the current `signer` over `userOpHash`. Because `opData` lives inside `userOp.callData`, EntryPoint's canonical `userOpHash` commits to both execution intent (`calls`) and transition target (`opData`).
- **`MerkleBunkerAccount` (Primary Mode)**: `ecdsaSignature[65] || merkleProof[treeDepth * 32]` over `userOpHash` with plain `BATCH_MODE` calldata and sequential EntryPoint nonce `key = 0`.
- **Post-Bunker Mode (`AuthMode.ERC7913`)**: ordinary verifier-defined signature over `userOpHash`.

### `BunkerAccount` `opData` Interpretation & EntryPoint 2D Nonces

In Bunker Mode, `opData` is interpreted strictly by length (no mode byte or extra tag):

| `opData.length` | Meaning | Required `userOp.nonce` | Effect during `validateUserOp` |
| --- | --- | --- | --- |
| **`< 20` bytes** | Invalid | — | Reverts `InvalidNextAuth()` |
| **`== 20` bytes** | Ordinary Bunker rotation to ECDSA `address(bytes20(opData))` | `nonceKey = uint192(uint160(nextAddr))`, `seq = 0` | Rejects `0`, current `signer`, `bootstrapSigner`, and `emergencySigner`; authenticates raw `userOp.signature` over `userOpHash`; sets `signer = nextAddr`; EntryPoint v0.9 consumes sequence `0` for `nextAddr` |
| **`> 20` bytes** | Terminal Bunker-to-ERC-7913 transition (`verifier(20) \|\| non-empty key`) | `nonceKey = MIGRATION_NONCE_KEY` (`1 << 191`), `seq = 0` | Requires `verifier != address(0)` with deployed code and non-empty key (`length > 20`); authenticates raw `userOp.signature` over `userOpHash`; installs `postBunkerSigner` and clears `signer = address(0)` and `emergencySigner = address(0)` |

### Cold Emergency Recovery (`emergencySigner`)
Both `BunkerAccount` and `MerkleBunkerAccount` support an optional cold `emergencySigner` (`address(0)` to opt out) whose public key is never exposed during normal operation:
- **Bundler-free L1 recovery**: `emergencySigner` can call `recover(...)` or `recoverToERC7913(...)` directly via a plain L1 EOA transaction without any bundler or ERC-4337 infrastructure.
- **Immediate burn & nonce retirement**: In `BunkerAccount`, `recover` rotates/clears `emergencySigner` in the same transaction and calls `EntryPoint.incrementNonce` for both the burned `oldEmergency` and the recovered `newSigner` so neither can ever be re-admitted later.
- **No ECDSA fallback after PQ migration**: Both `MIGRATION_NONCE` migration and `recoverToERC7913` permanently clear `emergencySigner = address(0)`, and `recover` / `recoverToERC7913` / `setEmergencySigner` revert `AlreadyMigrated()` in `AuthMode.ERC7913`.

### Post-Bunker Mode (`postBunkerSigner`) & `updatePostBunkerSigner()` Boundary
- ERC-7913 is algorithm-agnostic; once migrated, the account enters **post-Bunker mode** (which becomes PQ-authenticated when the configured verifier implements a PQ scheme).
- Post-Bunker credentials must have `length > 20` and a deployed `verifier` at both installation and every subsequent update—rejecting 20-byte empty-key credentials so post-Bunker mode never falls back to an address-based (EOA or ERC-1271) signer, and there is **no ECDSA fallback**.
- `updatePostBunkerSigner(bytes calldata newPostBunkerSigner)` is strictly for **post-Bunker** credential updates. Because EntryPoint v0.9 validates all UserOps in a bundle before executing any of them:
  1. `_validateUserOp` records `userOpHash` in account-local EIP-1153 transient storage **only** when authenticated by the active post-Bunker verifier.
  2. `updatePostBunkerSigner` requires `onlySelf`, `postBunkerSigner.length > 20`, and `_isPostBunkerAuthorized(entryPoint.getCurrentUserOpHash())`.
  3. Neither a Bunker rotation bundled ahead of migration nor the migration op itself can call `updatePostBunkerSigner`, while a subsequent post-Bunker op in the same bundle can.

## On-Chain Key-Retirement Invariant, Proof Sketch & Halmos Symbolic Verification

**Scope**: Holds for a `BunkerAccount` instance initialized under this implementation, pinned to EntryPoint v0.9 (`0x433709009B8330FDa32311DF1C2AFA402eD8D009`), and across any future implementation that preserves these rules. It makes **no retroactive claim** for older accounts whose prior signers were not admitted through this nonce rule, and an **arbitrary authorized UUPS upgrade** (`upgradeToAndCall`) is outside this invariant.

**Invariant**: For any address `a != address(0)`, once `a` has been installed as `signer` in a settled state of the account, `a` can never be installed as `signer` again by any future settled Bunker rotation or emergency recovery.

**Proof sketch**:
1. **Base case (`initialize`)**: `initialize(s0, e0)` runs at most once (`initializer`), requires `s0 != address(0)` and `e0 != s0`, sets `bootstrapSigner = s0`, `signer = s0`, and optionally `emergencySigner = e0`. No other function modifies `bootstrapSigner`.
2. **Induction (admission via EntryPoint v0.9 or `recover`)**:
   - **Normal rotation** (`opData.length == 20` inside `_validatePrimaryUserOp`): rejects `0`, `signer`, `bootstrapSigner`, and `emergencySigner`, and requires `nonceKey == uint192(uint160(a))` and `seq == 0`. EntryPoint's `NonceManager._validateAndUpdateNonce` checks `nonceSequenceNumber[account][uint192(uint160(a))] == 0` and increments it to `1` (rolling back the entire tx on `AA25`).
   - **Emergency recovery** (`recover`): checks `a != 0`, `!= signer`, `!= bootstrapSigner`, `!= oldEmergency`, requires `uint64(entryPoint.getNonce(account, uint192(uint160(a)))) == 0`, and immediately calls `entryPoint.incrementNonce` for both `oldEmergency` and `a`.
   - Since `NonceManager.nonceSequenceNumber[account][k]` is monotonically non-decreasing, once any address is admitted or burned as emergency signer, its sequence number is `>= 1` forever.
   - The terminal migration lane uses `MIGRATION_NONCE_KEY = 1 << 191`, strictly disjoint from all 160-bit addresses, and permanently clears `signer` and `emergencySigner`.
3. **Execution revert vs. bundle revert**: Neither rotation nor migration depends on application execution succeeding. If application execution (`account.execute`) reverts inside a settling `handleOps` call, EntryPoint settles the bundle and preserves both the state transition and nonce consumption; if validation or the bundle reverts, EVM atomicity rolls back both.

### Halmos Symbolic Verification (`test/halmos/BunkerAccountHalmos.t.sol`)
10 symbolic checks pass with **0 truncated bounds** (`halmos --contract BunkerAccountHalmosTest --solver-timeout-assertion 60000`, `halmos 0.3.3`):
- `check_validateUserOpRejectsNonExecuteSelector`
- `check_onlySelfBlocksExternalAndEntryPointOnAdminFunctions`
- `check_bunkerRotationRejectsForbiddenSigners`
- `check_bunkerRotationRequiresIncomingSignerNonceSeqZero`
- `check_migrationNonceDisjointFromAllAddresses`
- `check_bunkerShortOpDataAlwaysReverts`
- `check_invalidSigNeverMutatesBunkerAuthState`
- `check_bunkerERC1271RejectsOffchainSignatures`
- `check_initializeBlocksExternalFrontRunning`
- `check_postBunkerDisablesEmergencyAndClearsBunkerSigners`

*(The Halmos checks prove those contract-level properties symbolically over arbitrary inputs; EntryPoint v0.9's `NonceManager` and bundle rollback are exercised empirically by the Foundry EntryPoint integration suites rather than modeled inside Halmos.)*

## ERC-1271 Policy (`OnchainSignature`)

- **Bunker / Primary Merkle Mode**: `isValidSignature` accepts **only** hashes explicitly approved on-chain via `addSignedHash(hash, validUntil)` whose `validUntil != 0 && validUntil >= block.timestamp` and that have not been revoked via `removeSignedHash(hash)`. Off-chain ECDSA signatures are always rejected so off-chain signing cannot leak the active key's public key.
- **Migration survival**: Existing on-chain hash approvals **survive migration to post-Bunker mode** until they expire or are revoked via `removeSignedHash`.
- **Post-Bunker Mode**: Non-empty signatures for hashes not approved on-chain delegate to the registered ERC-7913 verifier via `AccountBase._rawSignatureValidation`.

## Native Frames (EIP-8141) Non-Goals & Future Migration Path

- This repo intentionally omits draft EIP-8141 opcodes, generic `delegatecall` hooks, and signature aggregation.
- Credential state (`postBunkerSigner` in ERC-7201 `AccountBaseStorage`) is stored independently of ERC-4337 transaction transport so a future audited Frames adapter can reuse the exact same ERC-7913 credential.
- **Important**: ERC-7913 standardizes the credential encoding (`verifier || key`) and verifier call (`IERC7913SignatureVerifier.verify`); it does **not** provide a native Frames validation entrypoint. Migrating to native EIP-8141 Frames once finalized will require an audited UUPS implementation upgrade (`upgradeToAndCall`) reading `AccountBaseStorage.postBunkerSigner`.

## Standalone `LeanSphincsAccount` & Verifiers

Alongside `BunkerAccount` and `MerkleBunkerAccount`, this repo includes a standalone post-quantum account built on [`AccountBase`](src/AccountBase.sol) and the Keccak-256 **leanSPHINCS** (7,740-byte signature, 32-byte public key) verifiers adapted from [`zerodevapp/kernel-7579-plugins` PR #65](https://github.com/zerodevapp/kernel-7579-plugins/pull/65):

- [`src/LeanSphincsAccount.sol`](src/LeanSphincsAccount.sol): Inherits `AccountBase`, storing `(bytes32 publicKey, ILeanSphincsVerifier verifier)` in ERC-7201 storage (`LEAN_SPHINCS_ACCOUNT_STORAGE_SLOT`), with `updatePublicKey`, `updateVerifier`, and `migrateToERC7913` (`onlySelf`).
- [`src/interfaces/ILeanSphincsVerifier.sol`](src/interfaces/ILeanSphincsVerifier.sol): Direct verifier interface `verify(bytes32 publicKey, bytes32 digest, bytes calldata signature) returns (bool)`.
- [`src/verifiers/LeanSphincsVerifierUnrolled.sol`](src/verifiers/LeanSphincsVerifierUnrolled.sol): Unrolled Solidity verifier (~80k gas per `verify`).
- [`src/verifiers/LeanSphincsVerifierEVM.sol`](src/verifiers/LeanSphincsVerifierEVM.sol): Compact reference Solidity verifier (~152k gas per `verify`).
- [`src/verifiers/ERC7913LeanSphincsVerifier.sol`](src/verifiers/ERC7913LeanSphincsVerifier.sol): `IERC7913SignatureVerifier` adapter wrapping any `ILeanSphincsVerifier` so `BunkerAccount` / `MerkleBunkerAccount` can migrate to leanSPHINCS via `abi.encodePacked(address(erc7913Verifier), publicKey)` (52 bytes).

## Gas Benchmarks (Like-for-Like on Real EntryPoint v0.9)

Measured on real EntryPoint v0.9 (`solc 0.8.34`, `evm_version = "cancun"`, `optimizer = true`, `optimizer_runs = 200`; steady-state `handleOps` transferring 1 wei to a warm recipient, excluding outer tx intrinsic calldata gas):

### Bunker Rotation: EntryPoint 2D Nonce vs. Local Account Mapping
From [`test_gasBenchmark_entryPointNonceVsLocalMapping`](test/BunkerAccountEntryPoint.t.sol):

| Implementation | Steady-state `handleOps` gas | Notes |
| --- | ---: | --- |
| `BunkerAccount` (EntryPoint 2D incoming-signer nonce key) | **130,812** | Zero-copy `BATCH_OPDATA_MODE` + scratch `ecrecover` + cold EntryPoint nonce slot (`0 -> 1`); checks `bootstrapSigner` + `emergencySigner` (`128,648` when `emergencySigner == address(0)` via packed `hasEmergency` flag) |
| `LocalMappingBunkerAccount` (account `mapping(address => bool)` + EP seq key `0`) | **134,459** | `abi.decode` `BATCH_OPDATA_MODE` + cold account mapping slot (`0 -> 1`) + warm EntryPoint nonce slot (`1 -> 2`) |

### All Account / Auth Paths Head-to-Head
From [`test_gasBenchmark_bunkerVsPlainLeanSphincsVsMigratedBunker`](test/LeanSphincsEntryPoint.t.sol) and [`test_gasBenchmark_merkleBunkerDepth10`](test/MerkleBunkerAccount.t.sol) (real 7,740-byte leanSPHINCS signatures; showing both EntryPoint `handleOps` frame gas and per-phase `validateUserOp` / `execute` gas):

| Account / Auth Path | `handleOps` frame gas | `validateUserOp` | `execute` (1 wei xfer) | New slots / tx | Notes |
| --- | ---: | ---: | ---: | ---: | --- |
| `MerkleBunkerAccount` (depth 10 / 1,024 keys) | **107,368** | 17,946 | 10,549 | **0** | Warm `nextLeafIndex++` + warm EP seq nonce `key = 0`; immune to EIP-8037 state-creation gas |
| `BunkerAccount` (ECDSA rotation, `emergencySigner == 0`) | **120,211** | 17,300 | 11,184 | 1 | Zero-copy `BATCH_OPDATA_MODE` + cold EP 2D nonce slot (`0 -> 1`) |
| `LeanSphincsAccount` (`LeanSphincsVerifierUnrolled`) | **298,890** | 89,246 | 10,549 | **0** | Plain `BATCH_MODE`; single-copy `staticcall` to unrolled verifier |
| `BunkerAccount` post-migration (`ERC7913LeanSphincsVerifier` + unrolled) | **302,415** | 92,768 | 10,564 | **0** | Inline 32B key slot + single-copy `staticcall`; only **+3,525 gas** over standalone `LeanSphincsAccount` |
| `LeanSphincsAccount` (`LeanSphincsVerifierEVM`) | **368,609** | 158,989 | 10,549 | **0** | Plain `BATCH_MODE`; loop-based reference verifier |

### Bundler `eth_estimateUserOperationGas` Buffer Note
Because `BunkerAccount._validatePrimaryUserOp` never mutates `signer` or `postBunkerSigner` when a signature is invalid (defense-in-depth + Halmos invariant), dummy-signature gas estimation omits the auth storage write:
- **Ordinary rotation**: real `validateUserOp` uses **+8,215 gas** over dummy estimation (`57,132` vs. `48,917`).
- **Terminal migration (52B credential)**: real `validateUserOp` uses **+62,018 gas** over dummy estimation (`109,455` vs. `47,437`, down from `130,152` thanks to inline 32B key storage). Wallet SDKs estimating migration ops with a dummy signature should add at least **+70,000 gas** (plus ~22,100 gas per extra 32B storage slot for credentials with `key.length > 32`) to `verificationGasLimit`.

## Remaining Follow-Ups & Operational Notes

1. **No self-submission tool**: No CLI/relayer helper for submitting `handleOps` directly without a hosted bundler (though `recover` / `recoverToERC7913` work directly via plain L1 EOA txs without a bundler).
2. **No fresh-device recovery & HD derivation spec**: Wallet-side deterministic derivation (e.g., `m/44'/60'/account'/9999'/chain'/index'/role'/key'`) and chain-scanning recovery are left to wallet SDKs.
3. **Ordinary UserOp replacement**: Replacing a pending `BunkerAccount` UserOp (e.g., fee bump) must keep the **same** `opData` (`nextSigner`) and `userOp.nonce` (`uint256(uint160(nextSigner)) << 64`), re-signing the updated canonical `userOpHash` with the current signer.
4. **Limits of the on-chain invariant**:
   - The on-chain invariant cannot detect keys exposed **off-chain**, on **another chain**, or in a **dropped/unfinalized** UserOp or transaction.
   - **Note (multichain)**: Wallets must derive disjoint signer streams per `chainId`. Spending a key on one chain exposes its public key on every other chain still using that signer. (`MerkleBunkerAccount.computeLeaf` binds leaves to `block.chainid` and `address(this)`, but wallets must still derive distinct keys per chain.)
   - **Fast CRQC mempool window**: Rotating ECDSA keys protects against at-rest exposure and slow *harvest-now, crack-later* adversaries, not a fast CRQC able to recover a private key within mempool/block-inclusion latency.

## Usage

```shell
forge soldeer install
forge fmt --check
forge build --sizes
forge test -vvv
halmos --contract BunkerAccountHalmosTest --solver-timeout-assertion 60000
```
