# Same-Address Migration Guide (Kernel v1–v4 & Portable ERC-7579)

This document specifies same-address migration from legacy ECDSA smart accounts to mutually exclusive **Bunker Mode** (one-time rotating ECDSA) and **post-quantum ERC-7913 (leanSPHINCS)** authentication without deploying a new account or changing the account address.

Both supported migration paths are provided on every eligible host:
1. **`Legacy -> Bunker -> leanSPHINCS`**: Legacy owner installs [`MigrationValidator`](src/modules/MigrationValidator.sol) with a **fresh** Bunker ECDSA signer (`freshSigner != legacyOwner`) and atomically retires all legacy authorities. Later, a dedicated Bunker UserOp terminally transitions inside `MigrationValidator` to `ERC7913LeanSphincsVerifier || publicKey` without swapping the root validator or upgrading the account.
2. **`Legacy -> leanSPHINCS` directly**: Legacy owner installs `MigrationValidator` directly with `ERC7913LeanSphincsVerifier || publicKey` and atomically retires all legacy authorities.

Bunker and ERC-7913 are **mutually exclusive active modes** (`AuthMode.Bunker` vs. `AuthMode.ERC7913`). After ERC-7913 activation, the Bunker ECDSA signer is cleared to `address(0)` with no ECDSA or recovery fallback.

> **Terminology note**: ERC-7913 is algorithm-agnostic (`verifier(20) || non-empty key`). An account in `AuthMode.ERC7913` is PQ-only **only** when pinned to a post-quantum verifier such as `ERC7913LeanSphincsVerifier(LeanSphincs)` (from `zerodevapp/kernel-7579-plugins@3a05bb0`, wrapping Ethereum's finalized verbatim `ethereum/lean-sphincs@164608f` verifier for `leanSPHINCS:n18:h5.5.18:k16a10w16v36T340`: 36-byte public key `P(18) || root(18)`, 5,646-byte signature).

---

## 1. Shared ERC-7579 Type 1 Validator (`MigrationValidator`)

[`src/modules/MigrationValidator.sol`](src/modules/MigrationValidator.sol) is completely host-agnostic; account-specific installation and legacy-authority removal live in separate host adapters ([`KernelV4MigrationAdapter`](src/adapters/KernelV4MigrationAdapter.sol) and [`ERC7579MigrationAdapter`](src/adapters/ERC7579MigrationAdapter.sol)).

### Install Data (`onInstall(bytes calldata data)`)
Interpreted strictly by length (no mode byte):
- `data.length == 20`: installs in `AuthMode.Bunker` with `signer0 = address(bytes20(data))` (optional second independent rotating signer `signer1` can be added via `setSigner(1, signer1)` in the same cutover batch or any Bunker UserOp). Rejects `address(0)` or any signer previously used for that account; immediately records `_usedSigners[initialSigner][account] = true`.
- `data.length > 20`: installs directly in `AuthMode.ERC7913` with `verifier = address(bytes20(data[:20]))` (must have deployed bytecode) and `key = data[20:]` (non-empty). Keys `<= 36` bytes (including Ethereum's finalized 36-byte leanSPHINCS keys `P(18) || root(18)`) are stored inline in fixed ERC-7562-associated slots (`keyInline` + packed `bytes4 keyTail`).
- `data.length < 20`: reverts `InvalidInitData()`.

### Pure-Signature Bunker Wire Format (`validateUserOp`)
`userOp.signature` holds **strictly ONLY the signature itself**—never `nextAuth`, with **no** Bunker EIP-712 wrapper. All per-UserOp Bunker transition data lives in ERC-7821 `BATCH_OPDATA_MODE` `opData` (`0x0100000000007821000200...00`, which unmodified Kernel v3.3, Kernel v4, `MSAAdvanced`, and `AccountBase` all decode cleanly):

```text
userOp.callData  = execute(BATCH_OPDATA_MODE, abi.encode(calls, nextAuth))
userOp.signature = ecdsaSignature[65]   // signs canonical EntryPoint userOpHash directly
```

- Up to **2 independent rotating Bunker ECDSA signers** (`slot 0` and optional `slot 1`) are supported. Either registered signer can authorize a UserOp and rotates **its own slot** when used (or can replace a lost sibling slot via `setSigner(slot, freshSigner)`).
- Because EntryPoint's chain- and EntryPoint-bound `userOpHash` commits to `userOp.callData` (including `nextAuth`) and `userOp.nonce`, the pure 65-byte ECDSA signature (`r || s || v`, EIP-2 low-`s`) cryptographically authenticates the entire transition directly.
- `nextAuth` (parsed strictly from canonical `BATCH_OPDATA_MODE` `opData`) is interpreted by length:
  - `< 20` bytes (or plain `BATCH_MODE` / non-canonical framing): reverts `InvalidNextAuth()`.
  - `== 20` bytes: ordinary Bunker rotation of whichever slot signed (`slot 0` or `slot 1`) to `nextAddr = address(bytes20(nextAuth))`. Rejects `address(0)` or `_usedSigners[nextAddr][account]`. Marks `_usedSigners[nextAddr][account] = true` and rotates that slot during `validateUserOp`.
  - `> 20` bytes: **dedicated terminal migration** to ERC-7913 `verifier(20) || non-empty key`. Requires `calls.length == 0` (`InvalidMigrationCallData()` if non-empty), preventing wallets from coupling terminal migration to an application action. Installs the ERC-7913 credential, clears **both** Bunker signers, and sets `mode = AuthMode.ERC7913` during `validateUserOp`.
- **Execution revert vs. bundle rollback**: Because transitions apply during `validateUserOp`, an application execution revert in a settling `handleOps` bundle preserves the rotation, whereas a validation failure or full EntryPoint bundle revert rolls everything back atomically.
- **Lifecycle persistence**: `onUninstall` clears active credentials and increments `hashEpoch` (invalidating stale ERC-1271 hash approvals), while **never** clearing `_usedSigners[signer][account]`. Uninstalling and reinstalling `MigrationValidator` cannot resurrect any retired Bunker signer.

### ERC-1271 Routing Policy
- **Bunker Mode**: `isValidSignatureWithSender` accepts **only** unexpired, unrevoked on-chain hash approvals registered by the account via `addSignedHash(hash, validUntil)` (`validUntil != 0 && validUntil >= block.timestamp`) and revocable via `removeSignedHash(hash)`. Raw ECDSA signatures are always rejected.
  - On **Kernel v4** (ERC-7739 nested EIP-712), approve `KernelV4MigrationAdapter.kernelPersonalSignDigest(account, chainId, rawHash)` and pass `hex"00"` (root prefix + empty inner signature) to `kernel.isValidSignature(rawHash, hex"00")`.
  - On **MSAAdvanced**, approve `rawHash` directly and pass `abi.encodePacked(address(migrationValidator))` to `msa.isValidSignature(rawHash, ...)`.
- **Across Migration**: Existing on-chain hash approvals survive in-place `Bunker -> ERC-7913` migration until expiry or revocation.
- **ERC-7913 Mode**: Non-empty signatures over unapproved hashes delegate via single-copy `staticcall` to `IERC7913SignatureVerifier.verify(key, hash, signature)`. Old ECDSA signatures are rejected.

---

## 2. Kernel v4 Nonce-Only Optimization: Refutation, Opt-In Scoped Context Patch & Head-to-Head Tradeoff

We evaluated the Kernel-specific Bunker nonce optimization:
```text
STANDARD (0x00) | ROOT (0x00) | nextSigner (20B) | fixed lane tag (2B) | seq = 0 (8B)
```
where EntryPoint consumes the full 192-bit nonce key while Kernel root routing ignores `vId` and dispatches to the installed root validator.

### 2.1 Unmodified Kernel v4 (`zerodevapp/kernel@c960b42`) — Invariant Does NOT Hold
1. Unlike standalone `BunkerAccount` (where `validateUserOp` runs on the account with `onlyEntryPoint`), an external ERC-7579 Type 1 validator only sees `msg.sender == address(kernelAccount)`.
2. Unchanged `Kernel.sol` blocks recursive calls to `kernel.validateUserOp` (lines 158–166), **not** calls from `kernel.execute(...)` (or an executor/fallback module) directly to `validator.validateUserOp(forgedOp, forgedHash)`.
3. In EntryPoint v0.9 (`EntryPoint.sol` line 235), `getCurrentUserOpHash()` is `bytes32(0)` throughout `_validatePrepayment` (it is only populated inside `_executeUserOp`), and calling `EntryPoint` during validation violates ERC-7562.
4. **Exploit proof** ([`test_refutesKernelNonceOnlyOptimizationOnUnchangedKernel`](test/KernelV4Migration.t.sol)): After `s0 -> s1 -> s2`, a `Kernel.execute(...)` call to `UnsafeKernelNonceOnlyValidator.validateUserOp(forgedOp, forgedHash)` with `forgedOp.nonce = STANDARD | ROOT | s1 | tag | 0` and `nextAuth = s1` re-admits retired signer `s1` without EntryPoint ever running `_validateAndUpdateNonce` (`AA25`).

### 2.2 Minimal Opt-In Kernel v4 Scoped Validation Context Patch
To evaluate the nonce-lane path safely on Kernel v4 without touching generic ERC-7579 support or ordinary accounts, we implemented a minimal (~25-line) opt-in Kernel v4 patch as a separate diff:
- **Upstream diff**: [`patches/kernel-v4-scoped-validation-context.patch`](patches/kernel-v4-scoped-validation-context.patch) (cleanly applies to `zerodevapp/kernel@c960b42d2ed4adb0d5328f6e762962debdf8e57a`).
- **Patched implementations**: [`KernelWithValidationContext.sol`](src/kernel/KernelWithValidationContext.sol), [`KernelUUPSWithValidationContext.sol`](src/kernel/KernelUUPSWithValidationContext.sol), [`KernelImmutableECDSAWithValidationContext.sol`](src/kernel/KernelImmutableECDSAWithValidationContext.sol).
- **Mechanism**: Uses **one EIP-1153 transient storage slot** (`_ROOT_VALIDATION_CONTEXT_SLOT = keccak256("kernel.v4.transient.rootValidationContext")`, **0 persistent storage slots added** — 100% storage-compatible for same-address UUPS upgrades):
  1. Strictly when `vMode == 0x00` (standard chain-bound), `vType == VALIDATION_TYPE_ROOT`, and the installed root is a validator, Kernel stores `keccak256(abi.encode(address(rootValidator), userOpHash, userOp.nonce))` immediately before dispatching `validateUserOpFn` and clears it to `0` unconditionally immediately upon return.
  2. Exposes one-shot `consumeRootValidationContext(bytes32 userOpHash, uint256 nonce) external returns (bool)` ([`IKernelValidationContext`](src/interfaces/IKernelValidationContext.sol)), which verifies `msg.sender` + `(userOpHash, nonce)` and atomically clears the transient slot on consumption—blocking execution, nested calls, executors, fallbacks, non-root validators (`vType = 0x01`), replayable/enable modes (`vMode != 0x00`), later UserOps, and unmodified Kernel accounts.
- **Opt-in validator**: [`KernelNonceLaneValidator`](src/modules/KernelNonceLaneValidator.sol) uses `consumeRootValidationContext` + canonical **signing-address** lane `[0x00 | 0x00 | signingAddr(20B) | 0xB007 | seq=0]` (no mode bits — used for both ordinary rotations and dedicated terminal migration) with **no per-signer storage mapping and no `bootstrapSigner` slot**. EntryPoint consumes sequence 0 for each spent `signingAddr` across both rotating signer slots (`slot 0` and optional `slot 1`), guaranteeing no ECDSA pubKey can ever authorize two UserOps.
- **Policy-switch safety**: `KernelNonceLaneValidator.onInstall` checks `MigrationValidator.hasEverUsedBunker(account)` and reverts `ActivePortableBunkerCannotSwitchPolicy()` if an account has ever used portable Bunker mode, and requires `EntryPoint.getNonce(account, lane(initialSigner)) == 0` so an already-spent key can never be reinstalled.

### 2.3 Head-to-Head Comparison (Real EntryPoint v0.9) & Shipping Recommendation
Measured side-by-side on two identical `KernelUUPSWithValidationContext` accounts in [`test_comparison_portableVsKernelNonceLane_realEntryPoint`](test/KernelV4NonceLaneMigration.t.sol) (steady-state rotation `s1 -> s2` with 1 wei transfer to a warm recipient, `solc 0.8.34`, `via_ir = true`):

| Metric (Steady-State Kernel v4 Bunker Rotation) | Portable (`MigrationValidator`) | Kernel-Specific (`KernelNonceLaneValidator` + Scoped Context) | Delta |
| --- | ---: | ---: | ---: |
| `validateUserOp` gas | 84,358 | **64,846** | **-19,512** |
| **Full `EntryPoint.handleOps` gas** | 139,304 | **136,891** | **-2,413 (-1.73%)** |
| Fresh validator storage slots / rotation | **1** (`_usedSigners[s2][acc]`) | **0** (warm `signer` update only) | -1 |
| Fresh EntryPoint storage slots / rotation | **0** (warm `nonce[acc][0]: 1 -> 2`) | **1** (`nonce[acc][s1Lane]: 0 -> 1`) | +1 |
| **Total fresh storage slots / rotation** | **1** | **1** | **0** |
| ERC-7562 validation storage admission | **Pass** (`_accounts[acc]`, `_usedSigners[s2][acc]`) | **Pass** (`_accounts[acc]+0..1` + `acc` transient slot) | Both compliant |
| Kernel core patch / UUPS upgrade required? | **No** (works on unmodified Kernel v4) | **Yes** (`upgradeToAndCall` + separate validator) | Extra blast radius |
| Works identically on non-Kernel ERC-7579 hosts? | **Yes** (`MSAAdvanced`, Nexus proxy, etc.) | **No** (Kernel-only) | Portable wins |

**Recommendation — Ship the portable signer-registry path (`MigrationValidator`) as the default on Kernel v4.**
- The apparent `-19,512` gas saving inside `validateUserOp` does **not** reduce real state creation or significantly reduce total transaction gas: it moves the single fresh 20,000-gas `SSTORE` (`0 -> 1`) from `MigrationValidator._usedSigners` into EntryPoint v0.9's `NonceManager`. End-to-end `handleOps` gas differs by only **2,413 gas (1.73%)**, and both paths create **1 fresh storage slot per rotation** (identical under EIP-8037 state-creation gas).
- Shipping `MigrationValidator` avoids a Kernel core patch, avoids requiring existing Kernel v4 users to UUPS-upgrade before migrating, avoids the active-Bunker policy-switch hazard, and keeps one uniform wallet/bundler/ERC-7562 stack across Kernel v4 and all portable ERC-7579 accounts.
- Reserve the opt-in Kernel patch + `KernelNonceLaneValidator` only for specialized deployments with a hard `verificationGasLimit` ceiling that specifically need to push the fresh `SSTORE` out of `validateUserOp` (and only for fresh Legacy -> Bunker migrations).

---

## 3. Kernel v4 Specifics, v3.3 Path & Cutover Boundaries

### Example Migration — Kernel v4 (`KernelUUPS` & `KernelImmutableECDSA`)
Use [`KernelV4MigrationAdapter`](src/adapters/KernelV4MigrationAdapter.sol) to construct a single atomic old-root-authorized `execute(BATCH_MODE, ...)` UserOp:

```solidity
// Path 1: Legacy -> Bunker (enforces freshBunkerSigner != legacyOwner)
bytes memory cutoverCallData = KernelV4MigrationAdapter.buildBunkerMigrationCallData(
    kernelAccount,
    address(migrationValidator),
    isImmutableECDSA, // false for KernelUUPS (removeCurrent=true), true for KernelImmutableECDSA (removeCurrent=false)
    rootUninstallData,
    legacyOwner,
    freshBunkerSigner,
    teardownPlan // extra non-root validators, permissions (hook -> policies LIFO -> signer), executors, fallbacks
);

// Path 2: Legacy -> leanSPHINCS directly
bytes memory directPqCallData = KernelV4MigrationAdapter.buildDirectERC7913MigrationCallData(
    kernelAccount,
    address(migrationValidator),
    isImmutableECDSA,
    rootUninstallData,
    abi.encodePacked(address(erc7913LeanSphincsVerifier), leanSphincsPublicKey),
    teardownPlan
);

// Later (Path 1): Dedicated terminal Bunker -> leanSPHINCS (no root swap, no upgrade)
bytes memory dedicatedMigCallData = KernelV4MigrationAdapter.encodeDedicatedMigrationCallData(
    abi.encodePacked(address(leanSphincsVerifierUnrolled), leanSphincsPublicKey)
);
// Sign canonical EntryPoint `userOpHash` directly (pure 65-byte ECDSA sig) with either active Bunker signer.
```

- **`KernelUUPS`**: Calls `setRoot(packages, true, rootUninstallData)` — installs `MigrationValidator`, sets it as root, revokes the legacy root validator, and fires `legacyRoot.onUninstall`.
- **`KernelImmutableECDSA`**: Initial `root == bytes21(0)` (immutable ECDSA fallback active). Calling `setRoot(..., true, ...)` reverts `InvalidRootValidation()`. Must call `setRoot(packages, false, "")`; once `root != bytes21(0)`, `_checkValidation` never falls back to `_verifyFallbackSignature`, permanently retiring the immutable ECDSA key.
- **TOB-KERNEL-3 Cutover Bundle Boundary** (verified in [`test_kernelCutoverBundleBoundary_TOB_KERNEL_3`](test/KernelV4Migration.t.sol)): EntryPoint validates every UserOp in a `handleOps` bundle before executing any of them. An old-root UserOp validated in the **same** bundle as the `setRoot` cutover op still executes in that bundle; revocation is final for all subsequent bundles.
- **`Kernel7702` Ineligibility** (verified in [`test_kernel7702RetainsEOAFallbackAuthority`](test/KernelV4Migration.t.sol)): Even after installing `MigrationValidator` as root, `Kernel7702` retains `_erc1271RawAllowed() == true` (raw EOA fallback signatures) and the underlying EIP-7702 EOA key can always submit a Type-4 re-delegation/clear-code transaction. `Kernel7702` MUST NOT be classified as strict Bunker or PQ-only while EOA authority remains (requires EIP-7851 / EIP-8151).

### Kernel v1 (`v1.0.1`), v2 (`v2.4`), and v3 (`v3.3`) Same-Address Migration Paths
All upstream Kernel versions share `ERC1967_IMPLEMENTATION_SLOT` (`0x360894...bbc`), while Kernel v4's `kernel.v4.*` storage namespaces and Solady `Initializable` slot are completely disjoint from Kernel v1/v2 (`keccak256("zerodev.kernel") - 1`) and Kernel v3 (`kernel.v3.*`) (verified in [`test_kernelV1ToV4_storageSlotsDisjointAndMigratorGuards`](test/KernelAllVersionsMigration.t.sol)).

[`src/adapters/KernelLegacyUpgradeAdapter.sol`](src/adapters/KernelLegacyUpgradeAdapter.sol) provides atomic single-UserOp same-address migration for every legacy Kernel version, tested end-to-end against real EntryPoint v0.6, v0.7, and v0.9 with real 5,646-byte Ethereum leanSPHINCS signatures in [`test/KernelAllVersionsMigration.t.sol`](test/KernelAllVersionsMigration.t.sol):

1. **Kernel v1 (`zerodevapp/kernel@v1.0.1`, EntryPoint v0.6 -> Kernel v4, EntryPoint v0.9)**:
   - Because Kernel v1 only exposes `upgradeTo(address)` (not `upgradeToAndCall`), calling `upgradeTo` alone would leave the upgraded Kernel v4 proxy uninitialized between transactions.
   - Instead, the legacy owner submits a single EntryPoint v0.6 UserOp calling `executeAndRevert(migrator, 0, migrateFromV1(kernelV4Impl, migrationValidator, initData), DelegateCall)` on [`KernelLegacyUpgradeMigrator`](src/adapters/KernelLegacyUpgradeAdapter.sol).
   - Atomically: clears the v1 `owner` slot (enforcing `freshSigner != legacyOwner` in Bunker Mode), writes `ERC1967_IMPLEMENTATION_SLOT = kernelV4Impl`, and immediately invokes `KernelUUPS.initialize([MigrationValidator(initData)])` in the same transaction. EntryPoint v0.6 is no longer accepted after cutover; subsequent Bunker rotations and leanSPHINCS UserOps run on EntryPoint v0.9 at the exact same address.
2. **Kernel v2 (`zerodevapp/kernel@v2.4`, EntryPoint v0.6 -> Kernel v4, EntryPoint v0.9)**:
   - Legacy `ECDSAValidator` (v2 sudo prefix `0x00000000`) submits a single EntryPoint v0.6 UserOp calling `executeDelegateCall(migrator, migrateFromV2(kernelV4Impl, migrationValidator, initData, legacyOwner, legacySelectors))`.
   - Atomically: clears `KERNEL_V2_STORAGE_SLOT_1` (`defaultValidator`, `disabledMode`) and any custom `execution[sel]` entries, invokes best-effort `oldDefaultValidator.disable("")`, upgrades `ERC1967_IMPLEMENTATION_SLOT = kernelV4Impl`, and initializes Kernel v4 + `MigrationValidator`.
3. **Kernel v3 (`zerodevapp/kernel@v3.3`, EntryPoint v0.7) — Two Tested Paths**:
   - **Path 3A — In-place on Kernel v3.3 + EntryPoint v0.7 (no proxy upgrade)** via `KernelLegacyUpgradeAdapter.buildV3InPlaceMigrationCallData`:
     1. `invalidateNonce(currentNonce + 1)` (revokes prior enable-mode signatures and bumps `validNonceFrom` before installing the new root).
     2. `changeRootValidator(v3ValidatorId(migrationValidator), address(1), initData, "")` (installs `MigrationValidator` as root at the new nonce).
     3. Explicit `uninstallValidation(oldRootVId, deInitData, hookDeInitData)` plus `uninstallModule` for every extra validator, executor, and fallback selector in the same atomic batch.
     - Both `Legacy -> Bunker -> leanSPHINCS` and `Legacy -> leanSPHINCS` directly work unmodified on Kernel v3.3 + EntryPoint v0.7. *(Note: `MigrationValidator.updateERC7913Credential` checks `ENTRYPOINT_V09.getCurrentUserOpHash()`, so post-PQ credential rotation requires upgrading to Kernel v4 on EntryPoint v0.9 via Path 3B.)*
   - **Path 3B — Same-address upgrade Kernel v3.3 -> Kernel v4 (EntryPoint v0.7 -> EntryPoint v0.9)** via `KernelLegacyUpgradeAdapter.buildV3UpgradeToV4CallData`:
     - Atomic EntryPoint v0.7 batch calling `upgradeTo(kernelV4Impl)` followed immediately by `KernelUUPS.initialize([MigrationValidator(initData)])`. Because Kernel v4 uses disjoint `kernel.v4.*` storage slots, legacy v3.3 validators, executors, and fallbacks are immediately unreachable, EntryPoint v0.7 is retired, and all post-cutover operations run on Kernel v4 + EntryPoint v0.9 (including `updateERC7913Credential`).

---

## 4. Portable ERC-7579 Migration & ERC-7562 Storage Audit

### Example Migration — `MSAAdvanced` (`erc7579/erc7579-implementation@99cbd34`)
Use [`ERC7579MigrationAdapter`](src/adapters/ERC7579MigrationAdapter.sol) to build a single atomic `execute(BATCH_MODE, ...)` batch authorized by the legacy validator:

```solidity
// 1. Install MigrationValidator first (pushes to SentinelList head: SENTINEL -> migrationValidator -> legacyValidator)
// 2. Uninstall legacyValidator (prev = address(migrationValidator)) + any executors, fallbacks, hooks, pre-validation hooks
bytes memory cutoverCallData = ERC7579MigrationAdapter.buildBunkerMigrationCallData(
    msaAccount,
    address(migrationValidator),
    legacyOwner,
    freshBunkerSigner,
    teardownPlan
);
```

`MSAAdvanced` packs `validator(20B) | key(4B) | seq(8B)` into `userOp.nonce`, leaving no room for a 20-byte `nextSigner` in `nonce`. `MigrationValidator` works unmodified using `MSAAdvanced`'s normal nonce encoding.

### ERC-7562 Validation Storage Audit
In ERC-7562 (`[STO-021]` / `[STO-022]`), a storage slot in a non-account entity (`MigrationValidator`) is **associated with `sender` (`account`)** iff it is derived as `keccak256(account || x) + offset` (`0 <= offset <= 128`)—meaning `account` must be the **innermost** mapping key in Solidity:
- `_accounts[account]` (Slot `0`): `keccak256(abi.encode(account, 0)) + 0..2` (Slot `+0`: `activeAddr`/`mode`/`flags` (`bunkerEverUsed`, `hasSigner1`)/`hashEpoch`/`keyLen`/`bytes4 keyTail`; Slot `+1`: optional `signer1` in Bunker mode; Slot `+2`: `keyInline` bytes `0..31` for `<= 36B` keys such as Ethereum's 36-byte leanSPHINCS public keys — requiring only **2 SLOADs** per leanSPHINCS UserOp!).
- `_usedSigners[signer][account]` (Slot `1`): `keccak256(abi.encode(account, keccak256(abi.encode(signer, 1))))`.
- Transient ERC-7913 auth slot (`TSTORE` in PQ mode): `keccak256(abi.encode(account, keccak256(abi.encode(ERC7913_AUTH_PREFIX, userOpHash))))`.
- Verified empirically in [`test_erc7562StorageAssociationAndBenchmarks_msaAdvanced`](test/ERC7579PortableMigration.t.sol) via `vm.record()` / `vm.accesses()`: every `SLOAD` and `SSTORE` in `MigrationValidator` during both Bunker and 36-byte leanSPHINCS `validateUserOp` accesses **only** `account`-associated slots (`base + 0..2`), and `ERC7913LeanSphincsVerifier` / `LeanSphincs` perform **zero** storage reads or writes. *(Note: arbitrary ERC-7913 keys `> 36` bytes overflow into dynamic `bytes keyLong`, whose `keccak256(base + 3)` slot is not ERC-7562 associated; Ethereum's 36-byte leanSPHINCS keys stay strictly inline at `base + 1..2`.)*

---

## 5. Host Support Matrix

| Host Account | Pinned Commit / Version | Strict In-Place Migration | Paths Supported | Legacy Authority Retirement Mechanism | Classification & Notes |
| --- | --- | :---: | --- | --- | --- |
| **Kernel v4 `KernelUUPS`** | `zerodevapp/kernel@c960b42` | **Yes** | `Legacy->Bunker->PQ`, `Legacy->PQ` | `setRoot(pkg, true, uninstallData)` + atomic `uninstallModule` of extra validators, permissions, executors, fallbacks | **Eligible** (tested on real EP v0.9; TOB-KERNEL-3 cutover bundle boundary applies) |
| **Kernel v4 `KernelImmutableECDSA`** | `zerodevapp/kernel@c960b42` | **Yes** | `Legacy->Bunker->PQ`, `Legacy->PQ` | `setRoot(pkg, false, "")` (disables immutable ECDSA fallback) + atomic module teardown | **Eligible** (tested on real EP v0.9) |
| **Kernel v4 `Kernel7702`** | `zerodevapp/kernel@c960b42` | **No** | Module-compatible only | EOA fallback (`_erc1271RawAllowed`) & EIP-7702 Type-4 re-delegation remain active | **Ineligible** for strict Bunker / PQ-only until EIP-7851 + EIP-8151 |
| **Kernel v3.3 (In-Place)** | `zerodevapp/kernel@v3.3` | **Yes** | `Legacy->Bunker->PQ`, `Legacy->PQ` | `invalidateNonce` + `changeRootValidator` + explicit `uninstallValidation` & module teardown | **Eligible** (tested on real EP v0.7; no upgrade; post-PQ `updateERC7913Credential` requires v4/EP v0.9) |
| **Kernel v3.3 -> v4 Upgrade** | `zerodevapp/kernel@v3.3` -> `c960b42` | **Yes** (same-address upgrade) | `Legacy->Bunker->PQ`, `Legacy->PQ` | Atomic `upgradeTo(v4)` + `KernelUUPS.initialize([MigrationValidator])` (disjoint `kernel.v4.*` slots) | **Eligible** (tested on real EP v0.7 -> EP v0.9) |
| **Kernel v2.4 -> v4 Upgrade** | `zerodevapp/kernel@v2.4` -> `c960b42` | **Yes** (same-address upgrade) | `Legacy->Bunker->PQ`, `Legacy->PQ` | Atomic delegatecall `migrateFromV2`: clears v2 slot + selectors, upgrades to v4, initializes `MigrationValidator` | **Eligible** (tested on real EP v0.6 -> EP v0.9) |
| **Kernel v1.0.1 -> v4 Upgrade** | `zerodevapp/kernel@v1.0.1` -> `c960b42` | **Yes** (same-address upgrade) | `Legacy->Bunker->PQ`, `Legacy->PQ` | Atomic delegatecall `migrateFromV1`: clears v1 `owner`, upgrades to v4, initializes `MigrationValidator` | **Eligible** (tested on real EP v0.6 -> EP v0.9) |
| **ERC-7579 `MSAAdvanced`** | `erc7579/erc7579-implementation@99cbd34` (+EP v0.9 override) | **Yes** | `Legacy->Bunker->PQ`, `Legacy->PQ` | `installModule(VALIDATOR, MigrationValidator)` + `uninstallModule` of legacy validators, executors, fallbacks, hooks | **Eligible** (tested on real EP v0.9; ERC-7562 storage-verified) |
| **Biconomy `Nexus` (Proxy)** | `bcnmy/nexus@v1.2.0` | **Yes** (proxy only) | `Legacy->Bunker->PQ`, `Legacy->PQ` | `installModule(MigrationValidator)` + `K1Validator.onUninstall("")` (sets `getOwner == address(proxy)`, unspendable) + module teardown | **Eligible (proxy)**; **7702 Nexus EOA is ineligible** (`getOwner(eoa) == eoa`) |
| **Safe + `Safe7579`** | Safe v1.4.1 + Safe7579 | **No** (by default) | Module-compatible only | Native Safe `execTransaction` owners/threshold remain callable outside ERC-7579 unless owners are rotated to an unspendable sentinel or blocked by a Safe guard | **Module-compatible only** unless native Safe owner authority is provably disabled |
| **Standalone `BunkerAccount` / `MerkleBunkerAccount` / `LeanSphincsAccount`** | This repo (`src/`) | Reference accounts | `Bunker->PQ` / direct PQ | Built-in `AccountBase` dual-mode (`validateUserOp` + `execute` only; signature-only Bunker format) | **Reference implementations** |

---

## 6. Benchmarks & Canonical ERC-7562 Mempool Compatibility

### Test Environment & Pinned Profile
- **EntryPoint**: Real `account-abstraction v0.9.0` (`0x433709009B8330FDa32311DF1C2AFA402eD8D009`)
- **Compiler**: `solc 0.8.34`, `evm_version = "cancun"`, `optimizer = true`, `optimizer_runs = 200` (`optimizer_runs = 1_000_000` for `LeanSphincs` and `ERC7913LeanSphincsVerifier`), `via_ir = true`
- **PQ Profile**: Finalized Ethereum **leanSPHINCS** (`ethereum/lean-sphincs@164608f`, `leanSPHINCS:n18:h5.5.18:k16a10w16v36T340`: `36`-byte public key `P(18) || root(18)`, `5,646`-byte signature, 143-bit SUF-CMA in RPM) via Soldeer `lean-sphincs/LeanSphincs.sol` (`82,507` gas warm), `ERC7913LeanSphincsVerifier` (`84,527` gas warm), and `LeanSphincsVerifierHandrolled` v4 (`71,366` gas warm `ILeanSphincs` / `71,447` gas warm native `IERC7913`) imported via Soldeer from `zerodevapp/kernel-7579-plugins@be39208`.
- **Workload**: Steady-state 1 wei ETH transfer to a warm recipient (`execute(BATCH_MODE, ...)`), excluding outer L1 tx intrinsic calldata gas.

### Measured Results (`forge test -vv`)

| Host & Auth Mode | Packed UserOp Size | `validateUserOp` Gas | Full `handleOps` Gas | Fresh Slots / Op | ERC-7562 8,192B Cap |
| --- | ---: | ---: | ---: | ---: | --- |
| **Kernel v4 `KernelUUPS`** — Bunker rotation | **992 B** | **85,740** | **138,698** | **1** (validator `_usedSigners`) | Pass (992 <= 8,192) |
| **Kernel v4 `KernelUUPS`** — Terminal `Bunker -> PQ` | 992 B | — | **133,099** | **1** (inline 36B key: `keyTail` in `base+0`, `keyInline` in `base+2`) | Pass |
| **Kernel v4 `KernelUUPS`** — leanSPHINCS (`ERC7913LeanSphincsVerifier`) | **6,464 B** | 240,795 | 294,420 | **0** | **Pass (6,464 <= 8,192)** |
| **Kernel v4 `KernelUUPS`** — leanSPHINCS (**`LeanSphincsVerifierHandrolled` v4**) | **6,464 B** | **225,011** | **278,817** | **0** | **Pass (6,464 <= 8,192)** |
| **ERC-7579 `MSAAdvanced`** — Bunker rotation | **992 B** | **84,460** | **139,025** | **1** (validator `_usedSigners`) | Pass (992 <= 8,192) |
| **ERC-7579 `MSAAdvanced`** — Terminal `Bunker -> PQ` | 992 B | — | **133,513** | **1** (inline 36B key: `keyTail` in `base+0`, `keyInline` in `base+2`) | Pass |
| **ERC-7579 `MSAAdvanced`** — leanSPHINCS (`ERC7913LeanSphincsVerifier`) | **6,464 B** | 237,975 | 293,276 | **0** | **Pass (6,464 <= 8,192)** |
| **ERC-7579 `MSAAdvanced`** — leanSPHINCS (**`LeanSphincsVerifierHandrolled` v4**) | **6,464 B** | **222,244** | **277,712** | **0** | **Pass (6,464 <= 8,192)** |
| Standalone `BunkerAccount` — Bunker rotation (1 active signer) | 992 B | ~54,570 | **121,864** | 1 (EP 2D signer nonce) | Pass |
| Standalone `BunkerAccount` — Bunker rotation (2 active signers) | 992 B | 54,570 | **125,521** | 1 (EP 2D signer nonce) | Pass |
| Standalone `BunkerAccount` — Migrated leanSPHINCS (`ERC7913LeanSphincsVerifier`) | **6,464 B** | ~89k | 279,987 | **0** | **Pass (6,464 <= 8,192)** |
| Standalone `BunkerAccount` — Migrated leanSPHINCS (**`LeanSphincsVerifierHandrolled` v4**) | **6,464 B** | **~73.4k** | **265,260** | **0** | **Pass (6,464 <= 8,192)** |
| Standalone `MerkleBunkerAccount` (depth 10) | ~1,184 B | ~18,000 | **115,994** | **0** | Pass |
| Standalone `LeanSphincsAccount` (direct `LeanSphincs.sol` `164608f`) | **6,464 B** | ~84.5k | 272,697 | **0** | **Pass (6,464 <= 8,192)** |
| Standalone `LeanSphincsAccount` (direct **`LeanSphincsVerifierHandrolled` v4**) | **6,464 B** | **~73.3k** | **262,615** | **0** | **Pass (6,464 <= 8,192)** |

### Canonical ERC-7562 Public Mempool Fit (6,464 B <= 8,192 B Cap)
With Ethereum's finalized 5,646-byte leanSPHINCS signature plus standard ERC-7579 `execute(BATCH_MODE, ...)` calldata and ABI framing, a packed leanSPHINCS UserOp is **6,464 bytes** (**1,728 bytes below** the canonical ERC-7562 `LIM-010` 8,192-byte limit), `validateUserOp` uses **222k–225k gas** (`LeanSphincsVerifierHandrolled` v4) / **238k–241k gas** (`ERC7913LeanSphincsVerifier`, well below `LIM-060` 500k), and all storage reads stay strictly within ERC-7562-associated slots (`base + 0` and `base + 2`). For full real-chain Osaka (EIP-7623), Amsterdam (EIP-7976 + EIP-8037), Arbitrum Nitro `v3.12.2` + Stylus WASM (`37,890–37,905` gas warm, 2.2 KB compressed), and `LeanSphincsAggregator` (`N=1..64`, `58.2k gas/op` at `N=64` Groth16) receipts, see [`zerodevapp/kernel-7579-plugins#68`](https://github.com/zerodevapp/kernel-7579-plugins/pull/68). Wallets should still verify bundler support before executing the irreversible switch to PQ-only (or retain direct `EntryPoint.handleOps` self-submission as a fallback).

---

## 7. Security Scope & Future Frames (EIP-8141) Separation

- **EntryPoint-backed guarantee scope**: All on-chain key-retirement and `updateERC7913Credential` transient-auth guarantees are scoped to the same `account`, `chainId`, pinned EntryPoint v0.9 (`0x433709009B8330FDa32311DF1C2AFA402eD8D009`), and implementations preserving `MigrationValidator`'s rules. Do not enable a second transaction transport under that guarantee.
- **No EIP-8141 in this patch**: Native EIP-8141 Frames support is intentionally omitted. Because `MigrationValidator` stores account credentials (`verifier`, `keyLen`, `keyInline`/`keyLong`) independently of ERC-4337 transport, a future audited Frames adapter or account upgrade can reuse the exact same ERC-7913 credential state once EIP-8141 finalizes.
