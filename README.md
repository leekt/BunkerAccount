# BunkerAccount

ERC-4337 (v0.9) + ERC-7579 / ERC-7821 Bunker Mode and post-quantum (leanSPHINCS) smart account suite:

- **Shared ERC-7579 Same-Address Migration** ([`MIGRATION.md`](MIGRATION.md)):
  - **[`MigrationValidator`](src/modules/MigrationValidator.sol)**: Host-agnostic ERC-7579 Type 1 validator supporting mutually exclusive **Bunker Mode** (one-time rotating ECDSA, signature-only `ecdsaSig[65] || nextAuth`, ERC-7562-associated signer registry) and **ERC-7913** (e.g. leanSPHINCS) with in-place `Bunker -> leanSPHINCS` migration (no root swap, no upgrade). **Recommended default for Kernel v4 and all portable ERC-7579 accounts.**
  - **Opt-In Kernel v4 Scoped Validation Context** ([`patches/kernel-v4-scoped-validation-context.patch`](patches/kernel-v4-scoped-validation-context.patch), [`KernelWithValidationContext`](src/kernel/KernelWithValidationContext.sol), [`KernelNonceLaneValidator`](src/modules/KernelNonceLaneValidator.sol)): Minimal ~25-line EIP-1153 transient dispatch guard enabling Kernel's `nextSigner` EntryPoint nonce lane without a duplicate per-signer mapping; benchmarked head-to-head against portable `MigrationValidator` (`-17,727` `validateUserOp` gas, `-631` full `handleOps` gas, identical `1` total fresh slot/rotation).
  - **[`KernelV4MigrationAdapter`](src/adapters/KernelV4MigrationAdapter.sol)** & **[`KernelLegacyUpgradeAdapter`](src/adapters/KernelLegacyUpgradeAdapter.sol)**: Atomic old-root-authorized same-address migration across **all Kernel versions v1 (`v1.0.1`), v2 (`v2.4`), v3 (`v3.3` in-place on EP v0.7 and upgrade to v4), and v4 (`KernelUUPS` + `KernelImmutableECDSA` + opt-in patched upgrade)** with full legacy-authority teardown.
  - **[`ERC7579MigrationAdapter`](src/adapters/ERC7579MigrationAdapter.sol)**: Portable atomic migration calldata builder proven on `erc7579/erc7579-implementation` `MSAAdvanced` (`99cbd34`).
- **Standalone Reference Accounts** (built on shared dual-mode [`AccountBase`](src/AccountBase.sol)):
  - **[`BunkerAccount`](src/BunkerAccount.sol)**: Rotating ECDSA Bunker Mode using the incoming signer as EntryPoint v0.9 2D nonce key (`seq = 0`), aligned to the signature-only `ecdsaSig[65] || nextAuth` wire format, with optional bundler-free cold `emergencySigner` and dedicated terminal migration to ERC-7913.
  - **[`MerkleBunkerAccount`](src/MerkleBunkerAccount.sol)**: Ordered Merkle-tree rotating ECDSA variant paying **0 fresh storage slots per tx** (immune to EIP-8037 state-creation gas) with cold emergency recovery and ERC-7913 migration.
  - **[`LeanSphincsAccount`](src/LeanSphincsAccount.sol)**: Standalone direct post-quantum account backed by Keccak-256 **leanSPHINCS** verifiers (`LeanSphincsVerifierUnrolled`, `LeanSphincsVerifierEVM`, and `ERC7913LeanSphincsVerifier`).

## Wire Format (Signature-Only Bunker Transitions)

Both [`MigrationValidator`](src/modules/MigrationValidator.sol) and standalone [`BunkerAccount`](src/BunkerAccount.sol) keep execution calldata clean (ordinary ERC-7579 / ERC-7821 `execute(BATCH_MODE, abi.encode(calls))`, with **no** `BATCH_OPDATA_MODE`) and place all per-UserOp Bunker transition data exclusively in `userOp.signature`:

```text
userOp.signature = ecdsaSignature[65] || nextAuth
```

| `nextAuth.length` | Meaning | Required `callData` | EIP-712 Signed Payload |
| --- | --- | --- | --- |
| **`< 20` bytes** (sig `< 85`B) | Invalid | — | Reverts `InvalidNextAuth()` |
| **`== 20` bytes** | Ordinary Bunker rotation to ECDSA `address(bytes20(nextAuth))` | Ordinary `execute(BATCH_MODE, abi.encode(calls))` | `BunkerAuthorization(..., userOpHash, nextAuth)` |
| **`> 20` bytes** | Dedicated terminal migration to ERC-7913 `verifier(20) \|\| non-empty key` | **Dedicated 164B empty batch** `execute(BATCH_MODE, abi.encode([]))` | `BunkerAuthorization(..., userOpHash, nextAuth)` |

- **In `MigrationValidator`**: EIP-712 domain `MigrationValidator` v1 (`chainId`, `verifyingContract = address(migrationValidator)`), struct `BunkerAuthorization(address account,bytes32 userOpHash,bytes nextAuth)`. Retired signers are tracked in ERC-7562-associated `_usedSigners[signer][account]` and persist across `onUninstall` / `onInstall`.
- **In standalone `BunkerAccount`**: EIP-712 domain `BunkerAccount` v1 (`chainId`, `verifyingContract = address(account)`), struct `BunkerAuthorization(bytes32 userOpHash,bytes nextAuth)`. Ordinary rotation consumes EntryPoint v0.9 2D nonce `(uint256(uint160(nextAddr)) << 64)` (seq `0`); terminal migration consumes `MIGRATION_NONCE = uint256(1 << 191) << 64` and permanently clears `signer` and `emergencySigner`.
- **After ERC-7913 activation**: `userOp.signature` is an ordinary verifier-defined signature over canonical EntryPoint `userOpHash`. No ECDSA or recovery fallback remains.

## Same-Address Migration Summary & Support Matrix

See [`MIGRATION.md`](MIGRATION.md) for full migration examples, the Kernel v4 nonce-only optimization refutation, Kernel v3.3 `changeRootValidator` instructions, TOB-KERNEL-3 cutover bundle boundary, and ERC-7562 storage audit.

| Host | Strict In-Place Migration | Paths | Notes |
| --- | :---: | --- | --- |
| **Kernel v4 `KernelUUPS`** (`c960b42`) | **Yes** | `Legacy->Bunker->PQ`, `Legacy->PQ` | `setRoot(pkg, true, uninstallData)` + atomic teardown of extra validators, permissions, executors, fallbacks |
| **Kernel v4 `KernelImmutableECDSA`** (`c960b42`) | **Yes** | `Legacy->Bunker->PQ`, `Legacy->PQ` | `setRoot(pkg, false, "")` permanently disables immutable ECDSA fallback + atomic teardown |
| **Kernel v4 `Kernel7702`** (`c960b42`) | **No** | Module-compatible only | EOA fallback & Type-4 re-delegation remain active (requires EIP-7851 + EIP-8151) |
| **Kernel v3.3** (`v3.3`, EP v0.7) | **Yes** (in-place or v4 upgrade) | `Legacy->Bunker->PQ`, `Legacy->PQ` | Tested on real EP v0.7 (`invalidateNonce` + `changeRootValidator` + teardown) and EP v0.7 -> v0.9 (`upgradeTo(v4)` + `initialize`) |
| **Kernel v2.4** (`v2.4`, EP v0.6) | **Yes** (same-address upgrade) | `Legacy->Bunker->PQ`, `Legacy->PQ` | Tested on real EP v0.6 -> EP v0.9 via atomic delegatecall `migrateFromV2` -> Kernel v4 |
| **Kernel v1.0.1** (`v1.0.1`, EP v0.6) | **Yes** (same-address upgrade) | `Legacy->Bunker->PQ`, `Legacy->PQ` | Tested on real EP v0.6 -> EP v0.9 via atomic delegatecall `migrateFromV1` -> Kernel v4 |
| **ERC-7579 `MSAAdvanced`** (`99cbd34`) | **Yes** | `Legacy->Bunker->PQ`, `Legacy->PQ` | Portable `MigrationValidator` using host nonce + ERC-7562-associated signer registry |
| **Biconomy `Nexus` v1.2.0** | **Proxy only** | `Legacy->Bunker->PQ`, `Legacy->PQ` | Proxy retires `K1Validator` via `onUninstall("")`; 7702 EOA ineligible |
| **Safe + `Safe7579`** | **No** (default) | Module-compatible only | Native Safe `execTransaction` owners remain active unless disabled/guarded |

## Benchmarks (Real EntryPoint v0.9, Real 7,740B leanSPHINCS Signatures)

Measured on real EntryPoint v0.9 (`solc 0.8.34`, `evm_version = "cancun"`, `optimizer_runs = 200`, `via_ir = true`; steady-state 1 wei transfer to warm recipient, excluding L1 tx intrinsic calldata gas):

| Host / Account | Mode | Packed UserOp Size | `validateUserOp` Gas | Full `handleOps` Gas | Fresh Slots / Op (Mod + EP) |
| --- | --- | ---: | ---: | ---: | ---: |
| **Kernel v4 `KernelUUPS`** + `MigrationValidator` (Portable) | Bunker rotation | 896 B | 84,116 | **140,085** | **1** (`1 + 0`) |
| **Kernel v4 `KernelUUPS`** + `KernelNonceLaneValidator` (Patched) | Bunker rotation | 896 B | **66,589** | **139,655** | **1** (`0 + 1`) |
| **Kernel v4 `KernelUUPS`** + `MigrationValidator` | leanSPHINCS (unrolled, native ERC-7913) | **8,544 B*** | **250,285** | **306,262** | **0** (`0 + 0`) |
| **ERC-7579 `MSAAdvanced`** + `MigrationValidator` | Bunker rotation | 896 B | 83,817 | **139,493** | **1** (`1 + 0`) |
| **ERC-7579 `MSAAdvanced`** + `MigrationValidator` | leanSPHINCS (unrolled, native ERC-7913) | **8,544 B*** | **246,521** | **305,904** | **0** (`0 + 0`) |
| Standalone `BunkerAccount` | Bunker rotation (EP 2D nonce) | 896 B | ~55,400 | **124,021** | **1** (`0 + 1`) |
| Standalone `BunkerAccount` | Migrated leanSPHINCS (native ERC-7913) | **8,544 B*** | ~71,000 | **309,515** | **0** (`0 + 0`) |
| Standalone `MerkleBunkerAccount` (depth 10) | Merkle Bunker (1,024 keys) | 1,184 B | ~18,000 | **115,928** | **0** (`0 + 0`) |
| Standalone `LeanSphincsAccount` (unrolled) | Direct leanSPHINCS (unrolled) | **8,544 B*** | ~70,000 | **291,666** | **0** (`0 + 0`) |

> **\*PQ-Only Submission Cap Warning**: A packed leanSPHINCS UserOp is **8,544 bytes**, exceeding the canonical ERC-7562 public mempool UserOp size cap (**8,192 bytes**) by **352 bytes**. Before switching an account permanently to PQ-only, wallets must verify a PQ-capable bundler (`maxUserOpSize >= 16,384`, `maxVerificationGas >= 400,000`) or direct `EntryPoint.handleOps` self-submission (see [`MIGRATION.md#6-benchmarks--canonical-bundler-size-cap-warning`](MIGRATION.md#6-benchmarks--canonical-bundler-size-cap-warning)).

## Verification & Usage

- **Foundry suite**: 71 tests across 9 suites (real EntryPoint v0.6, v0.7, and v0.9 `handleOps`, real 7,740B leanSPHINCS signatures across standalone accounts, **Kernel v1 (`v1.0.1`), v2 (`v2.4`), v3 (`v3.3` in-place + upgrade), and v4 (`KernelUUPS`/`KernelImmutableECDSA` unmodified & patched)**, and portable `MSAAdvanced`, ERC-7562 storage-association checks, Kernel nonce-only refutation, scoped validation context isolation, head-to-head Portable vs. NonceLane comparison, TOB-KERNEL-3 boundary, and cross-version storage disjointness).
- **Halmos symbolic suite** ([`test/halmos/BunkerAccountHalmos.t.sol`](test/halmos/BunkerAccountHalmos.t.sol)): 13 symbolic checks covering `AccountBase`, `BunkerAccount`, `MerkleBunkerAccount`, and `MigrationValidator` with 0 truncated bounds. *(Halmos checks prove those contract-level properties symbolically; EntryPoint v0.9 `NonceManager` and bundle rollback are tested empirically in Foundry.)*

```shell
forge soldeer install
forge fmt --check
forge build --sizes
forge test -vv
halmos --contract BunkerAccountHalmosTest --solver-timeout-assertion 60000
```
