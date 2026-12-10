# BunkerAccount

ERC-4337 (v0.9) + ERC-7579 / ERC-7821 Bunker Mode and post-quantum (leanSPHINCS) smart account suite:

- **Shared ERC-7579 Same-Address Migration** ([`MIGRATION.md`](MIGRATION.md)):
  - **[`MigrationValidator`](src/modules/MigrationValidator.sol)**: Host-agnostic ERC-7579 Type 1 validator supporting mutually exclusive **Bunker Mode** (up to **2 independent one-time rotating ECDSA signers**, pure 65-byte ECDSA signature over `userOpHash`, `nextAuth` in ERC-7821 `BATCH_OPDATA_MODE` `opData`, ERC-7562-associated signer registry) and **ERC-7913** (e.g. leanSPHINCS) with in-place `Bunker -> leanSPHINCS` migration (no root swap, no upgrade). **Recommended default for Kernel v4 and all portable ERC-7579 accounts.**
  - **Opt-In Kernel v4 Scoped Validation Context** ([`patches/kernel-v4-scoped-validation-context.patch`](patches/kernel-v4-scoped-validation-context.patch), [`KernelWithValidationContext`](src/kernel/KernelWithValidationContext.sol), [`KernelNonceLaneValidator`](src/modules/KernelNonceLaneValidator.sol)): Minimal ~25-line EIP-1153 transient dispatch guard enabling Kernel's signing-address EntryPoint nonce lane (`[0x00|0x00|signingAddr(20B)|0xB007|seq=0]`, no mode bits) without a duplicate per-signer mapping; benchmarked head-to-head against portable `MigrationValidator` (`-19,279` `validateUserOp` gas, `-2,192` full `handleOps` gas, identical `1` total fresh slot/rotation).
  - **[`KernelV4MigrationAdapter`](src/adapters/KernelV4MigrationAdapter.sol)** & **[`KernelLegacyUpgradeAdapter`](src/adapters/KernelLegacyUpgradeAdapter.sol)**: Atomic old-root-authorized same-address migration across **all Kernel versions v1 (`v1.0.1`), v2 (`v2.4`), v3 (`v3.3` in-place on EP v0.7 and upgrade to v4), and v4 (`KernelUUPS` + `KernelImmutableECDSA` + opt-in patched upgrade)** with full legacy-authority teardown.
  - **[`ERC7579MigrationAdapter`](src/adapters/ERC7579MigrationAdapter.sol)**: Portable atomic migration calldata builder proven on `erc7579/erc7579-implementation` `MSAAdvanced` (`99cbd34`).
- **Standalone Reference Accounts** (built on shared dual-mode [`AccountBase`](src/AccountBase.sol)):
  - **[`BunkerAccount`](src/BunkerAccount.sol)**: Rotating ECDSA Bunker Mode with **2 independent rotating ECDSA signers** (`slot 0` and optional `slot 1`, no special non-rotating emergency role), signing-address EntryPoint v0.9 2D nonce (`uint256(uint160(signingAddr)) << 64`, `seq = 0`, no mode bits), pure 65-byte ECDSA signatures over canonical `userOpHash`, `nextAuth` in ERC-7821 `BATCH_OPDATA_MODE` `opData`, and dedicated terminal migration to ERC-7913.
  - **[`MerkleBunkerAccount`](src/MerkleBunkerAccount.sol)**: Ordered Merkle-tree rotating ECDSA variant paying **0 fresh storage slots per tx** (immune to EIP-8037 state-creation gas) with cold emergency recovery and ERC-7913 migration.
  - **[`LeanSphincsAccount`](src/LeanSphincsAccount.sol)**: Standalone direct post-quantum account backed by Ethereum's finalized **leanSPHINCS** verifier (`ethereum/lean-sphincs@164608f`: `leanSPHINCS:n18:h5.5.18:k16a10w16v36T340`, 36-byte public key `P(18) || root(18)`, 5,646-byte signature) imported directly via Soldeer (`lean-sphincs/LeanSphincs.sol`), alongside the ERC-7913 adapter (`ERC7913LeanSphincsVerifier`), extreme-optimized native-ERC-7913 EVM verifier (`LeanSphincsVerifierHandrolled`), Arbitrum Stylus WASM verifier, and `LeanSphincsAggregator` from `zerodevapp/kernel-7579-plugins@6d23a87`.

## Wire Format (Pure Signatures & Two Independent Rotating Signers)

Across [`BunkerAccount`](src/BunkerAccount.sol), [`MigrationValidator`](src/modules/MigrationValidator.sol), and [`KernelNonceLaneValidator`](src/modules/KernelNonceLaneValidator.sol), **`userOp.signature` holds strictly ONLY the signature itself**—never `nextAuth` or any auxiliary transition data, and with **no** Bunker EIP-712 wrapper:

- **In Bunker Mode**:
  - **2 independent rotating ECDSA signers** (`slot 0` and optional `slot 1`): either registered signer can independently authorize UserOps, rotate its own slot when used, replace a lost sibling slot via `setSigner(slot, freshSigner)`, or execute terminal migration to ERC-7913 (clearing both slots).
  - **`userOp.signature`**: strictly the **65-byte ECDSA signature** (`r || s || v`, EIP-2 low-`s`) directly over EntryPoint's canonical chain- and EntryPoint-bound `userOpHash` (which already commits to `userOp.nonce` and `userOp.callData`).
  - **`userOp.nonce`** (strictly signer-address non-reuse, **no mode flags**):
    - `BunkerAccount`: `uint256(uint160(signingAddr)) << 64` (`seq = 0`, high 32 bits `0`). Identifies which registered signer slot (`0` or `1`) validates this UserOp, and EntryPoint consumes `(signingAddr, 0) -> 1` so no ECDSA public key can ever authorize two UserOps.
    - `KernelNonceLaneValidator`: `(uint256(uint160(signingAddr)) << 80) | (uint256(0xB007) << 64)` (`seq = 0`, backed by Kernel's one-shot scoped validation context).
    - `MigrationValidator` (portable): uses the host account's normal nonce (`validator | key | seq`) and tracks used signers in ERC-7562-associated `_usedSigners[signer][account]`.
  - **`userOp.callData`**: canonical ERC-7821 `execute(BATCH_OPDATA_MODE, abi.encode(calls, nextAuth))` (`BATCH_OPDATA_MODE = 0x0100000000007821000200...00`):

| `nextAuth.length` (in `opData`) | Meaning | Required `calls` | Signed Payload |
| --- | --- | --- | --- |
| **`< 20` bytes** or non-`BATCH_OPDATA_MODE` | Invalid | — | Reverts `InvalidNextAuth()` |
| **`== 20` bytes** | Ordinary Bunker rotation of the signing slot (`0` or `1`) to `address(bytes20(nextAuth))` | Arbitrary `Execution[] calls` | Canonical EntryPoint `userOpHash` (65B ECDSA sig) |
| **`> 20` bytes** | Dedicated terminal migration to ERC-7913 `verifier(20) \|\| non-empty key` (clears both Bunker signers) | **Empty `calls = []`** (reverts `InvalidMigrationCallData()` if non-empty) | Canonical EntryPoint `userOpHash` (65B ECDSA sig) |

- **After ERC-7913 activation**: `userOp.callData` is ordinary ERC-7821/ERC-7579 `execute(BATCH_MODE, abi.encode(calls))`, and `userOp.signature` is the verbatim verifier-defined signature (e.g. 5,646-byte Ethereum leanSPHINCS signature) over canonical EntryPoint `userOpHash`. No ECDSA fallback remains.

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

## Benchmarks (Real EntryPoint v0.9, Finalized 5,646B Ethereum leanSPHINCS Signatures)

### 1. Account & Migration Benchmarks (EntryPoint v0.9 `handleOps`, Foundry EVM)

Measured on real EntryPoint v0.9 (`solc 0.8.34`, `evm_version = "cancun"`, `optimizer_runs = 200` with `optimizer_runs = 1_000_000` on Soldeer `lean-sphincs/LeanSphincs.sol` and `ERC7913LeanSphincsVerifier`, `via_ir = true`; steady-state 1 wei transfer to warm recipient, excluding outer tx intrinsic calldata gas):

| Host / Account | Mode / Verifier | Packed UserOp Size | `validateUserOp` Gas | Full `handleOps` Gas | Fresh Slots / Op (Mod + EP) |
| --- | --- | ---: | ---: | ---: | ---: |
| **Kernel v4 `KernelUUPS`** + `MigrationValidator` (Portable) | Bunker rotation | 992 B | 85,740 | **138,698** | **1** (`1 + 0`) |
| **Kernel v4 `KernelUUPS`** + `KernelNonceLaneValidator` (Patched) | Bunker rotation | 992 B | **64,846** | **136,891** | **1** (`0 + 1`) |
| **Kernel v4 `KernelUUPS`** + `MigrationValidator` | leanSPHINCS (`ERC7913LeanSphincsVerifier`) | **6,464 B** (PASS) | 240,795 | 294,420 | **0** (`0 + 0`) |
| **Kernel v4 `KernelUUPS`** + `MigrationValidator` | leanSPHINCS (**`LeanSphincsVerifierHandrolled` v4**) | **6,464 B** (PASS) | **225,011** (-15,784) | **278,817** (-15,603) | **0** (`0 + 0`) |
| **ERC-7579 `MSAAdvanced`** + `MigrationValidator` | Bunker rotation | 992 B | 84,460 | **139,025** | **1** (`1 + 0`) |
| **ERC-7579 `MSAAdvanced`** + `MigrationValidator` | leanSPHINCS (`ERC7913LeanSphincsVerifier`) | **6,464 B** (PASS) | 237,975 | 293,276 | **0** (`0 + 0`) |
| **ERC-7579 `MSAAdvanced`** + `MigrationValidator` | leanSPHINCS (**`LeanSphincsVerifierHandrolled` v4**) | **6,464 B** (PASS) | **222,244** (-15,731) | **277,712** (-15,564) | **0** (`0 + 0`) |
| Standalone `BunkerAccount` (1 active signer) | Bunker rotation (EP 2D signer nonce) | 992 B | ~54,570 | **121,864** | **1** (`0 + 1`) |
| Standalone `BunkerAccount` (2 active signers) | Bunker rotation (EP 2D signer nonce) | 992 B | 54,570 | **125,521** | **1** (`0 + 1`) |
| Standalone `BunkerAccount` | Migrated leanSPHINCS (`ERC7913LeanSphincsVerifier`) | **6,464 B** (PASS) | ~89k | 279,987 | **0** (`0 + 0`) |
| Standalone `BunkerAccount` | Migrated leanSPHINCS (**`LeanSphincsVerifierHandrolled` v4**) | **6,464 B** (PASS) | **~73.4k** | **265,260** (-14,727) | **0** (`0 + 0`) |
| Standalone `MerkleBunkerAccount` (depth 10) | Merkle Bunker (1,024 keys) | 1,184 B | ~18,000 | **115,994** | **0** (`0 + 0`) |
| Standalone `LeanSphincsAccount` | Direct `LeanSphincs.sol` (`164608f`, 82.5k warm) | **6,464 B** (PASS) | ~84.5k | 272,697 | **0** (`0 + 0`) |
| Standalone `LeanSphincsAccount` | Direct **`LeanSphincsVerifierHandrolled` v4** (71.4k warm) | **6,464 B** (PASS) | **~73.3k** | **262,615** (-10,082) | **0** (`0 + 0`) |

### 2. Verifier, Stylus WASM, & Aggregator Real-Chain Receipts (`kernel-7579-plugins#68`)

Full real-chain receipts across **Anvil 1.9.0 Osaka (EIP-7623)**, **Anvil 1.9.0 Amsterdam (EIP-7976 + EIP-8037 + EIP-7825)**, and **Arbitrum Nitro `v3.12.2`** (pure L2 execution gas `gasUsed - gasUsedForL1`) are recorded in [`zerodevapp/kernel-7579-plugins#68`](https://github.com/zerodevapp/kernel-7579-plugins/pull/68) (`be39208`, `bench/results.json`):

| Verifier / Path (Finalized `164608f`, 5,646B sig) | Bare Warm Gas | Osaka `N=1` Warm | Osaka `N=64` (`gas/op`) | Amsterdam `N=1` Warm | Amsterdam `N=64` (`gas/op`) | Nitro `v3.12.2` `N=1` / `N=8` (`L2 gas/op`) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Upstream `LeanSphincs.sol` (direct `handleOps`) | 82,507 (11.6 KB) | 258,224 | 234,094/op | 420,760 | *Exceeds EIP-7825 16.77M cap* | 258,378 / 224,136/op |
| **`LeanSphincsVerifierHandrolled` (v4)** (direct `handleOps`) | **71,366** (23.2 KB) | **256,570** (exact floor) | 234,099/op | 420,760 | *Exceeds EIP-7825 16.77M cap* | **247,247** / **213,074/op** |
| **`Stylus WASM` (`native_keccak256`)** (direct `handleOps`) | **37,905** (2.2 KB) | — | — | — | — | **213,631** / **179,594/op** |
| **`LeanSphincsAggregator`** (0-gas mock floor) | — | 100,282 | 55,152/op | 115,482 | 72,222/op | 100,270 / 58,928/op |
| **`LeanSphincsAggregator`** (BN254 Groth16, 256B proof) | ~195k (`ecPairing`) | 292,541 (breaks even `N=2`) | **58,208/op** (4.02×) | **307,729** (breaks even `N=1`!) | **75,278/op** (5.31×) | 292,529 / **82,983/op** (`N=64`: **58,161/op**) |

> **Canonical ERC-7562 Mempool Compatibility**: With Ethereum's finalized 5,646-byte `lean-sphincs` signature (`ethereum/lean-sphincs@164608f`), a packed leanSPHINCS UserOp is **6,464 bytes** — **1,728 bytes under** the canonical ERC-7562 `LIM-010` cap (**8,192 bytes**), with `validateUserOp` at **222k–225k gas** (`LeanSphincsVerifierHandrolled` v4) / **238k–241k gas** (`ERC7913LeanSphincsVerifier`, well under `LIM-060` 500k) and 36-byte public keys stored strictly inline in ERC-7562-associated storage (`base + 0` & `base + 2`, only 2 SLOADs per UserOp, zero dynamic overflow slots).

## Verification & Usage

- **Foundry suite**: 74 tests across 10 suites (real EntryPoint v0.6, v0.7, and v0.9 `handleOps`, Soldeer-imported `ethereum/lean-sphincs@164608f` `python_key0_0` verification, `LeanSphincsVerifierHandrolled` differential & EntryPoint gas comparisons, real 5,646B leanSPHINCS signatures across standalone accounts, **Kernel v1 (`v1.0.1`), v2 (`v2.4`), v3 (`v3.3` in-place + upgrade), and v4 (`KernelUUPS`/`KernelImmutableECDSA` unmodified & patched)**, and portable `MSAAdvanced`, 2-independent-rotating-signer tests, ERC-7562 storage-association & `LIM-010` size checks, Kernel nonce-only refutation, scoped validation context isolation, head-to-head Portable vs. NonceLane comparison, TOB-KERNEL-3 boundary, and cross-version storage disjointness).
- **Halmos symbolic suite** ([`test/halmos/BunkerAccountHalmos.t.sol`](test/halmos/BunkerAccountHalmos.t.sol)): 13 symbolic checks covering `AccountBase`, `BunkerAccount`, `MerkleBunkerAccount`, and `MigrationValidator` with 0 truncated bounds. *(Halmos checks prove those contract-level properties symbolically; EntryPoint v0.9 `NonceManager` and bundle rollback are tested empirically in Foundry.)*

```shell
forge soldeer install
forge fmt --check
forge build --sizes
forge test -vv
halmos --contract BunkerAccountHalmosTest --solver-timeout-assertion 60000
```
