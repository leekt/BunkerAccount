# BunkerAccount

Minimal ERC-4337 (v0.9) + ERC-7821 smart account in **ECDSA bunker mode**: every ECDSA key signs at most one `UserOperation` and rotates to a fresh signer address during validation, with a clean migration path to a post-quantum validator (`IBunkerValidator`, e.g. leanSPHINCS) or a UUPS implementation upgrade.

## Design

- **Per-UserOp ECDSA rotation ([`src/BunkerAccount.sol`](src/BunkerAccount.sol))**: While `validation == address(0)`, every valid UserOp must either rotate `signer` to a new address or migrate to an `IBunkerValidator`. Both transitions are EIP-712 typed (`BunkerMode` / `UpdateValidation`) so bundlers cannot tamper with `newSigner` or `validation` inside `userOp.signature`.
- **On-chain ERC-1271 ([`src/OnchainSignature.sol`](src/OnchainSignature.sol))**: Off-chain ECDSA signatures would expose the active signer's public key outside a UserOp. In bunker mode, `isValidSignature` only accepts hashes approved on-chain with a `validUntil` timestamp via `addSignedHash`. After migrating to `validation`, non-empty signatures fall back to `_rawSignatureValidation`.
- **Upgrade & migration safety**: Both `BunkerAccount` and `OnchainSignature` use ERC-7201 namespaced storage behind UUPS (`UUPSUpgradeable`). Post-migration validator/key rotation is supported directly via `updateValidation` without requiring an implementation upgrade.

### Bunker-Mode Signature Layout

```text
ecdsaSig (65 bytes) || mode (1 byte) || extData
  mode = 0x00: extData = newSigner (20 bytes)
  mode = 0x01: extData = newValidation (20 bytes) || newValidationData (0+ bytes)
```

Malformed or dummy signatures (including `< 66` bytes, unknown modes, or invalid ECDSA signatures with zero/current `newSigner` or `newValidation`) return `SIG_VALIDATION_FAILED` (`1`) instead of reverting so ERC-4337 gas estimation works cleanly.

## Security & Threat Model

- **What this protects against**: At-rest exposure (an unused Ethereum address only reveals the Keccak hash of its public key) and *harvest-now, crack-later* adversaries (a slow CRQC that takes hours/days to break previously exposed ECDSA pubkeys).
- **What this does *not* protect against**: A *fast* CRQC capable of recovering a secp256k1 private key within mempool/block-inclusion latency (~seconds) and front-running the active UserOp with a competing UserOp at the same nonce. Full spend-time quantum resistance requires migrating `validation` to a post-quantum scheme (or hash-based OTS).
- **Wallet key hygiene**:
  - Derive one-time signers monotonically and **never reuse** a key that previously signed a UserOp or off-chain message (the contract only enforces `newSigner != signer` to save gas).
  - **Domain-separate HD paths by `chainId`**: reusing the same key stream across chains leaks the active signer's public key on other chains where that key has not yet rotated.
  - **Dropped UserOps**: if a signed UserOp is broadcast to a mempool/bundler and never lands on-chain, that key's pubkey is already exposed off-chain—replace and rotate promptly.
  - **Parallel UserOps (2D nonces)**: concurrent ops must be chained (`s0 -> s1 -> s2`) and executed in order.

## Usage

```shell
forge soldeer install
forge fmt --check
forge build --sizes
forge test -vvv
```
