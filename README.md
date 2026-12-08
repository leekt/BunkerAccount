# BunkerAccount

Minimal ERC-4337 (v0.9) + ERC-7821 smart account in **ECDSA bunker mode**: every ECDSA key signs at most one `UserOperation` and rotates to a fresh signer address during validation, with a clean migration path to an **ERC-7913** validator (`verifier(20) || key`, e.g. leanSPHINCS / P-256 / WebAuthn / ERC-1271) or a UUPS implementation upgrade.

## Design

- **Per-UserOp ECDSA rotation ([`src/BunkerAccount.sol`](src/BunkerAccount.sol))**: While `validator` is empty, every valid UserOp must either rotate `signer` to a new address or migrate to an ERC-7913 `validator`. Both transitions are EIP-712 typed (`BunkerMode` / `UpdateValidator`) so bundlers cannot tamper with `newSigner` or `validator` inside `userOp.signature`.
- **ERC-7913 validator migration**: Once migrated, validation delegates to OpenZeppelin's `SignatureChecker.isValidSignatureNow(validator, hash, signature)` — supporting both `IERC7913SignatureVerifier` contracts (`verifier(20) || key`) and 20-byte address signers (ERC-1271 / EOA).
- **On-chain ERC-1271 ([`src/OnchainSignature.sol`](src/OnchainSignature.sol))**: Off-chain ECDSA signatures would expose the active signer's public key outside a UserOp. In bunker mode, `isValidSignature` only accepts hashes approved on-chain with a `validUntil` timestamp via `addSignedHash`. After migrating to an ERC-7913 `validator`, non-empty signatures fall back to `_rawSignatureValidation`.
- **Upgrade & migration safety**: Both `BunkerAccount` and `OnchainSignature` use ERC-7201 namespaced storage behind UUPS (`UUPSUpgradeable`). Post-migration validator/key rotation is supported directly via `updateValidator` without requiring an implementation upgrade.

### Bunker-Mode Signature Layout

```text
ecdsaSig (65 bytes) || mode (1 byte) || extData
  mode = 0x00: extData = newSigner (20 bytes)
  mode = 0x01: extData = validator (ERC-7913: verifier(20) || key)
```

Malformed or dummy signatures (including `< 66` bytes, unknown modes, or invalid ECDSA signatures with zero/current `newSigner` or invalid `validator`) return `SIG_VALIDATION_FAILED` (`1`) instead of reverting so ERC-4337 gas estimation works cleanly.

## Security & Threat Model

- **What this protects against**: At-rest exposure (an unused Ethereum address only reveals the Keccak hash of its public key) and *harvest-now, crack-later* adversaries (a slow CRQC that takes hours/days to break previously exposed ECDSA pubkeys).
- **What this does *not* protect against**: A *fast* CRQC capable of recovering a secp256k1 private key within mempool/block-inclusion latency (~seconds) and front-running the active UserOp with a competing UserOp at the same nonce. Full spend-time quantum resistance requires migrating `validator` to a post-quantum ERC-7913 verifier (or hash-based OTS).
- **Wallet key hygiene**:
  - Derive one-time signers monotonically and **never reuse** a key that previously signed a UserOp or off-chain message (the contract only enforces `newSigner != signer` to save gas).
  - **Note (multichain)**: Wallets must derive disjoint signer streams per `chainId` (e.g., include `chainId` in the HD path). Reusing the same key sequence across chains leaks the active signer's public key on every other chain still holding that signer.
  - **Dropped UserOps**: If a signed UserOp is broadcast to a mempool/bundler and never lands on-chain, that key's pubkey is already exposed off-chain—replace and rotate promptly.
  - **Parallel UserOps (2D nonces)**: Concurrent ops must be chained (`s0 -> s1 -> s2`) and executed in order.

## Usage

```shell
forge soldeer install
forge fmt --check
forge build --sizes
forge test -vvv
```
