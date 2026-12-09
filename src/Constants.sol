// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

// =========================================================================
// ERC-7201 Namespaced Storage Slots (Standalone Accounts)
// =========================================================================

/// @dev keccak256(abi.encode(uint256(keccak256("bunker.storage.OnchainSig")) - 1)) & ~bytes32(uint256(0xff))
bytes32 constant ONCHAIN_SIG_STORAGE_SLOT = 0x5b8066e29a201fd410a0e485b955c252a822e92d492337d3a6e4953224d1d500;

/// @dev keccak256(abi.encode(uint256(keccak256("bunker.storage.AccountBase")) - 1)) & ~bytes32(uint256(0xff))
bytes32 constant ACCOUNT_BASE_STORAGE_SLOT = 0xc97ce59f9b3417264c1fe31ff33f2a4efc38923b6ea9d33f1c96ab4a66977b00;

/// @dev keccak256(abi.encode(uint256(keccak256("bunker.storage.BunkerAccount")) - 1)) & ~bytes32(uint256(0xff))
bytes32 constant BUNKER_ACCOUNT_STORAGE_SLOT = 0x1f51ac9109d9e1e60571f13a2a1c7f880e16a3b751b6d489aa0db672a3ea2900;

/// @dev keccak256(abi.encode(uint256(keccak256("bunker.storage.MerkleBunkerAccount")) - 1)) & ~bytes32(uint256(0xff))
bytes32 constant MERKLE_BUNKER_ACCOUNT_STORAGE_SLOT =
    0xecfefceac0dd0f176b9ee2fe23164b7f02eb6096ccf4bbd6e4447d981de8d500;

/// @dev keccak256(abi.encode(uint256(keccak256("bunker.storage.LeanSphincsAccount")) - 1)) & ~bytes32(uint256(0xff))
bytes32 constant LEAN_SPHINCS_ACCOUNT_STORAGE_SLOT = 0x5c154150bdc851f1e8ca7c1dc5f340d0968b5acc2ed84b1317c8b76b9f372c00;

// =========================================================================
// ERC-7821 / ERC-7579 Execution Modes & Dedicated Terminal Migration Guard
// =========================================================================

/// @dev Standard ERC-7821 / ERC-7579 single-batch execution mode without `opData`.
bytes32 constant BATCH_MODE = 0x0100000000000000000000000000000000000000000000000000000000000000;

/// @dev Exact byte length of canonical empty ERC-7821 batch `execute(BATCH_MODE, abi.encode(new Execution[](0)))`.
uint256 constant DEDICATED_MIGRATION_CALLDATA_LENGTH = 164;

/// @dev Exact hash of canonical empty ERC-7821 batch `execute(BATCH_MODE, abi.encode(new Execution[](0)))` (164 bytes).
bytes32 constant DEDICATED_MIGRATION_CALLDATA_HASH = keccak256(
    abi.encodePacked(bytes4(0xe9ae5c53), BATCH_MODE, uint256(0x40), uint256(0x40), uint256(0x20), uint256(0x00))
);

/// @dev ERC-7579 validator module type identifier.
uint256 constant ERC7579_MODULE_TYPE_VALIDATOR = 1;

// =========================================================================
// Cryptography & ERC-1271
// =========================================================================

/// @dev secp256k1 half curve order `n / 2` for EIP-2 signature malleability rejection.
uint256 constant SECP256K1_HALF_N = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

/// @dev `IERC1271.isValidSignature.selector`.
bytes4 constant ERC1271_MAGIC_VALUE = 0x1626ba7e;

/// @dev Canonical invalid ERC-1271 return value.
bytes4 constant ERC1271_INVALID = 0xffffffff;

// =========================================================================
// EIP-712 Typehashes & Domain Constants
// =========================================================================

/// @dev EIP-712 typehash for standalone `BunkerAccount`.
bytes32 constant BUNKER_ACCOUNT_AUTH_TYPEHASH = keccak256("BunkerAuthorization(bytes32 userOpHash,bytes nextAuth)");

/// @dev EIP-712 typehash for shared ERC-7579 Bunker validators (`MigrationValidator`, `KernelNonceLaneValidator`).
bytes32 constant BUNKER_VALIDATOR_AUTH_TYPEHASH =
    keccak256("BunkerAuthorization(address account,bytes32 userOpHash,bytes nextAuth)");

bytes32 constant EIP712_DOMAIN_TYPEHASH =
    keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
bytes32 constant KERNEL_V4_NAME_HASH = keccak256("Kernel");
bytes32 constant KERNEL_V4_VERSION_HASH = keccak256("0.4.0");
bytes32 constant BUNKER_ACCOUNT_NAME_HASH = keccak256("BunkerAccount");
bytes32 constant MIGRATION_VALIDATOR_NAME_HASH = keccak256("MigrationValidator");
bytes32 constant KERNEL_NONCE_LANE_VALIDATOR_NAME_HASH = keccak256("KernelNonceLaneValidator");
bytes32 constant VERSION_1_HASH = keccak256("1");

// =========================================================================
// Nonce Lanes (BunkerAccount & KernelNonceLaneValidator)
// =========================================================================

/// @dev Dedicated EntryPoint 2D nonce key for standalone `BunkerAccount` terminal migration (bit 191 set).
uint192 constant BUNKER_MIGRATION_NONCE_KEY = uint192(1) << 191;

/// @dev Full EntryPoint nonce for standalone `BunkerAccount` terminal migration (`seq = 0`).
uint256 constant BUNKER_MIGRATION_NONCE = uint256(BUNKER_MIGRATION_NONCE_KEY) << 64;

/// @dev Fixed 2-byte lane tag for Kernel v4 Bunker rotation: `[0x00|0x00|nextSigner(20B)|0xB007|seq=0]`.
uint16 constant KERNEL_BUNKER_LANE_TAG = 0xB007;

/// @dev Fixed 2-byte lane tag for Kernel v4 terminal migration: `[0x00|0x00|address(0)(20B)|0xB008|seq=0]`.
uint16 constant KERNEL_MIGRATION_LANE_TAG = 0xB008;

/// @dev Full EntryPoint nonce for Kernel v4 terminal migration (`seq = 0`).
uint256 constant KERNEL_MIGRATION_NONCE = uint256(KERNEL_MIGRATION_LANE_TAG) << 64;

// =========================================================================
// EIP-1153 Transient Authorization Prefixes
// =========================================================================

bytes32 constant POST_BUNKER_AUTHORIZED_PREFIX = keccak256("bunker.transient.PostBunkerAuthorized");
bytes32 constant MIGRATION_VALIDATOR_ERC7913_AUTH_PREFIX = keccak256("bunker.migrationValidator.transient.ERC7913Auth");
bytes32 constant KERNEL_NONCE_LANE_ERC7913_AUTH_PREFIX =
    keccak256("bunker.kernelNonceLaneValidator.transient.ERC7913Auth");

// =========================================================================
// Merkle Bunker Account Parameters
// =========================================================================

bytes32 constant MERKLE_LEAF_DOMAIN = keccak256("bunker.merkle.leaf.v1");
uint8 constant MERKLE_MAX_TREE_DEPTH = 32;

// =========================================================================
// Legacy Kernel & Portable ERC-7579 Host Adapter Constants
// =========================================================================

/// @dev Kernel v1 (`v1.0.1`) storage slot: `bytes32(uint256(keccak256("zerodev.kernel")) - 1)`.
bytes32 constant KERNEL_V1_STORAGE_SLOT = bytes32(uint256(keccak256("zerodev.kernel")) - 1);

/// @dev Kernel v2 (`v2.4`) `WalletKernelStorage` base slot (`mapping(bytes4 => ExecutionDetail) execution`).
bytes32 constant KERNEL_V2_STORAGE_SLOT = 0x439ffe7df606b78489639bc0b827913bd09e1246fa6802968a5b3694c53e0dd8;

/// @dev Kernel v2 (`v2.4`) slot +1 holding packed `(disabledMode, lastDisabledTime, defaultValidator)`.
bytes32 constant KERNEL_V2_STORAGE_SLOT_1 = 0x439ffe7df606b78489639bc0b827913bd09e1246fa6802968a5b3694c53e0dd9;

/// @dev Kernel v3.3 sentinel hook indicating a module is installed without an active hook.
address constant KERNEL_V3_HOOK_INSTALLED = address(1);

/// @dev SentinelList head/tail sentinel address used by `MSAAdvanced` and compatible ERC-7579 accounts.
address constant SENTINEL_ADDRESS = address(0x01);
