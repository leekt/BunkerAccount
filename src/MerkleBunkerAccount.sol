// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {AccountBase} from "./AccountBase.sol";
import {PackedUserOperation} from "@openzeppelin/contracts/interfaces/IERC4337.sol";
import {ERC4337Utils} from "@openzeppelin/contracts/account/utils/ERC4337Utils.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";

/// @dev ERC-7201 slot: keccak256(abi.encode(uint256(keccak256("bunker.storage.MerkleBunkerAccount")) - 1)) & ~bytes32(uint256(0xff))
bytes32 constant MERKLE_BUNKER_ACCOUNT_STORAGE_SLOT =
    0xecfefceac0dd0f176b9ee2fe23164b7f02eb6096ccf4bbd6e4447d981de8d500;

/// @notice Ordered Merkle-tree rotating ECDSA Bunker Mode account built on `AccountBase`.
/// @dev Glamsterdam / EIP-8037-friendly Bunker Mode variant:
/// - Commits on-chain to a `merkleRoot` over an ordered list of one-time ECDSA keys (leaf `i` is domain-separated by
///   `LEAF_DOMAIN`, `address(this)`, `block.chainid`, `leafIndex`, and `signer`).
/// - Each UserOp supplies `userOp.signature = ecdsaSig[65] || merkleProof[treeDepth * 32]` over canonical EntryPoint
///   `userOpHash` with plain ERC-7821 `execute(BATCH_MODE, ...)` calldata and warm sequential EntryPoint nonce `key = 0`.
/// - Validation verifies the signature and Merkle inclusion proof for `nextLeafIndex` and increments `nextLeafIndex++`
///   (one warm SSTORE, zero new storage slots in either the account or EntryPoint per transaction).
/// - Supports tree replenishment (`updateMerkleRoot`), bundler-free cold emergency recovery (`recover` / `recoverToERC7913`),
///   and upgrade-free terminal migration to `AuthMode.ERC7913` (`migrateToERC7913`).
/// - ERC-1271 is approved-hash-only in Primary mode (`_validatePrimarySignature` returns `false`).
contract MerkleBunkerAccount is AccountBase {
    /// @custom:storage-location erc7201:bunker.storage.MerkleBunkerAccount
    struct MerkleBunkerStorage {
        /// @dev Merkle root of ordered one-time ECDSA keys (cleared on migration to `AuthMode.ERC7913`)
        bytes32 merkleRoot;
        /// @dev Next unused leaf index (monotonically incremented per accepted UserOp; warm slot)
        uint64 nextLeafIndex;
        /// @dev Number of valid leaves in the active tree (`1 <= leafCount <= 1 << treeDepth`)
        uint64 leafCount;
        /// @dev Fixed Merkle tree depth (`0 <= treeDepth <= 32`)
        uint8 treeDepth;
        /// @dev Optional cold emergency ECDSA recovery signer (pubkey hidden until recovery; cleared on migration)
        address emergencySigner;
    }

    bytes32 public constant LEAF_DOMAIN = keccak256("bunker.merkle.leaf.v1");
    uint8 public constant MAX_TREE_DEPTH = 32;

    error InvalidMerkleTree();
    error MerkleTreeExhausted();
    error InvalidEmergencySigner();

    event MerkleRootUpdated(bytes32 indexed newRoot, uint8 treeDepth, uint64 leafCount);
    event MerkleKeyUsed(uint64 indexed leafIndex, address indexed signer);
    event EmergencySignerUpdated(address indexed newEmergencySigner);
    event EmergencyRecovered(
        address indexed oldEmergencySigner, bytes32 indexed newRoot, address indexed newEmergencySigner
    );
    event EmergencyRecoveredToERC7913(address indexed oldEmergencySigner, bytes postBunkerSigner);

    /// @dev Initializes the account with a Merkle root of ordered one-time ECDSA keys and optional cold recovery signer.
    /// Guarded by `_checkInitializer()` against EIP-7702 front-running.
    function initialize(bytes32 _merkleRoot, uint8 _treeDepth, uint64 _leafCount, address _emergencySigner)
        external
        initializer
    {
        _checkInitializer();
        _setMerkleTree(_merkleRoot, _treeDepth, _leafCount);
        if (_emergencySigner != address(0)) {
            _updateEmergencySigner(_emergencySigner);
        }
    }

    function merkleRoot() public view returns (bytes32) {
        return _merkleStorage().merkleRoot;
    }

    function nextLeafIndex() public view returns (uint64) {
        return _merkleStorage().nextLeafIndex;
    }

    function leafCount() public view returns (uint64) {
        return _merkleStorage().leafCount;
    }

    function treeDepth() public view returns (uint8) {
        return _merkleStorage().treeDepth;
    }

    function emergencySigner() public view returns (address) {
        return _merkleStorage().emergencySigner;
    }

    /// @dev Computes the domain-separated leaf hash for `(leafIndex, signer)` bound to this account and chain.
    function computeLeaf(uint64 leafIndex, address signer) public view returns (bytes32) {
        return keccak256(abi.encode(LEAF_DOMAIN, address(this), block.chainid, leafIndex, signer));
    }

    /// @dev Replenishes the Merkle tree with a fresh batch of derived keys (resets `nextLeafIndex` to 0).
    /// Wallets MUST derive fresh keys for the new root.
    function updateMerkleRoot(bytes32 newRoot, uint8 newDepth, uint64 newLeafCount) external onlySelf {
        require(!_isERC7913Mode(), AlreadyMigrated());
        _setMerkleTree(newRoot, newDepth, newLeafCount);
    }

    /// @dev Sets, replaces, or clears (`address(0)`) the cold emergency recovery key in Primary mode.
    function setEmergencySigner(address newEmergencySigner) external onlySelf {
        require(!_isERC7913Mode(), AlreadyMigrated());
        if (newEmergencySigner != address(0)) {
            require(newEmergencySigner != _merkleStorage().emergencySigner, InvalidEmergencySigner());
        }
        _updateEmergencySigner(newEmergencySigner);
    }

    /// @dev Terminal transition from Merkle Bunker Mode (`AuthMode.Primary`) to `AuthMode.ERC7913`.
    function migrateToERC7913(bytes calldata newPostBunkerSigner) external onlySelf {
        require(!_isERC7913Mode(), AlreadyMigrated());
        _activateERC7913(newPostBunkerSigner);
        _clearMerkleAndEmergency();
    }

    /// @dev Bundler-free emergency recovery callable directly by `emergencySigner` via a plain L1 EOA tx.
    /// Installs a fresh Merkle root and immediately rotates/clears `emergencySigner`.
    function recover(bytes32 newRoot, uint8 newDepth, uint64 newLeafCount, address newEmergencySigner) external {
        require(!_isERC7913Mode(), AlreadyMigrated());
        address oldEmergency = _merkleStorage().emergencySigner;
        require(oldEmergency != address(0) && msg.sender == oldEmergency, AccountUnauthorized(msg.sender));
        require(newEmergencySigner != oldEmergency, InvalidEmergencySigner());

        _setMerkleTree(newRoot, newDepth, newLeafCount);
        _updateEmergencySigner(newEmergencySigner);
        emit EmergencyRecovered(oldEmergency, newRoot, newEmergencySigner);
    }

    /// @dev Bundler-free emergency recovery straight to `AuthMode.ERC7913`, permanently retiring ECDSA recovery.
    function recoverToERC7913(bytes calldata newPostBunkerSigner) external {
        require(!_isERC7913Mode(), AlreadyMigrated());
        address oldEmergency = _merkleStorage().emergencySigner;
        require(oldEmergency != address(0) && msg.sender == oldEmergency, AccountUnauthorized(msg.sender));

        _activateERC7913(newPostBunkerSigner);
        _clearMerkleAndEmergency();
        emit EmergencyRecoveredToERC7913(oldEmergency, newPostBunkerSigner);
    }

    function _merkleStorage() internal pure returns (MerkleBunkerStorage storage strg) {
        assembly ("memory-safe") {
            strg.slot := MERKLE_BUNKER_ACCOUNT_STORAGE_SLOT
        }
    }

    function _validatePrimaryUserOp(PackedUserOperation calldata, bytes32 userOpHash, bytes calldata signature)
        internal
        override
        returns (uint256)
    {
        MerkleBunkerStorage storage $ = _merkleStorage();
        bytes32 root = $.merkleRoot;
        uint64 leafIndex = $.nextLeafIndex;
        uint64 count = $.leafCount;
        uint8 depth = $.treeDepth;

        if (root == bytes32(0) || leafIndex >= count) revert MerkleTreeExhausted();

        uint256 expectedSigLen = 65 + (uint256(depth) << 5);
        if (signature.length != expectedSigLen) return ERC4337Utils.SIG_VALIDATION_FAILED;

        (address recovered, ECDSA.RecoverError err,) = ECDSA.tryRecoverCalldata(userOpHash, signature[:65]);
        if (err != ECDSA.RecoverError.NoError || recovered == address(0)) {
            return ERC4337Utils.SIG_VALIDATION_FAILED;
        }

        bytes32 node = computeLeaf(leafIndex, recovered);
        uint256 idx = leafIndex;
        for (uint256 level; level < depth; ++level) {
            uint256 off = 65 + (level << 5);
            bytes32 sibling = bytes32(signature[off:off + 32]);
            node = (idx & 1) == 0 ? _hashPair(node, sibling) : _hashPair(sibling, node);
            idx >>= 1;
        }

        if (node != root) return ERC4337Utils.SIG_VALIDATION_FAILED;

        $.nextLeafIndex = leafIndex + 1;
        emit MerkleKeyUsed(leafIndex, recovered);
        return ERC4337Utils.SIG_VALIDATION_SUCCESS;
    }

    /// @dev Primary Merkle Bunker Mode rejects off-chain ECDSA ERC-1271 signatures (approved-hash-only).
    function _validatePrimarySignature(bytes32, bytes calldata) internal pure override returns (bool) {
        return false;
    }

    function _hashPair(bytes32 left, bytes32 right) internal pure returns (bytes32 result) {
        assembly ("memory-safe") {
            mstore(0x00, left)
            mstore(0x20, right)
            result := keccak256(0x00, 0x40)
        }
    }

    function _setMerkleTree(bytes32 newRoot, uint8 newDepth, uint64 newLeafCount) internal {
        require(
            newRoot != bytes32(0) && newDepth <= MAX_TREE_DEPTH && newLeafCount != 0
                && uint256(newLeafCount) <= (uint256(1) << newDepth),
            InvalidMerkleTree()
        );
        MerkleBunkerStorage storage $ = _merkleStorage();
        $.merkleRoot = newRoot;
        $.nextLeafIndex = 0;
        $.leafCount = newLeafCount;
        $.treeDepth = newDepth;
        emit MerkleRootUpdated(newRoot, newDepth, newLeafCount);
    }

    function _clearMerkleAndEmergency() internal {
        MerkleBunkerStorage storage $ = _merkleStorage();
        $.merkleRoot = bytes32(0);
        $.nextLeafIndex = 0;
        $.leafCount = 0;
        $.treeDepth = 0;
        if ($.emergencySigner != address(0)) {
            _updateEmergencySigner(address(0));
        }
    }

    function _updateEmergencySigner(address newEmergencySigner) internal {
        _merkleStorage().emergencySigner = newEmergencySigner;
        emit EmergencySignerUpdated(newEmergencySigner);
    }
}
