// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IAccount} from "account-abstraction/interfaces/IAccount.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {MerkleWotsCVerifier} from "./MerkleWotsCVerifier.sol";

/// @title StatefulMerkleWotsCAccount
/// @notice Minimal ERC-4337 v0.9 stateful hash-based account using 32-chain depth-10 Merkle-WOTS+C.
/// @dev Enforces on-chain one-time leaf consumption via a 4-word (1,024-bit) bitmap and supports
/// epoch root renewal at or before leaf exhaustion.
contract StatefulMerkleWotsCAccount is IAccount {
    address public constant ENTRY_POINT = 0x433709009B8330FDa32311DF1C2AFA402eD8D009;
    uint256 private constant SIG_VALIDATION_SUCCESS = 0;
    uint256 private constant SIG_VALIDATION_FAILED = 1;

    MerkleWotsCVerifier public immutable verifier;
    bytes32 public publicKey;
    uint64 public epoch;
    uint256[4] public usedLeaves;
    mapping(bytes32 => bool) public retiredPublicKeys;

    error OnlyEntryPoint();
    error Unauthorized();
    error InvalidPublicKey();
    error InvalidVerifier();

    event RootRenewed(uint64 indexed newEpoch, bytes32 indexed newPublicKey);

    constructor(address _verifier, bytes32 _publicKey) {
        if (_verifier == address(0) || _verifier.code.length == 0) revert InvalidVerifier();
        if (_publicKey == bytes32(0)) revert InvalidPublicKey();
        verifier = MerkleWotsCVerifier(_verifier);
        publicKey = _publicKey;
    }

    receive() external payable {}

    /// @inheritdoc IAccount
    function validateUserOp(PackedUserOperation calldata userOp, bytes32 userOpHash, uint256 missingAccountFunds)
        external
        override
        returns (uint256 validationData)
    {
        if (msg.sender != ENTRY_POINT) revert OnlyEntryPoint();

        if (missingAccountFunds != 0) {
            (bool ok,) = payable(msg.sender).call{value: missingAccountFunds}("");
            (ok);
        }

        bytes calldata sig = userOp.signature;
        if (sig.length != 696) return SIG_VALIDATION_FAILED;

        uint32 leafIndex = uint32(bytes4(sig[0:4]));
        if (leafIndex >= 1024) return SIG_VALIDATION_FAILED;

        uint256 wordIdx = leafIndex >> 8;
        uint256 bitMask = uint256(1) << (leafIndex & 255);
        uint256 word = usedLeaves[wordIdx];
        if ((word & bitMask) != 0) return SIG_VALIDATION_FAILED;

        if (!verifier.verify(publicKey, userOpHash, sig)) {
            return SIG_VALIDATION_FAILED;
        }

        usedLeaves[wordIdx] = word | bitMask;
        return SIG_VALIDATION_SUCCESS;
    }

    /// @notice Executes a single call from the EntryPoint or self.
    function execute(address target, uint256 value, bytes calldata data) external payable {
        if (msg.sender != ENTRY_POINT && msg.sender != address(this)) revert Unauthorized();
        (bool ok, bytes memory ret) = target.call{value: value}(data);
        if (!ok) {
            assembly ("memory-safe") {
                revert(add(ret, 32), mload(ret))
            }
        }
    }

    /// @notice Rotates to a fresh 1,024-leaf Merkle-WOTS+C root, retires the old key, increments epoch,
    /// and resets the 4-word leaf bitmap.
    function renewRoot(bytes32 newPublicKey) external {
        if (msg.sender != ENTRY_POINT && msg.sender != address(this)) revert Unauthorized();
        if (newPublicKey == bytes32(0) || newPublicKey == publicKey || retiredPublicKeys[newPublicKey]) {
            revert InvalidPublicKey();
        }
        retiredPublicKeys[publicKey] = true;
        publicKey = newPublicKey;
        epoch += 1;
        delete usedLeaves;
        emit RootRenewed(epoch, newPublicKey);
    }

    /// @notice Returns true if `leafIndex` has been consumed in the current epoch.
    function isLeafUsed(uint32 leafIndex) external view returns (bool) {
        if (leafIndex >= 1024) return false;
        return (usedLeaves[leafIndex >> 8] & (uint256(1) << (leafIndex & 255))) != 0;
    }

    /// @notice Returns all four 256-bit leaf bitmap words for wallet state resynchronization.
    function getUsedLeavesBitmap() external view returns (uint256[4] memory) {
        return usedLeaves;
    }
}
