// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {PackedUserOperation as EPUserOp} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {ECDSA} from "solady/utils/ECDSA.sol";
import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {IERC7579Account} from "erc7579/interfaces/IERC7579Account.sol";
import {ModeLib} from "erc7579/lib/ModeLib.sol";
import {ExecutionLib} from "erc7579/lib/ExecutionLib.sol";

/// @notice Minimal legacy ECDSA ERC-7579 Type 1 validator representing a pre-migration ECDSA owner.
contract LegacyECDSAValidator {
    mapping(address account => address owner) public ownerOf;

    function isModuleType(uint256 moduleTypeId) external pure returns (bool) {
        return moduleTypeId == 1;
    }

    function isInitialized(address account) external view returns (bool) {
        return ownerOf[account] != address(0);
    }

    function onInstall(bytes calldata data) external {
        require(data.length == 20, "bad owner");
        ownerOf[msg.sender] = address(bytes20(data));
    }

    function onUninstall(bytes calldata) external {
        delete ownerOf[msg.sender];
    }

    function validateUserOp(EPUserOp calldata userOp, bytes32 userOpHash) external view returns (uint256) {
        address owner = ownerOf[msg.sender];
        if (owner == address(0)) return 1;
        return ECDSA.tryRecoverCalldata(userOpHash, userOp.signature) == owner ? 0 : 1;
    }

    function isValidSignatureWithSender(address, bytes32 hash, bytes calldata sig) external view returns (bytes4) {
        address owner = ownerOf[msg.sender];
        if (owner != address(0) && ECDSA.tryRecoverCalldata(hash, sig) == owner) {
            return IERC1271.isValidSignature.selector;
        }
        return 0xffffffff;
    }
}

/// @notice Minimal ERC-7579 Type 2 executor module capable of executing calls on behalf of the account.
contract LegacyExecutor {
    mapping(address account => bool) public active;

    function isModuleType(uint256 moduleTypeId) external pure returns (bool) {
        return moduleTypeId == 2;
    }

    function isInitialized(address account) external view returns (bool) {
        return active[account];
    }

    function onInstall(bytes calldata) external {
        active[msg.sender] = true;
    }

    function onUninstall(bytes calldata) external {
        active[msg.sender] = false;
    }

    function executeOnAccount(address account, address target, uint256 value, bytes calldata data) external {
        bytes32 mode = bytes32(0); // CALLTYPE_SINGLE | EXECTYPE_DEFAULT
        IERC7579Account(account)
            .executeFromExecutor(ModeLib.encodeSimpleSingle(), ExecutionLib.encodeSingle(target, value, data));
        mode;
    }
}

/// @notice Minimal ERC-7579 Type 3 fallback handler exposing a custom selector `legacyPing()`.
contract LegacyFallback {
    mapping(address account => bool) public active;

    function isModuleType(uint256 moduleTypeId) external pure returns (bool) {
        return moduleTypeId == 3;
    }

    function isInitialized(address account) external view returns (bool) {
        return active[account];
    }

    function onInstall(bytes calldata) external {
        active[msg.sender] = true;
    }

    function onUninstall(bytes calldata) external {
        active[msg.sender] = false;
    }

    function legacyPing() external pure returns (uint256) {
        return 0xCAFE;
    }
}

/// @notice Minimal Kernel v4 Type 5 policy (always approves).
contract LegacyPolicy {
    mapping(bytes32 => mapping(address => bool)) public installed;

    function isModuleType(uint256 moduleTypeId) external pure returns (bool) {
        return moduleTypeId == 5;
    }

    function isInitialized(address account, bytes32 id) external view returns (bool) {
        return installed[id][account];
    }

    function onInstall(bytes calldata data) external {
        bytes32 id = bytes32(bytes4(data[:4]));
        installed[id][msg.sender] = true;
    }

    function onUninstall(bytes calldata data) external {
        bytes32 id = bytes32(bytes4(data[:4]));
        delete installed[id][msg.sender];
    }

    function checkUserOpPolicy(bytes32, EPUserOp calldata) external pure returns (uint256) {
        return 0;
    }

    function checkSignaturePolicy(bytes32, address, bytes32, bytes calldata) external pure returns (uint256) {
        return 0;
    }
}

/// @notice Minimal Kernel v4 Type 6 ECDSA permission signer.
contract LegacySigner {
    mapping(bytes32 => mapping(address => address)) public signerOf;

    function isModuleType(uint256 moduleTypeId) external pure returns (bool) {
        return moduleTypeId == 6;
    }

    function isInitialized(address account, bytes32 id) external view returns (bool) {
        return signerOf[id][account] != address(0);
    }

    function onInstall(bytes calldata data) external {
        bytes32 id = bytes32(bytes4(data[:4]));
        signerOf[id][msg.sender] = address(bytes20(data[4:24]));
    }

    function onUninstall(bytes calldata data) external {
        bytes32 id = bytes32(bytes4(data[:4]));
        delete signerOf[id][msg.sender];
    }

    function checkUserOpSignature(bytes32 id, EPUserOp calldata userOp, bytes32 userOpHash)
        external
        view
        returns (uint256)
    {
        address s = signerOf[id][msg.sender];
        return (s != address(0) && ECDSA.tryRecoverCalldata(userOpHash, userOp.signature) == s) ? 0 : 1;
    }

    function checkSignature(bytes32 id, address, bytes32 hash, bytes calldata sig) external view returns (bytes4) {
        address s = signerOf[id][msg.sender];
        return (s != address(0) && ECDSA.tryRecoverCalldata(hash, sig) == s)
            ? IERC1271.isValidSignature.selector
            : bytes4(0xffffffff);
    }
}

/// @notice Minimal ERC-7579 Type 4 global hook (for MSAAdvanced teardown testing).
contract LegacyGlobalHook {
    mapping(address account => bool) public active;

    function isModuleType(uint256 moduleTypeId) external pure returns (bool) {
        return moduleTypeId == 4;
    }

    function isInitialized(address account) external view returns (bool) {
        return active[account];
    }

    function onInstall(bytes calldata) external {
        active[msg.sender] = true;
    }

    function onUninstall(bytes calldata) external {
        active[msg.sender] = false;
    }

    function preCheck(address, uint256, bytes calldata) external pure returns (bytes memory) {
        return "";
    }

    function postCheck(bytes calldata) external pure {}
}

/// @notice Reverting application target for testing execution revert vs bundle rollback semantics.
contract RevertingTarget {
    error TargetReverted();

    function boom() external pure {
        revert TargetReverted();
    }
}

/// @notice Counterexample validator demonstrating WHY the Kernel-specific nonce-only Bunker optimization
/// (`STANDARD | ROOT | nextSigner(20B) | tag(2B) | seq=0`) FAILS on unchanged Kernel v4.
/// @dev Relies solely on EntryPoint consuming `userOp.nonce` instead of a signer registry.
/// Because unchanged Kernel v4 allows `Kernel.execute(...)` (or any executor/fallback) to call
/// `validateUserOp(forgedOp, forgedHash)` with `msg.sender == address(kernel)` outside EntryPoint's
/// `_validatePrepayment` nonce check, a retired signer can be re-admitted without triggering AA25.
contract UnsafeKernelNonceOnlyValidator {
    uint16 public constant LANE_TAG = 0xB007;

    mapping(address => address) public signer;
    mapping(address => address) public bootstrapSigner;

    function isModuleType(uint256 moduleTypeId) external pure returns (bool) {
        return moduleTypeId == 1;
    }

    function isInitialized(address account) external view returns (bool) {
        return signer[account] != address(0);
    }

    function onInstall(bytes calldata data) external {
        address s0 = address(bytes20(data[:20]));
        signer[msg.sender] = s0;
        bootstrapSigner[msg.sender] = s0;
    }

    function onUninstall(bytes calldata) external {
        delete signer[msg.sender];
    }

    function encodeLaneNonce(address nextSigner) external pure returns (uint256) {
        // [0x00 vMode | 0x00 vType | 20B nextSigner | 2B LANE_TAG | 8B seq=0]
        return (uint256(uint160(nextSigner)) << 80) | (uint256(LANE_TAG) << 64);
    }

    function validateUserOp(EPUserOp calldata userOp, bytes32 userOpHash) external returns (uint256) {
        address current = signer[msg.sender];
        if (current == address(0) || userOp.signature.length != 85) return 1;
        address nextAddr = address(bytes20(userOp.signature[65:85]));
        if (nextAddr == address(0) || nextAddr == current || nextAddr == bootstrapSigner[msg.sender]) return 1;

        uint256 expectedNonce = (uint256(uint160(nextAddr)) << 80) | (uint256(LANE_TAG) << 64);
        if (userOp.nonce != expectedNonce) return 1;

        bytes32 digest = keccak256(abi.encode(msg.sender, userOpHash, nextAddr));
        if (ECDSA.tryRecoverCalldata(digest, userOp.signature[:65]) != current) return 1;

        // Vulnerability: assumes EntryPoint will validate & consume `userOp.nonce`.
        // When invoked via `Kernel.execute(...)` outside EntryPoint `_validatePrepayment`,
        // EntryPoint never checks `userOp.nonce`, allowing a previously retired `nextAddr` to be re-admitted!
        signer[msg.sender] = nextAddr;
        return 0;
    }

    function isValidSignatureWithSender(address, bytes32, bytes calldata) external pure returns (bytes4) {
        return 0xffffffff;
    }
}
