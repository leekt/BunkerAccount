// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ILeanSphincsVerifier} from "./interfaces/ILeanSphincsVerifier.sol";
import {Account} from "@openzeppelin/contracts/account/Account.sol";
import {ERC7821} from "@openzeppelin/contracts/account/extensions/draft-ERC7821.sol";
import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {Initializable} from "@openzeppelin/contracts/proxy/utils/Initializable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts/proxy/utils/UUPSUpgradeable.sol";

/// @dev ERC-7201 slot: keccak256(abi.encode(uint256(keccak256("bunker.storage.LeanSphincsAccount")) - 1)) & ~bytes32(uint256(0xff))
bytes32 constant LEAN_SPHINCS_ACCOUNT_STORAGE_SLOT = 0x5c154150bdc851f1e8ca7c1dc5f340d0968b5acc2ed84b1317c8b76b9f372c00;

/// @notice Minimal standalone ERC-4337 v0.9 + ERC-7821 + ERC-1271 smart account authenticated directly by leanSPHINCS.
/// @dev Signs canonical EntryPoint v0.9 `userOpHash` values directly with stateless 7,740-byte leanSPHINCS signatures
/// verified by an `ILeanSphincsVerifier` (e.g. `LeanSphincsVerifierUnrolled`), with UUPS upgradeability.
contract LeanSphincsAccount is Account, ERC7821, IERC1271, Initializable, UUPSUpgradeable {
    /// @custom:storage-location erc7201:bunker.storage.LeanSphincsAccount
    struct LeanSphincsStorage {
        /// @dev 32-byte leanSPHINCS public key (`PK.seed || PK.root`)
        bytes32 publicKey;
        /// @dev leanSPHINCS verifier contract (e.g. `LeanSphincsVerifierUnrolled`)
        ILeanSphincsVerifier verifier;
    }

    error InvalidPublicKey();
    error InvalidVerifier();

    event PublicKeyUpdated(bytes32 indexed publicKey);
    event VerifierUpdated(address indexed verifier);

    constructor() {
        _disableInitializers();
    }

    function initialize(bytes32 _publicKey, address _verifier) external initializer {
        require(_publicKey != bytes32(0), InvalidPublicKey());
        require(_verifier != address(0) && _verifier.code.length > 0, InvalidVerifier());
        _setPublicKey(_publicKey);
        _setVerifier(_verifier);
    }

    function publicKey() public view returns (bytes32) {
        return _leanSphincsStorage().publicKey;
    }

    function verifier() public view returns (address) {
        return address(_leanSphincsStorage().verifier);
    }

    function updatePublicKey(bytes32 newPublicKey) external onlyEntryPointOrSelf {
        require(newPublicKey != bytes32(0), InvalidPublicKey());
        _setPublicKey(newPublicKey);
    }

    function updateVerifier(address newVerifier) external onlyEntryPointOrSelf {
        require(newVerifier != address(0) && newVerifier.code.length > 0, InvalidVerifier());
        _setVerifier(newVerifier);
    }

    /// @inheritdoc IERC1271
    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        return _rawSignatureValidation(hash, signature) ? IERC1271.isValidSignature.selector : bytes4(0xffffffff);
    }

    function _leanSphincsStorage() internal pure returns (LeanSphincsStorage storage strg) {
        assembly ("memory-safe") {
            strg.slot := LEAN_SPHINCS_ACCOUNT_STORAGE_SLOT
        }
    }

    function _rawSignatureValidation(bytes32 hash, bytes calldata signature) internal view override returns (bool) {
        LeanSphincsStorage storage $ = _leanSphincsStorage();
        address v = address($.verifier);
        if (v == address(0) || $.publicKey == bytes32(0)) return false;
        try ILeanSphincsVerifier(v).verify($.publicKey, hash, signature) returns (bool valid) {
            return valid;
        } catch {
            return false;
        }
    }

    function _setPublicKey(bytes32 newPublicKey) internal {
        _leanSphincsStorage().publicKey = newPublicKey;
        emit PublicKeyUpdated(newPublicKey);
    }

    function _setVerifier(address newVerifier) internal {
        _leanSphincsStorage().verifier = ILeanSphincsVerifier(newVerifier);
        emit VerifierUpdated(newVerifier);
    }

    function _erc7821AuthorizedExecutor(address caller, bytes32 mode, bytes calldata executionData)
        internal
        view
        override
        returns (bool)
    {
        return caller == address(entryPoint()) || super._erc7821AuthorizedExecutor(caller, mode, executionData);
    }

    function _authorizeUpgrade(address) internal override onlyEntryPointOrSelf {}
}
