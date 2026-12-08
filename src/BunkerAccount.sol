// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {OnchainSignature} from "./OnchainSignature.sol";
import {PackedUserOperation} from "@openzeppelin/contracts/interfaces/IERC4337.sol";
import {ERC4337Utils} from "@openzeppelin/contracts/account/utils/ERC4337Utils.sol";
import {ERC7821} from "@openzeppelin/contracts/account/extensions/draft-ERC7821.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {SignatureChecker} from "@openzeppelin/contracts/utils/cryptography/SignatureChecker.sol";
import {Initializable} from "@openzeppelin/contracts/proxy/utils/Initializable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts/proxy/utils/UUPSUpgradeable.sol";

/// @dev ERC-7201 slot: keccak256(abi.encode(uint256(keccak256("bunker.storage.BunkerAccount")) - 1)) & ~bytes32(uint256(0xff))
bytes32 constant BUNKER_ACCOUNT_STORAGE_SLOT = 0x1f51ac9109d9e1e60571f13a2a1c7f880e16a3b751b6d489aa0db672a3ea2900;

/// @dev no modularity, just simple ecdsa bunker mode account that changes signer on every userOp
/// optional change of implementation, and ERC-7913 validator migration
/// signature layout (bunker mode): ecdsaSig(65) || mode(1) || extData
///   mode = 0x00, extData = newSigner(20)                      -> rotate signer
///   mode = 0x01, extData = validator (ERC-7913: verifier||key) -> migrate to ERC-7913 `validator`, signer is cleared
/// every ECDSA key signs at most one userOp, so its pubkey is never reused across transactions.
contract BunkerAccount is OnchainSignature, ERC7821, EIP712, Initializable, UUPSUpgradeable {
    /// @custom:storage-location erc7201:bunker.storage.BunkerAccount
    struct BunkerStorage {
        /// @dev ecdsa signer address (cleared to address(0) once migrated to `validator`)
        address signer;
        /// @dev ERC-7913 signer (`verifier(20) || key`); stays empty until migrated to a post-bunker verifier (e.g. leanSPHINCS)
        /// also there are ways to change the implementation itself (e.g. once frame spec is finalized)
        bytes validator;
    }

    uint8 internal constant MODE_ROTATE_SIGNER = 0x00;
    uint8 internal constant MODE_UPDATE_VALIDATOR = 0x01;

    bytes32 internal constant BUNKER_MODE_TYPEHASH = keccak256("BunkerMode(bytes32 userOpHash,address newSigner)");
    bytes32 internal constant UPDATE_VALIDATOR_TYPEHASH =
        keccak256("UpdateValidator(bytes32 userOpHash,bytes validator)");

    error InvalidNewSigner();
    error InvalidValidator();

    event SignerUpdated(address indexed newSigner);
    event ValidatorUpdated(bytes validator);

    constructor() EIP712("BunkerAccount", "1") {
        _disableInitializers();
    }

    function initialize(address _signer) external initializer {
        require(_signer != address(0), InvalidNewSigner());
        _updateSigner(_signer);
    }

    function signer() public view returns (address) {
        return _bunkerStorage().signer;
    }

    /// @dev returns the ERC-7913 signer (`verifier(20) || key`), or empty bytes while in bunker mode
    function validator() public view returns (bytes memory) {
        return _bunkerStorage().validator;
    }

    /// @dev update ERC-7913 validator via userOp execution (e.g. post-migration key or verifier rotation)
    function updateValidator(bytes calldata newValidator) external onlyEntryPointOrSelf {
        _checkValidator(newValidator);
        BunkerStorage storage $ = _bunkerStorage();
        if ($.signer != address(0)) {
            _updateSigner(address(0));
        }
        _setValidator(newValidator);
    }

    function _bunkerStorage() internal pure returns (BunkerStorage storage strg) {
        assembly {
            strg.slot := BUNKER_ACCOUNT_STORAGE_SLOT
        }
    }

    function _validateUserOp(PackedUserOperation calldata userOp, bytes32 userOpHash, bytes calldata signature)
        internal
        override
        returns (uint256)
    {
        BunkerStorage storage $ = _bunkerStorage();

        // migrated: delegate to ERC-7913 validator via _rawSignatureValidation
        if ($.validator.length != 0) return super._validateUserOp(userOp, userOpHash, signature);

        // bunker mode requires ecdsaSig(65) || mode(1) || extData; return SIG_VALIDATION_FAILED on malformed/dummy sigs
        if (signature.length < 66) return ERC4337Utils.SIG_VALIDATION_FAILED;

        bytes calldata ecdsaSig = signature[0:65];
        uint8 mode = uint8(signature[65]);
        bytes calldata extData = signature[66:];

        if (mode == MODE_ROTATE_SIGNER) {
            if (extData.length != 20) return ERC4337Utils.SIG_VALIDATION_FAILED;
            address newSigner = address(bytes20(extData));
            // validate ECDSA signature first so dummy signatures return SIG_VALIDATION_FAILED instead of reverting
            if (!_isSignerSig(keccak256(abi.encode(BUNKER_MODE_TYPEHASH, userOpHash, newSigner)), ecdsaSig)) {
                return ERC4337Utils.SIG_VALIDATION_FAILED;
            }
            // signer can't be address(0) nor currentSigner
            // NOTE: this does not prevent setting a signer that was used before; it is the wallet's role to enforce
            // monotonic one-time keys and never reuse keys exposed in prior userOps or off-chain signatures
            // NOTE (multichain): wallets MUST derive disjoint signer streams per chainId (e.g. include chainId in the
            // HD path); spending a key on one chain exposes its pubkey on every other chain still using that signer
            require(newSigner != address(0) && newSigner != $.signer, InvalidNewSigner());
            _updateSigner(newSigner);
        } else if (mode == MODE_UPDATE_VALIDATOR) {
            if (extData.length < 20) return ERC4337Utils.SIG_VALIDATION_FAILED;
            bytes32 structHash = keccak256(abi.encode(UPDATE_VALIDATOR_TYPEHASH, userOpHash, keccak256(extData)));
            if (!_isSignerSig(structHash, ecdsaSig)) return ERC4337Utils.SIG_VALIDATION_FAILED;
            _checkValidator(extData);
            _setValidator(extData);
            _updateSigner(address(0));
        } else {
            return ERC4337Utils.SIG_VALIDATION_FAILED;
        }
        return ERC4337Utils.SIG_VALIDATION_SUCCESS;
    }

    /// @dev only reached after migration (via `_validateUserOp` or `OnchainSignature.isValidSignature`)
    function _rawSignatureValidation(bytes32 hash, bytes calldata signature) internal view override returns (bool) {
        BunkerStorage storage $ = _bunkerStorage();
        return $.validator.length != 0 && SignatureChecker.isValidSignatureNow($.validator, hash, signature);
    }

    function _isSignerSig(bytes32 structHash, bytes calldata sig) internal view returns (bool) {
        address currentSigner = _bunkerStorage().signer;
        if (currentSigner == address(0)) return false;
        (address recovered, ECDSA.RecoverError err,) = ECDSA.tryRecoverCalldata(_hashTypedDataV4(structHash), sig);
        return err == ECDSA.RecoverError.NoError && recovered == currentSigner;
    }

    function _checkValidator(bytes calldata newValidator) internal view {
        require(newValidator.length >= 20, InvalidValidator());
        address verifier = address(bytes20(newValidator[0:20]));
        require(verifier != address(0), InvalidValidator());
        if (newValidator.length > 20) {
            require(verifier.code.length > 0, InvalidValidator());
        }
    }

    function _updateSigner(address newSigner) internal {
        _bunkerStorage().signer = newSigner;
        emit SignerUpdated(newSigner);
    }

    function _setValidator(bytes calldata newValidator) internal {
        _bunkerStorage().validator = newValidator;
        emit ValidatorUpdated(newValidator);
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
