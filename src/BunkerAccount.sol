// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {OnchainSignature} from "./OnchainSignature.sol";
import {IBunkerValidator} from "./interfaces/IBunkerValidator.sol";
import {PackedUserOperation} from "@openzeppelin/contracts/interfaces/IERC4337.sol";
import {ERC4337Utils} from "@openzeppelin/contracts/account/utils/ERC4337Utils.sol";
import {ERC7821} from "@openzeppelin/contracts/account/extensions/draft-ERC7821.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {Initializable} from "@openzeppelin/contracts/proxy/utils/Initializable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts/proxy/utils/UUPSUpgradeable.sol";

/// @dev ERC-7201 slot: keccak256(abi.encode(uint256(keccak256("bunker.storage.BunkerAccount")) - 1)) & ~bytes32(uint256(0xff))
bytes32 constant BUNKER_ACCOUNT_STORAGE_SLOT = 0x1f51ac9109d9e1e60571f13a2a1c7f880e16a3b751b6d489aa0db672a3ea2900;

/// @dev no modularity, just simple ecdsa bunker mode account that changes signer on every userOp
/// optional change of implementation, and validation override
/// signature layout (bunker mode): ecdsaSig(65) || mode(1) || extData
///   mode = 0x00, extData = newSigner(20)                    -> rotate signer
///   mode = 0x01, extData = validation(20) || validationData -> migrate to `validation`, signer is cleared
/// every ECDSA key signs at most one userOp, so its pubkey is never reused across transactions.
contract BunkerAccount is OnchainSignature, ERC7821, EIP712, Initializable, UUPSUpgradeable {
    /// @custom:storage-location erc7201:bunker.storage.BunkerAccount
    struct BunkerStorage {
        /// @dev ecdsa signer address (cleared to address(0) once migrated to `validation`)
        address signer;
        /// @dev stays address(0) until migrated to a post-bunker validator (e.g. leanSPHINCS)
        /// also there are ways to change the implementation itself (e.g. once frame spec is finalized)
        address validation;
        /// @dev validation data like publicKey stored on the account
        bytes validationData;
    }

    uint8 internal constant MODE_ROTATE_SIGNER = 0x00;
    uint8 internal constant MODE_UPDATE_VALIDATION = 0x01;

    bytes32 internal constant BUNKER_MODE_TYPEHASH = keccak256("BunkerMode(bytes32 userOpHash,address newSigner)");
    bytes32 internal constant UPDATE_VALIDATION_TYPEHASH =
        keccak256("UpdateValidation(bytes32 userOpHash,address validation,bytes validationData)");

    error InvalidNewSigner();
    error InvalidValidation();

    event SignerUpdated(address indexed newSigner);
    event ValidationUpdated(address indexed validation, bytes validationData);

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

    function validation() public view returns (address) {
        return _bunkerStorage().validation;
    }

    function validationData() public view returns (bytes memory) {
        return _bunkerStorage().validationData;
    }

    /// @dev update validation contract / data via userOp execution (e.g. post-migration key or validator rotation)
    function updateValidation(address newValidation, bytes calldata newValidationData) external onlyEntryPointOrSelf {
        require(newValidation != address(0) && newValidation.code.length > 0, InvalidValidation());
        BunkerStorage storage $ = _bunkerStorage();
        if ($.signer != address(0)) {
            _updateSigner(address(0));
        }
        _setValidation(newValidation, newValidationData);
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

        // migrated: delegate to validator via _rawSignatureValidation
        if ($.validation != address(0)) return super._validateUserOp(userOp, userOpHash, signature);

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
            require(newSigner != address(0) && newSigner != $.signer, InvalidNewSigner());
            _updateSigner(newSigner);
        } else if (mode == MODE_UPDATE_VALIDATION) {
            if (extData.length < 20) return ERC4337Utils.SIG_VALIDATION_FAILED;
            address newValidation = address(bytes20(extData[0:20]));
            bytes calldata newValidationData = extData[20:];
            bytes32 structHash = keccak256(
                abi.encode(UPDATE_VALIDATION_TYPEHASH, userOpHash, newValidation, keccak256(newValidationData))
            );
            if (!_isSignerSig(structHash, ecdsaSig)) return ERC4337Utils.SIG_VALIDATION_FAILED;
            require(newValidation != address(0) && newValidation.code.length > 0, InvalidValidation());
            _setValidation(newValidation, newValidationData);
            _updateSigner(address(0));
        } else {
            return ERC4337Utils.SIG_VALIDATION_FAILED;
        }
        return ERC4337Utils.SIG_VALIDATION_SUCCESS;
    }

    /// @dev only reached after migration (via `_validateUserOp` or `OnchainSignature.isValidSignature`)
    function _rawSignatureValidation(bytes32 hash, bytes calldata signature) internal view override returns (bool) {
        BunkerStorage storage $ = _bunkerStorage();
        return $.validation != address(0)
            && IBunkerValidator($.validation).validateSignature($.validationData, hash, signature);
    }

    function _isSignerSig(bytes32 structHash, bytes calldata sig) internal view returns (bool) {
        address currentSigner = _bunkerStorage().signer;
        if (currentSigner == address(0)) return false;
        (address recovered, ECDSA.RecoverError err,) = ECDSA.tryRecoverCalldata(_hashTypedDataV4(structHash), sig);
        return err == ECDSA.RecoverError.NoError && recovered == currentSigner;
    }

    function _updateSigner(address newSigner) internal {
        _bunkerStorage().signer = newSigner;
        emit SignerUpdated(newSigner);
    }

    function _setValidation(address newValidation, bytes calldata newValidationData) internal {
        BunkerStorage storage $ = _bunkerStorage();
        $.validation = newValidation;
        $.validationData = newValidationData;
        emit ValidationUpdated(newValidation, newValidationData);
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
