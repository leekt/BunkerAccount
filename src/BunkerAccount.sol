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

/// @dev no modularity, just simple ecdsa bunker mode account that changes signer on every userOps
/// optional change of implementation, and validation override
/// signature layout (bunker mode): ecdsaSig(65) || extData
///   extData = newSigner(20)                     -> rotate signer
///   extData = validation(20) || validationData  -> migrate to `validation`, signer is cleared
/// every ECDSA key signs exactly one userOp, so its pubkey is only ever exposed once.
contract BunkerAccount is OnchainSignature, ERC7821, EIP712, Initializable, UUPSUpgradeable {
    /// @dev ecdsa signer address
    address public signer;

    /// @dev stays address(0) until we find the next best way possible to rely on the authentication
    /// also there are ways to still change the implementation itself so if we have a concrete way of migration(e.g. frame spec finalized and ready to migrate)
    address public validation;

    /// @dev validation data like publicKey will be stored on the account
    bytes public validationData;

    bytes32 internal constant BUNKER_MODE_TYPEHASH = keccak256("BunkerMode(bytes32 userOpHash,address newSigner)");
    bytes32 internal constant UPDATE_VALIDATION_TYPEHASH =
        keccak256("UpdateValidation(bytes32 userOpHash,address validation,bytes validationData)");

    error SignerUpdateRequired();
    error InvalidNewSigner();

    event SignerUpdated(address indexed newSigner);
    event ValidationUpdated(address indexed validation, bytes validationData);

    constructor() EIP712("BunkerAccount", "1") {
        _disableInitializers();
    }

    function initialize(address _signer) external initializer {
        require(_signer != address(0), InvalidNewSigner());
        _updateSigner(_signer);
    }

    function _validateUserOp(PackedUserOperation calldata userOp, bytes32 userOpHash, bytes calldata signature)
        internal
        override
        returns (uint256)
    {
        // migrated: delegate to validator via _rawSignatureValidation
        if (validation != address(0)) return super._validateUserOp(userOp, userOpHash, signature);

        // based on the length, determine what will be updated
        bytes calldata ecdsaSig = signature[0:65];
        bytes calldata extData = signature[65:];
        if (extData.length == 20) {
            // changeSigner, signer can't be address(0) nor currentSigner
            // NOTE: this does not prevent user from setting the signer that was used before, it will be wallet's role to check if signer has been used or not
            // it should be noted off-chain signatures should also be treated as a blocker for setting the new signer
            address newSigner = address(bytes20(extData));
            require(newSigner != address(0) && newSigner != signer, InvalidNewSigner());
            // validate ECDSA signature with eip712 typed struct
            if (!_isSignerSig(keccak256(abi.encode(BUNKER_MODE_TYPEHASH, userOpHash, newSigner)), ecdsaSig)) {
                return ERC4337Utils.SIG_VALIDATION_FAILED;
            }
            _updateSigner(newSigner);
        } else if (extData.length > 20) {
            // update validation logic to new one(ex, leanSPHINCS)
            address newValidation = address(bytes20(extData[0:20]));
            bytes calldata newValidationData = extData[20:];
            bytes32 structHash = keccak256(
                abi.encode(UPDATE_VALIDATION_TYPEHASH, userOpHash, newValidation, keccak256(newValidationData))
            );
            if (!_isSignerSig(structHash, ecdsaSig)) return ERC4337Utils.SIG_VALIDATION_FAILED;
            validation = newValidation;
            validationData = newValidationData;
            emit ValidationUpdated(newValidation, newValidationData);
            _updateSigner(address(0));
        } else {
            revert SignerUpdateRequired();
        }
        return ERC4337Utils.SIG_VALIDATION_SUCCESS;
    }

    /// @dev only reached after migration
    function _rawSignatureValidation(bytes32 hash, bytes calldata signature) internal view override returns (bool) {
        return
            validation != address(0) && IBunkerValidator(validation).validateSignature(validationData, hash, signature);
    }

    function _isSignerSig(bytes32 structHash, bytes calldata sig) internal view returns (bool) {
        (address recovered, ECDSA.RecoverError err,) = ECDSA.tryRecoverCalldata(_hashTypedDataV4(structHash), sig);
        return err == ECDSA.RecoverError.NoError && recovered == signer;
    }

    function _updateSigner(address newSigner) internal {
        signer = newSigner;
        emit SignerUpdated(newSigner);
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
