// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {PackedUserOperation} from "account-abstraction-0.9.0/contracts/interfaces/PackedUserOperation.sol";
import {IValidator} from "kernel-7579-plugins/interfaces/IERC7579Modules.sol";
import {ILeanSphincsVerifier} from "kernel-7579-plugins/interfaces/ILeanSphincsVerifier.sol";
import {LeanSphincsEncoding as Encoding} from "kernel-7579-plugins/utils/LeanSphincsEncoding.sol";
import {IEntryPointClaimAggregation} from "../interfaces/IClaimAggregator.sol";

/// @notice ERC-7579 Type 1 leanSPHINCS validator compatible with unchanged Kernel v4 supporting BOTH:
/// - Direct verification (`op.signature` carries `PROFILE || DIRECT || pk(32) || sig(7740)`), and
/// - Opt-in EntryPoint Patch A claim aggregation (`op.signature.length == 0`, registering the active on-chain
///   `slot.publicKey` directly with `ENTRY_POINT.registerAggregationClaim(msg.sender, slot.publicKey)` and returning
///   `uint256(uint160(CLAIM_AGGREGATOR))` as `validationData.aggregator`).
contract LeanSphincsClaimValidator is IValidator {
    struct KeySlot {
        bytes32 publicKey;
        bool installed;
    }

    IEntryPointClaimAggregation public immutable ENTRY_POINT;
    ILeanSphincsVerifier public immutable VERIFIER;
    address public immutable CLAIM_AGGREGATOR;

    mapping(address account => KeySlot) private _keys;

    error InvalidConfiguration();
    error InvalidKeyData();
    error KeyAlreadyInstalled();
    error UnexpectedKey();

    event KeyInstalled(address indexed account, bytes32 publicKey);
    event KeyReplaced(address indexed account, bytes32 oldKey, bytes32 newKey);
    event KeyRemoved(address indexed account, bytes32 oldKey);

    constructor(IEntryPointClaimAggregation entryPoint, ILeanSphincsVerifier verifier, address claimAggregator) {
        if (
            address(entryPoint).code.length == 0 || address(verifier).code.length == 0
                || claimAggregator.code.length == 0
        ) revert InvalidConfiguration();
        ENTRY_POINT = entryPoint;
        VERIFIER = verifier;
        CLAIM_AGGREGATOR = claimAggregator;
    }

    function onInstall(bytes calldata data) external payable override {
        if (data.length != 32) revert InvalidKeyData();
        KeySlot storage slot = _keys[msg.sender];
        if (slot.installed) revert KeyAlreadyInstalled();
        slot.publicKey = bytes32(data);
        slot.installed = true;
        emit KeyInstalled(msg.sender, bytes32(data));
    }

    function onUninstall(bytes calldata data) external payable override {
        if (data.length != 0) revert InvalidKeyData();
        KeySlot storage slot = _keys[msg.sender];
        if (!slot.installed) revert UnexpectedKey();
        bytes32 oldKey = slot.publicKey;
        slot.publicKey = bytes32(0);
        slot.installed = false;
        emit KeyRemoved(msg.sender, oldKey);
    }

    function replaceKey(bytes32 expected, bytes32 replacement) external {
        KeySlot storage slot = _keys[msg.sender];
        if (!slot.installed || slot.publicKey != expected) revert UnexpectedKey();
        slot.publicKey = replacement;
        emit KeyReplaced(msg.sender, expected, replacement);
    }

    function keyOf(address account) external view returns (bytes32, bool) {
        KeySlot storage slot = _keys[account];
        return (slot.publicKey, slot.installed);
    }

    function isModuleType(uint256 moduleTypeId) external pure override returns (bool) {
        return moduleTypeId == 1;
    }

    function isInitialized(address account) external view returns (bool) {
        return _keys[account].installed;
    }

    /// @notice Validates either an empty-signature claim-aggregated op (Path C) or a direct leanSPHINCS op (Path A).
    function validateUserOp(PackedUserOperation calldata op, bytes32 userOpHash)
        external
        payable
        override
        returns (uint256)
    {
        KeySlot storage slot = _keys[msg.sender];
        if (msg.sender != op.sender || !slot.installed) return 1;

        uint8 nonceMode = uint8(op.nonce >> 248);
        if (op.signature.length == 0) {
            if (nonceMode != 0) return 1;
            ENTRY_POINT.registerAggregationClaim(msg.sender, slot.publicKey);
            return uint256(uint160(CLAIM_AGGREGATOR));
        }

        (uint8 mode, bytes32 publicKey) = Encoding.decode(op.signature);
        if (mode != Encoding.DIRECT || publicKey != slot.publicKey) return 1;
        if (nonceMode != 0 && nonceMode != 0x08) return 1;
        return
            VERIFIER.verify(publicKey, Encoding.userOpDigest(userOpHash), op.signature[Encoding.HEADER_SIZE:]) ? 0 : 1;
    }

    function isValidSignatureWithSender(address, bytes32 hash, bytes calldata signature)
        external
        view
        override
        returns (bytes4)
    {
        KeySlot storage slot = _keys[msg.sender];
        (uint8 mode, bytes32 publicKey) = Encoding.decode(signature);
        if (
            mode == Encoding.DIRECT && slot.installed && publicKey == slot.publicKey
                && VERIFIER.verify(publicKey, Encoding.kernelDigest(msg.sender, hash), signature[Encoding.HEADER_SIZE:])
        ) return 0x1626ba7e;
        return 0xffffffff;
    }
}
