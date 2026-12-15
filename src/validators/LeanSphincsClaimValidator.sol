// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {PackedUserOperation} from "account-abstraction-0.9.0/contracts/interfaces/PackedUserOperation.sol";
import {IValidator} from "kernel-7579-plugins/interfaces/IERC7579Modules.sol";
import {ILeanSphincs} from "kernel-7579-plugins/interfaces/ILeanSphincs.sol";
import {LeanSphincsEncoding as Encoding} from "kernel-7579-plugins/utils/LeanSphincsEncoding.sol";
import {IEntryPointClaimAggregation} from "../interfaces/IClaimAggregator.sol";

/// @notice ERC-7579 Type 1 leanSPHINCS validator compatible with unchanged Kernel v4 supporting BOTH:
/// - Direct verification (`op.signature` carries `PROFILE || DIRECT || pk(36) || sig(5646)`), and
/// - Opt-in EntryPoint Patch A claim aggregation (`op.signature.length == 0`, registering the active on-chain
///   credential directly with `ENTRY_POINT.registerAggregationClaim(msg.sender, credential)` and returning
///   `uint256(uint160(CLAIM_AGGREGATOR))` as `validationData.aggregator`).
contract LeanSphincsClaimValidator is IValidator {
    struct KeySlot {
        bytes32 pkWord0;
        bytes4 pkTail;
        bool installed;
    }

    IEntryPointClaimAggregation public immutable ENTRY_POINT;
    ILeanSphincs public immutable VERIFIER;
    address public immutable CLAIM_AGGREGATOR;

    mapping(address account => KeySlot) private _keys;

    error InvalidConfiguration();
    error InvalidKeyData();
    error KeyAlreadyInstalled();
    error UnexpectedKey();

    event KeyInstalled(address indexed account, bytes32 publicKey);
    event KeyReplaced(address indexed account, bytes32 oldKey, bytes32 newKey);
    event KeyRemoved(address indexed account, bytes32 oldKey);

    constructor(IEntryPointClaimAggregation entryPoint, ILeanSphincs verifier, address claimAggregator) {
        if (
            address(entryPoint).code.length == 0 || address(verifier).code.length == 0
                || claimAggregator.code.length == 0
        ) revert InvalidConfiguration();
        ENTRY_POINT = entryPoint;
        VERIFIER = verifier;
        CLAIM_AGGREGATOR = claimAggregator;
    }

    function onInstall(bytes calldata data) external payable override {
        KeySlot storage slot = _keys[msg.sender];
        if (slot.installed) revert KeyAlreadyInstalled();
        if (data.length == Encoding.PUBLIC_KEY_SIZE) {
            (bytes32 w0, bytes4 tail) = Encoding.parsePublicKey(data);
            slot.pkWord0 = w0;
            slot.pkTail = tail;
            slot.installed = true;
            emit KeyInstalled(msg.sender, w0);
        } else if (data.length == 32) {
            bytes32 cred = bytes32(data);
            slot.pkWord0 = cred;
            slot.pkTail = bytes4(0);
            slot.installed = true;
            emit KeyInstalled(msg.sender, cred);
        } else {
            revert InvalidKeyData();
        }
    }

    function onUninstall(bytes calldata data) external payable override {
        if (data.length != 0) revert InvalidKeyData();
        KeySlot storage slot = _keys[msg.sender];
        if (!slot.installed) revert UnexpectedKey();
        bytes32 oldKey = slot.pkWord0;
        slot.pkWord0 = bytes32(0);
        slot.pkTail = bytes4(0);
        slot.installed = false;
        emit KeyRemoved(msg.sender, oldKey);
    }

    function replaceKey(bytes calldata expected, bytes calldata replacement) external {
        if (expected.length != Encoding.PUBLIC_KEY_SIZE || replacement.length != Encoding.PUBLIC_KEY_SIZE) {
            revert InvalidKeyData();
        }
        (bytes32 expW0, bytes4 expTail) = Encoding.parsePublicKey(expected);
        (bytes32 repW0, bytes4 repTail) = Encoding.parsePublicKey(replacement);
        KeySlot storage slot = _keys[msg.sender];
        if (!slot.installed || slot.pkWord0 != expW0 || slot.pkTail != expTail) revert UnexpectedKey();
        slot.pkWord0 = repW0;
        slot.pkTail = repTail;
        emit KeyReplaced(msg.sender, expW0, repW0);
    }

    function keyOf(address account) external view returns (bytes memory, bool) {
        KeySlot storage slot = _keys[account];
        if (!slot.installed) return ("", false);
        return (Encoding.packPublicKey(slot.pkWord0, slot.pkTail), true);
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
        bytes32 pkWord0;
        bytes4 pkTail;
        bool installed;
        assembly ("memory-safe") {
            let s1 := sload(add(slot.slot, 1))
            pkTail := shl(224, s1)
            installed := iszero(iszero(and(shr(32, s1), 0xff)))
        }
        if (msg.sender != op.sender || !installed) return 1;
        assembly ("memory-safe") {
            pkWord0 := sload(slot.slot)
        }

        uint8 nonceMode = uint8(op.nonce >> 248);
        if (op.signature.length == 0) {
            if (nonceMode != 0) return 1;
            address ep = address(ENTRY_POINT);
            bytes4 regSel = IEntryPointClaimAggregation.registerAggregationClaim.selector;
            assembly ("memory-safe") {
                let ptr := mload(0x40)
                mstore(ptr, regSel)
                mstore(add(ptr, 0x04), caller())
                mstore(add(ptr, 0x24), pkWord0)
                mstore(add(ptr, 0x44), pkTail)
                if iszero(call(gas(), ep, 0, ptr, 0x64, 0, 0)) {
                    returndatacopy(0, 0, returndatasize())
                    revert(0, returndatasize())
                }
            }
            return uint256(uint160(CLAIM_AGGREGATOR));
        }

        (uint8 mode, bytes32 sigW0, bytes4 sigTail) = Encoding.decode(op.signature);
        if (mode != Encoding.DIRECT || sigW0 != pkWord0 || sigTail != pkTail) return 1;
        if (nonceMode != 0 && nonceMode != 0x08) return 1;
        (bytes32 pWord, bytes32 rootWord) = Encoding.splitPublicKey(pkWord0, pkTail);
        return VERIFIER.verify(
            pWord, rootWord, Encoding.userOpDigest(userOpHash), bytes32(0), op.signature[Encoding.HEADER_SIZE:]
        )
            ? 0
            : 1;
    }

    function isValidSignatureWithSender(address, bytes32 hash, bytes calldata signature)
        external
        view
        override
        returns (bytes4)
    {
        KeySlot storage slot = _keys[msg.sender];
        (uint8 mode, bytes32 pkWord0, bytes4 pkTail) = Encoding.decode(signature);
        if (mode == Encoding.DIRECT && slot.installed && pkWord0 == slot.pkWord0 && pkTail == slot.pkTail) {
            (bytes32 pWord, bytes32 rootWord) = Encoding.splitPublicKey(pkWord0, pkTail);
            if (VERIFIER.verify(
                    pWord,
                    rootWord,
                    Encoding.kernelDigest(msg.sender, hash),
                    bytes32(0),
                    signature[Encoding.HEADER_SIZE:]
                )) {
                return 0x1626ba7e;
            }
        }
        return 0xffffffff;
    }
}
