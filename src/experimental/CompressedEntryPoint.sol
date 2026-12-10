// SPDX-License-Identifier: GPL-3.0
pragma solidity ^0.8.28;

import {EntryPoint} from "account-abstraction/core/EntryPoint.sol";
import {LibZip} from "solady/utils/LibZip.sol";

/// @dev Experimental compressed ingress at the EntryPoint address. Delegatecall
/// preserves the original bundler for v0.9's EOA-only handleOps check.
contract CompressedEntryPoint is EntryPoint {
    fallback() external {
        bytes memory decoded = LibZip.cdDecompress(msg.data);
        require(bytes4(decoded) == this.handleOps.selector);
        (bool ok, bytes memory reason) = address(this).delegatecall(decoded);
        if (!ok) {
            assembly ("memory-safe") {
                revert(add(reason, 32), mload(reason))
            }
        }
    }

    function compress(bytes memory data) external pure returns (bytes memory) {
        return LibZip.cdCompress(data);
    }

    function measureDecoder(bytes memory data) external view returns (bytes32 digest, uint256 gasUsed) {
        uint256 beforeGas = gasleft();
        bytes memory decoded = LibZip.cdDecompress(data);
        gasUsed = beforeGas - gasleft();
        digest = keccak256(decoded);
    }
}
