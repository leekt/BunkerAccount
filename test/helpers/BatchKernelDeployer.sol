// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {KernelUUPS} from "kernel/KernelUUPS.sol";
import {Install} from "kernel/types/Structs.sol";
import {MODULE_TYPE_VALIDATOR, MODULE_TYPE_EXECUTOR} from "kernel/types/Constants.sol";
import {IEntryPoint} from "account-abstraction-0.9.0/contracts/interfaces/IEntryPoint.sol";
import {EntryPointCompactChunkAgg} from "../../src/entrypoint/EntryPointCompactChunkAgg.sol";
import {LegacyExecutor} from "./MigrationTestHelpers.sol";

/// @notice Benchmark-only batch deployer for Kernel v4 (`KernelUUPS`) proxies to accelerate
/// multi-hundred-account setup on Arbitrum Nitro devnodes (zero effect on per-account runtime state).
contract BatchKernelDeployer {
    function deployStockBatch(
        address ep,
        address kernelImpl,
        address validator,
        bytes[] calldata pks,
        uint256 ethPerAcc,
        uint256 depPerAcc
    ) external payable returns (address[] memory accs) {
        uint256 n = pks.length;
        accs = new address[](n);
        for (uint256 i; i < n; ++i) {
            Install[] memory pkgs = new Install[](1);
            pkgs[0] =
                Install({moduleType: MODULE_TYPE_VALIDATOR, module: validator, moduleData: pks[i], internalData: ""});
            address acc = address(new ERC1967Proxy(kernelImpl, abi.encodeCall(KernelUUPS.initialize, (pkgs))));
            if (ethPerAcc != 0) {
                (bool ok,) = acc.call{value: ethPerAcc}("");
                require(ok, "eth fund");
            }
            if (depPerAcc != 0) {
                IEntryPoint(ep).depositTo{value: depPerAcc}(acc);
            }
            accs[i] = acc;
        }
    }

    function deployForkedBatch(
        address forkedEp,
        address kernelImpl,
        address claimVal,
        address claimAgg,
        address legacyExec,
        bytes[] calldata pks,
        uint256 ethPerAcc,
        uint256 depPerAcc,
        uint256 fastDepPerAcc
    ) external payable returns (address[] memory accs) {
        uint256 n = pks.length;
        accs = new address[](n);
        for (uint256 i; i < n; ++i) {
            bytes calldata pk = pks[i];
            require(pk.length == 36, "pk len");
            bytes32 w0;
            bytes4 tail;
            assembly ("memory-safe") {
                w0 := calldataload(pk.offset)
                tail := and(
                    calldataload(add(pk.offset, 32)),
                    0xffffffff00000000000000000000000000000000000000000000000000000000
                )
            }
            Install[] memory pkgs = new Install[](2);
            pkgs[0] = Install({moduleType: MODULE_TYPE_VALIDATOR, module: claimVal, moduleData: pk, internalData: ""});
            pkgs[1] = Install({moduleType: MODULE_TYPE_EXECUTOR, module: legacyExec, moduleData: "", internalData: ""});
            address acc = address(new ERC1967Proxy(kernelImpl, abi.encodeCall(KernelUUPS.initialize, (pkgs))));
            if (ethPerAcc != 0) {
                (bool ok,) = acc.call{value: ethPerAcc}("");
                require(ok, "eth fund");
            }
            if (depPerAcc != 0) {
                IEntryPoint(forkedEp).depositTo{value: depPerAcc}(acc);
            }
            if (fastDepPerAcc != 0) {
                EntryPointCompactChunkAgg(payable(forkedEp)).depositFast{value: fastDepPerAcc}(acc);
            }
            LegacyExecutor(legacyExec)
                .executeOnAccount(
                    acc, forkedEp, 0, abi.encodeCall(EntryPointCompactChunkAgg.setFastCredential, (claimAgg, w0, tail))
                );
            accs[i] = acc;
        }
    }

    /// @notice Registers the exact same 36-byte public keys on additional fast-path authorities
    /// (e.g. direct verifiers for Path C alongside `claimAgg` for Path D) using identical `setFastCredential` rules.
    function registerFastAuthorityBatch(
        address forkedEp,
        address legacyExec,
        address authority,
        address[] calldata accs,
        bytes[] calldata pks
    ) external {
        uint256 n = accs.length;
        require(n == pks.length, "len");
        for (uint256 i; i < n; ++i) {
            bytes calldata pk = pks[i];
            require(pk.length == 36, "pk len");
            bytes32 w0;
            bytes4 tail;
            assembly ("memory-safe") {
                w0 := calldataload(pk.offset)
                tail := and(
                    calldataload(add(pk.offset, 32)),
                    0xffffffff00000000000000000000000000000000000000000000000000000000
                )
            }
            LegacyExecutor(legacyExec)
                .executeOnAccount(
                    accs[i],
                    forkedEp,
                    0,
                    abi.encodeCall(EntryPointCompactChunkAgg.setFastCredential, (authority, w0, tail))
                );
        }
    }
}
