// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import { LeanVmGroupedLogUp } from "./leanvm/LeanVmGroupedLogUp.sol";

interface IKoalaGroupedAirEngine {
    function evaluateGroupedAir(
        LeanVmGroupedLogUp.Layout calldata layout,
        LeanVmGroupedLogUp.Claims calldata claims,
        LeanVmGroupedLogUp.Challenges calldata challenges,
        uint256[] calldata point
    ) external pure returns (uint256);
}

/// @notice Pure external Grouped AIR + Poseidon1 evaluation engine for EIP-170 modularization.
contract KoalaGroupedAirEngine is IKoalaGroupedAirEngine {
    function evaluateGroupedAir(
        LeanVmGroupedLogUp.Layout calldata layout,
        LeanVmGroupedLogUp.Claims calldata claims,
        LeanVmGroupedLogUp.Challenges calldata challenges,
        uint256[] calldata point
    ) external pure override returns (uint256) {
        return LeanVmGroupedLogUp.evaluate(layout, claims, challenges, point);
    }
}
