// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {LeanVmFieldHR} from "./LeanVmFieldHR.sol";
import {LeanVmFieldSol} from "./LeanVmFieldSol.sol";

/// @notice Harness to differentially verify and benchmark Before vs After EVM primitives
/// (`E::mul`, `E::mulK`, `K::mul`, `E::square`, `K::square`, `K::inv`, `E::inv`, `keccak_f[1600]`).
contract LeanVmPrimitivesBench {
    address public immutable KECCAK_F_HR;

    constructor(address keccakFHr) {
        KECCAK_F_HR = keccakFHr;
    }

    function eMulSol(uint256 a, uint256 b, uint256 iters) external pure returns (uint256 r) {
        r = a;
        unchecked {
            for (uint256 i; i < iters; ++i) {
                r = LeanVmFieldSol.eMul(r, b);
            }
        }
    }

    function eMulHR(uint256 a, uint256 b, uint256 iters) external pure returns (uint256 r) {
        r = a;
        unchecked {
            for (uint256 i; i < iters; ++i) {
                r = LeanVmFieldHR.eMul(r, b);
            }
        }
    }

    function eMulKSol(uint256 a, uint64 k, uint256 iters) external pure returns (uint256 r) {
        r = a;
        unchecked {
            for (uint256 i; i < iters; ++i) {
                r = LeanVmFieldSol.eMulK(r, k);
            }
        }
    }

    function eMulKHR(uint256 a, uint64 k, uint256 iters) external pure returns (uint256 r) {
        r = a;
        unchecked {
            for (uint256 i; i < iters; ++i) {
                r = LeanVmFieldHR.eMulK(r, k);
            }
        }
    }

    function kMulSol(uint64 a, uint64 b, uint256 iters) external pure returns (uint64 r) {
        r = a;
        unchecked {
            for (uint256 i; i < iters; ++i) {
                r = LeanVmFieldSol.kMul(r, b);
            }
        }
    }

    function kMulHR(uint64 a, uint64 b, uint256 iters) external pure returns (uint64 r) {
        r = a;
        unchecked {
            for (uint256 i; i < iters; ++i) {
                r = LeanVmFieldHR.kMul(r, b);
            }
        }
    }

    function eSquareSol(uint256 a, uint256 iters) external pure returns (uint256 r) {
        r = a;
        unchecked {
            for (uint256 i; i < iters; ++i) {
                r = LeanVmFieldSol.eSquare(r);
            }
        }
    }

    function eSquareHR(uint256 a, uint256 iters) external pure returns (uint256 r) {
        r = a;
        unchecked {
            for (uint256 i; i < iters; ++i) {
                r = LeanVmFieldHR.eSquare(r);
            }
        }
    }

    function kInvSol(uint64 a) external pure returns (uint64) {
        return LeanVmFieldSol.kInv(a);
    }

    function kInvHR(uint64 a) external pure returns (uint64) {
        return LeanVmFieldHR.kInv(a);
    }

    function eInvSol(uint256 a) external pure returns (uint256) {
        return LeanVmFieldSol.eInv(a);
    }

    function eInvHR(uint256 a) external pure returns (uint256) {
        return LeanVmFieldHR.eInv(a);
    }

    function keccakFSol(uint64[25] memory a, uint256 iters) external pure returns (uint64[25] memory) {
        unchecked {
            for (uint256 i; i < iters; ++i) {
                LeanVmFieldSol.keccakF1600(a);
            }
        }
        return a;
    }

    function keccakFHR(uint64[25] memory a, uint256 iters) external view returns (uint64[25] memory) {
        address target = KECCAK_F_HR;
        assembly ("memory-safe") {
            for { let i := 0 } lt(i, iters) { i := add(i, 1) } {
                let ok := staticcall(gas(), target, a, 800, a, 800)
                if iszero(ok) { revert(0, 0) }
            }
        }
        return a;
    }

    function keccakFHRBatch(uint64[25] memory a, uint256 iters) external view returns (uint64[25] memory) {
        address target = KECCAK_F_HR;
        assembly ("memory-safe") {
            let buf := mload(0x40)
            for { let i := 0 } lt(i, 800) { i := add(i, 32) } {
                mstore(add(buf, i), mload(add(a, i)))
            }
            mstore(add(buf, 800), iters)
            let ok := staticcall(gas(), target, buf, 832, a, 800)
            if iszero(ok) { revert(0, 0) }
        }
        return a;
    }
}
