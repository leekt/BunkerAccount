// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test, console2} from "forge-std/Test.sol";
import {LeanVmEvmPrimitives} from "../../src/experimental/LeanVmEvmPrimitives.sol";

/// @notice Verifies correctness and measures exact EVM gas per operation for Solidity vs Handrolled EVM
/// implementations of `leanVM` (`144b-signatures`) core cryptographic primitives (`GF(2^128) E::mul` and `keccak_f[1600]`).
contract LeanVmEvmLowerBoundTest is Test {
    LeanVmEvmPrimitives prim;

    function setUp() public {
        prim = new LeanVmEvmPrimitives();
    }

    function test_differentialAndGasLowerBound() public view {
        uint64 a0 = 0x123456789abcdef0;
        uint64 a1 = 0xfedcba9876543210;
        uint64 b0 = 0x0f1e2d3c4b5a6978;
        uint64 b1 = 0x8796a5b4c3d2e1f0;

        // Differential check: Solidity vs Handrolled 256-bit 5-class carryless mul over 100 chained iterations
        (uint64 s0, uint64 s1) = prim.gf128MulSolidity(a0, a1, b0, b1, 100);
        (uint64 h0, uint64 h1) = prim.gf128MulHandrolled(a0, a1, b0, b1, 100);
        assertEq(s0, h0, "gf128 c0 mismatch");
        assertEq(s1, h1, "gf128 c1 mismatch");

        // Measure marginal gas per GF(2^128) E::mul (delta of 100 vs 0 iters / 100)
        uint256 g0 = gasleft();
        prim.gf128MulSolidity(a0, a1, b0, b1, 0);
        uint256 solBase = g0 - gasleft();
        g0 = gasleft();
        prim.gf128MulSolidity(a0, a1, b0, b1, 100);
        uint256 sol100 = g0 - gasleft();
        uint256 solPerEMul = (sol100 - solBase) / 100;

        g0 = gasleft();
        prim.gf128MulHandrolled(a0, a1, b0, b1, 0);
        uint256 hrBase = g0 - gasleft();
        g0 = gasleft();
        prim.gf128MulHandrolled(a0, a1, b0, b1, 100);
        uint256 hr100 = g0 - gasleft();
        uint256 hrPerEMul = (hr100 - hrBase) / 100;

        // Verify keccak_f[1600] matches EVM KECCAK256("") = 0xc5d2460186f7233c...
        // Empty Keccak-256 input padded to 136 bytes: lane[0] = 0x01, lane[16] = 0x80 << 56
        uint64[25] memory st;
        st[0] = 0x0000000000000001;
        st[16] = 0x8000000000000000;
        uint64[25] memory outSol = prim.keccakF1600Solidity(st, 1);
        uint64[25] memory outHr = prim.keccakF1600Handrolled(st, 1);
        for (uint256 i; i < 25; ++i) {
            assertEq(outSol[i], outHr[i], "keccak_f mismatch");
        }
        // Check first 8 bytes of keccak256("") = c5 d2 46 01 86 f7 23 3c (little-endian lane 0 = 0x3c23f7860146d2c5)
        assertEq(outHr[0], uint64(0x3c23f7860146d2c5), "keccak_f empty hash lane 0");

        // Measure marginal gas per keccak_f[1600] (delta of 10 vs 0 iters / 10)
        g0 = gasleft();
        prim.keccakF1600Solidity(st, 0);
        uint256 kfSolBase = g0 - gasleft();
        g0 = gasleft();
        prim.keccakF1600Solidity(st, 10);
        uint256 kfSol10 = g0 - gasleft();
        uint256 solPerKf = (kfSol10 - kfSolBase) / 10;

        g0 = gasleft();
        prim.keccakF1600Handrolled(st, 0);
        uint256 kfHrBase = g0 - gasleft();
        g0 = gasleft();
        prim.keccakF1600Handrolled(st, 10);
        uint256 kfHr10 = g0 - gasleft();
        uint256 hrPerKf = (kfHr10 - kfHrBase) / 10;

        console2.log("GF(2^128) E::mul gas/op (Solidity):   ", solPerEMul);
        console2.log("GF(2^128) E::mul gas/op (Handrolled): ", hrPerEMul);
        console2.log("keccak_f[1600] gas/op (Solidity):     ", solPerKf);
        console2.log("keccak_f[1600] gas/op (Handrolled):   ", hrPerKf);

        // Lower bound for leanVM@144b-signatures execution proof alone (N=8: 71,946 E::mul + 2,767 sponge keccak_f;
        // BEFORE adding the 2nd WHIR bytecode opening proof, K_mul, E_sq, Merkle hashes, GKR & memory overhead!)
        uint256 solExecLower = 71_946 * solPerEMul + 2_767 * solPerKf;
        uint256 hrExecLower = 71_946 * hrPerEMul + 2_767 * hrPerKf;
        console2.log("Execution-only lower bound (Solidity):  ", solExecLower);
        console2.log("Execution-only lower bound (Handrolled):", hrExecLower);
        assertGt(hrExecLower, 16_777_216, "exceeds EIP-7825 16.78M tx gas cap");
        assertGt(hrExecLower, 32_000_000, "exceeds Arbitrum Nitro 32M tx gas cap");
    }
}
