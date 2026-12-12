// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test, console2} from "forge-std/Test.sol";
import {LeanVmEvmPrimitives} from "../../src/experimental/LeanVmEvmPrimitives.sol";
import {LeanVmKeccakFHandrolled} from "../../src/experimental/leanvm_evm/LeanVmKeccakFHandrolled.sol";
import {LeanVmPrimitivesBench} from "../../src/experimental/leanvm_evm/LeanVmPrimitivesBench.sol";
import {LeanVmFieldHR} from "../../src/experimental/leanvm_evm/LeanVmFieldHR.sol";
import {LeanVmTypes} from "../../src/experimental/leanvm_evm/LeanVmTypes.sol";
import {
    LeanVmWhirFullSol,
    LeanVmWhirFullHR,
    LeanVmWhirStepSol,
    LeanVmWhirStepHR
} from "../../src/experimental/leanvm_evm/LeanVmWhirEngine.sol";
import {
    LeanVmBusTableFullSol,
    LeanVmBusTableFullHR,
    LeanVmBusTableStepSol,
    LeanVmBusTableStepHR
} from "../../src/experimental/leanvm_evm/LeanVmBusTableEngine.sol";
import {
    LeanVmKeccakGkrFullSol,
    LeanVmKeccakGkrFullHR,
    LeanVmKeccakGkrStepSol,
    LeanVmKeccakGkrStepHR
} from "../../src/experimental/leanvm_evm/LeanVmKeccakGkrEngine.sol";
import {
    LeanVmLvrWhirFacet,
    LeanVmLvrBusFacet,
    LeanVmLvrKeccakFacet
} from "../../src/experimental/leanvm_evm/LeanVmLvrFacets.sol";
import {LeanVmAggregateVerifierBase} from "../../src/experimental/leanvm_evm/LeanVmAggregateVerifierBase.sol";
import {LeanVmAggregateVerifierSolidity} from "../../src/experimental/leanvm_evm/LeanVmAggregateVerifierSolidity.sol";
import {
    LeanVmAggregateVerifierHandrolled
} from "../../src/experimental/leanvm_evm/LeanVmAggregateVerifierHandrolled.sol";

/// @notice Helper to deploy raw code-storage chunk contracts with leading 0x00 STOP byte for LVC1 mode.
contract Lvc1ChunkDeployer {
    function deployChunk(bytes memory payload) external returns (address addr) {
        // Runtime code = 0x00 || payload
        bytes memory runtime = new bytes(payload.length + 1);
        runtime[0] = 0x00;
        assembly ("memory-safe") {
            mcopy(add(runtime, 0x21), add(payload, 0x20), mload(payload))
        }
        // Initcode: PUSH2 len, DUP1, PUSH1 12, PUSH0, CODECOPY, PUSH0, RETURN || runtime
        uint256 len = runtime.length;
        bytes memory initcode = new bytes(12 + len);
        initcode[0] = 0x61; // PUSH2
        initcode[1] = bytes1(uint8(len >> 8));
        initcode[2] = bytes1(uint8(len));
        initcode[3] = 0x80; // DUP1
        initcode[4] = 0x60; // PUSH1
        initcode[5] = 0x0c; // 12
        initcode[6] = 0x5f; // PUSH0
        initcode[7] = 0x39; // CODECOPY
        initcode[8] = 0x5f; // PUSH0
        initcode[9] = 0xf3; // RETURN
        initcode[10] = 0x00;
        initcode[11] = 0x00;
        assembly ("memory-safe") {
            mcopy(add(initcode, 0x2c), add(runtime, 0x20), len)
            addr := create(0, add(initcode, 0x20), mload(initcode))
        }
        require(addr != address(0), "chunk deploy failed");
        require(addr.code.length == len, "chunk size mismatch");
    }
}

contract LeanVmEvmVerifierTest is Test {
    LeanVmEvmPrimitives baseline;
    LeanVmKeccakFHandrolled keccakFHr;
    LeanVmPrimitivesBench bench;

    LeanVmAggregateVerifierSolidity verifierSol;
    LeanVmAggregateVerifierHandrolled verifierHR;
    Lvc1ChunkDeployer chunkDeployer;

    // Keep references to report exact deployed runtime sizes
    address[15] deployedContracts;
    string[15] deployedNames;

    function setUp() public {
        baseline = new LeanVmEvmPrimitives();
        keccakFHr = new LeanVmKeccakFHandrolled();
        bench = new LeanVmPrimitivesBench(address(keccakFHr));
        chunkDeployer = new Lvc1ChunkDeployer();

        // Deploy shared LVR1 DELEGATECALL facets
        LeanVmLvrWhirFacet fWhir = new LeanVmLvrWhirFacet();
        LeanVmLvrBusFacet fBus = new LeanVmLvrBusFacet();
        LeanVmLvrKeccakFacet fKec = new LeanVmLvrKeccakFacet();

        // Deploy Pure Solidity suite
        LeanVmWhirFullSol whirFullSol = new LeanVmWhirFullSol();
        LeanVmWhirStepSol whirStepSol = new LeanVmWhirStepSol();
        LeanVmBusTableStepSol busStepSol = new LeanVmBusTableStepSol();
        LeanVmBusTableFullSol busFullSol = new LeanVmBusTableFullSol(address(busStepSol));
        LeanVmKeccakGkrFullSol kecFullSol = new LeanVmKeccakGkrFullSol();
        LeanVmKeccakGkrStepSol kecStepSol = new LeanVmKeccakGkrStepSol();

        verifierSol = new LeanVmAggregateVerifierSolidity(
            LeanVmAggregateVerifierBase.VerifierModules({
                whirFull: address(whirFullSol),
                busFull: address(busFullSol),
                keccakFull: address(kecFullSol),
                whirStepAddr: address(whirStepSol),
                busStepAddr: address(busStepSol),
                keccakStepAddr: address(kecStepSol),
                facetWhir: address(fWhir),
                facetBus: address(fBus),
                facetKeccak: address(fKec)
            })
        );

        // Deploy Handrolled EVM suite
        LeanVmWhirFullHR whirFullHR = new LeanVmWhirFullHR(address(keccakFHr));
        LeanVmWhirStepHR whirStepHR = new LeanVmWhirStepHR(address(keccakFHr));
        LeanVmBusTableStepHR busStepHR = new LeanVmBusTableStepHR(address(keccakFHr));
        LeanVmBusTableFullHR busFullHR = new LeanVmBusTableFullHR(address(keccakFHr), address(busStepHR));
        LeanVmKeccakGkrFullHR kecFullHR = new LeanVmKeccakGkrFullHR(address(keccakFHr));
        LeanVmKeccakGkrStepHR kecStepHR = new LeanVmKeccakGkrStepHR(address(keccakFHr));

        verifierHR = new LeanVmAggregateVerifierHandrolled(
            LeanVmAggregateVerifierBase.VerifierModules({
                whirFull: address(whirFullHR),
                busFull: address(busFullHR),
                keccakFull: address(kecFullHR),
                whirStepAddr: address(whirStepHR),
                busStepAddr: address(busStepHR),
                keccakStepAddr: address(kecStepHR),
                facetWhir: address(fWhir),
                facetBus: address(fBus),
                facetKeccak: address(fKec)
            })
        );

        deployedContracts = [
            address(verifierHR),
            address(verifierSol),
            address(keccakFHr),
            address(whirFullHR),
            address(whirStepHR),
            address(busFullHR),
            address(busStepHR),
            address(kecFullHR),
            address(kecStepHR),
            address(whirFullSol),
            address(whirStepSol),
            address(busFullSol),
            address(busStepSol),
            address(kecFullSol),
            address(kecStepSol)
        ];
        deployedNames = [
            "LeanVmAggregateVerifierHandrolled",
            "LeanVmAggregateVerifierSolidity",
            "LeanVmKeccakFHandrolled",
            "LeanVmWhirFullHR",
            "LeanVmWhirStepHR",
            "LeanVmBusTableFullHR",
            "LeanVmBusTableStepHR",
            "LeanVmKeccakGkrFullHR",
            "LeanVmKeccakGkrStepHR",
            "LeanVmWhirFullSol",
            "LeanVmWhirStepSol",
            "LeanVmBusTableFullSol",
            "LeanVmBusTableStepSol",
            "LeanVmKeccakGkrFullSol",
            "LeanVmKeccakGkrStepSol"
        ];
    }

    function test_allDeployedContractsUnderEip170() public view {
        for (uint256 i; i < deployedContracts.length; ++i) {
            uint256 sz = deployedContracts[i].code.length;
            console2.log(deployedNames[i], sz);
            assertGt(sz, 0, "empty contract");
            assertLt(sz, 24_576, "exceeds EIP-170 24,576 B");
        }
        assertLt(verifierHR.FACET_WHIR().code.length, 24_576, "facetWhir > EIP-170");
        assertLt(verifierHR.FACET_BUS().code.length, 24_576, "facetBus > EIP-170");
        assertLt(verifierHR.FACET_KECCAK().code.length, 24_576, "facetKeccak > EIP-170");
    }

    function test_primitivesEquivalenceAndGasBeforeAfter() public view {
        // 1. Exact Rust K_VECTORS from crates/verifier/src/field.rs
        assertEq(bench.kMulSol(0x01090913877ed8ed, 0x66ab35ac2768468f, 1), 0x50c4519dc383744a);
        assertEq(bench.kMulHR(0x01090913877ed8ed, 0x66ab35ac2768468f, 1), 0x50c4519dc383744a);
        assertEq(bench.kMulSol(0xa7715ae18f12a3b5, 0x05743059f43fa4f5, 1), 0xeb64cd9cd9cda6df);
        assertEq(bench.kMulHR(0xa7715ae18f12a3b5, 0x05743059f43fa4f5, 1), 0xeb64cd9cd9cda6df);
        assertEq(bench.kMulSol(0xbd3efb4705e79ddd, 0x3aff618604de4ae0, 1), 0xc3d7a95fa9cb59bb);
        assertEq(bench.kMulHR(0xbd3efb4705e79ddd, 0x3aff618604de4ae0, 1), 0xc3d7a95fa9cb59bb);

        // 2. Exact Rust E_VECTORS[0] from crates/verifier/src/field.rs
        uint256 ea = LeanVmFieldHR.pack(0x8a1d921ca352a3c3, 0xa10d04b240699a83);
        uint256 eb = LeanVmFieldHR.pack(0x936d4747ab0e6d1c, 0xe46ab5adb68f9c7d);
        uint256 ec = LeanVmFieldHR.pack(0xfbbffa3000b331c0, 0xbf494d14ce4eadf8);
        uint256 es = LeanVmFieldHR.pack(0x3eb21e43df9bbb1c, 0x7836265481e5ee7d);
        uint256 ei = LeanVmFieldHR.pack(0x4dbcb8833d2c881c, 0x01d5fd8ef4de46b1);

        assertEq(bench.eMulSol(ea, eb, 1), ec, "eMulSol");
        assertEq(bench.eMulHR(ea, eb, 1), ec, "eMulHR");
        assertEq(bench.eSquareSol(ea, 1), es, "eSqSol");
        assertEq(bench.eSquareHR(ea, 1), es, "eSqHR");
        assertEq(bench.eInvSol(ea), ei, "eInvSol");
        assertEq(bench.eInvHR(ea), ei, "eInvHR");
        assertEq(bench.kInvSol(0xa7715ae18f12a3b5), bench.kInvHR(0xa7715ae18f12a3b5), "kInv");
        assertEq(bench.kMulHR(0xa7715ae18f12a3b5, bench.kInvHR(0xa7715ae18f12a3b5), 1), 1, "k*k^-1");
        assertEq(bench.eMulKSol(ea, 0x936d4747ab0e6d1c, 1), bench.eMulKHR(ea, 0x936d4747ab0e6d1c, 1), "eMulK");

        // 3. Keccak-f[1600] equivalence
        uint64[25] memory st;
        st[0] = 0x0000000000000001;
        st[16] = 0x8000000000000000;
        uint64[25] memory outSol = bench.keccakFSol(st, 1);
        uint64[25] memory outBase = baseline.keccakF1600Handrolled(st, 1);
        uint64[25] memory outHr = bench.keccakFHR(st, 1);
        for (uint256 i; i < 25; ++i) {
            assertEq(outHr[i], outSol[i], "keccakF HR vs Sol");
            assertEq(outHr[i], outBase[i], "keccakF HR vs Base");
        }
        assertEq(outHr[0], uint64(0x3c23f7860146d2c5), "keccak256 empty lane 0");

        // 4. Measure Before vs After gas per op
        uint256 g0;
        uint256 base0;
        uint256 baseN;
        g0 = gasleft();
        baseline.gf128MulHandrolled(uint64(ea), uint64(ea >> 128), uint64(eb), uint64(eb >> 128), 0);
        base0 = g0 - gasleft();
        g0 = gasleft();
        baseline.gf128MulHandrolled(uint64(ea), uint64(ea >> 128), uint64(eb), uint64(eb >> 128), 100);
        baseN = g0 - gasleft();
        uint256 emulBaseHr = (baseN - base0) / 100;

        g0 = gasleft();
        bench.eMulSol(ea, eb, 0);
        base0 = g0 - gasleft();
        g0 = gasleft();
        bench.eMulSol(ea, eb, 100);
        baseN = g0 - gasleft();
        uint256 emulSol = (baseN - base0) / 100;

        g0 = gasleft();
        bench.eMulHR(ea, eb, 0);
        base0 = g0 - gasleft();
        g0 = gasleft();
        bench.eMulHR(ea, eb, 100);
        baseN = g0 - gasleft();
        uint256 emulHrV2 = (baseN - base0) / 100;

        g0 = gasleft();
        bench.eMulKHR(ea, uint64(eb), 0);
        base0 = g0 - gasleft();
        g0 = gasleft();
        bench.eMulKHR(ea, uint64(eb), 100);
        baseN = g0 - gasleft();
        uint256 emulkHr = (baseN - base0) / 100;

        g0 = gasleft();
        bench.kMulHR(uint64(ea), uint64(eb), 0);
        base0 = g0 - gasleft();
        g0 = gasleft();
        bench.kMulHR(uint64(ea), uint64(eb), 100);
        baseN = g0 - gasleft();
        uint256 kmulHr = (baseN - base0) / 100;

        g0 = gasleft();
        bench.eSquareHR(ea, 0);
        base0 = g0 - gasleft();
        g0 = gasleft();
        bench.eSquareHR(ea, 100);
        baseN = g0 - gasleft();
        uint256 esqHr = (baseN - base0) / 100;

        g0 = gasleft();
        baseline.keccakF1600Solidity(st, 0);
        base0 = g0 - gasleft();
        g0 = gasleft();
        baseline.keccakF1600Solidity(st, 5);
        baseN = g0 - gasleft();
        uint256 kfSol = (baseN - base0) / 5;

        g0 = gasleft();
        baseline.keccakF1600Handrolled(st, 0);
        base0 = g0 - gasleft();
        g0 = gasleft();
        baseline.keccakF1600Handrolled(st, 10);
        baseN = g0 - gasleft();
        uint256 kfHrV1 = (baseN - base0) / 10;

        g0 = gasleft();
        bench.keccakFHR(st, 0);
        base0 = g0 - gasleft();
        g0 = gasleft();
        bench.keccakFHR(st, 10);
        baseN = g0 - gasleft();
        uint256 kfHrV2Call = (baseN - base0) / 10;

        console2.log("=== PRIMITIVES BEFORE vs AFTER ===");
        console2.log("E::mul Solidity:                  ", emulSol);
        console2.log("E::mul Handrolled v1 (before):    ", emulBaseHr);
        console2.log("E::mul Handrolled v2 (after):     ", emulHrV2);
        console2.log("E::mulK Handrolled v2:            ", emulkHr);
        console2.log("K::mul Handrolled v2:             ", kmulHr);
        console2.log("E::square Handrolled v2:          ", esqHr);
        console2.log("keccak_f[1600] Solidity:          ", kfSol);
        console2.log("keccak_f[1600] HR v1 (before):    ", kfHrV1);
        console2.log("keccak_f[1600] HR v2 (STATICCALL):", kfHrV2Call);

        assertLt(emulHrV2, emulBaseHr);
        assertLt(kfHrV2Call, kfHrV1);
    }

    function _loadLvo1Env() internal returns (bytes memory claims, bytes memory proof) {
        // The real N=2 proof is supplied locally. CI does not have these variables.
        if (!vm.envExists("LVO1_CLAIMS") || !vm.envExists("LVO1_PROOF")) {
            vm.skip(true, "LVO1_CLAIMS and LVO1_PROOF are not set");
            return (claims, proof);
        }
        claims = vm.envBytes("LVO1_CLAIMS");
        proof = vm.envBytes("LVO1_PROOF");
    }

    function _buildLvc1Locator(bytes memory proof) internal returns (bytes memory locator) {
        uint256 len = proof.length;
        uint256 chunkBytes = LeanVmTypes.LVC1_CHUNK_BYTES;
        uint256 nChunks = (len + chunkBytes - 1) / chunkBytes;
        locator = new bytes(40 + nChunks * 20);
        locator[0] = 0x4c; // "LVC1"
        locator[1] = 0x56;
        locator[2] = 0x43;
        locator[3] = 0x31;
        locator[4] = bytes1(uint8(len));
        locator[5] = bytes1(uint8(len >> 8));
        locator[6] = bytes1(uint8(len >> 16));
        locator[7] = bytes1(uint8(len >> 24));
        bytes32 h = keccak256(proof);
        assembly ("memory-safe") {
            mstore(add(locator, 0x28), h)
        }
        uint256 written = 0;
        for (uint256 i; i < nChunks; ++i) {
            uint256 rem = len - written;
            uint256 take = rem < chunkBytes ? rem : chunkBytes;
            bytes memory chunk = new bytes(take);
            assembly ("memory-safe") {
                mcopy(add(chunk, 0x20), add(add(proof, 0x20), written), take)
            }
            address addr = chunkDeployer.deployChunk(chunk);
            bytes20 b20 = bytes20(addr);
            for (uint256 j; j < 20; ++j) {
                locator[40 + i * 20 + j] = b20[j];
            }
            written += take;
        }
    }

    /// @notice Verifies real N=2 LVO1 proof in Handrolled EVM:
    ///   - Mode 1 (LVO1 inline): succeeds & profiles exact per-phase gas
    ///   - Confirms OOG under Ethereum L1 16,777,216 EIP-7825 tx gas cap
    ///   - Rejects 1-bit claim mutation and 1-bit proof mutation
    ///   - Mode 2 (LVC1 via EXTCODECOPY): succeeds & rejects corrupted hash
    function test_realLvo1AndLvc1Handrolled() public {
        (bytes memory claims, bytes memory proof) = _loadLvo1Env();

        // 1. Profiled LVO1 verification (Handrolled EVM)
        uint256 gStart = gasleft();
        (bool ok, uint256 gCode, uint256 gBus, uint256 gKec, uint256 gExecW) =
            verifierHR.verifyLvo1Profiled(claims, proof);
        uint256 gTotal = gStart - gasleft();
        console2.log("=== REAL N=2 LVO1 VERIFICATION (HANDROLLED EVM) ===");
        console2.log("Verified:          ", ok);
        console2.log("Code WHIR gas:     ", gCode);
        console2.log("Bus + Table gas:   ", gBus);
        console2.log("Keccak + Ring gas: ", gKec);
        console2.log("Exec WHIR gas:     ", gExecW);
        console2.log("TOTAL LVO1 gas:    ", gTotal);
        assertTrue(ok, "Handrolled LVO1 must verify real N=2 proof");
        assertTrue(verifierHR.verifyAggregate(claims, proof), "verifyAggregate(LVO1) HR must return true");

        // 2. Confirm OOG under EIP-7825 16,777,216 tx gas cap!
        (bool callOk,) =
            address(verifierHR).staticcall{gas: 16_777_216}(abi.encodeCall(verifierHR.verifyAggregate, (claims, proof)));
        assertFalse(callOk, "Inline LVO1 must OOG under 16.78M EIP-7825 cap");

        // 3. Reject 1-bit claim mutation
        bytes memory badClaims = new bytes(claims.length);
        assembly ("memory-safe") { mcopy(add(badClaims, 0x20), add(claims, 0x20), mload(claims)) }
        badClaims[badClaims.length - 1] ^= 0x01;
        assertFalse(verifierHR.verifyAggregate(badClaims, proof), "1-bit claim mutation must fail");

        // 4. Reject 1-bit proof mutation (inside execution proof AND inside code_openings)
        bytes memory badProof = new bytes(proof.length);
        assembly ("memory-safe") { mcopy(add(badProof, 0x20), add(proof, 0x20), mload(proof)) }
        badProof[1000] ^= 0x01;
        assertFalse(verifierHR.verifyAggregate(claims, badProof), "1-bit exec proof mutation must fail");

        bytes memory badProof2 = new bytes(proof.length);
        assembly ("memory-safe") { mcopy(add(badProof2, 0x20), add(proof, 0x20), mload(proof)) }
        badProof2[proof.length - 100] ^= 0x01;
        assertFalse(verifierHR.verifyAggregate(claims, badProof2), "1-bit code_openings mutation must fail");

        // 5. Mode 2: LVC1 (code storage via EXTCODECOPY)
        bytes memory locator = _buildLvc1Locator(proof);
        gStart = gasleft();
        bool lvcOk = verifierHR.verifyAggregate(claims, locator);
        uint256 gLvc = gStart - gasleft();
        console2.log("LVC1 total gas (HR):", gLvc);
        assertTrue(lvcOk, "LVC1 HR must verify real N=2 proof");

        // Tamper expected hash in LVC1 locator
        locator[10] ^= 0x01;
        assertFalse(verifierHR.verifyAggregate(claims, locator), "LVC1 bad hash must fail");
    }

    /// @notice Verifies real N=2 LVO1 + LVC1 proof in Pure Solidity (requires high gas limit in forge test).
    function test_realLvo1AndLvc1Solidity() public {
        (bytes memory claims, bytes memory proof) = _loadLvo1Env();

        uint256 gStart = gasleft();
        (bool ok, uint256 gCode, uint256 gBus, uint256 gKec, uint256 gExecW) =
            verifierSol.verifyLvo1Profiled(claims, proof);
        uint256 gTotal = gStart - gasleft();
        console2.log("=== REAL N=2 LVO1 VERIFICATION (PURE SOLIDITY) ===");
        console2.log("Verified:          ", ok);
        console2.log("Code WHIR gas:     ", gCode);
        console2.log("Bus + Table gas:   ", gBus);
        console2.log("Keccak + Ring gas: ", gKec);
        console2.log("Exec WHIR gas:     ", gExecW);
        console2.log("TOTAL LVO1 gas:    ", gTotal);
        assertTrue(ok, "Solidity LVO1 must verify real N=2 proof");

        // Confirm OOG under EIP-7825 16,777,216 tx gas cap
        (bool callOk,) = address(verifierSol).staticcall{gas: 16_777_216}(
            abi.encodeCall(verifierSol.verifyAggregate, (claims, proof))
        );
        assertFalse(callOk, "Inline Solidity LVO1 must OOG under 16.78M EIP-7825 cap");

        // Reject 1-bit claim mutation
        bytes memory badClaims = new bytes(claims.length);
        assembly ("memory-safe") { mcopy(add(badClaims, 0x20), add(claims, 0x20), mload(claims)) }
        badClaims[badClaims.length - 1] ^= 0x01;
        assertFalse(verifierSol.verifyAggregate(badClaims, proof), "Sol 1-bit claim mutation must fail");

        // Reject 1-bit proof mutation (code_openings fast fail!)
        bytes memory badProof = new bytes(proof.length);
        assembly ("memory-safe") { mcopy(add(badProof, 0x20), add(proof, 0x20), mload(proof)) }
        badProof[proof.length - 100] ^= 0x01;
        assertFalse(verifierSol.verifyAggregate(claims, badProof), "Sol 1-bit proof mutation must fail");

        // Mode 2: LVC1 in Pure Solidity
        bytes memory locator = _buildLvc1Locator(proof);
        assertTrue(verifierSol.verifyAggregate(claims, locator), "LVC1 Solidity must verify real N=2 proof");
    }
}
