// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test, console2} from "forge-std/Test.sol";
import {KoalaWhirMerkleEngine} from "../../src/experimental/koala_whir/KoalaWhirMerkleEngine.sol";
import {KoalaGroupedAirEngine} from "../../src/experimental/koala_whir/KoalaGroupedAirEngine.sol";
import {KoalaWhirEngine} from "../../src/experimental/koala_whir/KoalaWhirEngine.sol";
import {KoalaXmssBatchVerifier} from "../../src/experimental/koala_whir/KoalaXmssBatchVerifier.sol";

/// @notice Isolated, EIP-170-strict benchmark for the Post-Quantum N=8 KoalaBear WHIR XMSS batch verifier.
contract LeanSphincsPqAutoBench is Test {
    KoalaWhirMerkleEngine internal merkleEngine;
    KoalaGroupedAirEngine internal airEngine;
    KoalaWhirEngine internal whirEngine;
    KoalaXmssBatchVerifier internal pqVerifier;

    bytes internal stmtN8;
    bytes internal proofN8;

    function setUp() public {
        merkleEngine = new KoalaWhirMerkleEngine();
        airEngine = new KoalaGroupedAirEngine();
        whirEngine = new KoalaWhirEngine(address(merkleEngine));
        pqVerifier = new KoalaXmssBatchVerifier(address(airEngine), address(whirEngine));

        stmtN8 = vm.readFileBinary("test/fixtures/koala_xmss_n8_statement.bin");
        proofN8 = vm.readFileBinary("test/fixtures/koala_xmss_n8_proof.bin");
    }

    function test_bench_pqVerifierN8() public {
        assertLt(address(merkleEngine).code.length, 24_576, "merkleEngine > EIP-170");
        assertLt(address(airEngine).code.length, 24_576, "airEngine > EIP-170");
        assertLt(address(whirEngine).code.length, 24_576, "whirEngine > EIP-170");
        assertLt(address(pqVerifier).code.length, 24_576, "pqVerifier > EIP-170");

        bytes memory st = stmtN8;
        bytes memory pr = proofN8;
        uint256 g0 = gasleft();
        bool ok = pqVerifier.verifyAggregate(st, pr);
        uint256 pqVerifyGas = g0 - gasleft();
        assertTrue(ok, "PQ N=8 verify failed");

        bytes memory badPr = bytes.concat(pr);
        badPr[40] ^= 0x01;
        vm.expectRevert();
        pqVerifier.verifyAggregate(st, badPr);

        bytes memory badSt = bytes.concat(st);
        badSt[68 * 3 + 40] ^= 0x01;
        vm.expectRevert();
        pqVerifier.verifyAggregate(badSt, pr);

        uint256 prZ;
        uint256 prNz;
        for (uint256 i; i < pr.length; ++i) {
            if (pr[i] == 0) ++prZ;
            else ++prNz;
        }

        console2.log("METRIC_pq_verify_gas_n8", pqVerifyGas);
        console2.log("METRIC_pq_proof_zbytes_n8", prZ);
        console2.log("METRIC_pq_proof_nzbytes_n8", prNz);
    }
}
