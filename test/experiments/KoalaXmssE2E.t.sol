// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import { Test } from "forge-std/Test.sol";
import { KoalaWhirMerkleEngine } from "src/experimental/koala_whir/KoalaWhirMerkleEngine.sol";
import { KoalaGroupedAirEngine } from "src/experimental/koala_whir/KoalaGroupedAirEngine.sol";
import { KoalaWhirEngine } from "src/experimental/koala_whir/KoalaWhirEngine.sol";
import { KoalaXmssBatchVerifier } from "src/experimental/koala_whir/KoalaXmssBatchVerifier.sol";

contract KoalaXmssE2ETest is Test {
    KoalaWhirMerkleEngine internal merkleEngine;
    KoalaGroupedAirEngine internal airEngine;
    KoalaWhirEngine internal whirEngine;
    KoalaXmssBatchVerifier internal verifier;

    bytes internal stmtN8;
    bytes internal proofN8;

    function setUp() public {
        merkleEngine = new KoalaWhirMerkleEngine();
        airEngine = new KoalaGroupedAirEngine();
        whirEngine = new KoalaWhirEngine(address(merkleEngine));
        verifier = new KoalaXmssBatchVerifier(address(airEngine), address(whirEngine));

        stmtN8 = vm.readFileBinary("test/fixtures/koala_xmss_n8_statement.bin");
        proofN8 = vm.readFileBinary("test/fixtures/koala_xmss_n8_proof.bin");
    }

    function test_EIP170CodeSizes() public view {
        assertLt(address(merkleEngine).code.length, 24_576, "merkleEngine > EIP-170");
        assertLt(address(airEngine).code.length, 24_576, "airEngine > EIP-170");
        assertLt(address(whirEngine).code.length, 24_576, "whirEngine > EIP-170");
        assertLt(address(verifier).code.length, 24_576, "verifier > EIP-170");
    }

    function test_VerifyRealN8XmssBatch() public {
        bytes memory st = stmtN8;
        bytes memory pr = proofN8;
        uint256 g0 = gasleft();
        bool ok = verifier.verifyAggregate(st, pr);
        uint256 used = g0 - gasleft();
        assertTrue(ok);
        emit log_named_uint("KoalaXmssBatchVerifier N=8 execution gas", used);
        assertLt(used, 8_000_000, "unexpectedly high verification gas");
    }

    function test_RejectMutatedTranscriptBit() public {
        bytes memory bad = bytes.concat(proofN8);
        bad[40] ^= 0x01;
        vm.expectRevert();
        verifier.verifyAggregate(stmtN8, bad);
    }

    function test_RejectMutatedOpeningsBit() public {
        bytes memory bad = bytes.concat(proofN8);
        bad[bad.length - 10] ^= 0x01;
        vm.expectRevert();
        verifier.verifyAggregate(stmtN8, bad);
    }

    function test_RejectMutatedPublicKey() public {
        bytes memory badStmt = bytes.concat(stmtN8);
        badStmt[3] ^= 0x01;
        vm.expectRevert();
        verifier.verifyAggregate(badStmt, proofN8);
    }

    function test_RejectMutatedDigest() public {
        bytes memory badStmt = bytes.concat(stmtN8);
        badStmt[68 * 3 + 40] ^= 0x01;
        vm.expectRevert();
        verifier.verifyAggregate(badStmt, proofN8);
    }

    function test_RejectMutatedSlot() public {
        bytes memory bad = bytes.concat(proofN8);
        bad[4] ^= 0x01;
        vm.expectRevert();
        verifier.verifyAggregate(stmtN8, bad);
    }

    function test_RejectNonZeroPkTail() public {
        bytes memory badStmt = bytes.concat(stmtN8);
        badStmt[35] = 0x01;
        vm.expectRevert(KoalaXmssBatchVerifier.InvalidPublicKey.selector);
        verifier.verifyAggregate(badStmt, proofN8);
    }
}
