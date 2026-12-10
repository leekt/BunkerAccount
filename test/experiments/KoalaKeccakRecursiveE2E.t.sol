// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import { Test } from "forge-std/Test.sol";
import { KoalaWhirMerkleEngine } from "src/experimental/koala_whir/KoalaWhirMerkleEngine.sol";
import { KoalaGroupedAirEngine } from "src/experimental/koala_whir/KoalaGroupedAirEngine.sol";
import { KoalaWhirEngine } from "src/experimental/koala_whir/KoalaWhirEngine.sol";
import { KoalaKeccakRecursiveVerifier } from
    "src/experimental/koala_whir/KoalaKeccakRecursiveVerifier.sol";

contract KoalaKeccakRecursiveE2ETest is Test {
    KoalaWhirMerkleEngine internal merkleEngine;
    KoalaGroupedAirEngine internal airEngine;
    KoalaWhirEngine internal whirEngine;
    KoalaKeccakRecursiveVerifier internal verifier;

    uint256[8] internal ioCommitment;
    uint256[5] internal claimedH;
    uint256 internal fixedBytecodeValue;
    bytes internal transcript;
    bytes internal openings;

    function setUp() public {
        merkleEngine = new KoalaWhirMerkleEngine();
        airEngine = new KoalaGroupedAirEngine();
        whirEngine = new KoalaWhirEngine(address(merkleEngine));
        verifier = new KoalaKeccakRecursiveVerifier(address(airEngine), address(whirEngine));

        string memory raw = vm.readFile("test/fixtures/koala_keccak_recursive_16_proof.json");
        uint256[] memory pm = vm.parseJsonUintArray(raw, ".publicMemory");
        for (uint256 i; i < 8; ++i) {
            ioCommitment[i] = pm[16 + i];
        }
        for (uint256 i; i < 5; ++i) {
            claimedH[i] = pm[24 + i];
        }
        fixedBytecodeValue = uint256(vm.parseJsonBytes32(raw, ".fixedBytecodeValue"));
        transcript = vm.parseJsonBytes(raw, ".transcriptHex");
        openings = vm.parseJsonBytes(raw, ".openingsHex");
    }

    function test_EIP170CodeSize() public view {
        assertLt(address(verifier).code.length, 24_576, "KoalaKeccakRecursiveVerifier > EIP-170");
    }

    function test_VerifyRealRecursive16Keccak164608f() public {
        bytes memory tr = transcript;
        bytes memory op = openings;
        uint256 g0 = gasleft();
        bool ok = verifier.verifyRecursiveKeccak16(
            ioCommitment, claimedH, fixedBytecodeValue, tr, op
        );
        uint256 used = g0 - gasleft();
        assertTrue(ok);
        emit log_named_uint("KoalaKeccakRecursiveVerifier 16-perm execution gas", used);
        assertLt(used, 9_500_000, "unexpectedly high execution gas");
    }

    function test_RejectMutatedIoCommitment() public {
        uint256[8] memory badIo = ioCommitment;
        badIo[0] ^= 1;
        vm.expectRevert();
        verifier.verifyRecursiveKeccak16(badIo, claimedH, fixedBytecodeValue, transcript, openings);
    }

    function test_RejectMutatedClaimedH() public {
        uint256[5] memory badH = claimedH;
        badH[0] ^= 1;
        vm.expectRevert();
        verifier.verifyRecursiveKeccak16(ioCommitment, badH, fixedBytecodeValue, transcript, openings);
    }

    function test_RejectMutatedTranscript() public {
        bytes memory badTr = bytes.concat(transcript);
        badTr[32] ^= 0x01;
        vm.expectRevert();
        verifier.verifyRecursiveKeccak16(ioCommitment, claimedH, fixedBytecodeValue, badTr, openings);
    }

    function test_RejectMutatedOpenings() public {
        bytes memory badOp = bytes.concat(openings);
        badOp[badOp.length - 8] ^= 0x01;
        vm.expectRevert();
        verifier.verifyRecursiveKeccak16(ioCommitment, claimedH, fixedBytecodeValue, transcript, badOp);
    }
}
