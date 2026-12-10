// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "forge-std/Test.sol";
import { KoalaWhirMerkleEngine, IKoalaWhirMerkleEngine } from "src/experimental/koala_whir/KoalaWhirMerkleEngine.sol";
import { KoalaGroupedAirEngine, IKoalaGroupedAirEngine } from "src/experimental/koala_whir/KoalaGroupedAirEngine.sol";
import { KoalaWhirEngine, IKoalaWhirEngine } from "src/experimental/koala_whir/KoalaWhirEngine.sol";
import { KoalaGroupedTerminalVerifier } from "src/experimental/koala_whir/KoalaGroupedTerminalVerifier.sol";
import { KoalaGroupedTerminal_KeccakPow28T6 } from "src/experimental/koala_whir/KoalaGroupedTerminal_KeccakPow28T6.sol";
import { LeanVmGroupedLogUp } from "src/experimental/koala_whir/leanvm/LeanVmGroupedLogUp.sol";
import { LeanVmTranscript as Transcript } from "src/experimental/koala_whir/leanvm/LeanVmTranscript.sol";
import { LeanVmWhir as Whir } from "src/experimental/koala_whir/leanvm/LeanVmWhir.sol";
import { LeanVmTwoCommitmentExecution as Execution } from "src/experimental/koala_whir/leanvm/LeanVmTwoCommitmentExecution.sol";

/// @dev Concrete single-program subclass for validating single-program config / observation paths.
contract SingleProgramMockVerifier is KoalaGroupedTerminalVerifier {
    constructor(address airEngine_, address whirEngine_)
        KoalaGroupedTerminalVerifier(airEngine_, whirEngine_)
    { }

    function rootConfig() internal pure override returns (Execution.Config memory config) {
        config.bytecodeLog = 17;
        config.endingPc = 131_071;
        config.rate = 6;
        config.whir.variables = 23;
        config.whir.firstFold = 5;
        config.whir.nextFold = 4;
        config.whir.commitmentOod = 1;
        config.whir.finalRounds = 6;
        config.whir.rounds = new Whir.Round[](3);
        config.whir.rounds[0] = Whir.Round(18, 5, 536_870_912, 1_791_270_792, 25, 1, 28, 0);
        config.whir.rounds[1] = Whir.Round(14, 4, 268_435_456, 1_791_270_792, 15, 1, 28, 0);
        config.whir.rounds[2] = Whir.Round(10, 4, 134_217_728, 1_760_025_929, 12, 1, 25, 4);
        config.whir.finalRound = Whir.Round(6, 4, 67_108_864, 542_991_299, 10, 1, 23, 0);
        config.whir.openingsCodec = 1;
    }

    function fixedProgramConfig()
        internal
        pure
        override
        returns (Execution.TwoCommitmentConfig memory config)
    {
        config.modeTag = 0x32570001;
        config.batchingPowBits = 2;
        config.secondaryActualDataLength = 1 << 21;
        config.secondaryStatementPointPrefixLengths = [uint256(0), 0];
        config.secondaryStatementPointPrefixes = new uint256[](0);
        config.executionBytecodePointPrefix = new uint256[](2); // [0, 0] -> offset 0
    }

    function liftedCapacity() internal pure override returns (uint256[8] memory c) {
        return c;
    }

    function checkConfigValid() external pure returns (bool) {
        Execution.Config memory cfg = rootConfig();
        Execution.TwoCommitmentConfig memory fixedCfg = fixedProgramConfig();
        Execution.validateTwoCommitmentConfig(cfg, fixedCfg);
        return Execution.numSecondaryStatements(fixedCfg) == 0;
    }
}

contract KoalaWhirTerminalTest is Test {
    uint256 internal constant EIP170_LIMIT = 24_576;
    uint256 internal constant EIP3860_LIMIT = 49_152;

    KoalaWhirMerkleEngine internal merkleEngine;
    KoalaGroupedAirEngine internal airEngine;
    KoalaWhirEngine internal whirEngine;
    KoalaGroupedTerminal_KeccakPow28T6 internal verifier;

    bytes internal rawProofAbi;

    function setUp() public {
        merkleEngine = new KoalaWhirMerkleEngine();
        airEngine = new KoalaGroupedAirEngine();
        whirEngine = new KoalaWhirEngine(address(merkleEngine));
        verifier = new KoalaGroupedTerminal_KeccakPow28T6(address(airEngine), address(whirEngine));
        rawProofAbi = vm.readFileBinary("test/fixtures/koala_grouped_pow28t6_proof.abi");
    }

    function _loadProof() internal view returns (KoalaGroupedTerminalVerifier.Proof memory proof) {
        proof = abi.decode(rawProofAbi, (KoalaGroupedTerminalVerifier.Proof));
    }

    function testEip170ContractSizes() public view {
        uint256 merkleSize = address(merkleEngine).code.length;
        uint256 airSize = address(airEngine).code.length;
        uint256 whirSize = address(whirEngine).code.length;
        uint256 verifierSize = address(verifier).code.length;

        console2.log("=== EIP-170 Deployed Runtime Sizes (limit 24,576 B) ===");
        console2.log("KoalaWhirMerkleEngine              :", merkleSize);
        console2.log("KoalaGroupedAirEngine              :", airSize);
        console2.log("KoalaWhirEngine                    :", whirSize);
        console2.log("KoalaGroupedTerminal_KeccakPow28T6 :", verifierSize);

        assertLt(merkleSize, EIP170_LIMIT, "merkleEngine exceeds EIP-170");
        assertLt(airSize, EIP170_LIMIT, "airEngine exceeds EIP-170");
        assertLt(whirSize, EIP170_LIMIT, "whirEngine exceeds EIP-170");
        assertLt(verifierSize, EIP170_LIMIT, "verifier exceeds EIP-170");

        assertLt(type(KoalaWhirMerkleEngine).creationCode.length, EIP3860_LIMIT, "merkle initcode");
        assertLt(type(KoalaGroupedAirEngine).creationCode.length, EIP3860_LIMIT, "air initcode");
        assertLt(type(KoalaWhirEngine).creationCode.length, EIP3860_LIMIT, "whir initcode");
        assertLt(
            type(KoalaGroupedTerminal_KeccakPow28T6).creationCode.length,
            EIP3860_LIMIT,
            "verifier initcode"
        );
    }

    function testSelectorParity() public pure {
        assertEq(
            KoalaGroupedTerminalVerifier.verifyGroupedLogupV1.selector,
            bytes4(0x5801ce09),
            "selector must match upstream LeanVmGroupedTerminal_KeccakPow28T6"
        );
    }

    function testVerifyGroupedLogupV1_Valid() public view {
        KoalaGroupedTerminalVerifier.Proof memory proof = _loadProof();
        uint256 g0 = gasleft();
        bool ok = verifier.verifyGroupedLogupV1(proof);
        uint256 gasUsed = g0 - gasleft();

        assertTrue(ok, "valid proof must verify");
        console2.log("=== verifyGroupedLogupV1 Execution Gas ===");
        console2.log("Total execution gas (warm):", gasUsed);
        console2.log("Transcript bytes          :", proof.transcript.length);
        console2.log("Openings bytes            :", proof.openings.length);
    }

    function testVerifyGroupedLogupV1_ExactRawCalldata() public view {
        bytes memory callData =
            bytes.concat(KoalaGroupedTerminalVerifier.verifyGroupedLogupV1.selector, rawProofAbi);
        uint256 g0 = gasleft();
        (bool success, bytes memory ret) = address(verifier).staticcall(callData);
        uint256 gasUsed = g0 - gasleft();
        assertTrue(success, "raw calldata staticcall must succeed");
        assertTrue(abi.decode(ret, (bool)), "raw calldata must return true");
        console2.log("Raw calldata execution gas:", gasUsed);
    }

    function testRevert_TranscriptBitFlip_Start() public {
        KoalaGroupedTerminalVerifier.Proof memory proof = _loadProof();
        proof.transcript[0] ^= bytes1(0x01);
        vm.expectRevert();
        verifier.verifyGroupedLogupV1(proof);
    }

    function testRevert_TranscriptBitFlip_Middle() public {
        KoalaGroupedTerminalVerifier.Proof memory proof = _loadProof();
        proof.transcript[proof.transcript.length / 2] ^= bytes1(0x01);
        vm.expectRevert();
        verifier.verifyGroupedLogupV1(proof);
    }

    function testRevert_TranscriptBitFlip_End() public {
        KoalaGroupedTerminalVerifier.Proof memory proof = _loadProof();
        proof.transcript[proof.transcript.length - 1] ^= bytes1(0x01);
        vm.expectRevert();
        verifier.verifyGroupedLogupV1(proof);
    }

    function testRevert_OpeningsBitFlip_Round0Leaf() public {
        KoalaGroupedTerminalVerifier.Proof memory proof = _loadProof();
        proof.openings[0] ^= bytes1(0x01);
        vm.expectRevert();
        verifier.verifyGroupedLogupV1(proof);
    }

    function testRevert_OpeningsBitFlip_Round0Sibling() public {
        KoalaGroupedTerminalVerifier.Proof memory proof = _loadProof();
        proof.openings[10_000] ^= bytes1(0x01);
        vm.expectRevert();
        verifier.verifyGroupedLogupV1(proof);
    }

    function testRevert_OpeningsBitFlip_Continuation() public {
        KoalaGroupedTerminalVerifier.Proof memory proof = _loadProof();
        proof.openings[55_000] ^= bytes1(0x01);
        vm.expectRevert();
        verifier.verifyGroupedLogupV1(proof);
    }

    function testRevert_OpeningsBitFlip_Final() public {
        KoalaGroupedTerminalVerifier.Proof memory proof = _loadProof();
        proof.openings[proof.openings.length - 1] ^= bytes1(0x01);
        vm.expectRevert();
        verifier.verifyGroupedLogupV1(proof);
    }

    function testRevert_MutatedApplicationRoot() public {
        KoalaGroupedTerminalVerifier.Proof memory proof = _loadProof();
        proof.applicationRoot[0] = (proof.applicationRoot[0] + 1) % 2_130_706_433;
        vm.expectRevert();
        verifier.verifyGroupedLogupV1(proof);
    }

    function testRevert_MutatedRootValue() public {
        KoalaGroupedTerminalVerifier.Proof memory proof = _loadProof();
        proof.rootValue ^= (uint256(1) << 224);
        vm.expectRevert();
        verifier.verifyGroupedLogupV1(proof);
    }

    function testRevert_MutatedSparkValue() public {
        KoalaGroupedTerminalVerifier.Proof memory proof = _loadProof();
        proof.sparkValue ^= (uint256(1) << 224);
        vm.expectRevert();
        verifier.verifyGroupedLogupV1(proof);
    }

    function testRevert_MutatedLiftValue() public {
        KoalaGroupedTerminalVerifier.Proof memory proof = _loadProof();
        proof.liftValue ^= (uint256(1) << 224);
        vm.expectRevert();
        verifier.verifyGroupedLogupV1(proof);
    }

    function testSingleProgramConfigAndObservation() public {
        uint256[] memory obs = Execution.emptyStatementObservation();
        assertEq(obs.length, 4, "empty observation length must be 4");
        assertEq(obs[0], 0x32574f31, "TWO_COMMITMENT_WHIR_STATEMENT_TAG");
        assertEq(obs[1], 0, "secondary_statements.len() == 0");
        assertEq(obs[2], 4, "encoded.len() == 4");
        assertEq(obs[3], 0, "reserved zero");

        SingleProgramMockVerifier singleVerifier =
            new SingleProgramMockVerifier(address(airEngine), address(whirEngine));
        assertTrue(singleVerifier.checkConfigValid(), "single-program config must validate");
        assertLt(address(singleVerifier).code.length, EIP170_LIMIT, "singleVerifier EIP-170");

        // Calling verifySingleProgramGroupedLogup on the 2-statement verifier must revert
        KoalaGroupedTerminalVerifier.SingleProgramProof memory emptyProof;
        vm.expectRevert("SINGLE_PROGRAM_ONLY");
        verifier.verifySingleProgramGroupedLogup(emptyProof);
    }
}
