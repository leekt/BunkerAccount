// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test, console2} from "forge-std/Test.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {IERC7821} from "@openzeppelin/contracts/interfaces/draft-IERC7821.sol";
import {KernelUUPS} from "kernel/KernelUUPS.sol";
import {Install} from "kernel/types/Structs.sol";
import {MODULE_TYPE_VALIDATOR} from "kernel/types/Constants.sol";

import {KoalaWhirMerkleEngine} from "../../src/experimental/koala_whir/KoalaWhirMerkleEngine.sol";
import {KoalaGroupedAirEngine} from "../../src/experimental/koala_whir/KoalaGroupedAirEngine.sol";
import {KoalaWhirEngine} from "../../src/experimental/koala_whir/KoalaWhirEngine.sol";
import {KoalaXmssBatchVerifier} from "../../src/experimental/koala_whir/KoalaXmssBatchVerifier.sol";

import {EntryPointCompactChunkAgg} from "../../src/entrypoint/EntryPointCompactChunkAgg.sol";
import {
    AuthenticatedClaim,
    IClaimAggregator,
    IEntryPointClaimAggregation
} from "../../src/interfaces/IClaimAggregator.sol";
import {Groth16ClaimAggregator} from "../../src/aggregators/Groth16ClaimAggregator.sol";
import {LeanSphincsClaimValidator} from "../../src/validators/LeanSphincsClaimValidator.sol";
import {LeanSphincsVerifierHandrolled} from "kernel-7579-plugins/utils/LeanSphincsVerifierHandrolled.sol";
import {ILeanSphincs} from "kernel-7579-plugins/interfaces/ILeanSphincs.sol";

/// @notice Deterministic, uncheatable Ethereum L1 signature aggregation benchmark:
///   1. True Post-Quantum STARK verifier (`KoalaXmssBatchVerifier` on real N=8 XMSS batch proof, 100-bit PQ)
///      + EIP-170 code-size enforcement (< 24,576 B) + tamper checks
///   2. End-to-end L1 `EntryPointCompactChunkAgg.handleCompactAggregatedOps` with `Groth16ClaimAggregator` (N=8 warm)
///      + EIP-7623 calldata floor + actual L1 tx gas + tamper check
contract L1SigAggAutoBench is Test {
    bytes32 private constant SINGLE_MODE = bytes32(0);
    uint256 private constant R = 21888242871839275222246405745257275088548364400416034343698204186575808495617;

    KoalaWhirMerkleEngine internal merkleEngine;
    KoalaGroupedAirEngine internal airEngine;
    KoalaWhirEngine internal whirEngine;
    KoalaXmssBatchVerifier internal pqVerifier;

    EntryPointCompactChunkAgg internal ep;
    Groth16ClaimAggregator internal groth16Agg;
    LeanSphincsClaimValidator internal claimVal;
    KernelUUPS internal kernelImpl;

    address payable internal beneficiary = payable(makeAddr("beneficiary"));
    address internal recipient = makeAddr("recipient");
    address internal bundler = makeAddr("bundler");

    bytes internal stmtN8;
    bytes internal proofN8;

    function setUp() public {
        merkleEngine = new KoalaWhirMerkleEngine();
        airEngine = new KoalaGroupedAirEngine();
        whirEngine = new KoalaWhirEngine(address(merkleEngine));
        pqVerifier = new KoalaXmssBatchVerifier(address(airEngine), address(whirEngine));

        stmtN8 = vm.readFileBinary("test/fixtures/koala_xmss_n8_statement.bin");
        proofN8 = vm.readFileBinary("test/fixtures/koala_xmss_n8_proof.bin");

        ep = new EntryPointCompactChunkAgg();
        LeanSphincsVerifierHandrolled directVerifier = new LeanSphincsVerifierHandrolled();
        groth16Agg = new Groth16ClaimAggregator(_testVK());
        claimVal = new LeanSphincsClaimValidator(
            IEntryPointClaimAggregation(address(ep)), ILeanSphincs(address(directVerifier)), address(groth16Agg)
        );
        kernelImpl = new KernelUUPS(ep);
        vm.deal(recipient, 1 wei);
    }

    function _g1Mul(uint256 scalar) internal view returns (uint256[2] memory pt) {
        (bool ok, bytes memory out) = address(0x07).staticcall(abi.encode(uint256(1), uint256(2), scalar % R));
        require(ok && out.length == 64, "ecMul failed");
        (pt[0], pt[1]) = abi.decode(out, (uint256, uint256));
    }

    function _modInvR(uint256 a) internal view returns (uint256 res) {
        (bool ok, bytes memory out) =
            address(0x05).staticcall(abi.encode(uint256(32), uint256(32), uint256(32), a % R, R - 2, R));
        require(ok && out.length == 32, "modexp failed");
        res = abi.decode(out, (uint256));
    }

    function _testVK() internal view returns (Groth16ClaimAggregator.VerifyingKey memory vk) {
        vk.alpha = _g1Mul(3);
        vk.beta = [
            4540444681147253467785307942530223364530218361853237193970751657229138047649,
            20954117799226682825035885491234530437475518021362091509513177301640194298072,
            11631839690097995216017572651900167465857396346217730511548857041925508482915,
            21508930868448350162258892668132814424284302804699005394342512102884055673846
        ];
        vk.gamma = [
            18551411094430470096460536606940536822990217226529861227533666875800903099477,
            15512671280233143720612069991584289591749188907863576513414377951116606878472,
            1711576522631428957817575436337311654689480489843856945284031697403898093784,
            13376798835316611669264291046140500151806347092962367781523498857425536295743
        ];
        vk.delta = [
            15624790064206502667756020446826209080711344272800176518784649088946231692936,
            8472151341754925747860535367990505955708751825377817860727104273184244800723,
            19488077321171448217727198730828487286865984357780136663388739985720647978898,
            1196137947243150610106053819405501111182787323156221967342356892090037828244
        ];
        vk.ic0 = _g1Mul(13);
        vk.ic1 = _g1Mul(17);
    }

    function _proveGroth16(AuthenticatedClaim[] memory claims) internal view returns (bytes memory proof) {
        bytes memory stmt = groth16Agg.statementFor(claims);
        uint256 x = uint256(keccak256(stmt)) % R;
        uint256 ab = 19 * 23;
        uint256 rhs = (15 + mulmod((13 + mulmod(17, x, R)) % R, 7, R)) % R;
        uint256 diff = (ab + R - rhs) % R;
        uint256 c = mulmod(diff, _modInvR(11), R);

        uint256[2] memory aPt = _g1Mul(19);
        uint256[2] memory cPt = _g1Mul(c);
        proof = abi.encode(
            aPt[0],
            aPt[1],
            uint256(14782909893531641118158983131704996222657595919267013508848064030359572419020),
            uint256(15814740766441626192016246851679901686331525219444914075890865650996174072553),
            uint256(15784333309557423144913584884944837169662331541109121998269392988145105533506),
            uint256(5454842378889947184229548383321831123459787204099990552619708475660880113001),
            cPt[0],
            cPt[1]
        );
    }

    function _deployKernelFast(bytes32 pk, bytes4 tail, address agg) internal returns (KernelUUPS acc) {
        Install[] memory pkgs = new Install[](1);
        pkgs[0] = Install({
            moduleType: MODULE_TYPE_VALIDATOR,
            module: address(claimVal),
            moduleData: abi.encodePacked(pk, tail),
            internalData: ""
        });
        acc = KernelUUPS(payable(new ERC1967Proxy(address(kernelImpl), abi.encodeCall(KernelUUPS.initialize, (pkgs)))));
        vm.deal(address(acc), 1 ether);
        ep.depositFast{value: 0.5 ether}(address(acc));
        vm.prank(address(acc));
        ep.setFastCredential(agg, pk, tail);
    }

    function _singleTransferCd(address to, uint256 val) internal pure returns (bytes memory) {
        return abi.encodeCall(IERC7821.execute, (SINGLE_MODE, abi.encodePacked(to, val)));
    }

    function _defaultHeader() internal pure returns (EntryPointCompactChunkAgg.CompactBatchHeader memory) {
        return EntryPointCompactChunkAgg.CompactBatchHeader({
            maxPriorityFeePerGas: 1 gwei,
            maxFeePerGas: 2 gwei,
            defaultCallGasLimit: 120_000,
            defaultPreVerificationGas: 10_000,
            batchFlags: 0
        });
    }

    function _encodeCompactOps(address[] memory senders, bytes[] memory callDatas)
        internal
        pure
        returns (bytes memory out)
    {
        uint256 n = senders.length;
        out = abi.encodePacked(uint16(n));
        for (uint256 i; i < n; ++i) {
            out = abi.encodePacked(out, uint8(0x01), senders[i], uint16(callDatas[i].length), callDatas[i]);
        }
    }

    function _buildClaims(
        EntryPointCompactChunkAgg.CompactBatchHeader memory hdr,
        address[] memory senders,
        bytes32[] memory creds,
        bytes4[] memory tails,
        uint256[] memory nonces,
        bytes[] memory callDatas
    ) internal view returns (AuthenticatedClaim[] memory claims) {
        claims = new AuthenticatedClaim[](senders.length);
        for (uint256 i; i < senders.length; ++i) {
            bytes32 h = ep.getCompactUserOpHash(
                senders[i],
                nonces[i],
                keccak256(callDatas[i]),
                hdr.defaultCallGasLimit,
                hdr.defaultPreVerificationGas,
                hdr.maxPriorityFeePerGas,
                hdr.maxFeePerGas
            );
            claims[i] = AuthenticatedClaim({pkWord0: creds[i], pkTail: tails[i], userOpHash: h});
        }
    }

    function _countCalldataBytes(bytes memory data) internal pure returns (uint256 zeroBytes, uint256 nonzeroBytes) {
        uint256 len = data.length;
        for (uint256 i; i < len; ++i) {
            if (data[i] == 0) {
                ++zeroBytes;
            } else {
                ++nonzeroBytes;
            }
        }
    }

    function test_bench_l1SigAggregation() public {
        // 0. Enforce EIP-170 on all verifier contracts
        assertLt(address(merkleEngine).code.length, 24_576, "merkleEngine > EIP-170");
        assertLt(address(airEngine).code.length, 24_576, "airEngine > EIP-170");
        assertLt(address(whirEngine).code.length, 24_576, "whirEngine > EIP-170");
        assertLt(address(pqVerifier).code.length, 24_576, "pqVerifier > EIP-170");

        // 1. Real N=8 Post-Quantum KoalaBear WHIR XMSS Batch Verification
        bytes memory st = stmtN8;
        bytes memory pr = proofN8;
        uint256 g0 = gasleft();
        bool ok = pqVerifier.verifyAggregate(st, pr);
        uint256 pqVerifyGas = g0 - gasleft();
        assertTrue(ok, "PQ N=8 verify failed");

        // Negative tamper check on PQ proof & statement
        bytes memory badPr = bytes.concat(pr);
        badPr[40] ^= 0x01;
        vm.expectRevert();
        pqVerifier.verifyAggregate(st, badPr);

        bytes memory badSt = bytes.concat(st);
        badSt[68 * 3 + 40] ^= 0x01;
        vm.expectRevert();
        pqVerifier.verifyAggregate(badSt, pr);

        // 2. Real N=8 Compact EntryPoint + Groth16 Claim Aggregator (warm-up batch 0, measure batch 1)
        uint256 n = 8;
        address[] memory senders = new address[](n);
        bytes32[] memory creds = new bytes32[](n);
        bytes4[] memory tails = new bytes4[](n);
        uint256[] memory nonces0 = new uint256[](n);
        uint256[] memory nonces1 = new uint256[](n);
        bytes[] memory cds = new bytes[](n);

        for (uint256 i; i < n; ++i) {
            creds[i] = keccak256(abi.encode("l1-agg-pk", i));
            tails[i] = bytes4(uint32(i + 1));
            senders[i] = address(_deployKernelFast(creds[i], tails[i], address(groth16Agg)));
            cds[i] = _singleTransferCd(recipient, 1);
            nonces0[i] = 0;
            nonces1[i] = 1;
        }

        EntryPointCompactChunkAgg.CompactBatchHeader memory hdr = _defaultHeader();
        bytes memory compactOps = _encodeCompactOps(senders, cds);

        // Warm-up batch (nonce 0 -> 1)
        AuthenticatedClaim[] memory claims0 = _buildClaims(hdr, senders, creds, tails, nonces0, cds);
        bytes memory proof0 = _proveGroth16(claims0);
        vm.prank(bundler, bundler);
        ep.handleCompactBatch(hdr, address(groth16Agg), compactOps, proof0, beneficiary, 0);
        assertEq(recipient.balance, 1 + n);

        // Measure steady-state batch (nonce 1 -> 2)
        AuthenticatedClaim[] memory claims1 = _buildClaims(hdr, senders, creds, tails, nonces1, cds);
        bytes memory proof1 = _proveGroth16(claims1);

        // Measure standalone Groth16 validateClaims gas
        uint256 gg0 = gasleft();
        groth16Agg.validateClaims(claims1, proof1);
        uint256 groth16VerifyGas = gg0 - gasleft();

        bytes memory outerCd =
            abi.encodeCall(ep.handleCompactBatch, (hdr, address(groth16Agg), compactOps, proof1, beneficiary, 0));
        vm.prank(bundler, bundler);
        uint256 g1 = gasleft();
        ep.handleCompactBatch(hdr, address(groth16Agg), compactOps, proof1, beneficiary, 0);
        uint256 compactExecGas = g1 - gasleft();
        assertEq(recipient.balance, 1 + 2 * n);

        // Negative tamper check on Groth16 proof
        bytes memory badG16 = bytes.concat(proof1);
        badG16[10] ^= 0x01;
        vm.expectRevert();
        groth16Agg.validateClaims(claims1, badG16);

        (uint256 zBytes, uint256 nzBytes) = _countCalldataBytes(outerCd);
        uint256 compactFloorGas = 21_000 + 10 * zBytes + 40 * nzBytes;
        uint256 compactStdGas = 21_000 + 4 * zBytes + 16 * nzBytes + compactExecGas;
        uint256 compactAggL1GasN8 = compactStdGas > compactFloorGas ? compactStdGas : compactFloorGas;

        (uint256 pz, uint256 pnz) = _countCalldataBytes(pr);
        uint256 pqProofFloor = 21_000 + 10 * pz + 40 * pnz;
        uint256 pqProofStdCd = 4 * pz + 16 * pnz;
        uint256 pqL1EstTotalN8 = pqVerifyGas + (compactAggL1GasN8 - groth16VerifyGas) + pqProofStdCd;

        console2.log("METRIC_pq_verify_gas", pqVerifyGas);
        console2.log("METRIC_compact_agg_l1_gas_n8", compactAggL1GasN8);
        console2.log("METRIC_compact_ep_exec_gas_n8", compactExecGas);
        console2.log("METRIC_compact_calldata_bytes_n8", outerCd.length);
        console2.log("METRIC_compact_floor_gas_n8", compactFloorGas);
        console2.log("METRIC_groth16_verify_gas_n8", groth16VerifyGas);
        console2.log("METRIC_pq_proof_floor_n8", pqProofFloor);
        console2.log("METRIC_pq_l1_est_total_n8", pqL1EstTotalN8);
    }
}
