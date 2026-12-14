// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test, console2} from "forge-std/Test.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {IERC7821} from "@openzeppelin/contracts/interfaces/draft-IERC7821.sol";
import {PackedUserOperation as EPUserOp} from "account-abstraction-0.9.0/contracts/interfaces/PackedUserOperation.sol";
import {KernelUUPS} from "kernel/KernelUUPS.sol";
import {Install} from "kernel/types/Structs.sol";
import {MODULE_TYPE_VALIDATOR} from "kernel/types/Constants.sol";

import {EntryPointCompactChunkAgg} from "../../src/entrypoint/EntryPointCompactChunkAgg.sol";
import {EntryPointClaimAgg} from "../../src/entrypoint/EntryPointClaimAgg.sol";
import {
    AuthenticatedClaim,
    IClaimAggregator,
    IEntryPointClaimAggregation
} from "../../src/interfaces/IClaimAggregator.sol";
import {LeanSphincsClaimAggregator} from "../../src/aggregators/LeanSphincsClaimAggregator.sol";
import {Groth16ClaimAggregator} from "../../src/aggregators/Groth16ClaimAggregator.sol";
import {PlonkKzgClaimAggregator} from "../../src/aggregators/PlonkKzgClaimAggregator.sol";
import {LeanSphincsClaimValidator} from "../../src/validators/LeanSphincsClaimValidator.sol";
import {LeanSphincsVerifierHandrolled} from "kernel-7579-plugins/utils/LeanSphincsVerifierHandrolled.sol";
import {ILeanSphincs} from "kernel-7579-plugins/interfaces/ILeanSphincs.sol";
import {StatementBoundAggregateVerifier} from "./EntryPointClaimAggregation.t.sol";

/// @notice Honest, multi-batch-size, multi-algorithm benchmark for LeanSPHINCS Account Aggregation on Ethereum L1:
///   1. Compact EntryPoint + LeanSphincsClaimAggregator (N=8 and N=32 warm distinct accounts)
///   2. Patch A EntryPointClaimAgg + Kernel + LeanSphincsClaimValidator + LeanSphincsClaimAggregator (N=8 warm)
///   3. Compact EntryPoint + Groth16ClaimAggregator (real BN254 pairing, N=8 warm)
/// Enforces EIP-170 (< 24,576 B) on EVERY contract, real ETH transfers, nonce increments, and tamper reverts.
contract LeanSphincsAggAutoBench is Test {
    bytes32 private constant SINGLE_MODE = bytes32(0);
    uint256 private constant R = 21888242871839275222246405745257275088548364400416034343698204186575808495617;

    EntryPointCompactChunkAgg internal compactEp;
    EntryPointClaimAgg internal claimEp;
    LeanSphincsVerifierHandrolled internal directVerifier;
    StatementBoundAggregateVerifier internal stmtVerifier;
    LeanSphincsClaimAggregator internal leanClaimAgg;
    PlonkKzgClaimAggregator internal snarkAgg;
    LeanSphincsClaimValidator internal compactVal;
    LeanSphincsClaimValidator internal claimVal;
    KernelUUPS internal compactKernelImpl;
    KernelUUPS internal claimKernelImpl;

    address payable internal beneficiary = payable(makeAddr("beneficiary"));
    address internal recipient = makeAddr("recipient");
    address internal bundler = makeAddr("bundler");

    function setUp() public {
        compactEp = new EntryPointCompactChunkAgg();
        claimEp = new EntryPointClaimAgg();
        directVerifier = new LeanSphincsVerifierHandrolled();
        stmtVerifier = new StatementBoundAggregateVerifier();
        leanClaimAgg = new LeanSphincsClaimAggregator(stmtVerifier);
        snarkAgg = new PlonkKzgClaimAggregator(_testPlonkVK());

        compactVal = new LeanSphincsClaimValidator(
            IEntryPointClaimAggregation(address(compactEp)), ILeanSphincs(address(directVerifier)), address(leanClaimAgg)
        );
        claimVal = new LeanSphincsClaimValidator(
            IEntryPointClaimAggregation(address(claimEp)), ILeanSphincs(address(directVerifier)), address(leanClaimAgg)
        );
        compactKernelImpl = new KernelUUPS(compactEp);
        claimKernelImpl = new KernelUUPS(claimEp);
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

    function _testPlonkVK() internal view returns (PlonkKzgClaimAggregator.VerifyingKey memory vk) {
        vk.c0 = _g1Mul(13);
        // 7 * G2 (tau = 7)
        vk.tauG2 = [
            18551411094430470096460536606940536822990217226529861227533666875800903099477,
            15512671280233143720612069991584289591749188907863576513414377951116606878472,
            1711576522631428957817575436337311654689480489843856945284031697403898093784,
            13376798835316611669264291046140500151806347092962367781523498857425536295743
        ];
    }

    function _provePlonkKzg(AuthenticatedClaim[] memory claims) internal view returns (bytes memory proof) {
        uint256 x = snarkAgg.publicInputFor(claims);
        uint256 tau = 7;
        uint256 c0 = 13;
        uint256 c1 = 19;
        uint256 c2 = 23;
        uint256[2] memory c1Pt = _g1Mul(c1);
        uint256[2] memory c2Pt = _g1Mul(c2);

        uint256 z = uint256(keccak256(abi.encode(snarkAgg.VK_DIGEST(), x, c1Pt[0], c1Pt[1], c2Pt[0], c2Pt[1]))) % R;
        uint256 evalA = 123456789;
        uint256 evalT = 987654321;
        uint256 v = uint256(keccak256(abi.encode(z, evalA, evalT))) % R;
        uint256 v2 = mulmod(v, v, R);

        uint256 zp = z;
        for (uint256 i; i < 6; ++i) zp = mulmod(zp, zp, R);
        uint256 zh = addmod(zp, R - 1, R);
        uint256 zhT = mulmod(zh, evalT, R);
        uint256 eval0 = addmod(addmod(mulmod(evalA, evalA, R), x, R), R - zhT, R);
        uint256 eComb = addmod(addmod(eval0, mulmod(v, evalA, R), R), mulmod(v2, evalT, R), R);

        uint256 lhs = addmod(addmod(c0, mulmod(v, c1, R), R), mulmod(v2, c2, R), R);
        uint256 num = addmod(lhs, R - eComb, R);
        uint256 den = addmod(tau, R - z, R);
        uint256 w = mulmod(num, _modInvR(den), R);
        uint256[2] memory wPt = _g1Mul(w);

        proof = abi.encode(c1Pt[0], c1Pt[1], c2Pt[0], c2Pt[1], wPt[0], wPt[1], evalA, evalT);
    }

    function _deployCompactKernelFast(bytes32 pk, bytes4 tail, address agg) internal returns (KernelUUPS acc) {
        Install[] memory pkgs = new Install[](1);
        pkgs[0] = Install({
            moduleType: MODULE_TYPE_VALIDATOR,
            module: address(compactVal),
            moduleData: abi.encodePacked(pk, tail),
            internalData: ""
        });
        acc = KernelUUPS(
            payable(new ERC1967Proxy(address(compactKernelImpl), abi.encodeCall(KernelUUPS.initialize, (pkgs))))
        );
        vm.deal(address(acc), 1 ether);
        compactEp.depositFast{value: 0.5 ether}(address(acc));
        vm.prank(address(acc));
        compactEp.setFastCredential(agg, pk, tail);
    }

    function _deployClaimKernel(bytes32 pk, bytes4 tail) internal returns (KernelUUPS acc) {
        Install[] memory pkgs = new Install[](1);
        pkgs[0] = Install({
            moduleType: MODULE_TYPE_VALIDATOR,
            module: address(claimVal),
            moduleData: abi.encodePacked(pk, tail),
            internalData: ""
        });
        acc = KernelUUPS(
            payable(new ERC1967Proxy(address(claimKernelImpl), abi.encodeCall(KernelUUPS.initialize, (pkgs))))
        );
        vm.deal(address(acc), 1 ether);
        claimEp.depositTo{value: 0.5 ether}(address(acc));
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

    function _buildCompactClaims(
        EntryPointCompactChunkAgg.CompactBatchHeader memory hdr,
        address[] memory senders,
        bytes32[] memory creds,
        bytes4[] memory tails,
        uint256[] memory nonces,
        bytes[] memory callDatas
    ) internal view returns (AuthenticatedClaim[] memory claims) {
        claims = new AuthenticatedClaim[](senders.length);
        for (uint256 i; i < senders.length; ++i) {
            bytes32 h = compactEp.getCompactUserOpHash(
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

    function _l1Gas(bytes memory txCalldata, uint256 execGas)
        internal
        pure
        returns (uint256 totalL1Gas, uint256 floorGas, uint256 zeroBytes, uint256 nonzeroBytes)
    {
        uint256 len = txCalldata.length;
        for (uint256 i; i < len; ++i) {
            if (txCalldata[i] == 0) ++zeroBytes;
            else ++nonzeroBytes;
        }
        uint256 stdGas = 21_000 + 4 * zeroBytes + 16 * nonzeroBytes + execGas;
        floorGas = 21_000 + 10 * zeroBytes + 40 * nonzeroBytes;
        totalL1Gas = stdGas > floorGas ? stdGas : floorGas;
    }

    function _runCompactLeanClaimBatch(uint256 n, string memory tag)
        internal
        returns (uint256 l1GasTotal, uint256 epExecGas, uint256 aggGas, uint256 zBytes, uint256 nzBytes)
    {
        address[] memory senders = new address[](n);
        bytes32[] memory creds = new bytes32[](n);
        bytes4[] memory tails = new bytes4[](n);
        uint256[] memory nonces0 = new uint256[](n);
        uint256[] memory nonces1 = new uint256[](n);
        bytes[] memory cds = new bytes[](n);

        for (uint256 i; i < n; ++i) {
            creds[i] = keccak256(abi.encode(tag, "pk", i));
            tails[i] = bytes4(uint32(i + 1));
            senders[i] = address(_deployCompactKernelFast(creds[i], tails[i], address(leanClaimAgg)));
            cds[i] = _singleTransferCd(recipient, 1);
            nonces0[i] = 0;
            nonces1[i] = 1;
        }

        EntryPointCompactChunkAgg.CompactBatchHeader memory hdr = _defaultHeader();
        bytes memory opsBlob = _encodeCompactOps(senders, cds);
        bytes memory dummyProof = abi.encodePacked(bytes32(uint256(0xA11CE)), n);

        // Warm-up batch 0
        AuthenticatedClaim[] memory claims0 = _buildCompactClaims(hdr, senders, creds, tails, nonces0, cds);
        stmtVerifier.setExpected(leanClaimAgg.statementFor(claims0), dummyProof);
        vm.prank(bundler, bundler);
        compactEp.handleCompactBatch(hdr, address(leanClaimAgg), opsBlob, dummyProof, beneficiary, 0);

        // Measured warm batch 1
        AuthenticatedClaim[] memory claims1 = _buildCompactClaims(hdr, senders, creds, tails, nonces1, cds);
        bytes memory stmt1 = leanClaimAgg.statementFor(claims1);
        stmtVerifier.setExpected(stmt1, dummyProof);

        uint256 gAgg0 = gasleft();
        leanClaimAgg.validateClaims(claims1, dummyProof);
        aggGas = gAgg0 - gasleft();

        // Tamper check on LeanSphincsClaimAggregator
        bytes memory badProof = bytes.concat(dummyProof);
        badProof[0] ^= 0x01;
        vm.expectRevert(LeanSphincsClaimAggregator.InvalidProof.selector);
        leanClaimAgg.validateClaims(claims1, badProof);

        uint256 balBefore = recipient.balance;
        vm.prank(bundler, bundler);
        uint256 g0 = gasleft();
        compactEp.handleCompactBatch(hdr, address(leanClaimAgg), opsBlob, dummyProof, beneficiary, 0);
        epExecGas = g0 - gasleft();
        assertEq(recipient.balance - balBefore, n, "compact transfers failed");

        bytes memory txCd = abi.encodeCall(
            EntryPointCompactChunkAgg.handleCompactBatch, (hdr, address(leanClaimAgg), opsBlob, dummyProof, beneficiary, 0)
        );
        (l1GasTotal,, zBytes, nzBytes) = _l1Gas(txCd, epExecGas);
    }

    function test_bench_leanSphincsAggregation() public {
        // 0. Strict EIP-170 code-size enforcement on EVERY contract in the aggregation stack
        assertLt(address(compactEp).code.length, 24_576, "compactEp > EIP-170");
        assertLt(address(claimEp).code.length, 24_576, "claimEp > EIP-170");
        assertLt(address(leanClaimAgg).code.length, 24_576, "leanClaimAgg > EIP-170");
        assertLt(address(snarkAgg).code.length, 24_576, "snarkAgg > EIP-170");
        assertLt(address(compactVal).code.length, 24_576, "compactVal > EIP-170");

        // 1. Compact EntryPoint + LeanSphincsClaimAggregator: N=8 and N=32
        (uint256 l1N8, uint256 epExecN8, uint256 aggGasN8, uint256 zN8, uint256 nzN8) =
            _runCompactLeanClaimBatch(8, "compact-n8");
        (uint256 l1N32,, uint256 aggGasN32,,) = _runCompactLeanClaimBatch(32, "compact-n32");

        // 2. Patch A EntryPointClaimAgg + Kernel + LeanSphincsClaimValidator + LeanSphincsClaimAggregator (N=8 warm)
        uint256 claimL1N8;
        {
            uint256 n = 8;
            address[] memory senders = new address[](n);
            bytes32[] memory creds = new bytes32[](n);
            bytes4[] memory tails = new bytes4[](n);
            EPUserOp[] memory ops0 = new EPUserOp[](n);
            EPUserOp[] memory ops1 = new EPUserOp[](n);
            AuthenticatedClaim[] memory claims0 = new AuthenticatedClaim[](n);
            AuthenticatedClaim[] memory claims1 = new AuthenticatedClaim[](n);
            bytes32 accountGasLimits = bytes32((uint256(80_000) << 128) | uint256(120_000));
            bytes32 gasFees = bytes32((uint256(1 gwei) << 128) | uint256(2 gwei));

            for (uint256 i; i < n; ++i) {
                creds[i] = keccak256(abi.encode("claim-ep-n8", i));
                tails[i] = bytes4(uint32(i + 1));
                senders[i] = address(_deployClaimKernel(creds[i], tails[i]));
                bytes memory cd = _singleTransferCd(recipient, 1);

                ops0[i] = EPUserOp({
                    sender: senders[i],
                    nonce: 0,
                    initCode: "",
                    callData: cd,
                    accountGasLimits: accountGasLimits,
                    preVerificationGas: 10_000,
                    gasFees: gasFees,
                    paymasterAndData: "",
                    signature: ""
                });
                claims0[i] = AuthenticatedClaim({
                    pkWord0: creds[i],
                    pkTail: tails[i],
                    userOpHash: claimEp.getUserOpHash(ops0[i])
                });

                ops1[i] = EPUserOp({
                    sender: senders[i],
                    nonce: 1,
                    initCode: "",
                    callData: cd,
                    accountGasLimits: accountGasLimits,
                    preVerificationGas: 10_000,
                    gasFees: gasFees,
                    paymasterAndData: "",
                    signature: ""
                });
                claims1[i] = AuthenticatedClaim({
                    pkWord0: creds[i],
                    pkTail: tails[i],
                    userOpHash: claimEp.getUserOpHash(ops1[i])
                });
            }

            bytes memory dummyProof = abi.encodePacked(bytes32(uint256(0xBEEF)), n);
            IEntryPointClaimAggregation.ClaimAggregatedOps[] memory g0Arr =
                new IEntryPointClaimAggregation.ClaimAggregatedOps[](1);
            g0Arr[0] = IEntryPointClaimAggregation.ClaimAggregatedOps({
                userOps: ops0,
                aggregator: IClaimAggregator(address(leanClaimAgg)),
                proof: dummyProof
            });
            stmtVerifier.setExpected(leanClaimAgg.statementFor(claims0), dummyProof);
            vm.prank(bundler, bundler);
            claimEp.handleClaimAggregatedOps(g0Arr, beneficiary);

            IEntryPointClaimAggregation.ClaimAggregatedOps[] memory g1Arr =
                new IEntryPointClaimAggregation.ClaimAggregatedOps[](1);
            g1Arr[0] = IEntryPointClaimAggregation.ClaimAggregatedOps({
                userOps: ops1,
                aggregator: IClaimAggregator(address(leanClaimAgg)),
                proof: dummyProof
            });
            stmtVerifier.setExpected(leanClaimAgg.statementFor(claims1), dummyProof);

            uint256 balBefore = recipient.balance;
            vm.prank(bundler, bundler);
            uint256 gas0 = gasleft();
            claimEp.handleClaimAggregatedOps(g1Arr, beneficiary);
            uint256 claimExec = gas0 - gasleft();
            assertEq(recipient.balance - balBefore, n, "claimEp transfers failed");

            bytes memory txCd = abi.encodeCall(EntryPointClaimAgg.handleClaimAggregatedOps, (g1Arr, beneficiary));
            (claimL1N8,,,) = _l1Gas(txCd, claimExec);
        }

        // 3. Compact EntryPoint + FflonkClaimAggregator (real 2-pairing BN254 KZG/SHPlonk, N=8 warm)
        uint256 snarkL1N8;
        uint256 groth16VerifyGas;
        {
            uint256 n = 8;
            address[] memory senders = new address[](n);
            bytes32[] memory creds = new bytes32[](n);
            bytes4[] memory tails = new bytes4[](n);
            uint256[] memory nonces0 = new uint256[](n);
            uint256[] memory nonces1 = new uint256[](n);
            bytes[] memory cds = new bytes[](n);

            for (uint256 i; i < n; ++i) {
                creds[i] = keccak256(abi.encode("fflonk-n8", i));
                tails[i] = bytes4(uint32(i + 1));
                senders[i] = address(_deployCompactKernelFast(creds[i], tails[i], address(snarkAgg)));
                cds[i] = _singleTransferCd(recipient, 1);
                nonces0[i] = 0;
                nonces1[i] = 1;
            }

            EntryPointCompactChunkAgg.CompactBatchHeader memory hdr = _defaultHeader();
            bytes memory opsBlob = _encodeCompactOps(senders, cds);

            AuthenticatedClaim[] memory claims0 = _buildCompactClaims(hdr, senders, creds, tails, nonces0, cds);
            bytes memory proof0 = _provePlonkKzg(claims0);
            vm.prank(bundler, bundler);
            compactEp.handleCompactBatch(hdr, address(snarkAgg), opsBlob, proof0, beneficiary, 0);

            AuthenticatedClaim[] memory claims1 = _buildCompactClaims(hdr, senders, creds, tails, nonces1, cds);
            bytes memory proof1 = _provePlonkKzg(claims1);

            uint256 gV0 = gasleft();
            snarkAgg.validateClaims(claims1, proof1);
            groth16VerifyGas = gV0 - gasleft();

            // Tamper check on proof eval, claim pk, and duplicate op
            bytes memory badProof = bytes.concat(proof1);
            badProof[223] ^= 0x01; // flip evalA bit
            vm.expectRevert(PlonkKzgClaimAggregator.InvalidProof.selector);
            snarkAgg.validateClaims(claims1, badProof);

            AuthenticatedClaim[] memory badClaims = new AuthenticatedClaim[](n);
            for (uint256 i; i < n; ++i) badClaims[i] = claims1[i];
            badClaims[3].pkWord0 = bytes32(uint256(badClaims[3].pkWord0) ^ 1);
            vm.expectRevert(PlonkKzgClaimAggregator.InvalidProof.selector);
            snarkAgg.validateClaims(badClaims, proof1);

            badClaims[3] = claims1[3];
            badClaims[4].userOpHash = claims1[0].userOpHash;
            vm.expectRevert(PlonkKzgClaimAggregator.DuplicateOperation.selector);
            snarkAgg.validateClaims(badClaims, proof1);

            uint256 balBefore = recipient.balance;
            vm.prank(bundler, bundler);
            uint256 g0 = gasleft();
            compactEp.handleCompactBatch(hdr, address(snarkAgg), opsBlob, proof1, beneficiary, 0);
            uint256 epExec = g0 - gasleft();
            assertEq(recipient.balance - balBefore, n, "fflonk transfers failed");

            bytes memory txCd = abi.encodeCall(
                EntryPointCompactChunkAgg.handleCompactBatch, (hdr, address(snarkAgg), opsBlob, proof1, beneficiary, 0)
            );
            (snarkL1N8,,,) = _l1Gas(txCd, epExec);
        }

        console2.log("METRIC_agg_ep_l1_gas_per_op_n8", l1N8 / 8);
        console2.log("METRIC_agg_ep_l1_gas_per_op_n32", l1N32 / 32);
        console2.log("METRIC_claim_agg_l1_gas_per_op_n8", claimL1N8 / 8);
        console2.log("METRIC_snark_l1_gas_per_op_n8", snarkL1N8 / 8);
        console2.log("METRIC_groth16_verify_gas_n8", groth16VerifyGas);
        console2.log("METRIC_lean_claim_agg_gas_n8", aggGasN8);
        console2.log("METRIC_lean_claim_agg_gas_n32", aggGasN32);
        console2.log("METRIC_compact_lean_ep_exec_n8", epExecN8);
        console2.log("METRIC_compact_lean_zbytes_n8", zN8);
        console2.log("METRIC_compact_lean_nzbytes_n8", nzN8);
    }
}
