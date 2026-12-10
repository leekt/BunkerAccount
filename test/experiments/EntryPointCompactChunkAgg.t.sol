// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {IERC7821} from "@openzeppelin/contracts/interfaces/draft-IERC7821.sol";
import {KernelUUPS} from "kernel/KernelUUPS.sol";
import {Install} from "kernel/types/Structs.sol";
import {MODULE_TYPE_VALIDATOR} from "kernel/types/Constants.sol";

import {LeanSphincsVerifierHandrolled} from "kernel-7579-plugins/utils/LeanSphincsVerifierHandrolled.sol";
import {ILeanSphincs} from "kernel-7579-plugins/interfaces/ILeanSphincs.sol";

import {EntryPointCompactChunkAgg, IChunkRootAggregator} from "../../src/entrypoint/EntryPointCompactChunkAgg.sol";
import {
    AuthenticatedClaim,
    IClaimAggregator,
    IEntryPointClaimAggregation
} from "../../src/interfaces/IClaimAggregator.sol";
import {LeanSphincsClaimAggregator} from "../../src/aggregators/LeanSphincsClaimAggregator.sol";
import {LeanSphincsClaimValidator} from "../../src/validators/LeanSphincsClaimValidator.sol";
import {Groth16ClaimAggregator} from "../../src/aggregators/Groth16ClaimAggregator.sol";
import {RingBufferProofStore} from "../../src/experimental/RingBufferProofStore.sol";
import {StatementBoundAggregateVerifier} from "./EntryPointClaimAggregation.t.sol";

contract RevertingCallTarget {
    function boom() external pure {
        revert("app boom");
    }
}

contract UnitDirectVerifier is ILeanSphincs {
    function verify(bytes32, bytes32, bytes32, bytes32, bytes calldata sig) external pure returns (bool) {
        return sig.length == 5646 && sig[0] == 0xAA;
    }
}

contract StatementBoundChunkRootAggregator is IChunkRootAggregator {
    bytes32 public expectedRootsHash;
    bytes32 public expectedProofHash;

    function setExpected(bytes32[] calldata chunkHashes, bytes calldata proof) external {
        expectedRootsHash = keccak256(abi.encode(chunkHashes));
        expectedProofHash = keccak256(proof);
    }

    function validateChunkRoots(bytes32[] calldata chunkHashes, bytes calldata proof) external view override {
        require(
            keccak256(abi.encode(chunkHashes)) == expectedRootsHash && keccak256(proof) == expectedProofHash,
            "invalid chunk root proof"
        );
    }
}

/// @notice Security, correctness, and real BN254 Groth16 verification tests for `EntryPointCompactChunkAgg`
/// (Layers 1-4) + `Groth16ClaimAggregator` (Layer 5) + `RingBufferProofStore`.
contract EntryPointCompactChunkAggTest is Test {
    bytes32 private constant SINGLE_MODE = bytes32(0);
    uint256 private constant R = 21888242871839275222246405745257275088548364400416034343698204186575808495617;

    EntryPointCompactChunkAgg ep;
    LeanSphincsVerifierHandrolled directVerifier;
    StatementBoundAggregateVerifier mockAggVerifier;
    LeanSphincsClaimAggregator claimAgg;
    LeanSphincsClaimValidator claimVal;
    Groth16ClaimAggregator groth16Agg;
    StatementBoundChunkRootAggregator chunkRootAgg;
    KernelUUPS kernelImpl;
    RevertingCallTarget revertTarget;

    address payable beneficiary = payable(makeAddr("beneficiary"));
    address recipient = makeAddr("recipient");
    address bundler = makeAddr("bundler");

    function setUp() public {
        ep = new EntryPointCompactChunkAgg();
        directVerifier = new LeanSphincsVerifierHandrolled();
        mockAggVerifier = new StatementBoundAggregateVerifier();
        claimAgg = new LeanSphincsClaimAggregator(mockAggVerifier);
        claimVal = new LeanSphincsClaimValidator(
            IEntryPointClaimAggregation(address(ep)), ILeanSphincs(address(directVerifier)), address(claimAgg)
        );
        chunkRootAgg = new StatementBoundChunkRootAggregator();
        kernelImpl = new KernelUUPS(ep);
        revertTarget = new RevertingCallTarget();

        groth16Agg = new Groth16ClaimAggregator(_testVK());

        vm.deal(recipient, 1 wei);
    }

    function _g1Mul(uint256 scalar) internal view returns (uint256[2] memory pt) {
        (bool ok, bytes memory out) = address(0x07).staticcall(abi.encode(uint256(1), uint256(2), scalar % R));
        require(ok && out.length == 64, "ecMul failed");
        (pt[0], pt[1]) = abi.decode(out, (uint256, uint256));
    }

    function _modInvR(uint256 a) internal view returns (uint256 res) {
        // Fermat inverse a^(R-2) mod R via modexp precompile (0x05)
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
        // Trapdoor witnesses: a=19, b=23; e(-a*G1, b*G2)*e(3*G1, 5*G2)*e((13+17*x)*G1, 7*G2)*e(c*G1, 11*G2) == 1
        // => -19*23 + 15 + (13 + 17*x)*7 + 11*c == 0 (mod R)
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
        // Account opts into EntryPoint fast credential registry via self-call (simulating setup batch).
        vm.prank(address(acc));
        ep.setFastCredential(agg, pk, tail);
    }

    function _singleTransferCd(address to, uint256 val) internal pure returns (bytes memory) {
        return abi.encodeCall(IERC7821.execute, (SINGLE_MODE, abi.encodePacked(to, val)));
    }

    function _singleCallCd(address target, bytes memory data) internal pure returns (bytes memory) {
        return abi.encodeCall(IERC7821.execute, (SINGLE_MODE, abi.encodePacked(target, uint256(0), data)));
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

    // -------------------------------------------------------------------------
    // Tests
    // -------------------------------------------------------------------------

    function test_layer123_compactFastPathWithRealGroth16Verification() public {
        uint256 n = 4;
        address[] memory senders = new address[](n);
        bytes32[] memory creds = new bytes32[](n);
        bytes4[] memory tails = new bytes4[](n);
        uint256[] memory nonces = new uint256[](n);
        bytes[] memory cds = new bytes[](n);

        for (uint256 i; i < n; ++i) {
            creds[i] = keccak256(abi.encode("groth16-pk", i));
            tails[i] = bytes4(uint32(i + 1));
            senders[i] = address(_deployKernelFast(creds[i], tails[i], address(groth16Agg)));
            cds[i] = _singleTransferCd(recipient, 1);
        }

        EntryPointCompactChunkAgg.CompactBatchHeader memory hdr = _defaultHeader();
        bytes memory compact = _encodeCompactOps(senders, cds);
        // Verify compact wire size: 2 + 4 * (1 + 20 + 2 + 164) = 750 bytes (187.5 B/op vs 649 B/op!)
        assertEq(compact.length, 2 + n * (1 + 20 + 2 + cds[0].length));

        AuthenticatedClaim[] memory claims = _buildClaims(hdr, senders, creds, tails, nonces, cds);
        bytes memory proof = _proveGroth16(claims);
        assertEq(proof.length, 256);

        uint256 recipientBefore = recipient.balance;
        uint256 benBefore = beneficiary.balance;

        vm.prank(bundler, bundler);
        ep.handleCompactBatch(hdr, address(groth16Agg), compact, proof, beneficiary, 0);

        assertEq(recipient.balance, recipientBefore + n);
        assertGt(beneficiary.balance, benBefore);
        for (uint256 i; i < n; ++i) {
            (, uint64 seq0) = ep.getFastAccount(senders[i]);
            assertEq(seq0, 1);
        }
    }

    function test_pathC_symmetricCompactDirect_SuccessAndRejectsBadSig() public {
        UnitDirectVerifier unitVer = new UnitDirectVerifier();
        uint256 n = 3;
        address[] memory senders = new address[](n);
        bytes32[] memory creds = new bytes32[](n);
        bytes4[] memory tails = new bytes4[](n);
        bytes[] memory cds = new bytes[](n);

        for (uint256 i; i < n; ++i) {
            creds[i] = keccak256(abi.encode("direct-c-pk", i));
            tails[i] = bytes4(uint32(i + 100));
            senders[i] = address(_deployKernelFast(creds[i], tails[i], address(unitVer)));
            cds[i] = _singleTransferCd(recipient, 1);
        }

        EntryPointCompactChunkAgg.CompactBatchHeader memory hdr = _defaultHeader();
        bytes memory compact = _encodeCompactOps(senders, cds);

        bytes memory validSigs = new bytes(n * 5646);
        for (uint256 i; i < n; ++i) {
            validSigs[i * 5646] = 0xAA;
        }
        bytes memory badSigs = bytes.concat(validSigs);
        badSigs[1 * 5646] = 0x00;

        uint256 recipBefore = recipient.balance;
        vm.prank(bundler, bundler);
        vm.expectRevert(
            abi.encodeWithSelector(EntryPointCompactChunkAgg.InvalidDirectSignature.selector, 1, senders[1])
        );
        ep.handleCompactBatch(hdr, address(unitVer), compact, badSigs, beneficiary, 1);
        assertEq(recipient.balance, recipBefore);

        uint256 benBefore = beneficiary.balance;
        vm.prank(bundler, bundler);
        ep.handleCompactBatch(hdr, address(unitVer), compact, validSigs, beneficiary, 1);
        assertEq(recipient.balance, recipBefore + n);
        assertGt(beneficiary.balance, benBefore);
        for (uint256 i; i < n; ++i) {
            (, uint64 seq0) = ep.getFastAccount(senders[i]);
            assertEq(seq0, 1);
        }
    }

    function test_layer5_groth16RejectsTamperedProofAndTamperedClaim() public {
        address[] memory senders = new address[](2);
        bytes32[] memory creds = new bytes32[](2);
        bytes4[] memory tails = new bytes4[](2);
        uint256[] memory nonces = new uint256[](2);
        bytes[] memory cds = new bytes[](2);

        for (uint256 i; i < 2; ++i) {
            creds[i] = keccak256(abi.encode("tamper-pk", i));
            tails[i] = bytes4(uint32(i + 10));
            senders[i] = address(_deployKernelFast(creds[i], tails[i], address(groth16Agg)));
            cds[i] = _singleTransferCd(recipient, 1);
        }

        EntryPointCompactChunkAgg.CompactBatchHeader memory hdr = _defaultHeader();
        bytes memory compact = _encodeCompactOps(senders, cds);
        AuthenticatedClaim[] memory claims = _buildClaims(hdr, senders, creds, tails, nonces, cds);
        bytes memory proof = _proveGroth16(claims);

        // 1) Tamper 1 bit of proof -> reverts InvalidProof
        bytes memory badProof = bytes.concat(proof);
        badProof[31] = bytes1(uint8(badProof[31]) ^ 0x01);
        vm.prank(bundler, bundler);
        vm.expectRevert(Groth16ClaimAggregator.InvalidProof.selector);
        ep.handleCompactBatch(hdr, address(groth16Agg), compact, badProof, beneficiary, 0);

        // 2) Tamper op 1's transfer value from 1 wei to 2 wei -> reverts InvalidProof
        cds[1] = _singleTransferCd(recipient, 2);
        bytes memory badCompact = _encodeCompactOps(senders, cds);
        vm.prank(bundler, bundler);
        vm.expectRevert(Groth16ClaimAggregator.InvalidProof.selector);
        ep.handleCompactBatch(hdr, address(groth16Agg), badCompact, proof, beneficiary, 0);
    }

    function test_layer2_revokedCredentialRejectedImmediately() public {
        bytes32 pk = keccak256("revoke-pk");
        bytes4 tail = 0xaabbccdd;
        KernelUUPS acc = _deployKernelFast(pk, tail, address(claimAgg));

        // Account revokes fast path immediately
        vm.prank(address(acc));
        ep.setFastCredential(address(claimAgg), bytes32(0), bytes4(0));

        address[] memory senders = new address[](1);
        senders[0] = address(acc);
        bytes[] memory cds = new bytes[](1);
        cds[0] = _singleTransferCd(recipient, 1);

        vm.prank(bundler, bundler);
        vm.expectRevert(
            abi.encodeWithSelector(EntryPointCompactChunkAgg.FastCredentialNotRegistered.selector, 0, address(acc))
        );
        ep.handleCompactBatch(
            _defaultHeader(), address(claimAgg), _encodeCompactOps(senders, cds), hex"dead", beneficiary, 0
        );
    }

    function test_layer3_appRevertIsolatedAndSiblingSucceeds() public {
        address[] memory senders = new address[](2);
        bytes32[] memory creds = new bytes32[](2);
        bytes4[] memory tails = new bytes4[](2);
        uint256[] memory nonces = new uint256[](2);
        bytes[] memory cds = new bytes[](2);

        creds[0] = keccak256("rev-pk-0");
        creds[1] = keccak256("rev-pk-1");
        tails[0] = 0x00000001;
        tails[1] = 0x00000002;
        senders[0] = address(_deployKernelFast(creds[0], tails[0], address(groth16Agg)));
        senders[1] = address(_deployKernelFast(creds[1], tails[1], address(groth16Agg)));
        cds[0] = _singleCallCd(address(revertTarget), abi.encodeCall(RevertingCallTarget.boom, ()));
        cds[1] = _singleTransferCd(recipient, 1);

        EntryPointCompactChunkAgg.CompactBatchHeader memory hdr = _defaultHeader();
        bytes memory compact = _encodeCompactOps(senders, cds);
        bytes memory proof = _proveGroth16(_buildClaims(hdr, senders, creds, tails, nonces, cds));

        uint256 recipientBefore = recipient.balance;
        (uint192 dep0Before,) = ep.getFastAccount(senders[0]);

        vm.prank(bundler, bundler);
        ep.handleCompactBatch(hdr, address(groth16Agg), compact, proof, beneficiary, 0);

        // Op 0 reverted internally but still advanced seq0 and paid gas; Op 1 succeeded!
        assertEq(recipient.balance, recipientBefore + 1);
        (uint192 dep0After, uint64 seq0) = ep.getFastAccount(senders[0]);
        (, uint64 seq1) = ep.getFastAccount(senders[1]);
        assertEq(seq0, 1);
        assertEq(seq1, 1);
        assertLt(dep0After, dep0Before);
    }

    function test_layer4_twoPhaseMultiChunkAndNoDoSMidFlightKeyRotation() public {
        // 4 accounts split into 2 chunks of 2 ops each verified under ONE proof.
        uint256 n = 4;
        address[] memory senders = new address[](n);
        bytes32[] memory creds = new bytes32[](n);
        bytes4[] memory tails = new bytes4[](n);
        uint256[] memory nonces = new uint256[](n);
        bytes[] memory cds = new bytes[](n);

        for (uint256 i; i < n; ++i) {
            creds[i] = keccak256(abi.encode("chunk-pk", i));
            tails[i] = bytes4(uint32(i + 20));
            senders[i] = address(_deployKernelFast(creds[i], tails[i], address(groth16Agg)));
            cds[i] = _singleTransferCd(recipient, 1);
        }

        EntryPointCompactChunkAgg.CompactBatchHeader memory hdr = _defaultHeader();
        AuthenticatedClaim[] memory allClaims = _buildClaims(hdr, senders, creds, tails, nonces, cds);
        bytes memory proof = _proveGroth16(allClaims);

        // Phase 1: verify ONE Groth16 proof over all 4 claims, committing 2 chunks of size 2.
        uint48 validUntil = uint48(block.timestamp + 600);
        vm.prank(bundler, bundler);
        bytes32[] memory chunkHashes = ep.verifyAndCommitClaimChunks(groth16Agg, allClaims, 2, validUntil, proof);
        assertEq(chunkHashes.length, 2);

        // Mid-flight key rotation on sender[2] (inside Chunk 1) BEFORE Phase 2 executes!
        vm.prank(senders[2]);
        ep.setFastCredential(address(groth16Agg), keccak256("rotated-new-key"), 0x99999999);

        // Phase 2 — Chunk 0 (senders 0 & 1): no rotation -> pass empty expectedCredentials.
        address[] memory s0 = new address[](2);
        bytes[] memory c0 = new bytes[](2);
        s0[0] = senders[0];
        s0[1] = senders[1];
        c0[0] = cds[0];
        c0[1] = cds[1];
        bytes memory compact0 = _encodeCompactOps(s0, c0);

        uint256 bal0 = recipient.balance;
        vm.prank(bundler, bundler);
        ep.handleCompactBatch(hdr, address(groth16Agg), compact0, "", beneficiary, 2);
        assertEq(recipient.balance, bal0 + 2);

        // Replay of Chunk 0 MUST revert because approvedChunks[chunk0] was deleted!
        bytes memory compact0ExplicitNonce0 = abi.encodePacked(
            uint16(2),
            uint8(0x03),
            s0[0],
            uint256(0),
            uint16(c0[0].length),
            c0[0],
            uint8(0x03),
            s0[1],
            uint256(0),
            uint16(c0[1].length),
            c0[1]
        );
        vm.prank(bundler, bundler);
        vm.expectRevert(
            abi.encodeWithSelector(EntryPointCompactChunkAgg.ChunkNotApprovedOrExpired.selector, chunkHashes[0])
        );
        ep.handleCompactBatch(hdr, address(groth16Agg), compact0ExplicitNonce0, "", beneficiary, 2);

        // Phase 2 — Chunk 1 (senders 2 & 3): sender[2] rotated mid-flight!
        address[] memory s1 = new address[](2);
        bytes[] memory c1 = new bytes[](2);
        s1[0] = senders[2];
        s1[1] = senders[3];
        c1[0] = cds[2];
        c1[1] = cds[3];
        bytes memory expCreds1 = abi.encodePacked(creds[2], tails[2], creds[3], tails[3]);

        uint256 bal1 = recipient.balance;
        (uint192 dep2Before, uint64 seq2Before) = ep.getFastAccount(senders[2]);
        vm.prank(bundler, bundler);
        ep.handleCompactBatch(hdr, address(groth16Agg), _encodeCompactOps(s1, c1), expCreds1, beneficiary, 2);

        assertEq(recipient.balance, bal1 + 1);
        (uint192 dep2After, uint64 seq2After) = ep.getFastAccount(senders[2]);
        (, uint64 seq3After) = ep.getFastAccount(senders[3]);
        assertEq(dep2After, dep2Before);
        assertEq(seq2After, seq2Before);
        assertEq(seq3After, 1);
    }

    function test_layer4_chunkRootPathAndExpiry() public {
        address[] memory senders = new address[](2);
        bytes32[] memory creds = new bytes32[](2);
        bytes4[] memory tails = new bytes4[](2);
        uint256[] memory nonces = new uint256[](2);
        bytes[] memory cds = new bytes[](2);
        for (uint256 i; i < 2; ++i) {
            creds[i] = keccak256(abi.encode("root-pk", i));
            tails[i] = bytes4(uint32(i + 30));
            senders[i] = address(_deployKernelFast(creds[i], tails[i], address(chunkRootAgg)));
            cds[i] = _singleTransferCd(recipient, 1);
        }

        EntryPointCompactChunkAgg.CompactBatchHeader memory hdr = _defaultHeader();
        AuthenticatedClaim[] memory claims = _buildClaims(hdr, senders, creds, tails, nonces, cds);
        bytes32[] memory roots = new bytes32[](1);
        roots[0] = ep.computeChunkHash(claims);
        bytes memory proof = hex"cafe1234";
        chunkRootAgg.setExpected(roots, proof);

        vm.prank(bundler, bundler);
        ep.verifyAndCommitChunkRoots(chunkRootAgg, roots, uint48(block.timestamp + 10), proof);

        // Expire past validUntil -> reverts ChunkNotApprovedOrExpired
        vm.warp(block.timestamp + 11);
        vm.prank(bundler, bundler);
        vm.expectRevert(abi.encodeWithSelector(EntryPointCompactChunkAgg.ChunkNotApprovedOrExpired.selector, roots[0]));
        ep.handleCompactBatch(hdr, address(chunkRootAgg), _encodeCompactOps(senders, cds), "", beneficiary, 2);
    }

    function test_ringBufferProofStoreWritesNonZeroWords() public {
        RingBufferProofStore store = new RingBufferProofStore();
        store.preallocate(0, 8);
        bytes memory chunk = new bytes(248); // 8 * 31 bytes (includes all-zero payload bytes!)
        chunk[0] = 0xab;
        chunk[247] = 0xcd;
        store.writeChunk(0, chunk);
        // Even an all-zero 31-byte slice stores non-zero sentinel 0x01 in LSB!
        assertEq(store.buffer(1), 1);
        assertEq(uint8(store.buffer(0) >> 248), 0xab);
        assertEq(uint8(store.buffer(7) >> 8), 0xcd);
        assertEq(uint8(store.buffer(7)), 0x01);
    }
}
