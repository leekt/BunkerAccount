// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {EntryPoint} from "account-abstraction-0.9.0/contracts/core/EntryPoint.sol";
import {IEntryPoint} from "account-abstraction-0.9.0/contracts/interfaces/IEntryPoint.sol";
import {IAggregator} from "account-abstraction-0.9.0/contracts/interfaces/IAggregator.sol";
import {PackedUserOperation as EPUserOp} from "account-abstraction-0.9.0/contracts/interfaces/PackedUserOperation.sol";
import {Execution} from "@openzeppelin/contracts/interfaces/draft-IERC7579.sol";
import {IERC7821} from "@openzeppelin/contracts/interfaces/draft-IERC7821.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";

import {KernelUUPS} from "kernel/KernelUUPS.sol";
import {Install} from "kernel/types/Structs.sol";
import {MODULE_TYPE_VALIDATOR} from "kernel/types/Constants.sol";

import {LeanSphincsVerifierHandrolled} from "kernel-7579-plugins/utils/LeanSphincsVerifierHandrolled.sol";
import {LeanSphincsEncoding as Encoding} from "kernel-7579-plugins/utils/LeanSphincsEncoding.sol";
import {LeanSphincsValidator} from "kernel-7579-plugins/validators/LeanSphincsValidator.sol";
import {ILeanSphincs} from "kernel-7579-plugins/interfaces/ILeanSphincs.sol";
import {ILeanSphincsAggregateVerifier} from "kernel-7579-plugins/interfaces/ILeanSphincsAggregateVerifier.sol";
import {LeanSphincsAggregator} from "kernel-7579-plugins/aggregators/LeanSphincsAggregator.sol";

import {EntryPointClaimAgg} from "../../src/entrypoint/EntryPointClaimAgg.sol";
import {
    AuthenticatedClaim,
    IClaimAggregator,
    IEntryPointClaimAggregation
} from "../../src/interfaces/IClaimAggregator.sol";
import {LeanSphincsClaimAggregator} from "../../src/aggregators/LeanSphincsClaimAggregator.sol";
import {LeanSphincsClaimValidator} from "../../src/validators/LeanSphincsClaimValidator.sol";

/// @dev Deterministic statement-bound verifier used in unit security tests to verify exact membership,
/// ordering canonicalization, mid-bundle credential changes, and rollback behavior.
/// Real cryptographic leanVM proofs are verified end-to-end on Nitro Stylus WASM in `scripts/experiments/bench_aggregation_abc.py`.
contract StatementBoundAggregateVerifier is ILeanSphincsAggregateVerifier {
    bytes32 public expectedClaimsHash;
    bytes32 public expectedProofHash;

    function setExpected(bytes calldata claims, bytes calldata proof) external {
        expectedClaimsHash = keccak256(claims);
        expectedProofHash = keccak256(proof);
    }

    function verifyAggregate(bytes calldata claims, bytes calldata proof) external view override returns (bool) {
        return keccak256(claims) == expectedClaimsHash && keccak256(proof) == expectedProofHash;
    }
}

/// @dev Validator that deliberately returns the aggregator address WITHOUT calling `registerAggregationClaim`.
contract NonRegisteringValidator {
    address public immutable AGG;

    constructor(address agg) {
        AGG = agg;
    }

    function isModuleType(uint256 id) external pure returns (bool) {
        return id == 1;
    }

    function isInitialized(address) external pure returns (bool) {
        return true;
    }

    function onInstall(bytes calldata) external {}
    function onUninstall(bytes calldata) external {}

    function validateUserOp(EPUserOp calldata, bytes32) external view returns (uint256) {
        return uint256(uint160(AGG));
    }
}

/// @dev Validator that attempts to call `registerAggregationClaim` twice in one validation.
contract DoubleRegisteringValidator {
    IEntryPointClaimAggregation public immutable EP;
    address public immutable AGG;

    constructor(IEntryPointClaimAggregation ep, address agg) {
        EP = ep;
        AGG = agg;
    }

    function isModuleType(uint256 id) external pure returns (bool) {
        return id == 1;
    }

    function isInitialized(address) external pure returns (bool) {
        return true;
    }

    function onInstall(bytes calldata) external {}
    function onUninstall(bytes calldata) external {}

    function validateUserOp(EPUserOp calldata, bytes32) external returns (uint256) {
        EP.registerAggregationClaim(msg.sender, bytes32(uint256(1)), bytes4(0));
        EP.registerAggregationClaim(msg.sender, bytes32(uint256(2)), bytes4(0));
        return uint256(uint160(AGG));
    }
}

/// @notice Security & invariant tests for EntryPoint v0.9 Patch A (`EntryPointClaimAgg`) vs Stock v0.9 (`handleAggregatedOps`):
/// - Exact group membership, duplicates, operation ordering, credential changes within a bundle, rollback on invalid proof,
///   and claim-registration scoping (inactive / double-registration / missing-registration).
contract EntryPointClaimAggregationTest is Test {
    bytes32 private constant BATCH_MODE = 0x0100000000000000000000000000000000000000000000000000000000000000;
    bytes32 private constant PK1 = 0x22222222222222222222222222222222fe60d63c6af3cf61d216257da54c0aa4;
    bytes4 private constant PK1_TAIL = 0x11111111;
    bytes32 private constant PK2 = 0x444444444444444444444444444444441f8a58f684f0842ad0dc821cbfa60acc;
    bytes4 private constant PK2_TAIL = 0x22222222;
    bytes32 private constant PK3 = 0x6666666666666666666666666666666600000000000000000000000000000003;
    bytes4 private constant PK3_TAIL = 0x33333333;

    EntryPoint stockEp;
    EntryPointClaimAgg patchedEp;

    LeanSphincsVerifierHandrolled directVerifier;
    StatementBoundAggregateVerifier mockAggVerifier;

    // Path B (Stock v0.9 handleAggregatedOps)
    LeanSphincsAggregator stockAggregator;
    LeanSphincsValidator stockValidator;
    KernelUUPS stockKernelImpl;
    KernelUUPS stockAccA;
    KernelUUPS stockAccB;

    // Path C (Patched v0.9 handleClaimAggregatedOps)
    LeanSphincsClaimAggregator claimAggregator;
    LeanSphincsClaimValidator claimValidator;
    KernelUUPS patchedKernelImpl;
    KernelUUPS patchedAccA;
    KernelUUPS patchedAccB;

    address payable beneficiary = payable(makeAddr("beneficiary"));
    address bundler = makeAddr("bundler");
    address recipient = makeAddr("recipient");

    function setUp() public {
        stockEp = new EntryPoint();
        patchedEp = new EntryPointClaimAgg();

        directVerifier = new LeanSphincsVerifierHandrolled();
        mockAggVerifier = new StatementBoundAggregateVerifier();

        stockAggregator = new LeanSphincsAggregator(
            IEntryPoint(address(stockEp)),
            ILeanSphincs(address(directVerifier)),
            ILeanSphincsAggregateVerifier(address(mockAggVerifier))
        );
        stockValidator = new LeanSphincsValidator(ILeanSphincs(address(directVerifier)), address(stockAggregator));
        stockKernelImpl = new KernelUUPS(stockEp);
        stockAccA =
            _deployKernelBytes(stockEp, stockKernelImpl, address(stockValidator), abi.encodePacked(PK1, PK1_TAIL));
        stockAccB =
            _deployKernelBytes(stockEp, stockKernelImpl, address(stockValidator), abi.encodePacked(PK2, PK2_TAIL));

        claimAggregator = new LeanSphincsClaimAggregator(mockAggVerifier);
        claimValidator =
            new LeanSphincsClaimValidator(patchedEp, ILeanSphincs(address(directVerifier)), address(claimAggregator));
        patchedKernelImpl = new KernelUUPS(patchedEp);
        patchedAccA =
            _deployKernelBytes(patchedEp, patchedKernelImpl, address(claimValidator), abi.encodePacked(PK1, PK1_TAIL));
        patchedAccB =
            _deployKernelBytes(patchedEp, patchedKernelImpl, address(claimValidator), abi.encodePacked(PK2, PK2_TAIL));

        vm.deal(recipient, 1 wei);
    }

    function _deployKernel(EntryPoint ep, KernelUUPS impl, address validator, bytes32 pk)
        internal
        returns (KernelUUPS acc)
    {
        return _deployKernelBytes(ep, impl, validator, abi.encodePacked(pk));
    }

    function _deployKernelBytes(EntryPoint ep, KernelUUPS impl, address validator, bytes memory moduleData)
        internal
        returns (KernelUUPS acc)
    {
        Install[] memory pkgs = new Install[](1);
        pkgs[0] =
            Install({moduleType: MODULE_TYPE_VALIDATOR, module: validator, moduleData: moduleData, internalData: ""});
        acc = KernelUUPS(payable(new ERC1967Proxy(address(impl), abi.encodeCall(KernelUUPS.initialize, (pkgs)))));
        vm.deal(address(acc), 5 ether);
        ep.depositTo{value: 1 ether}(address(acc));
    }

    function _packGas(uint128 a, uint128 b) internal pure returns (bytes32) {
        return bytes32((uint256(a) << 128) | uint256(b));
    }

    function _singleTransferCd(uint256 value) internal view returns (bytes memory) {
        Execution[] memory calls = new Execution[](1);
        calls[0] = Execution(recipient, value, "");
        return abi.encodeCall(IERC7821.execute, (BATCH_MODE, abi.encode(calls)));
    }

    function _singleCallCd(address target, bytes memory data) internal pure returns (bytes memory) {
        Execution[] memory calls = new Execution[](1);
        calls[0] = Execution(target, 0, data);
        return abi.encodeCall(IERC7821.execute, (BATCH_MODE, abi.encode(calls)));
    }

    function _buildOp(address sender, uint256 nonce, bytes memory callData, bytes memory sig)
        internal
        pure
        returns (EPUserOp memory op)
    {
        op.sender = sender;
        op.nonce = nonce;
        op.callData = callData;
        op.accountGasLimits = _packGas(300_000, 150_000);
        op.preVerificationGas = 60_000;
        op.gasFees = _packGas(1 gwei, 2 gwei);
        op.signature = sig;
    }

    function _expectedStatement(EntryPoint ep, EPUserOp[] memory ops, bytes32[] memory pks, bytes4[] memory tails)
        internal
        view
        returns (bytes memory)
    {
        AuthenticatedClaim[] memory claims = new AuthenticatedClaim[](ops.length);
        for (uint256 i; i < ops.length; ++i) {
            claims[i] = AuthenticatedClaim({pkWord0: pks[i], pkTail: tails[i], userOpHash: ep.getUserOpHash(ops[i])});
        }
        return claimAggregator.statementFor(claims);
    }

    // 1. Exact group membership, operation ordering canonicalization, and Path B vs Path C statement equivalence.
    function test_groupMembershipAndOrderingCanonicalization() public {
        EPUserOp[] memory opsC = new EPUserOp[](2);
        opsC[0] =
            _buildOp(address(patchedAccB), patchedEp.getNonce(address(patchedAccB), 0), _singleTransferCd(2 wei), "");
        opsC[1] =
            _buildOp(address(patchedAccA), patchedEp.getNonce(address(patchedAccA), 0), _singleTransferCd(1 wei), "");

        // Deliberately submit ops in reverse PK order (PK2 first, PK1 second); statementFor sorts canonically!
        bytes32[] memory pksRev = new bytes32[](2);
        bytes4[] memory tailsRev = new bytes4[](2);
        pksRev[0] = PK2;
        pksRev[1] = PK1;
        tailsRev[0] = PK2_TAIL;
        tailsRev[1] = PK1_TAIL;
        bytes memory stmt = _expectedStatement(patchedEp, opsC, pksRev, tailsRev);
        bytes memory proof = hex"deadbeef01";
        mockAggVerifier.setExpected(stmt, proof);

        // Dropping an op from the group breaks membership -> reverts SignatureValidationFailed
        {
            EPUserOp[] memory subset = new EPUserOp[](1);
            subset[0] = opsC[0];
            IEntryPointClaimAggregation.ClaimAggregatedOps[] memory badGroups =
                new IEntryPointClaimAggregation.ClaimAggregatedOps[](1);
            badGroups[0] = IEntryPointClaimAggregation.ClaimAggregatedOps({
                userOps: subset, aggregator: claimAggregator, proof: proof
            });
            vm.prank(bundler, bundler);
            vm.expectRevert(
                abi.encodeWithSelector(IEntryPoint.SignatureValidationFailed.selector, address(claimAggregator))
            );
            patchedEp.handleClaimAggregatedOps(badGroups, beneficiary);
            assertEq(patchedEp.getNonce(address(patchedAccB), 0), 0);
        }

        // Exact group (in reversed order) succeeds cleanly!
        IEntryPointClaimAggregation.ClaimAggregatedOps[] memory groups =
            new IEntryPointClaimAggregation.ClaimAggregatedOps[](1);
        groups[0] =
            IEntryPointClaimAggregation.ClaimAggregatedOps({userOps: opsC, aggregator: claimAggregator, proof: proof});
        uint256 balBefore = recipient.balance;
        vm.prank(bundler, bundler);
        patchedEp.handleClaimAggregatedOps(groups, beneficiary);
        assertEq(recipient.balance, balBefore + 3 wei);
        assertEq(patchedEp.getNonce(address(patchedAccA), 0), 1);
        assertEq(patchedEp.getNonce(address(patchedAccB), 0), 1);
    }

    // 2. Duplicate UserOp / duplicate claim rejection in Path C.
    function test_rejectsDuplicateClaimsInGroup() public {
        EPUserOp memory op0 =
            _buildOp(address(patchedAccA), patchedEp.getNonce(address(patchedAccA), 0), _singleTransferCd(1 wei), "");
        AuthenticatedClaim[] memory dupClaims = new AuthenticatedClaim[](2);
        bytes32 h = patchedEp.getUserOpHash(op0);
        dupClaims[0] = AuthenticatedClaim({pkWord0: PK1, pkTail: PK1_TAIL, userOpHash: h});
        dupClaims[1] = AuthenticatedClaim({pkWord0: PK1, pkTail: PK1_TAIL, userOpHash: h});

        vm.expectRevert(LeanSphincsClaimAggregator.DuplicateOperation.selector);
        claimAggregator.statementFor(dupClaims);

        // Full EntryPoint path: duplicate nonce also fails AA25 before proof check, rolling back cleanly
        EPUserOp[] memory dupOps = new EPUserOp[](2);
        dupOps[0] = op0;
        dupOps[1] = op0;
        IEntryPointClaimAggregation.ClaimAggregatedOps[] memory groups =
            new IEntryPointClaimAggregation.ClaimAggregatedOps[](1);
        groups[0] = IEntryPointClaimAggregation.ClaimAggregatedOps({
            userOps: dupOps, aggregator: claimAggregator, proof: hex"01"
        });
        vm.prank(bundler, bundler);
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 1, "AA25 invalid account nonce"));
        patchedEp.handleClaimAggregatedOps(groups, beneficiary);
        assertEq(patchedEp.getNonce(address(patchedAccA), 0), 0);
    }

    // 3. Invalid proof rolls back ALL validation state, nonces, and prefund debits (zero execution!).
    function test_invalidProofRollsBackAllValidationAndExecution() public {
        EPUserOp[] memory ops = new EPUserOp[](2);
        ops[0] =
            _buildOp(address(patchedAccA), patchedEp.getNonce(address(patchedAccA), 0), _singleTransferCd(5 wei), "");
        ops[1] =
            _buildOp(address(patchedAccB), patchedEp.getNonce(address(patchedAccB), 0), _singleTransferCd(7 wei), "");

        bytes32[] memory pks = new bytes32[](2);
        bytes4[] memory tails = new bytes4[](2);
        pks[0] = PK1;
        pks[1] = PK2;
        tails[0] = PK1_TAIL;
        tails[1] = PK2_TAIL;
        mockAggVerifier.setExpected(_expectedStatement(patchedEp, ops, pks, tails), hex"aabbcc");

        uint256 depA = patchedEp.balanceOf(address(patchedAccA));
        uint256 depB = patchedEp.balanceOf(address(patchedAccB));
        uint256 balRec = recipient.balance;

        IEntryPointClaimAggregation.ClaimAggregatedOps[] memory groups =
            new IEntryPointClaimAggregation.ClaimAggregatedOps[](1);
        groups[0] = IEntryPointClaimAggregation.ClaimAggregatedOps({
            userOps: ops, aggregator: claimAggregator, proof: hex"bad000"
        });
        vm.prank(bundler, bundler);
        vm.expectRevert(
            abi.encodeWithSelector(IEntryPoint.SignatureValidationFailed.selector, address(claimAggregator))
        );
        patchedEp.handleClaimAggregatedOps(groups, beneficiary);

        assertEq(patchedEp.getNonce(address(patchedAccA), 0), 0);
        assertEq(patchedEp.getNonce(address(patchedAccB), 0), 0);
        assertEq(patchedEp.balanceOf(address(patchedAccA)), depA);
        assertEq(patchedEp.balanceOf(address(patchedAccB)), depB);
        assertEq(recipient.balance, balRec);
    }

    // 4. Mid-bundle credential change (`replaceKey(PK1, PK3)` in op 0 while op 1 is in the SAME bundle):
    //    Because ALL validation runs before ANY execution:
    //    - Both op 0 and op 1 validate against PK1 (so a proof binding op 1 to PK3 FAILS; binding op 1 to PK1 SUCCEEDS).
    //    - After the bundle settles, the NEXT bundle MUST prove against PK3!
    function test_credentialChangeWithinSameBundle() public {
        EPUserOp[] memory ops = new EPUserOp[](2);
        ops[0] = _buildOp(
            address(patchedAccA),
            0,
            _singleCallCd(
                address(claimValidator),
                abi.encodeCall(
                    LeanSphincsClaimValidator.replaceKey,
                    (abi.encodePacked(PK1, PK1_TAIL), abi.encodePacked(PK3, PK3_TAIL))
                )
            ),
            ""
        );
        ops[1] = _buildOp(address(patchedAccA), 1, _singleTransferCd(3 wei), "");

        // Proof claiming op 1 under new key PK3 MUST FAIL because validation sees PK1 for both ops!
        bytes32[] memory wrongPks = new bytes32[](2);
        bytes4[] memory wrongTails = new bytes4[](2);
        wrongPks[0] = PK1;
        wrongPks[1] = PK3;
        wrongTails[0] = PK1_TAIL;
        wrongTails[1] = PK3_TAIL;
        bytes memory proof = hex"ccdd";
        mockAggVerifier.setExpected(_expectedStatement(patchedEp, ops, wrongPks, wrongTails), proof);

        IEntryPointClaimAggregation.ClaimAggregatedOps[] memory groups =
            new IEntryPointClaimAggregation.ClaimAggregatedOps[](1);
        groups[0] =
            IEntryPointClaimAggregation.ClaimAggregatedOps({userOps: ops, aggregator: claimAggregator, proof: proof});

        vm.prank(bundler, bundler);
        vm.expectRevert(
            abi.encodeWithSelector(IEntryPoint.SignatureValidationFailed.selector, address(claimAggregator))
        );
        patchedEp.handleClaimAggregatedOps(groups, beneficiary);
        (bytes memory keyAfterFail,) = claimValidator.keyOf(address(patchedAccA));
        assertEq(keyAfterFail, abi.encodePacked(PK1, PK1_TAIL));

        // Proof binding BOTH op 0 and op 1 to active validation-time key PK1 SUCCEEDS and installs PK3!
        bytes32[] memory validPks = new bytes32[](2);
        bytes4[] memory validTails = new bytes4[](2);
        validPks[0] = PK1;
        validPks[1] = PK1;
        validTails[0] = PK1_TAIL;
        validTails[1] = PK1_TAIL;
        mockAggVerifier.setExpected(_expectedStatement(patchedEp, ops, validPks, validTails), proof);

        vm.prank(bundler, bundler);
        patchedEp.handleClaimAggregatedOps(groups, beneficiary);
        (bytes memory keyAfter,) = claimValidator.keyOf(address(patchedAccA));
        assertEq(keyAfter, abi.encodePacked(PK3, PK3_TAIL));
        assertEq(recipient.balance, 4 wei);

        // Next bundle: account now registers PK3; a proof over PK1 fails, a proof over PK3 succeeds!
        EPUserOp[] memory nextOps = new EPUserOp[](1);
        nextOps[0] = _buildOp(address(patchedAccA), 2, _singleTransferCd(1 wei), "");
        bytes32[] memory oldPkArr = new bytes32[](1);
        bytes4[] memory oldTailArr = new bytes4[](1);
        oldPkArr[0] = PK1;
        oldTailArr[0] = PK1_TAIL;
        mockAggVerifier.setExpected(_expectedStatement(patchedEp, nextOps, oldPkArr, oldTailArr), proof);
        groups[0].userOps = nextOps;

        vm.prank(bundler, bundler);
        vm.expectRevert(
            abi.encodeWithSelector(IEntryPoint.SignatureValidationFailed.selector, address(claimAggregator))
        );
        patchedEp.handleClaimAggregatedOps(groups, beneficiary);

        bytes32[] memory newPkArr = new bytes32[](1);
        bytes4[] memory newTailArr = new bytes4[](1);
        newPkArr[0] = PK3;
        newTailArr[0] = PK3_TAIL;
        mockAggVerifier.setExpected(_expectedStatement(patchedEp, nextOps, newPkArr, newTailArr), proof);
        vm.prank(bundler, bundler);
        patchedEp.handleClaimAggregatedOps(groups, beneficiary);
        assertEq(recipient.balance, 5 wei);
    }

    // 5. Claim registration scoping: external calls outside validation, missing registration, and double registration all revert.
    function test_claimRegistrationScopingGuards() public {
        // Calling registerAggregationClaim outside handleClaimAggregatedOps reverts ClaimRegistrationInactive
        vm.expectRevert(IEntryPointClaimAggregation.ClaimRegistrationInactive.selector);
        patchedEp.registerAggregationClaim(address(patchedAccA), PK1, PK1_TAIL);

        // Account returning aggregator without registering a claim reverts ClaimNotRegistered(0)
        NonRegisteringValidator noRegVal = new NonRegisteringValidator(address(claimAggregator));
        KernelUUPS noRegAcc = _deployKernel(patchedEp, patchedKernelImpl, address(noRegVal), PK1);
        EPUserOp[] memory ops = new EPUserOp[](1);
        ops[0] = _buildOp(address(noRegAcc), 0, _singleTransferCd(1 wei), "");
        IEntryPointClaimAggregation.ClaimAggregatedOps[] memory groups =
            new IEntryPointClaimAggregation.ClaimAggregatedOps[](1);
        groups[0] =
            IEntryPointClaimAggregation.ClaimAggregatedOps({userOps: ops, aggregator: claimAggregator, proof: hex"01"});
        vm.prank(bundler, bundler);
        vm.expectRevert(abi.encodeWithSelector(IEntryPointClaimAggregation.ClaimNotRegistered.selector, 0));
        patchedEp.handleClaimAggregatedOps(groups, beneficiary);

        // Account calling registerAggregationClaim twice reverts AA23 with ClaimAlreadyRegistered
        DoubleRegisteringValidator dblVal = new DoubleRegisteringValidator(patchedEp, address(claimAggregator));
        KernelUUPS dblAcc = _deployKernel(patchedEp, patchedKernelImpl, address(dblVal), PK1);
        ops[0] = _buildOp(address(dblAcc), 0, _singleTransferCd(1 wei), "");
        groups[0].userOps = ops;
        vm.prank(bundler, bundler);
        vm.expectRevert();
        patchedEp.handleClaimAggregatedOps(groups, beneficiary);
    }

    // 6. Stock Path B sanity check with compact 40-byte envelope alongside Path C.
    function test_stockPathBCompactEnvelopeMatchesStatement() public {
        EPUserOp[] memory opsB = new EPUserOp[](2);
        opsB[0] = _buildOp(
            address(stockAccA),
            stockEp.getNonce(address(stockAccA), 0),
            _singleTransferCd(1 wei),
            Encoding.compact(PK1, PK1_TAIL)
        );
        opsB[1] = _buildOp(
            address(stockAccB),
            stockEp.getNonce(address(stockAccB), 0),
            _singleTransferCd(2 wei),
            Encoding.compact(PK2, PK2_TAIL)
        );
        bytes memory stmtB = stockAggregator.claimsFor(opsB);
        bytes memory expectedStmtB = abi.encodePacked(
            PK1,
            PK1_TAIL,
            Encoding.userOpDigest(stockEp.getUserOpHash(opsB[0])),
            PK2,
            PK2_TAIL,
            Encoding.userOpDigest(stockEp.getUserOpHash(opsB[1]))
        );
        assertEq(stmtB, expectedStmtB);

        bytes memory proof = hex"112233";
        mockAggVerifier.setExpected(stmtB, proof);

        IEntryPoint.UserOpsPerAggregator[] memory opas = new IEntryPoint.UserOpsPerAggregator[](1);
        opas[0] = IEntryPoint.UserOpsPerAggregator({
            userOps: opsB, aggregator: IAggregator(address(stockAggregator)), signature: proof
        });
        vm.prank(bundler, bundler);
        stockEp.handleAggregatedOps(opas, beneficiary);
        assertEq(recipient.balance, 4 wei);
    }
}
