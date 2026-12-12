// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test, console2} from "forge-std/Test.sol";
import {LeanSphincsAccount} from "../src/LeanSphincsAccount.sol";
import {LeanSphincsAccountInlined} from "../src/experimental/LeanSphincsAccountInlined.sol";
import {LEAN_SPHINCS_SIGNATURE_BYTES} from "../src/Constants.sol";
import {ILeanSphincs} from "kernel-7579-plugins/interfaces/ILeanSphincs.sol";
import {LeanSphincs} from "lean-sphincs/LeanSphincs.sol";
import {ERC7913LeanSphincsVerifier} from "kernel-7579-plugins/utils/ERC7913LeanSphincsVerifier.sol";
import {LeanSphincsVerifierHandrolled} from "kernel-7579-plugins/utils/LeanSphincsVerifierHandrolled.sol";
import {EntryPoint} from "account-abstraction-0.9.0/contracts/core/EntryPoint.sol";
import {PackedUserOperation as EPUserOp} from "account-abstraction-0.9.0/contracts/interfaces/PackedUserOperation.sol";
import {Execution} from "@openzeppelin/contracts/interfaces/draft-IERC7579.sol";
import {ERC4337Utils} from "@openzeppelin/contracts/account/utils/ERC4337Utils.sol";
import {ERC7821} from "@openzeppelin/contracts/account/extensions/draft-ERC7821.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";

/// @notice Deterministic, uncheatable benchmark for leanSPHINCS:
///   1. Bare `ILeanSphincs.verify` warm staticcall gas + negative tamper checks
///   2. Full `EntryPoint v0.9 handleOps` -> `LeanSphincsAccount` execution gas + EIP-7623 calldata lower bound + actual tx gas
contract LeanSphincsAutoBench is Test {
    string private constant UPSTREAM_VEC = "test/fixtures/lean_sphincs_upstream_key0_0.hex";
    string private constant OPS_FIXTURE = "test/fixtures/lean_sphincs_entrypoint_ops.bin";
    uint256 private constant SIG_SIZE = LEAN_SPHINCS_SIGNATURE_BYTES;
    bytes32 private constant BATCH_MODE = 0x0100000000000000000000000000000000000000000000000000000000000000;
    bytes private constant PK1 = hex"afab9b56e6b60e0bd022251a539abb0431a1934cca1352a970f81f21710b59e0f69046a7";

    EntryPoint entryPoint;
    address verifier;
    LeanSphincsAccount sphincsAcc;
    address payable beneficiary = payable(makeAddr("beneficiary"));
    address bundler = makeAddr("bundler");
    address recipient = makeAddr("recipient");

    function setUp() public {
        deployCodeTo(
            "dependencies/account-abstraction-0.9.0/contracts/core/EntryPoint.sol:EntryPoint",
            address(ERC4337Utils.ENTRYPOINT_V09)
        );
        entryPoint = EntryPoint(payable(address(ERC4337Utils.ENTRYPOINT_V09)));

        LeanSphincs sphincsVerifier = new LeanSphincs();
        new ERC7913LeanSphincsVerifier(ILeanSphincs(address(sphincsVerifier)));

        address sphincsImpl = address(new LeanSphincsAccountInlined());
        sphincsAcc = LeanSphincsAccount(
            payable(new ERC1967Proxy(
                    sphincsImpl, abi.encodeCall(LeanSphincsAccount.initialize, (PK1, address(sphincsVerifier)))
                ))
        );
        verifier = address(sphincsVerifier);
        address optVerifier = _deployVerifier();
        vm.etch(verifier, optVerifier.code);

        vm.deal(address(sphincsAcc), 5 ether);
        vm.deal(recipient, 1 wei);
        entryPoint.depositTo{value: 1 ether}(address(sphincsAcc));
    }

    function _deployVerifier() internal returns (address) {
        return address(new LeanSphincsVerifierHandrolled());
    }

    function _upstreamVec() private returns (bytes32 P, bytes32 root, bytes32 m0, bytes32 m1, bytes memory sig) {
        P = vm.parseBytes32(string.concat("0x", vm.readLine(UPSTREAM_VEC)));
        root = vm.parseBytes32(string.concat("0x", vm.readLine(UPSTREAM_VEC)));
        m0 = vm.parseBytes32(string.concat("0x", vm.readLine(UPSTREAM_VEC)));
        m1 = vm.parseBytes32(string.concat("0x", vm.readLine(UPSTREAM_VEC)));
        sig = vm.parseBytes(string.concat("0x", vm.readLine(UPSTREAM_VEC)));
        vm.closeFile(UPSTREAM_VEC);
    }

    function _sig(uint256 index) internal view returns (bytes memory out) {
        bytes memory blob = vm.readFileBinary(OPS_FIXTURE);
        uint256 start = index * SIG_SIZE;
        out = new bytes(SIG_SIZE);
        for (uint256 i; i < SIG_SIZE; ++i) {
            out[i] = blob[start + i];
        }
    }

    function _buildOp(address sender, uint256 nonce, bytes memory callData) internal pure returns (EPUserOp memory op) {
        op = EPUserOp({
            sender: sender,
            nonce: nonce,
            initCode: "",
            callData: callData,
            accountGasLimits: bytes32((uint256(600_000) << 128) | uint256(300_000)),
            preVerificationGas: 50_000,
            gasFees: bytes32((uint256(1 gwei) << 128) | uint256(2 gwei)),
            paymasterAndData: "",
            signature: ""
        });
    }

    function _singleBatch(address target, uint256 value, bytes memory data) internal pure returns (bytes memory) {
        Execution[] memory calls = new Execution[](1);
        calls[0] = Execution(target, value, data);
        return abi.encodeCall(ERC7821.execute, (BATCH_MODE, abi.encode(calls)));
    }

    function _handleSingle(EPUserOp memory op) internal returns (uint256 gasUsed, bytes memory handleOpsCd) {
        EPUserOp[] memory ops = new EPUserOp[](1);
        ops[0] = op;
        handleOpsCd = abi.encodeCall(entryPoint.handleOps, (ops, beneficiary));
        uint256 g0 = gasleft();
        vm.prank(bundler, bundler);
        entryPoint.handleOps(ops, beneficiary);
        gasUsed = g0 - gasleft();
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

    function test_bench_leanSphincs() public {
        // 1. Bare verifier warm staticcall + negative tamper checks
        (bytes32 P, bytes32 root, bytes32 m0, bytes32 m1, bytes memory sigUp) = _upstreamVec();
        assertTrue(ILeanSphincs(verifier).verify(P, root, m0, m1, sigUp));
        bytes memory cdUp = abi.encodeCall(ILeanSphincs.verify, (P, root, m0, m1, sigUp));
        bool okUp;
        uint256 g0 = gasleft();
        address v = verifier;
        assembly ("memory-safe") {
            let s := staticcall(gas(), v, add(cdUp, 32), mload(cdUp), 0, 32)
            okUp := and(s, mload(0))
        }
        uint256 verifierWarmGas = g0 - gasleft();
        assertTrue(okUp);

        // Negative checks (must reject)
        assertFalse(ILeanSphincs(verifier).verify(P | bytes32(uint256(1)), root, m0, m1, sigUp));
        assertFalse(ILeanSphincs(verifier).verify(P, root, m0 ^ bytes32(uint256(1)), m1, sigUp));
        bytes memory tampered = bytes.concat(sigUp);
        tampered[0] ^= bytes1(0x01);
        assertFalse(ILeanSphincs(verifier).verify(P, root, m0, m1, tampered));

        // 2. EntryPoint handleOps (warm-up op0, measure op1)
        bytes memory callData = _singleBatch(recipient, 1 wei, "");
        EPUserOp memory op0 = _buildOp(address(sphincsAcc), 0, callData);
        op0.signature = _sig(0);
        _handleSingle(op0);

        EPUserOp memory op1 = _buildOp(address(sphincsAcc), 1, callData);
        op1.signature = _sig(1);
        (uint256 handleOpsExecGas, bytes memory handleOpsCd) = _handleSingle(op1);
        assertEq(recipient.balance, 3 wei);

        (uint256 zeroBytes, uint256 nonzeroBytes) = _countCalldataBytes(handleOpsCd);
        uint256 calldataLowerBound = 21_000 + 10 * zeroBytes + 40 * nonzeroBytes;
        uint256 standardTxGas = 21_000 + 4 * zeroBytes + 16 * nonzeroBytes + handleOpsExecGas;
        uint256 actualGas = standardTxGas > calldataLowerBound ? standardTxGas : calldataLowerBound;
        uint256 eip7976Floor = 21_000 + 64 * handleOpsCd.length;

        console2.log("METRIC_actual_gas", actualGas);
        console2.log("METRIC_calldata_lower_bound", calldataLowerBound);
        console2.log("METRIC_verifier_warm_gas", verifierWarmGas);
        console2.log("METRIC_handle_ops_exec_gas", handleOpsExecGas);
        console2.log("METRIC_calldata_bytes", handleOpsCd.length);
        console2.log("METRIC_eip7976_floor", eip7976Floor);
    }
}
