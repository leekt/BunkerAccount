// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test, console2} from "forge-std/Test.sol";
import {LeanSphincs} from "lean-sphincs/LeanSphincs.sol";
import {ERC7913LeanSphincsVerifier} from "kernel-7579-plugins/utils/ERC7913LeanSphincsVerifier.sol";
import {LeanSphincsVerifierHandrolled} from "kernel-7579-plugins/utils/LeanSphincsVerifierHandrolled.sol";
import {ILeanSphincs} from "kernel-7579-plugins/interfaces/ILeanSphincs.sol";
import {LEAN_SPHINCS_PUBLIC_KEY_BYTES, LEAN_SPHINCS_SIGNATURE_BYTES} from "../src/Constants.sol";
import {IERC7913SignatureVerifier} from "@openzeppelin/contracts/interfaces/IERC7913.sol";

/// @notice Verification tests for Ethereum's finalized leanSPHINCS verifier (`lean-sphincs/LeanSphincs.sol`,
/// imported via Soldeer from `ethereum/lean-sphincs` commit `164608f`), its ERC-7913 adapter
/// (`kernel-7579-plugins/utils/ERC7913LeanSphincsVerifier.sol`), and the hand-rolled native ERC-7913
/// EVM verifier (`kernel-7579-plugins/utils/LeanSphincsVerifierHandrolled.sol`).
contract LeanSphincsVerifierTest is Test {
    string private constant UPSTREAM_VEC = "test/fixtures/lean_sphincs_upstream_key0_0.hex";
    string private constant KAT_VEC = "test/fixtures/lean_sphincs_known_answer.hex";
    bytes32 private constant KAT_MESSAGE = 0x030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dc;

    LeanSphincs verifier;
    ERC7913LeanSphincsVerifier erc7913;

    function setUp() public {
        verifier = new LeanSphincs();
        erc7913 = new ERC7913LeanSphincsVerifier(ILeanSphincs(address(verifier)));
    }

    function _upstreamVec() private returns (bytes32 P, bytes32 root, bytes32 m0, bytes32 m1, bytes memory sig) {
        P = vm.parseBytes32(string.concat("0x", vm.readLine(UPSTREAM_VEC)));
        root = vm.parseBytes32(string.concat("0x", vm.readLine(UPSTREAM_VEC)));
        m0 = vm.parseBytes32(string.concat("0x", vm.readLine(UPSTREAM_VEC)));
        m1 = vm.parseBytes32(string.concat("0x", vm.readLine(UPSTREAM_VEC)));
        sig = vm.parseBytes(string.concat("0x", vm.readLine(UPSTREAM_VEC)));
        vm.closeFile(UPSTREAM_VEC);
    }

    function _katVec() private returns (bytes memory pk, bytes memory sig) {
        pk = vm.parseBytes(string.concat("0x", vm.readLine(KAT_VEC)));
        sig = vm.parseBytes(string.concat("0x", vm.readLine(KAT_VEC)));
        vm.closeFile(KAT_VEC);
    }

    function test_upstreamVectorPythonKey0_0AndGas() public {
        (bytes32 P, bytes32 root, bytes32 m0, bytes32 m1, bytes memory sig) = _upstreamVec();
        assertEq(sig.length, LEAN_SPHINCS_SIGNATURE_BYTES);

        // Warm call + bare staticcall gas (matches upstream `ethereum/lean-sphincs` evm/test/LeanSphincs.t.sol)
        bytes memory cd = abi.encodeCall(verifier.verify, (P, root, m0, m1, sig));
        assertTrue(verifier.verify(P, root, m0, m1, sig));

        address target = address(verifier);
        bool ok;
        uint256 g0 = gasleft();
        assembly ("memory-safe") {
            let success := staticcall(gas(), target, add(cd, 32), mload(cd), 0, 32)
            ok := and(success, mload(0))
        }
        uint256 warmGas = g0 - gasleft();
        assertTrue(ok);
        console2.log("LeanSphincs.verify bare staticcall gas (upstream python_key0_0):", warmGas);
        // Upstream warm baseline is 81,958 gas (+2,500 cold access when forge isolates calls).
        assertLt(warmGas, 85_000, "verifier should match upstream ~82k warm (~84.5k isolated) baseline");

        // Rejects non-zero low padding bytes on P, root, or m1
        assertFalse(verifier.verify(P | bytes32(uint256(1)), root, m0, m1, sig));
        assertFalse(verifier.verify(P, root | bytes32(uint256(1)), m0, m1, sig));
        assertFalse(verifier.verify(P, root, m0, m1 | bytes32(uint256(1)), sig));

        // Rejects bit flips in P, root, m0, m1, and signature
        assertFalse(verifier.verify(P ^ bytes32(uint256(1) << 255), root, m0, m1, sig));
        assertFalse(verifier.verify(P, root ^ bytes32(uint256(1) << 255), m0, m1, sig));
        assertFalse(verifier.verify(P, root, m0 ^ bytes32(uint256(1)), m1, sig));
        assertFalse(verifier.verify(P, root, m0, m1 ^ bytes32(uint256(1) << 255), sig));

        bytes memory tampered = bytes.concat(sig);
        tampered[0] ^= bytes1(0x01);
        assertFalse(verifier.verify(P, root, m0, m1, tampered));
        tampered[0] ^= bytes1(0x01);
        tampered[5645] ^= bytes1(0x80);
        assertFalse(verifier.verify(P, root, m0, m1, tampered));

        // Rejects wrong signature lengths
        assertFalse(verifier.verify(P, root, m0, m1, bytes.concat(sig, hex"00")));
        bytes memory shortSig = new bytes(LEAN_SPHINCS_SIGNATURE_BYTES - 1);
        assertFalse(verifier.verify(P, root, m0, m1, shortSig));
    }

    function test_erc7913AdapterAndZeroStorageAccess() public {
        vm.expectRevert(ERC7913LeanSphincsVerifier.InvalidVerifier.selector);
        new ERC7913LeanSphincsVerifier(ILeanSphincs(address(0)));
        vm.expectRevert(ERC7913LeanSphincsVerifier.InvalidVerifier.selector);
        new ERC7913LeanSphincsVerifier(ILeanSphincs(address(0xCAFE)));

        (bytes memory pk, bytes memory sig) = _katVec();
        assertEq(pk.length, LEAN_SPHINCS_PUBLIC_KEY_BYTES);
        assertEq(sig.length, LEAN_SPHINCS_SIGNATURE_BYTES);

        // Warm call + bare staticcall gas + storage access check
        bytes memory cd = abi.encodeCall(erc7913.verify, (pk, KAT_MESSAGE, sig));
        assertEq(erc7913.verify(pk, KAT_MESSAGE, sig), IERC7913SignatureVerifier.verify.selector);

        address adapter = address(erc7913);
        bytes4 res;
        vm.record();
        uint256 g0 = gasleft();
        assembly ("memory-safe") {
            let success := staticcall(gas(), adapter, add(cd, 32), mload(cd), 0, 32)
            if success { res := mload(0) }
        }
        uint256 warmGas = g0 - gasleft();
        assertEq(res, IERC7913SignatureVerifier.verify.selector);
        console2.log("ERC7913LeanSphincs.verify bare staticcall warm gas:", warmGas);

        (bytes32[] memory vReads, bytes32[] memory vWrites) = vm.accesses(address(verifier));
        (bytes32[] memory aReads, bytes32[] memory aWrites) = vm.accesses(address(erc7913));
        assertEq(vReads.length, 0);
        assertEq(vWrites.length, 0);
        assertEq(aReads.length, 0);
        assertEq(aWrites.length, 0);

        // Rejects wrong key lengths (0, 20, 32, 35, 37)
        assertEq(erc7913.verify("", KAT_MESSAGE, sig), bytes4(0xffffffff));
        assertEq(erc7913.verify(new bytes(20), KAT_MESSAGE, sig), bytes4(0xffffffff));
        assertEq(erc7913.verify(new bytes(32), KAT_MESSAGE, sig), bytes4(0xffffffff));
        assertEq(erc7913.verify(new bytes(35), KAT_MESSAGE, sig), bytes4(0xffffffff));
        assertEq(erc7913.verify(bytes.concat(pk, hex"00"), KAT_MESSAGE, sig), bytes4(0xffffffff));

        // Rejects wrong sig lengths (0, 5645, 5647, 7740)
        assertEq(erc7913.verify(pk, KAT_MESSAGE, ""), bytes4(0xffffffff));
        assertEq(erc7913.verify(pk, KAT_MESSAGE, new bytes(5645)), bytes4(0xffffffff));
        assertEq(erc7913.verify(pk, KAT_MESSAGE, bytes.concat(sig, hex"00")), bytes4(0xffffffff));
        assertEq(erc7913.verify(pk, KAT_MESSAGE, new bytes(7740)), bytes4(0xffffffff));

        // Rejects bit flips in key (P[0], root[0], root[17]), hash, and signature
        bytes memory badPk = bytes.concat(pk);
        badPk[0] ^= bytes1(0x01);
        assertEq(erc7913.verify(badPk, KAT_MESSAGE, sig), bytes4(0xffffffff));
        badPk[0] ^= bytes1(0x01);
        badPk[18] ^= bytes1(0x01);
        assertEq(erc7913.verify(badPk, KAT_MESSAGE, sig), bytes4(0xffffffff));
        badPk[18] ^= bytes1(0x01);
        badPk[35] ^= bytes1(0x01);
        assertEq(erc7913.verify(badPk, KAT_MESSAGE, sig), bytes4(0xffffffff));

        assertEq(erc7913.verify(pk, ~KAT_MESSAGE, sig), bytes4(0xffffffff));

        bytes memory badSig = bytes.concat(sig);
        badSig[123] ^= bytes1(0x01);
        assertEq(erc7913.verify(pk, KAT_MESSAGE, badSig), bytes4(0xffffffff));
    }

    function test_handrolledNativeERC7913AndGasComparison() public {
        address handrolled = address(new LeanSphincsVerifierHandrolled());

        // 1. ILeanSphincs.verify differential parity & gas vs upstream Soldeer LeanSphincs.sol
        (bytes32 P, bytes32 root, bytes32 m0, bytes32 m1, bytes memory sigUp) = _upstreamVec();
        assertTrue(ILeanSphincs(handrolled).verify(P, root, m0, m1, sigUp));
        bytes memory cdUp = abi.encodeCall(ILeanSphincs.verify, (P, root, m0, m1, sigUp));
        uint256 g0 = gasleft();
        bool okUp;
        assembly ("memory-safe") {
            let s := staticcall(gas(), handrolled, add(cdUp, 32), mload(cdUp), 0, 32)
            okUp := and(s, mload(0))
        }
        uint256 hrDirectGas = g0 - gasleft();
        assertTrue(okUp);
        console2.log("LeanSphincsVerifierHandrolled ILeanSphincs.verify gas:    ", hrDirectGas);

        // 2. Native IERC7913SignatureVerifier.verify parity, 0 storage accesses, & gas vs adapter
        (bytes memory pk, bytes memory sigKat) = _katVec();
        assertEq(
            IERC7913SignatureVerifier(handrolled).verify(pk, KAT_MESSAGE, sigKat),
            IERC7913SignatureVerifier.verify.selector
        );
        bytes memory cd7913 = abi.encodeCall(IERC7913SignatureVerifier.verify, (pk, KAT_MESSAGE, sigKat));
        vm.record();
        uint256 g1 = gasleft();
        bytes4 magic;
        assembly ("memory-safe") {
            let s := staticcall(gas(), handrolled, add(cd7913, 32), mload(cd7913), 0, 32)
            if s { magic := mload(0) }
        }
        uint256 hr7913Gas = g1 - gasleft();
        assertEq(magic, IERC7913SignatureVerifier.verify.selector);
        (bytes32[] memory r, bytes32[] memory w) = vm.accesses(handrolled);
        assertEq(r.length, 0);
        assertEq(w.length, 0);
        console2.log("LeanSphincsVerifierHandrolled native ERC-7913 verify gas: ", hr7913Gas);
    }
}
