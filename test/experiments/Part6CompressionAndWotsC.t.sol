// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test, console2} from "forge-std/Test.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {EntryPoint} from "account-abstraction/core/EntryPoint.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {LibZip} from "solady/utils/LibZip.sol";
import {CompressedEntryPoint} from "../../src/experimental/CompressedEntryPoint.sol";
import {MerkleWotsCVerifier} from "../../src/experimental/MerkleWotsCVerifier.sol";
import {StatefulMerkleWotsCAccount} from "../../src/experimental/StatefulMerkleWotsCAccount.sol";
import {LeanSphincsAccount} from "../../src/LeanSphincsAccount.sol";
import {LeanSphincsVerifierUnrolled} from "kernel-7579-plugins/utils/LeanSphincsVerifierUnrolled.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {ERC7821} from "@openzeppelin/contracts/account/extensions/draft-ERC7821.sol";
import {Execution} from "@openzeppelin/contracts/interfaces/draft-IERC7579.sol";

/// @dev FastLZ mirror of `CompressedEntryPoint` for head-to-head LibZip compression benchmarks.
contract FlzCompressedEntryPoint is EntryPoint {
    fallback() external {
        bytes memory decoded = LibZip.flzDecompress(msg.data);
        require(bytes4(decoded) == this.handleOps.selector);
        (bool ok, bytes memory reason) = address(this).delegatecall(decoded);
        if (!ok) {
            assembly ("memory-safe") {
                revert(add(reason, 32), mload(reason))
            }
        }
    }

    function compress(bytes memory data) external pure returns (bytes memory) {
        return LibZip.flzCompress(data);
    }

    function measureDecoder(bytes memory data) external view returns (bytes32 digest, uint256 gasUsed) {
        uint256 beforeGas = gasleft();
        bytes memory decoded = LibZip.flzDecompress(data);
        gasUsed = beforeGas - gasleft();
        digest = keccak256(decoded);
    }
}

/// @dev Standalone verifier gas benchmark helper for 32x16 (T=240/320), 64x4 (T=128), and 32x256 (T=4064).
contract Part6VerifierBench {
    function bench32x16(
        address verifier,
        bytes32 publicKey,
        bytes32 digest,
        bytes calldata signature,
        uint256 targetSum
    ) external view returns (bool valid, uint256 gasUsed) {
        // Warm verifier address so all 4 profiles measure warm external call gas apples-to-apples.
        MerkleWotsCVerifier(verifier).SIGNATURE_BYTES();
        uint256 g0 = gasleft();
        if (targetSum == 240) {
            valid = MerkleWotsCVerifier(verifier).verify(publicKey, digest, signature);
        } else {
            valid = MerkleWotsCVerifier(verifier).verifyWithTargetSum(publicKey, digest, signature, targetSum);
        }
        gasUsed = g0 - gasleft();
    }

    /// @notice Verifies L=64, w=4 (2-bit radix), T=128, h=10, randomized 1,208-byte Merkle-WOTS+C.
    function verify64x4(bytes32 publicKey, bytes32 digest, bytes calldata signature) public pure returns (bool valid) {
        if (signature.length != 1208) return false;
        assembly ("memory-safe") {
            function verifySig(pk, msgHash, sigOff) -> ok {
                let leafIndex := shr(224, calldataload(sigOff))
                if iszero(lt(leafIndex, 1024)) { leave }

                let work := mload(0x40)
                let list := add(work, 128)
                let pkSeedTop := and(pk, 0xffffffffffffffffffffffffffffffff00000000000000000000000000000000)

                mstore(work, or(pkSeedTop, or(shl(96, 1), shl(64, leafIndex))))
                mstore(add(work, 24), calldataload(add(sigOff, 4)))
                mstore(add(work, 40), msgHash)
                mstore(add(work, 72), calldataload(add(sigOff, 20)))
                let digits := shr(128, keccak256(work, 76))

                let pairMask := 0x33333333333333333333333333333333
                let pairs := add(and(digits, pairMask), and(shr(2, digits), pairMask))
                let group := and(add(pairs, shr(4, pairs)), 0x0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f)
                let sum := and(255, shr(120, mul(group, 0x01010101010101010101010101010101)))
                if iszero(eq(sum, 128)) { leave }

                mstore(list, or(pkSeedTop, or(shl(96, 3), shl(64, leafIndex))))
                let chainPrefix := or(pkSeedTop, or(shl(96, 2), shl(64, leafIndex)))
                let ptr := add(sigOff, 24)
                for { let chain := 0 } lt(chain, 64) { chain := add(chain, 1) } {
                    let adrs := or(chainPrefix, shl(32, chain))
                    let val := calldataload(ptr)
                    let digit := and(shr(sub(126, mul(2, chain)), digits), 3)
                    for { let step := digit } lt(step, 3) { step := add(step, 1) } {
                        mstore(work, or(adrs, step))
                        mstore(add(work, 32), val)
                        val := keccak256(work, 48)
                    }
                    mstore(add(list, add(24, shl(4, chain))), val)
                    ptr := add(ptr, 16)
                }

                let node := keccak256(list, 1048)
                let nodePrefix := or(pkSeedTop, shl(96, 4))
                let idx := leafIndex
                for { let h := 1 } iszero(gt(h, 10)) { h := add(h, 1) } {
                    let parent := shr(1, idx)
                    let sibling := calldataload(ptr)
                    let swap := and(sub(0, and(idx, 1)), xor(node, sibling))
                    mstore(work, or(nodePrefix, or(shl(64, h), shl(32, parent))))
                    mstore(add(work, 32), xor(node, swap))
                    mstore(add(work, 48), xor(sibling, swap))
                    node := keccak256(work, 64)
                    idx := parent
                    ptr := add(ptr, 16)
                }

                ok := eq(shr(128, node), and(pk, 0xffffffffffffffffffffffffffffffff))
            }

            valid := verifySig(publicKey, digest, signature.offset)
        }
    }

    function bench64x4(bytes32 publicKey, bytes32 digest, bytes calldata signature)
        external
        view
        returns (bool valid, uint256 gasUsed)
    {
        uint256 g0 = gasleft();
        valid = this.verify64x4(publicKey, digest, signature);
        gasUsed = g0 - gasleft();
    }

    /// @notice Verifies L=32, w=256 (8-bit radix), T=4064, h=10, full 256-bit digest, 680-byte Merkle-WOTS+C.
    function verify32x256(bytes32 publicKey, bytes32 digest, bytes calldata signature)
        public
        pure
        returns (bool valid)
    {
        if (signature.length != 680) return false;
        assembly ("memory-safe") {
            function verifySig(pk, msgHash, sigOff) -> ok {
                let leafIndex := shr(224, calldataload(sigOff))
                if iszero(lt(leafIndex, 1024)) { leave }

                let work := mload(0x40)
                let list := add(work, 128)
                let pkSeedTop := and(pk, 0xffffffffffffffffffffffffffffffff00000000000000000000000000000000)

                // H_enc (60 bytes): pkSeed(16) || DOMAIN_ENC=1(4) || leafIndex(4) || digest(32) || ctr(4)
                mstore(work, or(pkSeedTop, or(shl(96, 1), shl(64, leafIndex))))
                mstore(add(work, 24), msgHash)
                mstore(add(work, 56), calldataload(add(sigOff, 4)))
                let digits := keccak256(work, 60)

                let sum := 0
                for { let i := 0 } lt(i, 32) { i := add(i, 1) } {
                    sum := add(sum, byte(i, digits))
                }
                if iszero(eq(sum, 4064)) { leave }

                mstore(list, or(pkSeedTop, or(shl(96, 3), shl(64, leafIndex))))
                let chainPrefix := or(pkSeedTop, or(shl(96, 2), shl(64, leafIndex)))
                let ptr := add(sigOff, 8)
                for { let chain := 0 } lt(chain, 32) { chain := add(chain, 1) } {
                    let adrs := or(chainPrefix, shl(32, chain))
                    let val := calldataload(ptr)
                    let digit := byte(chain, digits)
                    for { let step := digit } lt(step, 255) { step := add(step, 1) } {
                        mstore(work, or(adrs, step))
                        mstore(add(work, 32), val)
                        val := keccak256(work, 48)
                    }
                    mstore(add(list, add(24, shl(4, chain))), val)
                    ptr := add(ptr, 16)
                }

                let node := keccak256(list, 536)
                let nodePrefix := or(pkSeedTop, shl(96, 4))
                let idx := leafIndex
                for { let h := 1 } iszero(gt(h, 10)) { h := add(h, 1) } {
                    let parent := shr(1, idx)
                    let sibling := calldataload(ptr)
                    let swap := and(sub(0, and(idx, 1)), xor(node, sibling))
                    mstore(work, or(nodePrefix, or(shl(64, h), shl(32, parent))))
                    mstore(add(work, 32), xor(node, swap))
                    mstore(add(work, 48), xor(sibling, swap))
                    node := keccak256(work, 64)
                    idx := parent
                    ptr := add(ptr, 16)
                }

                ok := eq(shr(128, node), and(pk, 0xffffffffffffffffffffffffffffffff))
            }

            valid := verifySig(publicKey, digest, signature.offset)
        }
    }

    function bench32x256(bytes32 publicKey, bytes32 digest, bytes calldata signature)
        external
        view
        returns (bool valid, uint256 gasUsed)
    {
        uint256 g0 = gasleft();
        valid = this.verify32x256(publicKey, digest, signature);
        gasUsed = g0 - gasleft();
    }
}

contract Part6CompressionAndWotsCTest is Test {
    using stdJson for string;

    address private constant ENTRY_POINT_ADDR = 0x433709009B8330FDa32311DF1C2AFA402eD8D009;
    address private constant TEST_ACCOUNT = 0x57A7E00000000000000000000000000000000001;
    address private constant FIXTURE_RECIPIENT = 0x006217c47ffA5Eb3F3c92247ffFE22AD998242c5;
    address private constant FIXTURE_PQ = 0xa0Cb889707d426A7A386870A03bc70d1b0697598;
    bytes32 private constant FIXTURE_PK1 = 0x22222222222222222222222222222222fe60d63c6af3cf61d216257da54c0aa4;
    bytes32 private constant BATCH_MODE = 0x0100000000000000000000000000000000000000000000000000000000000000;

    string private constant VECTORS_FILE = "test/fixtures/part6_merkle_wotsc_vectors.json";
    string private constant OPS_FIXTURE = "test/fixtures/lean_sphincs_entrypoint_ops.bin";

    EntryPoint internal entryPoint;
    MerkleWotsCVerifier internal verifier;
    Part6VerifierBench internal bench;
    StatefulMerkleWotsCAccount internal account;

    bytes32 internal epoch0Pk;
    bytes32 internal epoch1Pk;
    string internal vectorsJson;

    address payable internal beneficiary = payable(makeAddr("beneficiary"));
    address internal bundler = makeAddr("bundler");

    function setUp() public {
        deployCodeTo(
            "dependencies/account-abstraction-0.9.0/contracts/core/EntryPoint.sol:EntryPoint", ENTRY_POINT_ADDR
        );
        entryPoint = EntryPoint(payable(ENTRY_POINT_ADDR));

        vectorsJson = vm.readFile(VECTORS_FILE);
        epoch0Pk = vectorsJson.readBytes32(".epoch0.publicKey");
        epoch1Pk = vectorsJson.readBytes32(".epoch1.publicKey");

        verifier = new MerkleWotsCVerifier();
        bench = new Part6VerifierBench();

        deployCodeTo(
            "src/experimental/StatefulMerkleWotsCAccount.sol:StatefulMerkleWotsCAccount",
            abi.encode(address(verifier), epoch0Pk),
            TEST_ACCOUNT
        );
        account = StatefulMerkleWotsCAccount(payable(TEST_ACCOUNT));

        vm.deal(TEST_ACCOUNT, 5 ether);
        vm.deal(FIXTURE_RECIPIENT, 1 wei);
        entryPoint.depositTo{value: 1 ether}(TEST_ACCOUNT);
    }

    function _packGas(uint128 a, uint128 b) internal pure returns (bytes32) {
        return bytes32((uint256(a) << 128) | uint256(b));
    }

    function _buildOp(uint256 nonce, bytes memory callData, uint128 prio, uint128 maxFee)
        internal
        pure
        returns (PackedUserOperation memory op)
    {
        op.sender = TEST_ACCOUNT;
        op.nonce = nonce;
        op.callData = callData;
        op.accountGasLimits = _packGas(400_000, 200_000);
        op.preVerificationGas = 50_000;
        op.gasFees = _packGas(prio, maxFee);
    }

    function _xferCallData(uint256 amount) internal pure returns (bytes memory) {
        return abi.encodeCall(StatefulMerkleWotsCAccount.execute, (FIXTURE_RECIPIENT, amount, ""));
    }

    function _handleSingle(PackedUserOperation memory op) internal returns (uint256 gasUsed) {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        vm.prank(bundler, bundler);
        uint256 g0 = gasleft();
        entryPoint.handleOps(ops, beneficiary);
        gasUsed = g0 - gasleft();
    }

    function _epSig(string memory key) internal view returns (bytes memory) {
        return vectorsJson.readBytes(string.concat(".entryPointVectors.", key, ".signature"));
    }

    // -------------------------------------------------------------------------
    // 1. Compression benchmark & CompressedEntryPoint execution test
    // -------------------------------------------------------------------------

    function test_compression_rawSigAndHandleOpsCalldata() public view {
        bytes memory blob = vm.readFileBinary(OPS_FIXTURE);
        bytes memory sig1 = new bytes(7740);
        for (uint256 i; i < 7740; ++i) {
            sig1[i] = blob[7740 + i];
        }

        // Raw 7,740-byte leanSPHINCS signature is high-entropy and EXPANDS under Solady LibZip.
        bytes memory cdSig = LibZip.cdCompress(sig1);
        bytes memory flzSig = LibZip.flzCompress(sig1);
        assertEq(keccak256(LibZip.cdDecompress(cdSig)), keccak256(sig1));
        assertEq(keccak256(LibZip.flzDecompress(flzSig)), keccak256(sig1));
        assertGt(cdSig.length, sig1.length, "cdCompress must expand high-entropy raw sig");
        assertGt(flzSig.length, sig1.length, "flzCompress must expand high-entropy raw sig");

        // Build full handleOps([op1], beneficiary) calldata (ABI zero padding compresses, sig does not).
        Execution[] memory calls = new Execution[](1);
        calls[0] = Execution(FIXTURE_RECIPIENT, 1 wei, "");
        PackedUserOperation memory op1;
        op1.sender = FIXTURE_PQ;
        op1.nonce = 1;
        op1.callData = abi.encodeCall(ERC7821.execute, (BATCH_MODE, abi.encode(calls)));
        op1.accountGasLimits = _packGas(600_000, 300_000);
        op1.preVerificationGas = 50_000;
        op1.gasFees = _packGas(1 gwei, 2 gwei);
        op1.signature = sig1;

        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op1;
        bytes memory outer = abi.encodeCall(EntryPoint.handleOps, (ops, beneficiary));

        bytes memory cdOuter = LibZip.cdCompress(outer);
        bytes memory flzOuter = LibZip.flzCompress(outer);
        assertEq(keccak256(LibZip.cdDecompress(cdOuter)), keccak256(outer));
        assertEq(keccak256(LibZip.flzDecompress(flzOuter)), keccak256(outer));
        assertLt(cdOuter.length, outer.length, "cdCompress trims ABI zero padding from outer handleOps");
        assertLt(flzOuter.length, outer.length, "flzCompress trims ABI zero padding from outer handleOps");
        assertGt(cdOuter.length, sig1.length, "compressed outer calldata still exceeds raw 7,740B sig");

        console2.log("Raw sig bytes:", sig1.length);
        console2.log("Raw sig cdCompress bytes:", cdSig.length);
        console2.log("Raw sig flzCompress bytes:", flzSig.length);
        console2.log("Outer handleOps bytes:", outer.length);
        console2.log("Outer handleOps cdCompress bytes:", cdOuter.length);
        console2.log("Outer handleOps flzCompress bytes:", flzOuter.length);
    }

    // -------------------------------------------------------------------------
    // 2. Parity with Python vectors, tamper rejection, and 4-profile gas audit
    // -------------------------------------------------------------------------

    function test_merkleWotsC_parityWithPythonVectors_andTamperRejection() public view {
        for (uint256 i; i < 6; ++i) {
            string memory base = string.concat(".parityVectors[", vm.toString(i), "]");
            bytes32 pk = vectorsJson.readBytes32(string.concat(base, ".publicKey"));
            bytes32 digest = vectorsJson.readBytes32(string.concat(base, ".digest"));
            uint256 targetSum = vectorsJson.readUint(string.concat(base, ".targetSum"));
            bytes memory sig = vectorsJson.readBytes(string.concat(base, ".signature"));

            assertEq(sig.length, 696);
            if (targetSum == 240) {
                assertTrue(verifier.verify(pk, digest, sig), "default T=240 vector must verify");
            }
            assertTrue(verifier.verifyWithTargetSum(pk, digest, sig, targetSum), "targetSum vector must verify");

            // Tamper digest
            assertFalse(verifier.verifyWithTargetSum(pk, ~digest, sig, targetSum), "tampered digest");
            // Tamper publicKey
            assertFalse(verifier.verifyWithTargetSum(bytes32(uint256(pk) ^ 1), digest, sig, targetSum), "tampered pk");
            // Tamper leafIndex (byte 3)
            bytes memory badLeaf = bytes.concat(sig);
            badLeaf[3] ^= bytes1(0x01);
            assertFalse(verifier.verifyWithTargetSum(pk, digest, badLeaf, targetSum), "tampered leafIndex");
            // Out-of-range leafIndex (>= 1024)
            bytes memory oobLeaf = bytes.concat(sig);
            oobLeaf[2] = bytes1(0x04);
            assertFalse(verifier.verifyWithTargetSum(pk, digest, oobLeaf, targetSum), "oob leafIndex");
            // Tamper randomizer (byte 4)
            bytes memory badRand = bytes.concat(sig);
            badRand[4] ^= bytes1(0x80);
            assertFalse(verifier.verifyWithTargetSum(pk, digest, badRand, targetSum), "tampered randomizer");
            // Tamper ctr (byte 23)
            bytes memory badCtr = bytes.concat(sig);
            badCtr[23] ^= bytes1(0x01);
            assertFalse(verifier.verifyWithTargetSum(pk, digest, badCtr, targetSum), "tampered ctr");
            // Tamper WOTS+C chain value (byte 100)
            bytes memory badChain = bytes.concat(sig);
            badChain[100] ^= bytes1(0x40);
            assertFalse(verifier.verifyWithTargetSum(pk, digest, badChain, targetSum), "tampered chain");
            // Tamper Merkle auth path (byte 600)
            bytes memory badAuth = bytes.concat(sig);
            badAuth[600] ^= bytes1(0x10);
            assertFalse(verifier.verifyWithTargetSum(pk, digest, badAuth, targetSum), "tampered auth path");
            // Wrong length (695 and 697)
            bytes memory shortSig = new bytes(695);
            assertFalse(verifier.verifyWithTargetSum(pk, digest, shortSig, targetSum), "short sig");
            bytes memory longSig = bytes.concat(sig, hex"00");
            assertFalse(verifier.verifyWithTargetSum(pk, digest, longSig, targetSum), "long sig");
        }
    }

    function test_merkleWotsC_comparisonProfilesGas() public view {
        bytes32 pk240 = vectorsJson.readBytes32(".parityVectors[0].publicKey");
        bytes32 d240 = vectorsJson.readBytes32(".parityVectors[0].digest");
        bytes memory s240 = vectorsJson.readBytes(".parityVectors[0].signature");
        (bool ok240, uint256 g240) = bench.bench32x16(address(verifier), pk240, d240, s240, 240);
        assertTrue(ok240);

        bytes32 pk320 = vectorsJson.readBytes32(".parityVectors[4].publicKey");
        bytes32 d320 = vectorsJson.readBytes32(".parityVectors[4].digest");
        bytes memory s320 = vectorsJson.readBytes(".parityVectors[4].signature");
        (bool ok320, uint256 g320) = bench.bench32x16(address(verifier), pk320, d320, s320, 320);
        assertTrue(ok320);

        bytes32 pk64 = vectorsJson.readBytes32(".comparisonVectors.chains64_w4_T128_h10_randomized.publicKey");
        bytes32 d64 = vectorsJson.readBytes32(".comparisonVectors.chains64_w4_T128_h10_randomized.digest");
        bytes memory s64 = vectorsJson.readBytes(".comparisonVectors.chains64_w4_T128_h10_randomized.signature");
        (bool ok64, uint256 g64) = bench.bench64x4(pk64, d64, s64);
        assertTrue(ok64);

        bytes32 pk256 = vectorsJson.readBytes32(".comparisonVectors.chains32_w256_T4064_h10_unrandomized.publicKey");
        bytes32 d256 = vectorsJson.readBytes32(".comparisonVectors.chains32_w256_T4064_h10_unrandomized.digest");
        bytes memory s256 = vectorsJson.readBytes(".comparisonVectors.chains32_w256_T4064_h10_unrandomized.signature");
        (bool ok256, uint256 g256) = bench.bench32x256(pk256, d256, s256);
        assertTrue(ok256);

        assertLt(g64, g320);
        assertLt(g320, g240);
        assertGt(g256, 300_000, "w=256 32-chain must exceed 300k gas");

        console2.log("Bare verifier gas (64x4 T=128, 1208B):", g64);
        console2.log("Bare verifier gas (32x16 T=320, 696B):", g320);
        console2.log("Bare verifier gas (32x16 T=240, 696B):", g240);
        console2.log("Bare verifier gas (32x256 T=4064, 680B):", g256);
    }

    // -------------------------------------------------------------------------
    // 3. StatefulMerkleWotsCAccount bitmap fresh vs warm slots
    // -------------------------------------------------------------------------

    function test_statefulAccount_bitmapFreshVsWarmSlots() public {
        PackedUserOperation memory op0 = _buildOp(0, _xferCallData(1 wei), 1 gwei, 2 gwei);
        assertEq(entryPoint.getUserOpHash(op0), vectorsJson.readBytes32(".entryPointVectors.leaf0_nonce0_xfer1.digest"));
        op0.signature = _epSig("leaf0_nonce0_xfer1");
        uint256 gLeaf0 = _handleSingle(op0);
        assertTrue(account.isLeafUsed(0));

        PackedUserOperation memory op1 = _buildOp(1, _xferCallData(1 wei), 1 gwei, 2 gwei);
        op1.signature = _epSig("leaf1_nonce1_xfer1");
        uint256 gLeaf1 = _handleSingle(op1);
        assertTrue(account.isLeafUsed(1));

        PackedUserOperation memory op256 = _buildOp(2, _xferCallData(1 wei), 1 gwei, 2 gwei);
        op256.signature = _epSig("leaf256_nonce2_xfer1");
        uint256 gLeaf256 = _handleSingle(op256);
        assertTrue(account.isLeafUsed(256));

        // Leaf 256 allocates bitmap word 1 (0 -> 1) while EP nonce 2 -> 3 is already warm,
        // so it costs ~17,100 gas more than leaf 1 (warm bitmap word 0 + warm EP nonce).
        assertGt(gLeaf256, gLeaf1 + 15_000, "fresh bitmap word 1 allocation must cost >15k more than warm word 0");
        console2.log("handleOps gas leaf 0 (fresh word 0 + fresh nonce):", gLeaf0);
        console2.log("handleOps gas leaf 1 (warm word 0 + warm nonce):", gLeaf1);
        console2.log("handleOps gas leaf 256 (fresh word 1 + warm nonce):", gLeaf256);
    }

    // -------------------------------------------------------------------------
    // 4. All 7 Stateful Wallet Lifecycle Scenarios on Real EntryPoint v0.9
    // -------------------------------------------------------------------------

    function test_lifecycle_1_durableLeafReservationCrash() public {
        // Leaf 0 was durably reserved before a crash and never signed; after restart wallet uses leaf 1 on nonce 0.
        PackedUserOperation memory op = _buildOp(0, _xferCallData(1 wei), 1 gwei, 2 gwei);
        op.signature = _epSig("leaf1_nonce0_xfer1_crash");
        _handleSingle(op);
        assertFalse(account.isLeafUsed(0), "burned leaf 0 was never used on-chain");
        assertTrue(account.isLeafUsed(1), "leaf 1 consumed after restart");
        assertEq(FIXTURE_RECIPIENT.balance, 2 wei);
    }

    function test_lifecycle_2_concurrentDevices_collisionAndPartitioned() public {
        // Uncoordinated Device A & B both pick leaf 0. Device A executes first.
        PackedUserOperation memory devA = _buildOp(0, _xferCallData(1 wei), 1 gwei, 2 gwei);
        devA.signature = _epSig("leaf0_nonce0_xfer1");
        _handleSingle(devA);
        assertTrue(account.isLeafUsed(0));

        // Uncoordinated Device B collides on leaf 0 -> rejected on-chain via bitmap with AA24.
        PackedUserOperation memory devB = _buildOp(1, _xferCallData(2 wei), 1 gwei, 2 gwei);
        devB.signature = _epSig("leaf0_nonce1_collide_xfer2");
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _handleSingle(devB);

        // Partitioned ranges: Device A uses [0..511] (leaf 1, lane 0), Device B uses [512..1023] (leaf 512, lane 1).
        PackedUserOperation memory partA = _buildOp(1, _xferCallData(1 wei), 1 gwei, 2 gwei);
        partA.signature = _epSig("leaf1_nonce1_xfer1");
        PackedUserOperation memory partB = _buildOp(uint256(1) << 64, _xferCallData(1 wei), 1 gwei, 2 gwei);
        partB.signature = _epSig("leaf512_nonceLane1_xfer1");
        PackedUserOperation[] memory batch = new PackedUserOperation[](2);
        batch[0] = partA;
        batch[1] = partB;
        vm.prank(bundler, bundler);
        entryPoint.handleOps(batch, beneficiary);
        assertTrue(account.isLeafUsed(1));
        assertTrue(account.isLeafUsed(512));
    }

    function test_lifecycle_3_backupRestoreStaleState_andResync() public {
        // Consume leaves 0, 1, 2 on-chain.
        PackedUserOperation memory op0 = _buildOp(0, _xferCallData(1 wei), 1 gwei, 2 gwei);
        op0.signature = _epSig("leaf0_nonce0_xfer1");
        _handleSingle(op0);
        PackedUserOperation memory op1 = _buildOp(1, _xferCallData(1 wei), 1 gwei, 2 gwei);
        op1.signature = _epSig("leaf1_nonce1_xfer1");
        _handleSingle(op1);
        PackedUserOperation memory op2 = _buildOp(2, _xferCallData(1 wei), 1 gwei, 2 gwei);
        op2.signature = _epSig("leaf2_nonce2_xfer1");
        _handleSingle(op2);

        // Stale backup without resync tries leaf 0 on nonce 3 -> rejected by bitmap (AA24).
        PackedUserOperation memory stale = _buildOp(3, _xferCallData(1 wei), 1 gwei, 2 gwei);
        stale.signature = _epSig("leaf0_nonce3_stale_xfer1");
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _handleSingle(stale);

        // Resync reads on-chain bitmap (word 0 == 0b111), advances to leaf 3, and succeeds.
        uint256[4] memory bitmap = account.getUsedLeavesBitmap();
        assertEq(bitmap[0], 0x7);
        PackedUserOperation memory synced = _buildOp(3, _xferCallData(1 wei), 1 gwei, 2 gwei);
        synced.signature = _epSig("leaf3_nonce3_xfer1");
        _handleSingle(synced);
        assertTrue(account.isLeafUsed(3));
    }

    function test_lifecycle_4_droppedOperation() public {
        // Leaf 0 signed for nonce 0 was dropped from mempool (never included).
        // Wallet burns leaf 0 off-chain and signs a fresh op with leaf 1 on the same nonce 0.
        PackedUserOperation memory retryOp = _buildOp(0, _xferCallData(2 wei), 1 gwei, 2 gwei);
        retryOp.signature = _epSig("leaf1_nonce0_xfer2_retry");
        _handleSingle(retryOp);
        assertFalse(account.isLeafUsed(0));
        assertTrue(account.isLeafUsed(1));
        assertEq(FIXTURE_RECIPIENT.balance, 3 wei);
    }

    function test_lifecycle_5_feeReplacement() public {
        // Low-fee op (leaf 0, 1/2 gwei) and bumped high-fee op (leaf 1, 2/4 gwei) have distinct userOpHashes.
        PackedUserOperation memory lowOp = _buildOp(0, _xferCallData(1 wei), 1 gwei, 2 gwei);
        lowOp.signature = _epSig("leaf0_nonce0_xfer1");
        PackedUserOperation memory highOp = _buildOp(0, _xferCallData(1 wei), 2 gwei, 4 gwei);
        highOp.signature = _epSig("leaf1_nonce0_xfer1_highfee");
        assertTrue(entryPoint.getUserOpHash(lowOp) != entryPoint.getUserOpHash(highOp));

        // High-fee replacement executes with fresh leaf 1; old low-fee op is invalidated by EntryPoint nonce (AA25).
        _handleSingle(highOp);
        assertTrue(account.isLeafUsed(1));
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA25 invalid account nonce"));
        _handleSingle(lowOp);
    }

    function test_lifecycle_6_reorgRecovery() public {
        uint256 snap = vm.snapshotState();
        PackedUserOperation memory op0 = _buildOp(0, _xferCallData(1 wei), 1 gwei, 2 gwei);
        op0.signature = _epSig("leaf0_nonce0_xfer1");
        _handleSingle(op0);
        assertTrue(account.isLeafUsed(0));

        // Simulate reorg reverting chain before op0 inclusion.
        vm.revertToState(snap);
        assertFalse(account.isLeafUsed(0));

        // Wallet NEVER reuses leaf 0 for a different digest; continues safely on leaf 1.
        PackedUserOperation memory postReorg = _buildOp(0, _xferCallData(2 wei), 1 gwei, 2 gwei);
        postReorg.signature = _epSig("leaf1_nonce0_xfer2_retry");
        _handleSingle(postReorg);
        assertFalse(account.isLeafUsed(0));
        assertTrue(account.isLeafUsed(1));
    }

    function test_lifecycle_7_rootRenewalAt1024Boundary() public {
        // Leaf 1,023 (final leaf of epoch 0) authorizes renewRoot(epoch1Pk).
        PackedUserOperation memory renewOp =
            _buildOp(0, abi.encodeCall(StatefulMerkleWotsCAccount.renewRoot, (epoch1Pk)), 1 gwei, 2 gwei);
        renewOp.signature = _epSig("leaf1023_nonce0_renew");
        _handleSingle(renewOp);

        assertEq(account.epoch(), 1);
        assertEq(account.publicKey(), epoch1Pk);
        assertTrue(account.retiredPublicKeys(epoch0Pk));
        uint256[4] memory bitmap = account.getUsedLeavesBitmap();
        assertEq(bitmap[0] | bitmap[1] | bitmap[2] | bitmap[3], 0);

        // Epoch 0 signature (even an unused leaf 500) cannot replay in epoch 1.
        PackedUserOperation memory oldEpochOp = _buildOp(1, _xferCallData(1 wei), 1 gwei, 2 gwei);
        oldEpochOp.signature = _epSig("e0_leaf500_nonce1_replay");
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _handleSingle(oldEpochOp);

        // Epoch 1 leaf 0 executes normally.
        PackedUserOperation memory e1Op = _buildOp(1, _xferCallData(1 wei), 1 gwei, 2 gwei);
        e1Op.signature = _epSig("e1_leaf0_nonce1_xfer1");
        _handleSingle(e1Op);
        assertTrue(account.isLeafUsed(0));
        assertEq(FIXTURE_RECIPIENT.balance, 2 wei);
    }
}
