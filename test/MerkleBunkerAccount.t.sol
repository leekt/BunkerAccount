// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test, console2} from "forge-std/Test.sol";
import {AccountBase} from "../src/AccountBase.sol";
import {MerkleBunkerAccount, MERKLE_BUNKER_ACCOUNT_STORAGE_SLOT} from "../src/MerkleBunkerAccount.sol";
import {EntryPoint} from "account-abstraction-0.9.0/contracts/core/EntryPoint.sol";
import {IEntryPoint} from "account-abstraction-0.9.0/contracts/interfaces/IEntryPoint.sol";
import {PackedUserOperation as EPUserOp} from "account-abstraction-0.9.0/contracts/interfaces/PackedUserOperation.sol";
import {Account as OZAccount} from "@openzeppelin/contracts/account/Account.sol";
import {IERC7913SignatureVerifier} from "@openzeppelin/contracts/interfaces/IERC7913.sol";
import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {Execution} from "@openzeppelin/contracts/interfaces/draft-IERC7579.sol";
import {ERC4337Utils} from "@openzeppelin/contracts/account/utils/ERC4337Utils.sol";
import {ERC7821} from "@openzeppelin/contracts/account/extensions/draft-ERC7821.sol";
import {Initializable} from "@openzeppelin/contracts/proxy/utils/Initializable.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";

contract MerkleMock7913Verifier is IERC7913SignatureVerifier {
    function verify(bytes calldata key, bytes32 hash, bytes calldata sig) external pure returns (bytes4) {
        if (key.length == 0) return bytes4(0xffffffff);
        return keccak256(abi.encode(key, hash)) == keccak256(sig)
            ? IERC7913SignatureVerifier.verify.selector
            : bytes4(0xffffffff);
    }
}

/// @dev Unit + real EntryPoint v0.9 integration tests and gas benchmarks for `MerkleBunkerAccount`.
contract MerkleBunkerAccountTest is Test {
    bytes32 private constant BATCH_MODE = 0x0100000000000000000000000000000000000000000000000000000000000000;

    EntryPoint entryPoint;
    MerkleBunkerAccount impl;
    address payable beneficiary = payable(makeAddr("beneficiary"));
    address bundler = makeAddr("bundler");
    address emergency0 = makeAddr("emergency0");

    function setUp() public {
        deployCodeTo(
            "dependencies/account-abstraction-0.9.0/contracts/core/EntryPoint.sol:EntryPoint",
            address(ERC4337Utils.ENTRYPOINT_V09)
        );
        entryPoint = EntryPoint(payable(address(ERC4337Utils.ENTRYPOINT_V09)));
        impl = new MerkleBunkerAccount();
    }

    function _hashPair(bytes32 left, bytes32 right) internal pure returns (bytes32 result) {
        assembly ("memory-safe") {
            mstore(0x00, left)
            mstore(0x20, right)
            result := keccak256(0x00, 0x40)
        }
    }

    function _keyFor(uint256 epoch, uint256 index) internal pure returns (uint256) {
        return uint256(keccak256(abi.encode("merkle-key", epoch, index)));
    }

    function _computeLeaf(address acc, uint64 leafIndex, address signer) internal view returns (bytes32) {
        return keccak256(abi.encode(impl.LEAF_DOMAIN(), acc, block.chainid, leafIndex, signer));
    }

    /// @dev Builds a full binary Merkle tree of `1 << depth` leaves for `acc` under deterministic `epoch`.
    function _buildTree(address acc, uint256 epoch, uint8 depth, uint64 count)
        internal
        view
        returns (bytes32 root, bytes32[] memory leaves)
    {
        uint256 size = uint256(1) << depth;
        leaves = new bytes32[](size);
        for (uint256 i; i < count; ++i) {
            leaves[i] = _computeLeaf(acc, uint64(i), vm.addr(_keyFor(epoch, i)));
        }
        bytes32[] memory level = leaves;
        for (uint256 d; d < depth; ++d) {
            uint256 nextLen = level.length >> 1;
            bytes32[] memory next = new bytes32[](nextLen);
            for (uint256 i; i < nextLen; ++i) {
                next[i] = _hashPair(level[i << 1], level[(i << 1) | 1]);
            }
            level = next;
        }
        root = level[0];
    }

    function _proofFor(bytes32[] memory leaves, uint8 depth, uint64 leafIndex)
        internal
        pure
        returns (bytes memory packedProof)
    {
        bytes32[] memory level = leaves;
        uint256 idx = leafIndex;
        packedProof = new bytes(uint256(depth) << 5);
        for (uint256 d; d < depth; ++d) {
            bytes32 sibling = level[idx ^ 1];
            assembly ("memory-safe") {
                mstore(add(add(packedProof, 32), shl(5, d)), sibling)
            }
            uint256 nextLen = level.length >> 1;
            bytes32[] memory next = new bytes32[](nextLen);
            for (uint256 i; i < nextLen; ++i) {
                next[i] = _hashPair(level[i << 1], level[(i << 1) | 1]);
            }
            level = next;
            idx >>= 1;
        }
    }

    function _deployMerkleAccount(uint256 epoch, uint8 depth, uint64 count, address emergency)
        internal
        returns (MerkleBunkerAccount acc, bytes32 root, bytes32[] memory leaves)
    {
        // Precompute the next CREATE proxy address so domain-separated leaves bind to `address(acc)` atomically
        address predicted = vm.computeCreateAddress(address(this), vm.getNonce(address(this)));
        (root, leaves) = _buildTree(predicted, epoch, depth, count);
        acc = MerkleBunkerAccount(
            payable(new ERC1967Proxy(
                    address(impl), abi.encodeCall(MerkleBunkerAccount.initialize, (root, depth, count, emergency))
                ))
        );
        assertEq(address(acc), predicted);
        vm.deal(address(acc), 5 ether);
        entryPoint.depositTo{value: 1 ether}(address(acc));
    }

    function _packGas(uint128 a, uint128 b) internal pure returns (bytes32) {
        return bytes32((uint256(a) << 128) | uint256(b));
    }

    function _singleCall(address target, uint256 value, bytes memory data)
        internal
        pure
        returns (Execution[] memory calls)
    {
        calls = new Execution[](1);
        calls[0] = Execution(target, value, data);
    }

    function _batchCallData(Execution[] memory calls) internal pure returns (bytes memory) {
        return abi.encodeCall(ERC7821.execute, (BATCH_MODE, abi.encode(calls)));
    }

    function _signMerkleOp(
        MerkleBunkerAccount acc,
        uint256 epoch,
        uint8 depth,
        bytes32[] memory leaves,
        uint64 leafIndex,
        bytes memory callData
    ) internal view returns (EPUserOp memory op) {
        op.sender = address(acc);
        op.nonce = entryPoint.getNonce(address(acc), 0);
        op.callData = callData;
        op.accountGasLimits = _packGas(500_000, 300_000);
        op.preVerificationGas = 50_000;
        op.gasFees = _packGas(1 gwei, 2 gwei);

        bytes32 opHash = entryPoint.getUserOpHash(op);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(_keyFor(epoch, leafIndex), opHash);
        op.signature = abi.encodePacked(r, s, v, _proofFor(leaves, depth, leafIndex));
    }

    function _handleSingle(EPUserOp memory op) internal returns (uint256 gasUsed) {
        EPUserOp[] memory ops = new EPUserOp[](1);
        ops[0] = op;
        vm.prank(bundler, bundler);
        uint256 g0 = gasleft();
        entryPoint.handleOps(ops, beneficiary);
        gasUsed = g0 - gasleft();
    }

    function test_storageSlotMatchesERC7201() public pure {
        bytes32 expected = keccak256(abi.encode(uint256(keccak256("bunker.storage.MerkleBunkerAccount")) - 1))
            & ~bytes32(uint256(0xff));
        assertEq(MERKLE_BUNKER_ACCOUNT_STORAGE_SLOT, expected);
    }

    function test_initializeGuardAndValidation() public {
        vm.expectRevert(Initializable.InvalidInitialization.selector);
        impl.initialize(bytes32(uint256(1)), 2, 4, address(0));

        // EIP-7702 front-running guard
        address delegatedEoa = makeAddr("delegatedEoa");
        vm.etch(delegatedEoa, address(impl).code);
        MerkleBunkerAccount uninit = MerkleBunkerAccount(payable(delegatedEoa));
        address attacker = makeAddr("attacker");
        vm.prank(attacker);
        vm.expectRevert(abi.encodeWithSelector(OZAccount.AccountUnauthorized.selector, attacker));
        uninit.initialize(bytes32(uint256(1)), 2, 4, address(0));

        // Invalid tree params revert
        vm.startPrank(address(uninit));
        vm.expectRevert(MerkleBunkerAccount.InvalidMerkleTree.selector);
        uninit.initialize(bytes32(0), 2, 4, address(0));
        vm.expectRevert(MerkleBunkerAccount.InvalidMerkleTree.selector);
        uninit.initialize(bytes32(uint256(1)), 33, 4, address(0));
        vm.expectRevert(MerkleBunkerAccount.InvalidMerkleTree.selector);
        uninit.initialize(bytes32(uint256(1)), 2, 0, address(0));
        vm.expectRevert(MerkleBunkerAccount.InvalidMerkleTree.selector);
        uninit.initialize(bytes32(uint256(1)), 2, 5, address(0));
        vm.stopPrank();
    }

    function test_sequentialOneTimeSpendAndExhaustion() public {
        (MerkleBunkerAccount acc,, bytes32[] memory leaves0) = _deployMerkleAccount(1, 2, 3, emergency0);
        address recipient = makeAddr("recipient");

        // Primary ERC-1271 rejects off-chain ECDSA signatures (approved-hash-only)
        {
            bytes32 msgHash = keccak256("offchain-msg");
            (uint8 v, bytes32 r, bytes32 s) = vm.sign(_keyFor(1, 0), msgHash);
            assertEq(acc.isValidSignature(msgHash, abi.encodePacked(r, s, v)), bytes4(0xffffffff));
        }

        // Out-of-order leaf #1 fails AA24 while nextLeafIndex == 0
        {
            EPUserOp memory wrongOrder =
                _signMerkleOp(acc, 1, 2, leaves0, 1, _batchCallData(_singleCall(recipient, 0.1 ether, "")));
            vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
            _handleSingle(wrongOrder);
            assertEq(acc.nextLeafIndex(), 0);
        }

        // Leaf #0 succeeds and increments nextLeafIndex -> 1
        _handleSingle(_signMerkleOp(acc, 1, 2, leaves0, 0, _batchCallData(_singleCall(recipient, 0.1 ether, ""))));
        assertEq(acc.nextLeafIndex(), 1);
        assertEq(recipient.balance, 0.1 ether);

        // Replaying leaf #0 fails AA24
        {
            EPUserOp memory replay0 =
                _signMerkleOp(acc, 1, 2, leaves0, 0, _batchCallData(_singleCall(recipient, 0.1 ether, "")));
            vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
            _handleSingle(replay0);
        }

        // Spend leaf #1 and leaf #2 (tree count = 3 -> exhausted)
        _handleSingle(_signMerkleOp(acc, 1, 2, leaves0, 1, _batchCallData(_singleCall(recipient, 0.1 ether, ""))));
        _handleSingle(_signMerkleOp(acc, 1, 2, leaves0, 2, _batchCallData(_singleCall(recipient, 0.1 ether, ""))));
        assertEq(acc.nextLeafIndex(), 3);

        // Exhausted tree reverts MerkleTreeExhausted
        EPUserOp memory exhausted = _signMerkleOp(acc, 1, 2, leaves0, 2, _batchCallData(new Execution[](0)));
        vm.expectRevert(
            abi.encodeWithSelector(
                IEntryPoint.FailedOpWithRevert.selector,
                0,
                "AA23 reverted",
                abi.encodeWithSelector(MerkleBunkerAccount.MerkleTreeExhausted.selector)
            )
        );
        _handleSingle(exhausted);
    }

    function test_emergencyRecoveryRootReplenishmentAndERC7913Migration() public {
        (MerkleBunkerAccount acc,,) = _deployMerkleAccount(1, 2, 3, emergency0);
        address recipient = makeAddr("recipient");

        // Bundler-free emergency recovery installs fresh epoch-2 tree and rotates emergency key
        address emergency1 = makeAddr("emergency1");
        (bytes32 root2, bytes32[] memory leaves2) = _buildTree(address(acc), 2, 2, 4);
        vm.prank(emergency0);
        acc.recover(root2, 2, 4, emergency1);

        assertEq(acc.merkleRoot(), root2);
        assertEq(acc.nextLeafIndex(), 0);
        assertEq(acc.emergencySigner(), emergency1);

        // Leaf #0 of epoch 2 replenishes root via updateMerkleRoot (onlySelf via execute)
        (bytes32 root3, bytes32[] memory leaves3) = _buildTree(address(acc), 3, 2, 4);
        bytes memory updateCd =
            _batchCallData(_singleCall(address(acc), 0, abi.encodeCall(acc.updateMerkleRoot, (root3, 2, 4))));
        _handleSingle(_signMerkleOp(acc, 2, 2, leaves2, 0, updateCd));
        assertEq(acc.merkleRoot(), root3);
        assertEq(acc.nextLeafIndex(), 0);

        // Leaf #0 of epoch 3 migrates permanently to AuthMode.ERC7913
        MerkleMock7913Verifier verifier = new MerkleMock7913Verifier();
        bytes memory key = hex"deadbeef";
        bytes memory cred = abi.encodePacked(address(verifier), key);
        bytes memory migCd = _batchCallData(_singleCall(address(acc), 0, abi.encodeCall(acc.migrateToERC7913, (cred))));
        _handleSingle(_signMerkleOp(acc, 3, 2, leaves3, 0, migCd));

        assertEq(uint8(acc.authMode()), uint8(AccountBase.AuthMode.ERC7913));
        assertEq(acc.merkleRoot(), bytes32(0));
        assertEq(acc.emergencySigner(), address(0));
        assertEq(acc.postBunkerSigner(), cred);

        // Post-migration op authorized exclusively by ERC-7913 verifier
        EPUserOp memory pbOp;
        pbOp.sender = address(acc);
        pbOp.nonce = entryPoint.getNonce(address(acc), 0);
        pbOp.callData = _batchCallData(_singleCall(recipient, 0.2 ether, ""));
        pbOp.accountGasLimits = _packGas(500_000, 300_000);
        pbOp.preVerificationGas = 50_000;
        pbOp.gasFees = _packGas(1 gwei, 2 gwei);
        pbOp.signature = abi.encode(key, entryPoint.getUserOpHash(pbOp));
        _handleSingle(pbOp);
        assertEq(recipient.balance, 0.2 ether);
    }

    // Steady-state EntryPoint v0.9 gas benchmark for a 1,024-key (depth 10) MerkleBunkerAccount (0 new state slots/tx).
    function test_gasBenchmark_merkleBunkerDepth10() public {
        (MerkleBunkerAccount acc,, bytes32[] memory leaves) = _deployMerkleAccount(42, 10, 1024, emergency0);
        address recipient = makeAddr("benchRecipient");
        vm.deal(recipient, 1 wei);

        bytes memory xfer1Wei = _batchCallData(_singleCall(recipient, 1 wei, ""));
        // Warm-up leaf #0 (EntryPoint nonce 0 -> 1, nextLeafIndex 0 -> 1)
        _handleSingle(_signMerkleOp(acc, 42, 10, leaves, 0, xfer1Wei));
        // Steady-state leaf #1 (warm EntryPoint nonce 1 -> 2, warm nextLeafIndex 1 -> 2, 0 cold slots)
        uint256 merkleGas = _handleSingle(_signMerkleOp(acc, 42, 10, leaves, 1, xfer1Wei));

        console2.log("handleOps gas - MerkleBunkerAccount (depth 10 / 1024 keys, 0 new slots):", merkleGas);
        assertEq(acc.nextLeafIndex(), 2);
        assertEq(recipient.balance, 3 wei);
    }
}
