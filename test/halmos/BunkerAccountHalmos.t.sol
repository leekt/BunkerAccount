// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {AccountBase} from "../../src/AccountBase.sol";
import {BunkerAccount} from "../../src/BunkerAccount.sol";
import {MerkleBunkerAccount} from "../../src/MerkleBunkerAccount.sol";
import {PackedUserOperation} from "@openzeppelin/contracts/interfaces/IERC4337.sol";
import {Execution} from "@openzeppelin/contracts/interfaces/draft-IERC7579.sol";
import {ERC4337Utils} from "@openzeppelin/contracts/account/utils/ERC4337Utils.sol";
import {ERC7821} from "@openzeppelin/contracts/account/extensions/draft-ERC7821.sol";
import {IERC7913SignatureVerifier} from "@openzeppelin/contracts/interfaces/IERC7913.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";

interface IHalmosVm {
    function assume(bool condition) external pure;
    function prank(address msgSender) external;
    function startPrank(address msgSender) external;
    function stopPrank() external;
}

contract HalmosRejecting7913Verifier is IERC7913SignatureVerifier {
    function verify(bytes calldata, bytes32, bytes calldata) external pure returns (bytes4) {
        return bytes4(0xffffffff);
    }
}

/// @notice Halmos symbolic verification suite for `AccountBase`, `BunkerAccount`, and `MerkleBunkerAccount`.
/// @dev Run with: `halmos --contract BunkerAccountHalmosTest --solver-timeout-assertion 60000`
contract BunkerAccountHalmosTest {
    IHalmosVm constant vm = IHalmosVm(address(uint160(uint256(keccak256("hevm cheat code")))));
    address constant EP = address(ERC4337Utils.ENTRYPOINT_V09);
    bytes32 constant BATCH_MODE = 0x0100000000000000000000000000000000000000000000000000000000000000;
    bytes32 constant BATCH_OPDATA_MODE = 0x0100000000007821000100000000000000000000000000000000000000000000;
    uint256 constant KEY0 = 0xA11CE;

    BunkerAccount bunker;
    MerkleBunkerAccount merkle;
    HalmosRejecting7913Verifier rejectingVerifier;
    address constant SIGNER0 = address(0xa11ce);
    address constant EMERGENCY0 = address(0xe0001);

    function setUp() public {
        BunkerAccount bunkerImpl = new BunkerAccount();
        bunker = BunkerAccount(
            payable(new ERC1967Proxy(
                    address(bunkerImpl), abi.encodeCall(BunkerAccount.initialize, (SIGNER0, EMERGENCY0))
                ))
        );

        MerkleBunkerAccount merkleImpl = new MerkleBunkerAccount();
        merkle = MerkleBunkerAccount(
            payable(new ERC1967Proxy(
                    address(merkleImpl),
                    abi.encodeCall(MerkleBunkerAccount.initialize, (bytes32(uint256(1)), 1, 1, EMERGENCY0))
                ))
        );

        rejectingVerifier = new HalmosRejecting7913Verifier();
    }

    function _rotateCallData(address nextSigner) internal pure returns (bytes memory) {
        Execution[] memory empty = new Execution[](0);
        return abi.encodeCall(ERC7821.execute, (BATCH_OPDATA_MODE, abi.encode(empty, abi.encodePacked(nextSigner))));
    }

    function _emptyBatchCallData() internal pure returns (bytes memory) {
        return abi.encodeCall(ERC7821.execute, (BATCH_MODE, abi.encode(new Execution[](0))));
    }

    /// @dev 1. Any `userOp.callData` not starting with `ERC7821.execute.selector` ALWAYS reverts in `validateUserOp`.
    function check_validateUserOpRejectsNonExecuteSelector(bytes4 sel, bytes32 arg, uint256 nonce, bytes32 opHash)
        public
    {
        vm.assume(sel != ERC7821.execute.selector);

        PackedUserOperation memory op;
        op.sender = address(bunker);
        op.nonce = nonce;
        op.callData = abi.encodePacked(sel, arg);

        vm.prank(EP);
        (bool okBunker, bytes memory retBunker) =
            address(bunker).call(abi.encodeCall(bunker.validateUserOp, (op, opHash, 0)));
        assert(!okBunker);
        assert(bytes4(retBunker) == AccountBase.InvalidCallData.selector);

        op.sender = address(merkle);
        vm.prank(EP);
        (bool okMerkle, bytes memory retMerkle) =
            address(merkle).call(abi.encodeCall(merkle.validateUserOp, (op, opHash, 0)));
        assert(!okMerkle);
        assert(bytes4(retMerkle) == AccountBase.InvalidCallData.selector);
    }

    /// @dev 2. All admin functions are `onlySelf`: even EntryPoint (`EP`) or any external `caller != address(bunker)` reverts.
    function check_onlySelfBlocksExternalAndEntryPointOnAdminFunctions(
        address caller,
        bytes32 hash,
        uint48 validUntil,
        address newEmergency
    ) public {
        vm.assume(caller != address(bunker));

        vm.startPrank(caller);
        (bool ok1,) = address(bunker).call(abi.encodeCall(bunker.addSignedHash, (hash, validUntil)));
        (bool ok2,) = address(bunker).call(abi.encodeCall(bunker.removeSignedHash, (hash)));
        (bool ok3,) = address(bunker).call(abi.encodeCall(bunker.setEmergencySigner, (newEmergency)));
        (bool ok4,) = address(bunker)
            .call(
                abi.encodeCall(bunker.updatePostBunkerSigner, (abi.encodePacked(address(rejectingVerifier), hex"01")))
            );
        (bool ok5,) = address(bunker).call(abi.encodeCall(bunker.upgradeToAndCall, (address(bunker), "")));
        vm.stopPrank();

        assert(!ok1 && !ok2 && !ok3 && !ok4 && !ok5);
    }

    /// @dev 3. Ordinary Bunker rotation NEVER admits zero, current, bootstrap, or emergency signer.
    function check_bunkerRotationRejectsForbiddenSigners(uint8 which, uint256 nonce, bytes32 opHash) public {
        address forbidden;
        if (which == 0) forbidden = address(0);
        else if (which == 1) forbidden = bunker.signer();
        else if (which == 2) forbidden = bunker.bootstrapSigner();
        else forbidden = bunker.emergencySigner();

        PackedUserOperation memory op;
        op.sender = address(bunker);
        op.nonce = nonce;
        op.callData = _rotateCallData(forbidden);
        op.signature = new bytes(65);

        vm.prank(EP);
        (bool ok, bytes memory ret) = address(bunker).call(abi.encodeCall(bunker.validateUserOp, (op, opHash, 0)));
        assert(!ok);
        assert(bytes4(ret) == BunkerAccount.InvalidNewSigner.selector);
    }

    /// @dev 4. Ordinary Bunker rotation ALWAYS requires `nonce == (uint256(uint160(nextAddr)) << 64)` (incoming signer key, seq 0).
    function check_bunkerRotationRequiresIncomingSignerNonceSeqZero(address nextAddr, uint256 nonce, bytes32 opHash)
        public
    {
        vm.assume(nextAddr != address(0));
        vm.assume(nextAddr != SIGNER0);
        vm.assume(nextAddr != EMERGENCY0);
        vm.assume(nonce != (uint256(uint160(nextAddr)) << 64));

        PackedUserOperation memory op;
        op.sender = address(bunker);
        op.nonce = nonce;
        op.callData = _rotateCallData(nextAddr);
        op.signature = new bytes(65);

        vm.prank(EP);
        (bool ok, bytes memory ret) = address(bunker).call(abi.encodeCall(bunker.validateUserOp, (op, opHash, 0)));
        assert(!ok);
        assert(bytes4(ret) == BunkerAccount.InvalidNonce.selector);
    }

    /// @dev 5. Terminal migration nonce key is strictly disjoint from all 160-bit ECDSA signer addresses.
    function check_migrationNonceDisjointFromAllAddresses(address a) public view {
        assert(uint192(uint160(a)) != bunker.MIGRATION_NONCE_KEY());
    }

    /// @dev 6. Any `opData` shorter than 20 bytes reverts `InvalidNextAuth` in Bunker Mode.
    function check_bunkerShortOpDataAlwaysReverts(uint8 shortCase, uint256 nonce, bytes32 opHash) public {
        bytes memory shortOp;
        if (shortCase == 0) shortOp = "";
        else if (shortCase == 1) shortOp = hex"ab";
        else shortOp = new bytes(19);

        PackedUserOperation memory op;
        op.sender = address(bunker);
        op.nonce = nonce;
        op.callData = abi.encodeCall(ERC7821.execute, (BATCH_OPDATA_MODE, abi.encode(new Execution[](0), shortOp)));
        op.signature = new bytes(65);

        vm.prank(EP);
        (bool ok, bytes memory ret) = address(bunker).call(abi.encodeCall(bunker.validateUserOp, (op, opHash, 0)));
        assert(!ok);
        assert(bytes4(ret) == BunkerAccount.InvalidNextAuth.selector);
    }

    /// @dev 7. If `validateUserOp` returns `SIG_VALIDATION_FAILED`, Bunker authentication storage is never mutated.
    function check_invalidSigNeverMutatesBunkerAuthState(address nextAddr, bytes32 opHash) public {
        vm.assume(nextAddr != address(0));
        vm.assume(nextAddr != SIGNER0);
        vm.assume(nextAddr != EMERGENCY0);

        PackedUserOperation memory op;
        op.sender = address(bunker);
        op.nonce = uint256(uint160(nextAddr)) << 64;
        op.callData = _rotateCallData(nextAddr);
        // Malformed 32-byte signature is guaranteed invalid without symbolic ecrecover branching
        op.signature = new bytes(32);

        vm.prank(EP);
        uint256 res = bunker.validateUserOp(op, opHash, 0);
        assert(res == ERC4337Utils.SIG_VALIDATION_FAILED);
        assert(bunker.signer() == SIGNER0);
        assert(bunker.emergencySigner() == EMERGENCY0);
        assert(bunker.postBunkerSigner().length == 0);
    }

    /// @dev 8. In Bunker Mode, ERC-1271 rejects any off-chain signature for any unapproved hash.
    function check_bunkerERC1271RejectsOffchainSignatures(bytes32 hash, bytes32 word0, bytes32 word1, bytes1 v)
        public
        view
    {
        bytes memory sig = abi.encodePacked(word0, word1, v);
        assert(bunker.isValidSignature(hash, sig) == bytes4(0xffffffff));
        assert(merkle.isValidSignature(hash, sig) == bytes4(0xffffffff));
    }

    /// @dev 9. EIP-7702 front-running guard: once code is present on an account, external `initialize` ALWAYS reverts.
    function check_initializeBlocksExternalFrontRunning(address attacker, address newSigner) public {
        vm.assume(attacker != address(bunker));
        vm.prank(attacker);
        (bool ok,) = address(bunker).call(abi.encodeCall(bunker.initialize, (newSigner, address(0))));
        assert(!ok);
    }

    /// @dev 10. Post-migration (`AuthMode.ERC7913`) permanently disables Bunker ECDSA recovery and clears ECDSA keys.
    function check_postBunkerDisablesEmergencyAndClearsBunkerSigners(
        address attacker,
        address newSigner,
        bytes32 opHash
    ) public {
        bytes memory cred = abi.encodePacked(address(rejectingVerifier), hex"aabb");
        vm.prank(EMERGENCY0);
        merkle.recoverToERC7913(cred);

        assert(merkle.authMode() == AccountBase.AuthMode.ERC7913);
        assert(merkle.merkleRoot() == bytes32(0));
        assert(merkle.emergencySigner() == address(0));

        // Any subsequent emergency recovery attempt reverts
        vm.prank(attacker);
        (bool okRec,) = address(merkle).call(abi.encodeCall(merkle.recover, (bytes32(uint256(1)), 1, 1, address(0))));
        assert(!okRec);

        // With rejecting verifier, any post-migration UserOp fails validation
        PackedUserOperation memory op;
        op.sender = address(merkle);
        op.nonce = 0;
        op.callData = _emptyBatchCallData();
        op.signature = abi.encodePacked(newSigner);

        vm.prank(EP);
        uint256 res = merkle.validateUserOp(op, opHash, 0);
        assert(res == ERC4337Utils.SIG_VALIDATION_FAILED);
    }
}
