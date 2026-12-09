// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {AccountBase} from "../../src/AccountBase.sol";
import {BunkerAccount} from "../../src/BunkerAccount.sol";
import {MerkleBunkerAccount} from "../../src/MerkleBunkerAccount.sol";
import {MigrationValidator} from "../../src/modules/MigrationValidator.sol";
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
    bytes32 constant BATCH_OPDATA_MODE = 0x0100000000007821000200000000000000000000000000000000000000000000;
    uint256 constant KEY0 = 0xA11CE;

    BunkerAccount bunker;
    MerkleBunkerAccount merkle;
    MigrationValidator migrationValidator;
    HalmosRejecting7913Verifier rejectingVerifier;
    address constant SIGNER0 = address(0xa11ce);
    address constant SIGNER1 = address(0xe0001);
    address constant HOST_ACCOUNT = address(0x7579a0);

    function setUp() public {
        BunkerAccount bunkerImpl = new BunkerAccount();
        bunker = BunkerAccount(
            payable(new ERC1967Proxy(address(bunkerImpl), abi.encodeCall(BunkerAccount.initialize, (SIGNER0, SIGNER1))))
        );

        MerkleBunkerAccount merkleImpl = new MerkleBunkerAccount();
        merkle = MerkleBunkerAccount(
            payable(new ERC1967Proxy(
                    address(merkleImpl),
                    abi.encodeCall(MerkleBunkerAccount.initialize, (bytes32(uint256(1)), 1, 1, SIGNER1))
                ))
        );

        migrationValidator = new MigrationValidator();
        vm.prank(HOST_ACCOUNT);
        migrationValidator.onInstall(abi.encodePacked(SIGNER0));

        rejectingVerifier = new HalmosRejecting7913Verifier();
    }

    function _emptyBatchCallData() internal pure returns (bytes memory) {
        return abi.encodeCall(ERC7821.execute, (BATCH_MODE, abi.encode(new Execution[](0))));
    }

    function _batchOpDataCallData(Execution[] memory calls, bytes memory opData) internal pure returns (bytes memory) {
        return abi.encodeCall(ERC7821.execute, (BATCH_OPDATA_MODE, abi.encode(calls, opData)));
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
        address newSigner
    ) public {
        vm.assume(caller != address(bunker));

        vm.startPrank(caller);
        (bool ok1,) = address(bunker).call(abi.encodeCall(bunker.addSignedHash, (hash, validUntil)));
        (bool ok2,) = address(bunker).call(abi.encodeCall(bunker.removeSignedHash, (hash)));
        (bool ok3,) = address(bunker).call(abi.encodeCall(bunker.setSigner, (1, newSigner)));
        (bool ok4,) = address(bunker)
            .call(
                abi.encodeCall(bunker.updatePostBunkerSigner, (abi.encodePacked(address(rejectingVerifier), hex"01")))
            );
        (bool ok5,) = address(bunker).call(abi.encodeCall(bunker.upgradeToAndCall, (address(bunker), "")));
        vm.stopPrank();

        assert(!ok1 && !ok2 && !ok3 && !ok4 && !ok5);
    }

    /// @dev 3. Ordinary Bunker rotation NEVER admits zero, active slot 0, or active slot 1 (encoded in `opData`).
    function check_bunkerRotationRejectsForbiddenSigners(uint8 which, uint8 slotChoice, bytes32 opHash) public {
        address signingAddr = (slotChoice & 1) == 0 ? SIGNER0 : SIGNER1;
        address forbidden;
        if (which == 0) forbidden = address(0);
        else if (which == 1) forbidden = bunker.signer0();
        else forbidden = bunker.signer1();

        PackedUserOperation memory op;
        op.sender = address(bunker);
        op.nonce = uint256(uint160(signingAddr)) << 64;
        op.callData = _batchOpDataCallData(new Execution[](0), abi.encodePacked(forbidden));
        op.signature = new bytes(65);

        vm.prank(EP);
        (bool ok, bytes memory ret) = address(bunker).call(abi.encodeCall(bunker.validateUserOp, (op, opHash, 0)));
        assert(!ok);
        assert(bytes4(ret) == BunkerAccount.InvalidNewSigner.selector);
    }

    /// @dev 4. Bunker validation ALWAYS requires `seq == 0` and clean high 32 bits in `userOp.nonce` (no mode bits).
    function check_bunkerRequiresSigningAddressNonceSeqZero(address nextAddr, uint256 nonce, bytes32 opHash) public {
        vm.assume((nonce >> 224) != 0 || uint64(nonce) != 0);

        PackedUserOperation memory op;
        op.sender = address(bunker);
        op.nonce = nonce;
        op.callData = _batchOpDataCallData(new Execution[](0), abi.encodePacked(nextAddr));
        op.signature = new bytes(65);

        vm.prank(EP);
        (bool ok, bytes memory ret) = address(bunker).call(abi.encodeCall(bunker.validateUserOp, (op, opHash, 0)));
        assert(!ok);
        assert(bytes4(ret) == BunkerAccount.InvalidNonce.selector);
    }

    /// @dev 5. Any unregistered signing address in `userOp.nonce` ALWAYS returns `SIG_VALIDATION_FAILED` without mutating state.
    function check_unregisteredNonceSignerAlwaysFails(address rogue, address nextAddr, bytes32 opHash) public {
        vm.assume(rogue != SIGNER0 && rogue != SIGNER1);

        PackedUserOperation memory op;
        op.sender = address(bunker);
        op.nonce = uint256(uint160(rogue)) << 64;
        op.callData = _batchOpDataCallData(new Execution[](0), abi.encodePacked(nextAddr));
        op.signature = new bytes(65);

        vm.prank(EP);
        uint256 res = bunker.validateUserOp(op, opHash, 0);
        assert(res == ERC4337Utils.SIG_VALIDATION_FAILED);
        assert(bunker.signer0() == SIGNER0);
        assert(bunker.signer1() == SIGNER1);
    }

    /// @dev 6. Any `signature` whose length != 65 (including trailing suffix!) ALWAYS returns `SIG_VALIDATION_FAILED` without mutating state.
    function check_bunkerNon65ByteSignatureAlwaysFails(
        uint8 lenCase,
        uint8 slotChoice,
        address nextAddr,
        bytes32 opHash
    ) public {
        vm.assume(nextAddr != address(0));
        vm.assume(nextAddr != SIGNER0);
        vm.assume(nextAddr != SIGNER1);

        address signingAddr = (slotChoice & 1) == 0 ? SIGNER0 : SIGNER1;
        bytes memory badSig;
        if (lenCase == 0) badSig = "";
        else if (lenCase == 1) badSig = new bytes(64);
        else badSig = new bytes(85);

        PackedUserOperation memory op;
        op.sender = address(bunker);
        op.nonce = uint256(uint160(signingAddr)) << 64;
        op.callData = _batchOpDataCallData(new Execution[](0), abi.encodePacked(nextAddr));
        op.signature = badSig;

        vm.prank(EP);
        uint256 res = bunker.validateUserOp(op, opHash, 0);
        assert(res == ERC4337Utils.SIG_VALIDATION_FAILED);
        assert(bunker.signer0() == SIGNER0);
        assert(bunker.signer1() == SIGNER1);
    }

    /// @dev 7. If `validateUserOp` returns `SIG_VALIDATION_FAILED`, Bunker authentication storage is never mutated.
    function check_invalidSigNeverMutatesBunkerAuthState(uint8 slotChoice, address nextAddr, bytes32 opHash) public {
        vm.assume(nextAddr != address(0));
        vm.assume(nextAddr != SIGNER0);
        vm.assume(nextAddr != SIGNER1);

        address signingAddr = (slotChoice & 1) == 0 ? SIGNER0 : SIGNER1;

        PackedUserOperation memory op;
        op.sender = address(bunker);
        op.nonce = uint256(uint160(signingAddr)) << 64;
        op.callData = _batchOpDataCallData(new Execution[](0), abi.encodePacked(nextAddr));
        // Zero 65-byte ECDSA signature (invalid v=0) is guaranteed invalid without symbolic ecrecover branching
        op.signature = new bytes(65);

        vm.prank(EP);
        uint256 res = bunker.validateUserOp(op, opHash, 0);
        assert(res == ERC4337Utils.SIG_VALIDATION_FAILED);
        assert(bunker.signer0() == SIGNER0);
        assert(bunker.signer1() == SIGNER1);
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
        vm.prank(SIGNER1);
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

    /// @dev 11. MigrationValidator Bunker mode rejects missing/plain-BATCH or `<20B` opData with `InvalidNextAuth`.
    function check_migrationValidatorMissingOrShortOpDataAlwaysReverts(uint8 badCase, uint256 nonce, bytes32 opHash)
        public
    {
        bytes memory badCd;
        if (badCase == 0) badCd = _emptyBatchCallData();
        else if (badCase == 1) badCd = _batchOpDataCallData(new Execution[](0), "");
        else badCd = _batchOpDataCallData(new Execution[](0), new bytes(19));

        PackedUserOperation memory op;
        op.sender = HOST_ACCOUNT;
        op.nonce = nonce;
        op.callData = badCd;
        op.signature = new bytes(65);

        vm.prank(HOST_ACCOUNT);
        (bool ok, bytes memory ret) =
            address(migrationValidator).call(abi.encodeCall(migrationValidator.validateUserOp, (op, opHash)));
        assert(!ok);
        assert(bytes4(ret) == MigrationValidator.InvalidNextAuth.selector);
    }

    /// @dev 12. MigrationValidator terminal Bunker->ERC-7913 migration rejects any coupled application call in `calls`.
    function check_migrationValidatorRejectsCoupledMigrationCallData(address target, uint256 value, bytes32 opHash)
        public
    {
        Execution[] memory calls = new Execution[](1);
        calls[0] = Execution(target, value, "");

        PackedUserOperation memory op;
        op.sender = HOST_ACCOUNT;
        op.callData = _batchOpDataCallData(calls, abi.encodePacked(address(rejectingVerifier), hex"01"));
        op.signature = new bytes(65);

        vm.prank(HOST_ACCOUNT);
        (bool ok, bytes memory ret) =
            address(migrationValidator).call(abi.encodeCall(migrationValidator.validateUserOp, (op, opHash)));
        assert(!ok);
        assert(bytes4(ret) == MigrationValidator.InvalidMigrationCallData.selector);
    }

    /// @dev 13. MigrationValidator in Bunker mode rejects any off-chain ERC-1271 signature for an unapproved hash.
    function check_migrationValidatorBunkerERC1271RejectsOffchainSignatures(
        address requester,
        bytes32 hash,
        bytes32 word0,
        bytes32 word1,
        bytes1 v
    ) public {
        bytes memory sig = abi.encodePacked(word0, word1, v);
        vm.prank(HOST_ACCOUNT);
        assert(migrationValidator.isValidSignatureWithSender(requester, hash, sig) == bytes4(0xffffffff));
    }
}
