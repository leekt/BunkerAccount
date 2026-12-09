// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test, console2} from "forge-std/Test.sol";
import {AccountBase} from "../src/AccountBase.sol";
import {BunkerAccount} from "../src/BunkerAccount.sol";
import {EntryPoint} from "account-abstraction-0.9.0/contracts/core/EntryPoint.sol";
import {IEntryPoint} from "account-abstraction-0.9.0/contracts/interfaces/IEntryPoint.sol";
import {PackedUserOperation as EPUserOp} from "account-abstraction-0.9.0/contracts/interfaces/PackedUserOperation.sol";
import {Account as OZAccount} from "@openzeppelin/contracts/account/Account.sol";
import {PackedUserOperation as OZUserOp} from "@openzeppelin/contracts/interfaces/IERC4337.sol";
import {IERC7913SignatureVerifier} from "@openzeppelin/contracts/interfaces/IERC7913.sol";
import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {Execution} from "@openzeppelin/contracts/interfaces/draft-IERC7579.sol";
import {ERC4337Utils} from "@openzeppelin/contracts/account/utils/ERC4337Utils.sol";
import {ERC7821} from "@openzeppelin/contracts/account/extensions/draft-ERC7821.sol";
import {ERC7579Utils} from "@openzeppelin/contracts/account/utils/draft-ERC7579Utils.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {Address} from "@openzeppelin/contracts/utils/Address.sol";
import {Initializable} from "@openzeppelin/contracts/proxy/utils/Initializable.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";

contract Mock7913Verifier is IERC7913SignatureVerifier {
    function verify(bytes calldata key, bytes32 hash, bytes calldata sig) external pure returns (bytes4) {
        if (key.length == 0) return bytes4(0xffffffff);
        return keccak256(abi.encode(key, hash)) == keccak256(sig)
            ? IERC7913SignatureVerifier.verify.selector
            : bytes4(0xffffffff);
    }
}

contract WrongMagic7913Verifier is IERC7913SignatureVerifier {
    function verify(bytes calldata, bytes32, bytes calldata) external pure returns (bytes4) {
        return IERC1271.isValidSignature.selector;
    }
}

contract Reverting7913Verifier is IERC7913SignatureVerifier {
    error VerifierReverted();

    function verify(bytes calldata, bytes32, bytes calldata) external pure returns (bytes4) {
        revert VerifierReverted();
    }
}

contract MalformedReturn7913Verifier {
    fallback() external {
        bytes4 sel = IERC7913SignatureVerifier.verify.selector;
        assembly ("memory-safe") {
            mstore(0x00, sel)
            return(0x00, 4)
        }
    }
}

contract RevertingApp {
    error AppReverted();

    function boom() external pure {
        revert AppReverted();
    }
}

/// @dev Like-for-like benchmark baseline: identical canonical userOpHash + ERC-7821 opData envelope,
/// but tracks retired ECDSA signers in a local account mapping and uses sequential EntryPoint nonce key 0.
contract LocalMappingBunkerAccount is OZAccount, ERC7821, Initializable {
    using ERC7579Utils for bytes;

    bytes32 public constant BATCH_OPDATA_MODE = 0x0100000000007821000100000000000000000000000000000000000000000000;

    address public signer;
    mapping(address => bool) public usedSigners;

    error InvalidNewSigner();
    error InvalidNextAuth();
    error InvalidExecutionData();

    event SignerUpdated(address indexed newSigner);

    constructor() {
        _disableInitializers();
    }

    function initialize(address _signer) external initializer {
        require(_signer != address(0), InvalidNewSigner());
        usedSigners[_signer] = true;
        signer = _signer;
        emit SignerUpdated(_signer);
    }

    function execute(bytes32 mode, bytes calldata executionData) public payable override {
        if (msg.sender != address(entryPoint()) && msg.sender != address(this)) revert AccountUnauthorized(msg.sender);
        require(mode == BATCH_OPDATA_MODE, UnsupportedExecutionMode());
        (Execution[] memory calls, bytes memory opData) = abi.decode(executionData, (Execution[], bytes));
        require(keccak256(abi.encode(calls, opData)) == keccak256(executionData), InvalidExecutionData());
        require(opData.length == 20, InvalidNextAuth());
        for (uint256 i; i < calls.length; ++i) {
            address target = calls[i].target == address(0) ? address(this) : calls[i].target;
            (bool ok, bytes memory ret) = target.call{value: calls[i].value}(calls[i].callData);
            Address.verifyCallResult(ok, ret);
        }
    }

    function _validateUserOp(OZUserOp calldata userOp, bytes32 userOpHash, bytes calldata signature)
        internal
        override
        returns (uint256)
    {
        bytes calldata cd = userOp.callData;
        require(cd.length >= 100 && bytes4(cd[0:4]) == this.execute.selector, InvalidNextAuth());
        require(bytes32(cd[4:36]) == BATCH_OPDATA_MODE && uint256(bytes32(cd[36:68])) == 0x40, InvalidNextAuth());
        uint256 execLen = uint256(bytes32(cd[68:100]));
        uint256 paddedLen = (execLen + 31) & ~uint256(31);
        require(execLen <= cd.length - 100 && cd.length == 100 + paddedLen, InvalidNextAuth());
        for (uint256 i = 100 + execLen; i < cd.length; ++i) {
            require(cd[i] == 0, InvalidNextAuth());
        }
        (Execution[] memory calls, bytes memory opData) = abi.decode(cd[100:100 + execLen], (Execution[], bytes));
        require(keccak256(abi.encode(calls, opData)) == keccak256(cd[100:100 + execLen]), InvalidExecutionData());
        require(opData.length == 20, InvalidNextAuth());

        address nextSigner;
        assembly ("memory-safe") {
            nextSigner := shr(96, mload(add(opData, 32)))
        }
        require(nextSigner != address(0) && !usedSigners[nextSigner], InvalidNewSigner());

        (address recovered, ECDSA.RecoverError err,) = ECDSA.tryRecoverCalldata(userOpHash, signature);
        if (err != ECDSA.RecoverError.NoError || recovered != signer) return ERC4337Utils.SIG_VALIDATION_FAILED;

        usedSigners[nextSigner] = true;
        signer = nextSigner;
        emit SignerUpdated(nextSigner);
        return ERC4337Utils.SIG_VALIDATION_SUCCESS;
    }

    function _rawSignatureValidation(bytes32, bytes calldata) internal pure override returns (bool) {
        return false;
    }
}

contract BunkerAccountEntryPointTest is Test {
    bytes32 constant BATCH_MODE = 0x0100000000000000000000000000000000000000000000000000000000000000;
    bytes32 constant BATCH_OPDATA_MODE = 0x0100000000007821000100000000000000000000000000000000000000000000;

    EntryPoint entryPoint;
    BunkerAccount account;

    address payable beneficiary = payable(makeAddr("beneficiary"));
    address bundler = makeAddr("bundler");

    uint256 key0 = 0xA11CE;
    uint256 key1 = 0xB0B01;
    uint256 key2 = 0xB0B02;
    uint256 key3 = 0xB0B03;
    address emergency0 = makeAddr("emergency0");

    function setUp() public {
        deployCodeTo("EntryPoint.sol:EntryPoint", address(ERC4337Utils.ENTRYPOINT_V09));
        entryPoint = EntryPoint(payable(address(ERC4337Utils.ENTRYPOINT_V09)));

        BunkerAccount impl = new BunkerAccount();
        account = BunkerAccount(
            payable(new ERC1967Proxy(
                    address(impl), abi.encodeCall(BunkerAccount.initialize, (vm.addr(key0), emergency0))
                ))
        );
        vm.deal(address(account), 5 ether);
        entryPoint.depositTo{value: 1 ether}(address(account));
    }

    function _packGas(uint128 a, uint128 b) internal pure returns (bytes32) {
        return bytes32((uint256(a) << 128) | uint256(b));
    }

    function _signRaw(uint256 key, bytes32 hash) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, hash);
        return abi.encodePacked(r, s, v);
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

    function _rotateCallData(Execution[] memory calls, address nextSigner) internal pure returns (bytes memory) {
        return abi.encodeCall(ERC7821.execute, (BATCH_OPDATA_MODE, abi.encode(calls, abi.encodePacked(nextSigner))));
    }

    function _migrateCallData(Execution[] memory calls, bytes memory erc7913Cred) internal pure returns (bytes memory) {
        return abi.encodeCall(ERC7821.execute, (BATCH_OPDATA_MODE, abi.encode(calls, erc7913Cred)));
    }

    function _rotateNonce(address nextSigner, uint64 seq) internal pure returns (uint256) {
        return (uint256(uint160(nextSigner)) << 64) | uint256(seq);
    }

    function _buildOp(address sender, uint256 nonce, bytes memory callData) internal pure returns (EPUserOp memory op) {
        op.sender = sender;
        op.nonce = nonce;
        op.callData = callData;
        op.accountGasLimits = _packGas(500_000, 500_000);
        op.preVerificationGas = 50_000;
        op.gasFees = _packGas(1 gwei, 2 gwei);
    }

    function _buildSignedRotateOp(uint256 signingKey, address nextSigner, Execution[] memory calls)
        internal
        view
        returns (EPUserOp memory op)
    {
        op = _buildOp(address(account), _rotateNonce(nextSigner, 0), _rotateCallData(calls, nextSigner));
        op.signature = _signRaw(signingKey, entryPoint.getUserOpHash(op));
    }

    function _buildSignedMigrateOp(uint256 signingKey, bytes memory erc7913Cred, Execution[] memory calls)
        internal
        view
        returns (EPUserOp memory op)
    {
        op = _buildOp(address(account), account.MIGRATION_NONCE(), _migrateCallData(calls, erc7913Cred));
        op.signature = _signRaw(signingKey, entryPoint.getUserOpHash(op));
    }

    function _handleSingle(EPUserOp memory op) internal {
        EPUserOp[] memory ops = new EPUserOp[](1);
        ops[0] = op;
        vm.prank(bundler, bundler);
        entryPoint.handleOps(ops, beneficiary);
    }

    function _handleTwo(EPUserOp memory op0, EPUserOp memory op1) internal {
        EPUserOp[] memory ops = new EPUserOp[](2);
        ops[0] = op0;
        ops[1] = op1;
        vm.prank(bundler, bundler);
        entryPoint.handleOps(ops, beneficiary);
    }

    // 1. Rotation consumes incoming signer's seq 0; re-admission, bootstrap, mismatched key, and nonzero seq fail.
    function test_rotationConsumesIncomingNonceAndBlocksReuse() public {
        address s0 = vm.addr(key0);
        address s1 = vm.addr(key1);
        address s2 = vm.addr(key2);
        address s3 = vm.addr(key3);
        address recipient = makeAddr("recipient");

        assertEq(uint64(entryPoint.getNonce(address(account), uint192(uint160(s1)))), 0);
        _handleSingle(_buildSignedRotateOp(key0, s1, _singleCall(recipient, 0.1 ether, "")));

        assertEq(account.signer(), s1);
        assertEq(recipient.balance, 0.1 ether);
        assertEq(uint64(entryPoint.getNonce(address(account), uint192(uint160(s1)))), 1);

        _handleSingle(_buildSignedRotateOp(key1, s2, new Execution[](0)));
        assertEq(account.signer(), s2);
        assertEq(uint64(entryPoint.getNonce(address(account), uint192(uint160(s2)))), 1);

        // Re-admitting previously admitted s1 (seq 0) -> EntryPoint AA25 and signer rollback
        EPUserOp memory replayS1 = _buildSignedRotateOp(key2, s1, new Execution[](0));
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA25 invalid account nonce"));
        _handleSingle(replayS1);
        assertEq(account.signer(), s2);

        // Re-admitting s1 with seq 1 -> InvalidNonce
        EPUserOp memory replayS1Seq1 =
            _buildOp(address(account), _rotateNonce(s1, 1), _rotateCallData(new Execution[](0), s1));
        replayS1Seq1.signature = _signRaw(key2, entryPoint.getUserOpHash(replayS1Seq1));
        vm.expectRevert(
            abi.encodeWithSelector(
                IEntryPoint.FailedOpWithRevert.selector,
                0,
                "AA23 reverted",
                abi.encodeWithSelector(BunkerAccount.InvalidNonce.selector)
            )
        );
        _handleSingle(replayS1Seq1);
        assertEq(account.signer(), s2);

        // Re-admitting bootstrap signer s0 -> InvalidNewSigner
        EPUserOp memory replayBootstrap = _buildSignedRotateOp(key2, s0, new Execution[](0));
        vm.expectRevert(
            abi.encodeWithSelector(
                IEntryPoint.FailedOpWithRevert.selector,
                0,
                "AA23 reverted",
                abi.encodeWithSelector(BunkerAccount.InvalidNewSigner.selector)
            )
        );
        _handleSingle(replayBootstrap);
        assertEq(account.signer(), s2);

        // Mismatched nonce key -> InvalidNonce
        EPUserOp memory mismatched =
            _buildOp(address(account), _rotateNonce(s3, 0), _rotateCallData(new Execution[](0), vm.addr(99)));
        mismatched.signature = _signRaw(key2, entryPoint.getUserOpHash(mismatched));
        vm.expectRevert(
            abi.encodeWithSelector(
                IEntryPoint.FailedOpWithRevert.selector,
                0,
                "AA23 reverted",
                abi.encodeWithSelector(BunkerAccount.InvalidNonce.selector)
            )
        );
        _handleSingle(mismatched);

        // Nonzero sequence for fresh signer s3 -> InvalidNonce
        EPUserOp memory nonzeroSeq =
            _buildOp(address(account), _rotateNonce(s3, 1), _rotateCallData(new Execution[](0), s3));
        nonzeroSeq.signature = _signRaw(key2, entryPoint.getUserOpHash(nonzeroSeq));
        vm.expectRevert(
            abi.encodeWithSelector(
                IEntryPoint.FailedOpWithRevert.selector,
                0,
                "AA23 reverted",
                abi.encodeWithSelector(BunkerAccount.InvalidNonce.selector)
            )
        );
        _handleSingle(nonzeroSeq);
        assertEq(account.signer(), s2);
    }

    // 2. Execution revert keeps rotation & nonce consumption; validation or full bundle revert rolls back both.
    function test_executionRevertRetainsRotation_andBundleRevertRollsBack() public {
        address s0 = vm.addr(key0);
        address s1 = vm.addr(key1);
        address s2 = vm.addr(key2);

        EPUserOp memory badSigOp =
            _buildOp(address(account), _rotateNonce(s1, 0), _rotateCallData(new Execution[](0), s1));
        badSigOp.signature = _signRaw(key1, entryPoint.getUserOpHash(badSigOp));
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _handleSingle(badSigOp);
        assertEq(account.signer(), s0);
        assertEq(uint64(entryPoint.getNonce(address(account), uint192(uint160(s1)))), 0);

        // Two-op bundle where op1 fails validation -> entire bundle reverts, rolling back op0
        EPUserOp memory goodOp0 = _buildSignedRotateOp(key0, s1, new Execution[](0));
        EPUserOp memory badOp1 =
            _buildOp(address(account), _rotateNonce(s2, 0), _rotateCallData(new Execution[](0), s2));
        badOp1.signature = _signRaw(key0, entryPoint.getUserOpHash(badOp1));
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 1, "AA24 signature error"));
        _handleTwo(goodOp0, badOp1);
        assertEq(account.signer(), s0);
        assertEq(uint64(entryPoint.getNonce(address(account), uint192(uint160(s1)))), 0);

        // Application execution reverts, bundle settles -> rotation and nonce consumption remain committed
        RevertingApp app = new RevertingApp();
        EPUserOp memory revertingExecOp =
            _buildSignedRotateOp(key0, s1, _singleCall(address(app), 0, abi.encodeCall(RevertingApp.boom, ())));
        bytes32 opHash = entryPoint.getUserOpHash(revertingExecOp);

        vm.expectEmit(true, true, false, true, address(entryPoint));
        emit IEntryPoint.UserOperationRevertReason(
            opHash, address(account), revertingExecOp.nonce, abi.encodeWithSelector(RevertingApp.AppReverted.selector)
        );
        _handleSingle(revertingExecOp);

        assertEq(account.signer(), s1);
        assertEq(uint64(entryPoint.getNonce(address(account), uint192(uint160(s1)))), 1);

        // key0 is burned
        EPUserOp memory staleKey0 = _buildSignedRotateOp(key0, s2, new Execution[](0));
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _handleSingle(staleKey0);
    }

    // 3. Modifying opData (successor, verifier, key) or execution intent invalidates the signature.
    function test_modifiedOpDataOrCallDataInvalidatesSignature() public {
        address recipientA = makeAddr("recipientA");
        address recipientB = makeAddr("recipientB");

        {
            address s1 = vm.addr(key1);
            address s2 = vm.addr(key2);
            EPUserOp memory rotOp = _buildSignedRotateOp(key0, s1, _singleCall(recipientA, 0.1 ether, ""));

            EPUserOp memory swapSuccessor = _buildOp(
                address(account), _rotateNonce(s2, 0), _rotateCallData(_singleCall(recipientA, 0.1 ether, ""), s2)
            );
            swapSuccessor.signature = rotOp.signature;
            vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
            _handleSingle(swapSuccessor);

            EPUserOp memory swapExec = _buildOp(
                address(account), _rotateNonce(s1, 0), _rotateCallData(_singleCall(recipientB, 0.1 ether, ""), s1)
            );
            swapExec.signature = rotOp.signature;
            vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
            _handleSingle(swapExec);
        }

        {
            Mock7913Verifier v1 = new Mock7913Verifier();
            Mock7913Verifier v2 = new Mock7913Verifier();
            bytes memory keyA = hex"01020304";
            bytes memory keyB = hex"05060708";
            EPUserOp memory migOp = _buildSignedMigrateOp(
                key0, abi.encodePacked(address(v1), keyA), _singleCall(recipientA, 0.1 ether, "")
            );

            EPUserOp memory tamperVerifier = _buildOp(
                address(account),
                account.MIGRATION_NONCE(),
                _migrateCallData(_singleCall(recipientA, 0.1 ether, ""), abi.encodePacked(address(v2), keyA))
            );
            tamperVerifier.signature = migOp.signature;
            vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
            _handleSingle(tamperVerifier);

            EPUserOp memory tamperKey = _buildOp(
                address(account),
                account.MIGRATION_NONCE(),
                _migrateCallData(_singleCall(recipientA, 0.1 ether, ""), abi.encodePacked(address(v1), keyB))
            );
            tamperKey.signature = migOp.signature;
            vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
            _handleSingle(tamperKey);

            EPUserOp memory tamperMigExec = _buildOp(
                address(account),
                account.MIGRATION_NONCE(),
                _migrateCallData(_singleCall(recipientB, 0.1 ether, ""), abi.encodePacked(address(v1), keyA))
            );
            tamperMigExec.signature = migOp.signature;
            vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
            _handleSingle(tamperMigExec);
        }
    }

    // 4. Post-Bunker ERC-7913 migration, empty-key rejections, old ECDSA rejection, and upgrade-free updates.
    function test_postBunkerERC7913MigrationAndUpdates() public {
        address accountAddrBefore = address(account);
        Mock7913Verifier v1 = new Mock7913Verifier();
        Mock7913Verifier v2 = new Mock7913Verifier();
        bytes memory keyA = new bytes(96);
        keyA[0] = 0xAB;
        keyA[95] = 0xCD;
        bytes memory keyB = hex"beef";
        bytes memory cred1 = abi.encodePacked(address(v1), keyA);
        bytes memory cred2 = abi.encodePacked(address(v2), keyB);
        address recipient = makeAddr("postBunkerRecipient");

        // Reject 20-byte empty-key credential on migration lane
        {
            EPUserOp memory emptyKeyMig = _buildSignedMigrateOp(key0, abi.encodePacked(address(v1)), new Execution[](0));
            vm.expectRevert(
                abi.encodeWithSelector(
                    IEntryPoint.FailedOpWithRevert.selector,
                    0,
                    "AA23 reverted",
                    abi.encodeWithSelector(BunkerAccount.InvalidNonce.selector)
                )
            );
            _handleSingle(emptyKeyMig);
        }

        // Migrate s0 -> ERC-7913 (v1 || keyA) while transferring 0.2 ETH
        _handleSingle(_buildSignedMigrateOp(key0, cred1, _singleCall(recipient, 0.2 ether, "")));

        assertEq(address(account), accountAddrBefore);
        assertEq(account.signer(), address(0));
        assertEq(account.postBunkerSigner(), cred1);
        assertEq(uint8(account.authMode()), uint8(AccountBase.AuthMode.ERC7913));
        assertEq(recipient.balance, 0.2 ether);
        assertEq(uint64(entryPoint.getNonce(address(account), account.MIGRATION_NONCE_KEY())), 1);

        // Old ECDSA key cannot authorize any new op (no ECDSA fallback)
        {
            EPUserOp memory ecdsaAttempt = _buildSignedRotateOp(key0, vm.addr(key1), new Execution[](0));
            vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
            _handleSingle(ecdsaAttempt);
        }

        // Registered ERC-7913 credential authorizes plain ERC-7821 BATCH_MODE UserOp on standard nonce key 0
        {
            EPUserOp memory pbOp = _buildOp(
                address(account),
                entryPoint.getNonce(address(account), 0),
                _batchCallData(_singleCall(recipient, 0.3 ether, ""))
            );
            pbOp.signature = abi.encode(keyA, entryPoint.getUserOpHash(pbOp));
            _handleSingle(pbOp);
            assertEq(recipient.balance, 0.5 ether);
        }

        // Direct non-execute callData is rejected during validation even in post-Bunker mode
        {
            EPUserOp memory directCallOp = _buildOp(
                address(account),
                entryPoint.getNonce(address(account), 0),
                abi.encodeCall(account.updatePostBunkerSigner, (cred2))
            );
            directCallOp.signature = abi.encode(keyA, entryPoint.getUserOpHash(directCallOp));
            vm.expectRevert(
                abi.encodeWithSelector(
                    IEntryPoint.FailedOpWithRevert.selector,
                    0,
                    "AA23 reverted",
                    abi.encodeWithSelector(AccountBase.InvalidCallData.selector)
                )
            );
            _handleSingle(directCallOp);
        }

        // Post-Bunker updatePostBunkerSigner rejects 20-byte empty-key credential
        {
            EPUserOp memory badUpdate = _buildOp(
                address(account),
                entryPoint.getNonce(address(account), 0),
                _batchCallData(
                    _singleCall(
                        address(account),
                        0,
                        abi.encodeCall(account.updatePostBunkerSigner, (abi.encodePacked(address(v2))))
                    )
                )
            );
            bytes32 badUpdateHash = entryPoint.getUserOpHash(badUpdate);
            badUpdate.signature = abi.encode(keyA, badUpdateHash);

            vm.expectEmit(true, true, false, true, address(entryPoint));
            emit IEntryPoint.UserOperationRevertReason(
                badUpdateHash,
                address(account),
                badUpdate.nonce,
                abi.encodeWithSelector(AccountBase.InvalidPostBunkerSigner.selector)
            );
            _handleSingle(badUpdate);
            assertEq(account.postBunkerSigner(), cred1);
        }

        // Valid post-Bunker updatePostBunkerSigner rotates to (v2 || keyB) without UUPS upgrade
        {
            bytes memory updateCall = abi.encodeCall(account.updatePostBunkerSigner, (cred2));
            EPUserOp memory updateOp = _buildOp(
                address(account),
                entryPoint.getNonce(address(account), 0),
                _batchCallData(_singleCall(address(account), 0, updateCall))
            );
            updateOp.signature = abi.encode(keyA, entryPoint.getUserOpHash(updateOp));
            _handleSingle(updateOp);
        }

        assertEq(account.postBunkerSigner(), cred2);

        // Old credential keyA no longer validates; new (v2 || keyB) validates
        {
            EPUserOp memory nextOp = _buildOp(
                address(account), entryPoint.getNonce(address(account), 0), _batchCallData(new Execution[](0))
            );
            nextOp.signature = abi.encode(keyA, entryPoint.getUserOpHash(nextOp));
            vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
            _handleSingle(nextOp);

            nextOp.signature = abi.encode(keyB, entryPoint.getUserOpHash(nextOp));
            _handleSingle(nextOp);
        }
    }

    // 5. ERC-7913 migration still commits even when application execution reverts.
    function test_migrationRetainsCredentialWhenExecutionReverts() public {
        Mock7913Verifier v = new Mock7913Verifier();
        RevertingApp app = new RevertingApp();
        bytes memory key = hex"deadbeef";
        bytes memory cred = abi.encodePacked(address(v), key);

        EPUserOp memory migOp =
            _buildSignedMigrateOp(key0, cred, _singleCall(address(app), 0, abi.encodeCall(RevertingApp.boom, ())));
        bytes32 opHash = entryPoint.getUserOpHash(migOp);

        vm.expectEmit(true, true, false, true, address(entryPoint));
        emit IEntryPoint.UserOperationRevertReason(
            opHash, address(account), migOp.nonce, abi.encodeWithSelector(RevertingApp.AppReverted.selector)
        );
        _handleSingle(migOp);

        assertEq(account.postBunkerSigner(), cred);
        assertEq(account.signer(), address(0));
        assertEq(uint64(entryPoint.getNonce(address(account), account.MIGRATION_NONCE_KEY())), 1);
    }

    // 6. ERC-7913 bad-verifier behaviors via real EntryPoint v0.9 (wrong magic, revert, malformed return -> AA24).
    function test_erc7913BadVerifierBehaviorsViaEntryPoint() public {
        address[3] memory badVerifiers = [
            address(new WrongMagic7913Verifier()),
            address(new Reverting7913Verifier()),
            address(new MalformedReturn7913Verifier())
        ];

        for (uint256 i; i < badVerifiers.length; ++i) {
            BunkerAccount impl = new BunkerAccount();
            BunkerAccount acc = BunkerAccount(
                payable(new ERC1967Proxy(
                        address(impl), abi.encodeCall(BunkerAccount.initialize, (vm.addr(key0), address(0)))
                    ))
            );
            vm.deal(address(acc), 2 ether);
            entryPoint.depositTo{value: 1 ether}(address(acc));

            bytes memory cred = abi.encodePacked(badVerifiers[i], hex"1234");
            EPUserOp memory migOp =
                _buildOp(address(acc), acc.MIGRATION_NONCE(), _migrateCallData(new Execution[](0), cred));
            migOp.signature = _signRaw(key0, entryPoint.getUserOpHash(migOp));
            _handleSingle(migOp);

            EPUserOp memory nextOp =
                _buildOp(address(acc), entryPoint.getNonce(address(acc), 0), _batchCallData(new Execution[](0)));
            nextOp.signature = hex"c0ffee";
            vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
            _handleSingle(nextOp);
        }
    }

    // 7a. Multi-op bundle boundary: Bunker rotation op0 calling updatePostBunkerSigner() bundled ahead of
    //     Bunker migration op1 must revert even though storage has postBunkerSigner != "" at execution time.
    function test_updatePostBunkerSignerBlockedForBundledBunkerRotation() public {
        Mock7913Verifier legitV1 = new Mock7913Verifier();
        Mock7913Verifier evilV = new Mock7913Verifier();
        bytes memory cred1 = abi.encodePacked(address(legitV1), hex"1111");
        bytes memory evilCred = abi.encodePacked(address(evilV), hex"6666");
        address s1 = vm.addr(key1);

        EPUserOp memory op0 = _buildSignedRotateOp(
            key0, s1, _singleCall(address(account), 0, abi.encodeCall(account.updatePostBunkerSigner, (evilCred)))
        );
        EPUserOp memory op1 = _buildSignedMigrateOp(key1, cred1, new Execution[](0));

        bytes32 op0Hash = entryPoint.getUserOpHash(op0);
        vm.expectEmit(true, true, false, true, address(entryPoint));
        emit IEntryPoint.UserOperationRevertReason(
            op0Hash,
            address(account),
            op0.nonce,
            abi.encodeWithSelector(AccountBase.PostBunkerUpdateNotAuthorized.selector)
        );
        _handleTwo(op0, op1);

        assertEq(account.postBunkerSigner(), cred1);
        assertEq(account.signer(), address(0));
    }

    // 7b. Migration op itself cannot invoke updatePostBunkerSigner(), while a subsequent post-Bunker op
    //     in the same bundle (authenticated by legitV1) CAN invoke updatePostBunkerSigner().
    function test_updatePostBunkerSignerBlockedInMigrationOp_allowedInSubsequentPostBunkerOp() public {
        Mock7913Verifier legitV1 = new Mock7913Verifier();
        Mock7913Verifier legitV2 = new Mock7913Verifier();
        Mock7913Verifier evilV = new Mock7913Verifier();
        bytes memory keyA = hex"1111";
        bytes memory cred1 = abi.encodePacked(address(legitV1), keyA);
        bytes memory cred2 = abi.encodePacked(address(legitV2), hex"2222");
        bytes memory evilCred = abi.encodePacked(address(evilV), hex"6666");

        EPUserOp memory migOp = _buildSignedMigrateOp(
            key0, cred1, _singleCall(address(account), 0, abi.encodeCall(account.updatePostBunkerSigner, (evilCred)))
        );

        EPUserOp memory pbUpdateOp = _buildOp(
            address(account),
            entryPoint.getNonce(address(account), 0),
            _batchCallData(_singleCall(address(account), 0, abi.encodeCall(account.updatePostBunkerSigner, (cred2))))
        );
        pbUpdateOp.signature = abi.encode(keyA, entryPoint.getUserOpHash(pbUpdateOp));

        bytes32 migOpHash = entryPoint.getUserOpHash(migOp);
        vm.expectEmit(true, true, false, true, address(entryPoint));
        emit IEntryPoint.UserOperationRevertReason(
            migOpHash,
            address(account),
            migOp.nonce,
            abi.encodeWithSelector(AccountBase.PostBunkerUpdateNotAuthorized.selector)
        );
        _handleTwo(migOp, pbUpdateOp);

        assertEq(account.postBunkerSigner(), cred2);
        assertEq(account.signer(), address(0));
    }

    // 8. ERC-1271 end-to-end: Bunker hash-only, expiry, revocation, survival across migration, and post-Bunker ERC-7913 sigs.
    function test_erc1271PolicyAcrossMigrationViaEntryPoint() public {
        vm.warp(1_000);
        uint48 t0 = uint48(vm.getBlockTimestamp());

        bytes32 hSurvive = keccak256("survives-migration");
        bytes32 hExpire = keccak256("expires-after-migration");
        bytes32 hRevoke = keccak256("revoked-in-bunker");
        bytes32 hUnapproved = keccak256("never-approved");

        {
            Execution[] memory approvals = new Execution[](3);
            approvals[0] = Execution(address(account), 0, abi.encodeCall(account.addSignedHash, (hSurvive, t0 + 1_000)));
            approvals[1] = Execution(address(account), 0, abi.encodeCall(account.addSignedHash, (hExpire, t0 + 100)));
            approvals[2] = Execution(address(account), 0, abi.encodeCall(account.addSignedHash, (hRevoke, t0 + 1_000)));
            _handleSingle(_buildSignedRotateOp(key0, vm.addr(key1), approvals));
        }

        assertEq(account.isValidSignature(hSurvive, ""), account.isValidSignature.selector);
        assertEq(account.isValidSignature(hExpire, ""), account.isValidSignature.selector);
        assertEq(account.isValidSignature(hRevoke, ""), account.isValidSignature.selector);
        assertEq(account.isValidSignature(hUnapproved, _signRaw(key1, hUnapproved)), bytes4(0xffffffff));

        _handleSingle(
            _buildSignedRotateOp(
                key1,
                vm.addr(key2),
                _singleCall(address(account), 0, abi.encodeCall(account.removeSignedHash, (hRevoke)))
            )
        );
        assertEq(account.isValidSignature(hRevoke, ""), bytes4(0xffffffff));

        bytes memory key = hex"aabbcc";
        {
            Mock7913Verifier v1 = new Mock7913Verifier();
            _handleSingle(_buildSignedMigrateOp(key2, abi.encodePacked(address(v1), key), new Execution[](0)));
        }

        assertEq(account.isValidSignature(hSurvive, ""), account.isValidSignature.selector);
        assertEq(account.isValidSignature(hExpire, ""), account.isValidSignature.selector);
        assertEq(account.isValidSignature(hRevoke, ""), bytes4(0xffffffff));

        assertEq(account.isValidSignature(hUnapproved, abi.encode(key, hUnapproved)), account.isValidSignature.selector);
        assertEq(account.isValidSignature(hUnapproved, _signRaw(key2, hUnapproved)), bytes4(0xffffffff));
        assertEq(account.isValidSignature(hUnapproved, hex"dead"), bytes4(0xffffffff));
        assertEq(account.isValidSignature(hUnapproved, ""), bytes4(0xffffffff));

        vm.warp(t0 + 101);
        assertEq(account.isValidSignature(hExpire, ""), bytes4(0xffffffff));
        assertEq(account.isValidSignature(hSurvive, ""), account.isValidSignature.selector);

        EPUserOp memory revokeOp = _buildOp(
            address(account),
            entryPoint.getNonce(address(account), 0),
            _batchCallData(_singleCall(address(account), 0, abi.encodeCall(account.removeSignedHash, (hSurvive))))
        );
        revokeOp.signature = abi.encode(key, entryPoint.getUserOpHash(revokeOp));
        _handleSingle(revokeOp);
        assertEq(account.isValidSignature(hSurvive, ""), bytes4(0xffffffff));
    }

    // 9. Like-for-like gas benchmark: EntryPoint 2D incoming-signer nonce key vs local account mapping(address => bool).
    function test_gasBenchmark_entryPointNonceVsLocalMapping() public {
        LocalMappingBunkerAccount localImpl = new LocalMappingBunkerAccount();
        LocalMappingBunkerAccount localAcc = LocalMappingBunkerAccount(
            payable(new ERC1967Proxy(
                    address(localImpl), abi.encodeCall(LocalMappingBunkerAccount.initialize, (vm.addr(key0)))
                ))
        );
        vm.deal(address(localAcc), 5 ether);
        entryPoint.depositTo{value: 1 ether}(address(localAcc));

        address recipient = makeAddr("benchRecipient");
        vm.deal(recipient, 1 wei);

        // Warm-up rotation #1 on both accounts (key0 -> key1)
        _handleSingle(_buildSignedRotateOp(key0, vm.addr(key1), _singleCall(recipient, 1 wei, "")));
        {
            EPUserOp memory op = _buildOp(
                address(localAcc),
                entryPoint.getNonce(address(localAcc), 0),
                _rotateCallData(_singleCall(recipient, 1 wei, ""), vm.addr(key1))
            );
            op.signature = _signRaw(key0, entryPoint.getUserOpHash(op));
            _handleSingle(op);
        }

        // Measured steady-state rotation #2 on BunkerAccount (key1 -> key2)
        EPUserOp memory bunkerOp2 = _buildSignedRotateOp(key1, vm.addr(key2), _singleCall(recipient, 1 wei, ""));
        EPUserOp[] memory bunkerOps = new EPUserOp[](1);
        bunkerOps[0] = bunkerOp2;
        vm.prank(bundler, bundler);
        uint256 g0 = gasleft();
        entryPoint.handleOps(bunkerOps, beneficiary);
        uint256 bunkerGas = g0 - gasleft();

        // Measured steady-state rotation #2 on LocalMappingBunkerAccount (key1 -> key2)
        EPUserOp memory localOp2 = _buildOp(
            address(localAcc),
            entryPoint.getNonce(address(localAcc), 0),
            _rotateCallData(_singleCall(recipient, 1 wei, ""), vm.addr(key2))
        );
        localOp2.signature = _signRaw(key1, entryPoint.getUserOpHash(localOp2));
        EPUserOp[] memory localOps = new EPUserOp[](1);
        localOps[0] = localOp2;
        vm.prank(bundler, bundler);
        uint256 g1 = gasleft();
        entryPoint.handleOps(localOps, beneficiary);
        uint256 localGas = g1 - gasleft();

        console2.log("Steady-state rotation handleOps gas (EntryPoint 2D nonce key):", bunkerGas);
        console2.log("Steady-state rotation handleOps gas (Local mapping + EP seq): ", localGas);
        assertEq(account.signer(), vm.addr(key2));
        assertEq(localAcc.signer(), vm.addr(key2));
    }

    // 10. Ordinary UserOp replacement (same successor and nonce, bumped fees).
    function test_userOpReplacementKeepsSameSuccessorAndNonce() public {
        address s1 = vm.addr(key1);
        address recipient = makeAddr("replaceRecipient");

        EPUserOp memory originalOp = _buildSignedRotateOp(key0, s1, _singleCall(recipient, 0.05 ether, ""));
        EPUserOp memory replacementOp = _buildOp(
            address(account), _rotateNonce(s1, 0), _rotateCallData(_singleCall(recipient, 0.05 ether, ""), s1)
        );
        replacementOp.gasFees = _packGas(2 gwei, 4 gwei);
        replacementOp.signature = _signRaw(key0, entryPoint.getUserOpHash(replacementOp));

        _handleSingle(replacementOp);
        assertEq(account.signer(), s1);
        assertEq(recipient.balance, 0.05 ether);

        vm.expectRevert(
            abi.encodeWithSelector(
                IEntryPoint.FailedOpWithRevert.selector,
                0,
                "AA23 reverted",
                abi.encodeWithSelector(BunkerAccount.InvalidNewSigner.selector)
            )
        );
        _handleSingle(originalOp);
    }

    // 11. Bundler-free cold emergency recovery (`recover`, `recoverToERC7913`, `setEmergencySigner`) preserves
    //     one-time key admission via EntryPoint nonces and is permanently disabled after ERC-7913 migration.
    function test_emergencyRecoveryAndNonceRetirementViaEntryPoint() public {
        address s0 = vm.addr(key0);
        address s1 = vm.addr(key1);
        address s2 = vm.addr(key2);
        address s3 = vm.addr(key3);
        address emergency1 = makeAddr("emergency1");
        address emergency2 = makeAddr("emergency2");
        address attacker = makeAddr("attacker");

        // Rotate s0 -> s1 first so s1's EntryPoint nonce seq 0 is consumed
        _handleSingle(_buildSignedRotateOp(key0, s1, new Execution[](0)));

        // Non-emergency caller cannot call recover or recoverToERC7913
        vm.prank(attacker);
        vm.expectRevert(abi.encodeWithSelector(OZAccount.AccountUnauthorized.selector, attacker));
        account.recover(s2, emergency1);

        // Cannot recover to bootstrap s0, current s1, or old emergency0
        vm.startPrank(emergency0);
        vm.expectRevert(BunkerAccount.InvalidNewSigner.selector);
        account.recover(s0, emergency1);
        vm.expectRevert(BunkerAccount.InvalidNewSigner.selector);
        account.recover(s1, emergency1);
        vm.expectRevert(BunkerAccount.InvalidNewSigner.selector);
        account.recover(emergency0, emergency1);
        vm.expectRevert(BunkerAccount.InvalidNewSigner.selector);
        account.recover(s2, s1);

        // Valid bundler-free L1 recovery: installs s2 + rotates emergency0 -> emergency1
        account.recover(s2, emergency1);
        vm.stopPrank();

        assertEq(account.signer(), s2);
        assertEq(account.emergencySigner(), emergency1);
        assertEq(uint64(entryPoint.getNonce(address(account), uint192(uint160(emergency0)))), 1);
        assertEq(uint64(entryPoint.getNonce(address(account), uint192(uint160(s2)))), 1);

        // Burned emergency0 cannot recover again and cannot be admitted via rotation or setEmergencySigner
        vm.prank(emergency0);
        vm.expectRevert(abi.encodeWithSelector(OZAccount.AccountUnauthorized.selector, emergency0));
        account.recover(s3, address(0));

        EPUserOp memory admitBurnedEmergency = _buildSignedRotateOp(key2, emergency0, new Execution[](0));
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA25 invalid account nonce"));
        _handleSingle(admitBurnedEmergency);

        // Rotate s2 -> s3 while replacing emergency1 -> emergency2 via setEmergencySigner
        _handleSingle(
            _buildSignedRotateOp(
                key2, s3, _singleCall(address(account), 0, abi.encodeCall(account.setEmergencySigner, (emergency2)))
            )
        );
        assertEq(account.signer(), s3);
        assertEq(account.emergencySigner(), emergency2);

        // Re-admitting recovered s2 fails AA25 because recover() consumed s2's EntryPoint nonce seq 0
        EPUserOp memory replayRecoveredS2 = _buildSignedRotateOp(key3, s2, new Execution[](0));
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA25 invalid account nonce"));
        _handleSingle(replayRecoveredS2);

        // Emergency recovery directly to ERC-7913 retires both ECDSA keys permanently
        Mock7913Verifier v = new Mock7913Verifier();
        bytes memory key = hex"cafebabe";
        bytes memory cred = abi.encodePacked(address(v), key);

        vm.prank(emergency2);
        account.recoverToERC7913(cred);

        assertEq(account.signer(), address(0));
        assertEq(account.emergencySigner(), address(0));
        assertEq(account.postBunkerSigner(), cred);
        assertEq(uint8(account.authMode()), uint8(AccountBase.AuthMode.ERC7913));
        assertEq(uint64(entryPoint.getNonce(address(account), uint192(uint160(emergency2)))), 1);

        // Emergency recovery and setEmergencySigner are permanently disabled after migration
        vm.prank(emergency2);
        vm.expectRevert(AccountBase.AlreadyMigrated.selector);
        account.recover(vm.addr(999), address(0));

        // Registered ERC-7913 credential immediately authorizes post-Bunker UserOps
        EPUserOp memory pbOp =
            _buildOp(address(account), entryPoint.getNonce(address(account), 0), _batchCallData(new Execution[](0)));
        pbOp.signature = abi.encode(key, entryPoint.getUserOpHash(pbOp));
        _handleSingle(pbOp);
    }

    // 12. Measure dummy-sig vs real-sig validateUserOp gas delta (documents wallet SDK verificationGasLimit buffer).
    function test_estimationGasDelta_dummySigVsRealSig() public {
        address s1 = vm.addr(key1);
        EPUserOp memory rotOp = _buildSignedRotateOp(key0, s1, new Execution[](0));
        bytes32 rotHash = entryPoint.getUserOpHash(rotOp);

        OZUserOp memory ozRot = OZUserOp({
            sender: rotOp.sender,
            nonce: rotOp.nonce,
            initCode: rotOp.initCode,
            callData: rotOp.callData,
            accountGasLimits: rotOp.accountGasLimits,
            preVerificationGas: rotOp.preVerificationGas,
            gasFees: rotOp.gasFees,
            paymasterAndData: rotOp.paymasterAndData,
            signature: new bytes(65)
        });

        uint256 snap = vm.snapshotState();
        vm.prank(address(entryPoint));
        uint256 g0 = gasleft();
        uint256 dummyRes = account.validateUserOp(ozRot, rotHash, 0);
        uint256 dummyRotGas = g0 - gasleft();
        assertEq(dummyRes, ERC4337Utils.SIG_VALIDATION_FAILED);
        assertEq(account.signer(), vm.addr(key0));
        vm.revertToState(snap);

        ozRot.signature = rotOp.signature;
        snap = vm.snapshotState();
        vm.prank(address(entryPoint));
        uint256 g1 = gasleft();
        uint256 realRes = account.validateUserOp(ozRot, rotHash, 0);
        uint256 realRotGas = g1 - gasleft();
        assertEq(realRes, ERC4337Utils.SIG_VALIDATION_SUCCESS);
        vm.revertToState(snap);

        Mock7913Verifier v = new Mock7913Verifier();
        bytes memory cred52 = abi.encodePacked(address(v), bytes32(uint256(0x1234)));
        EPUserOp memory migOp = _buildSignedMigrateOp(key0, cred52, new Execution[](0));
        bytes32 migHash = entryPoint.getUserOpHash(migOp);
        OZUserOp memory ozMig = OZUserOp({
            sender: migOp.sender,
            nonce: migOp.nonce,
            initCode: migOp.initCode,
            callData: migOp.callData,
            accountGasLimits: migOp.accountGasLimits,
            preVerificationGas: migOp.preVerificationGas,
            gasFees: migOp.gasFees,
            paymasterAndData: migOp.paymasterAndData,
            signature: new bytes(65)
        });

        snap = vm.snapshotState();
        vm.prank(address(entryPoint));
        uint256 g2 = gasleft();
        assertEq(account.validateUserOp(ozMig, migHash, 0), ERC4337Utils.SIG_VALIDATION_FAILED);
        uint256 dummyMigGas = g2 - gasleft();
        assertEq(account.postBunkerSigner().length, 0);
        vm.revertToState(snap);

        ozMig.signature = migOp.signature;
        vm.prank(address(entryPoint));
        uint256 g3 = gasleft();
        assertEq(account.validateUserOp(ozMig, migHash, 0), ERC4337Utils.SIG_VALIDATION_SUCCESS);
        uint256 realMigGas = g3 - gasleft();

        console2.log("validateUserOp gas - dummy rotation:", dummyRotGas);
        console2.log("validateUserOp gas - real rotation: ", realRotGas);
        console2.log("validateUserOp gas - dummy migration (52B cred):", dummyMigGas);
        console2.log("validateUserOp gas - real migration  (52B cred):", realMigGas);
        assertGt(realMigGas, dummyMigGas);
    }
}
