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
import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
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

/// @dev Like-for-like benchmark baseline: identical signature-only EIP-712 `BunkerAuthorization` + plain ERC-7821
/// `BATCH_MODE`, but tracks retired ECDSA signers in a local account mapping and uses sequential EntryPoint nonce key 0.
contract LocalMappingBunkerAccount is OZAccount, ERC7821, Initializable, EIP712 {
    bytes32 public constant BUNKER_AUTHORIZATION_TYPEHASH =
        keccak256("BunkerAuthorization(bytes32 userOpHash,bytes nextAuth)");

    address public signer;
    mapping(address => bool) public usedSigners;

    error InvalidNewSigner();
    error InvalidNextAuth();

    event SignerUpdated(address indexed newSigner);

    constructor() EIP712("BunkerAccount", "1") {
        _disableInitializers();
    }

    function initialize(address _signer) external initializer {
        require(_signer != address(0), InvalidNewSigner());
        usedSigners[_signer] = true;
        signer = _signer;
        emit SignerUpdated(_signer);
    }

    function bunkerAuthDigest(bytes32 userOpHash, bytes calldata nextAuth) external view returns (bytes32) {
        return _hashTypedDataV4(keccak256(abi.encode(BUNKER_AUTHORIZATION_TYPEHASH, userOpHash, keccak256(nextAuth))));
    }

    function _validateUserOp(OZUserOp calldata, bytes32 userOpHash, bytes calldata signature)
        internal
        override
        returns (uint256)
    {
        require(signature.length == 85, InvalidNextAuth());
        bytes calldata ecdsaSig = signature[:65];
        bytes calldata nextAuth = signature[65:];
        address nextSigner = address(bytes20(nextAuth));
        require(nextSigner != address(0) && !usedSigners[nextSigner], InvalidNewSigner());

        bytes32 digest =
            _hashTypedDataV4(keccak256(abi.encode(BUNKER_AUTHORIZATION_TYPEHASH, userOpHash, keccak256(nextAuth))));
        (address recovered, ECDSA.RecoverError err,) = ECDSA.tryRecoverCalldata(digest, ecdsaSig);
        if (err != ECDSA.RecoverError.NoError || recovered != signer) return ERC4337Utils.SIG_VALIDATION_FAILED;

        usedSigners[nextSigner] = true;
        signer = nextSigner;
        emit SignerUpdated(nextSigner);
        return ERC4337Utils.SIG_VALIDATION_SUCCESS;
    }

    function _rawSignatureValidation(bytes32, bytes calldata) internal pure override returns (bool) {
        return false;
    }

    function _erc7821AuthorizedExecutor(address caller, bytes32 mode, bytes calldata executionData)
        internal
        view
        override
        returns (bool)
    {
        return caller == address(entryPoint()) || super._erc7821AuthorizedExecutor(caller, mode, executionData);
    }
}

contract BunkerAccountEntryPointTest is Test {
    bytes32 constant BATCH_MODE = 0x0100000000000000000000000000000000000000000000000000000000000000;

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
        deployCodeTo(
            "dependencies/account-abstraction-0.9.0/contracts/core/EntryPoint.sol:EntryPoint",
            address(ERC4337Utils.ENTRYPOINT_V09)
        );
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

    function _signBunker(BunkerAccount acc, uint256 key, bytes32 opHash, bytes memory nextAuth)
        internal
        view
        returns (bytes memory)
    {
        bytes32 digest = acc.bunkerAuthDigest(opHash, nextAuth);
        return abi.encodePacked(_signRaw(key, digest), nextAuth);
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

    function _emptyBatchCallData() internal pure returns (bytes memory) {
        return _batchCallData(new Execution[](0));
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
        op = _buildOp(address(account), _rotateNonce(nextSigner, 0), _batchCallData(calls));
        op.signature = _signBunker(account, signingKey, entryPoint.getUserOpHash(op), abi.encodePacked(nextSigner));
    }

    function _buildSignedMigrateOp(uint256 signingKey, bytes memory erc7913Cred)
        internal
        view
        returns (EPUserOp memory op)
    {
        op = _buildOp(address(account), account.MIGRATION_NONCE(), _emptyBatchCallData());
        op.signature = _signBunker(account, signingKey, entryPoint.getUserOpHash(op), erc7913Cred);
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
        EPUserOp memory replayS1Seq1 = _buildOp(address(account), _rotateNonce(s1, 1), _emptyBatchCallData());
        replayS1Seq1.signature =
            _signBunker(account, key2, entryPoint.getUserOpHash(replayS1Seq1), abi.encodePacked(s1));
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
        EPUserOp memory mismatched = _buildOp(address(account), _rotateNonce(s3, 0), _emptyBatchCallData());
        mismatched.signature =
            _signBunker(account, key2, entryPoint.getUserOpHash(mismatched), abi.encodePacked(vm.addr(99)));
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
        EPUserOp memory nonzeroSeq = _buildOp(address(account), _rotateNonce(s3, 1), _emptyBatchCallData());
        nonzeroSeq.signature = _signBunker(account, key2, entryPoint.getUserOpHash(nonzeroSeq), abi.encodePacked(s3));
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

        EPUserOp memory badSigOp = _buildOp(address(account), _rotateNonce(s1, 0), _emptyBatchCallData());
        badSigOp.signature = _signBunker(account, key1, entryPoint.getUserOpHash(badSigOp), abi.encodePacked(s1));
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _handleSingle(badSigOp);
        assertEq(account.signer(), s0);
        assertEq(uint64(entryPoint.getNonce(address(account), uint192(uint160(s1)))), 0);

        // Two-op bundle where op1 fails validation -> entire bundle reverts, rolling back op0
        EPUserOp memory goodOp0 = _buildSignedRotateOp(key0, s1, new Execution[](0));
        EPUserOp memory badOp1 = _buildOp(address(account), _rotateNonce(s2, 0), _emptyBatchCallData());
        badOp1.signature = _signBunker(account, key0, entryPoint.getUserOpHash(badOp1), abi.encodePacked(s2));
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

    // 3. Modifying nextAuth (successor, verifier, key) or execution intent invalidates the signature.
    function test_modifiedNextAuthOrCallDataInvalidatesSignature() public {
        address recipientA = makeAddr("recipientA");
        address recipientB = makeAddr("recipientB");

        {
            address s1 = vm.addr(key1);
            address s2 = vm.addr(key2);
            EPUserOp memory rotOp = _buildSignedRotateOp(key0, s1, _singleCall(recipientA, 0.1 ether, ""));
            bytes memory rawSig = new bytes(65);
            for (uint256 i; i < 65; ++i) {
                rawSig[i] = rotOp.signature[i];
            }

            // Tampering nextAuth suffix (s1 -> s2) with matching nonce invalidates signature
            EPUserOp memory swapSuccessor =
                _buildOp(address(account), _rotateNonce(s2, 0), _batchCallData(_singleCall(recipientA, 0.1 ether, "")));
            swapSuccessor.signature = abi.encodePacked(rawSig, s2);
            vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
            _handleSingle(swapSuccessor);

            // Tampering execution intent invalidates signature
            EPUserOp memory swapExec =
                _buildOp(address(account), _rotateNonce(s1, 0), _batchCallData(_singleCall(recipientB, 0.1 ether, "")));
            swapExec.signature = rotOp.signature;
            vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
            _handleSingle(swapExec);
        }

        {
            Mock7913Verifier v1 = new Mock7913Verifier();
            Mock7913Verifier v2 = new Mock7913Verifier();
            bytes memory keyA = hex"01020304";
            bytes memory keyB = hex"05060708";
            EPUserOp memory migOp = _buildSignedMigrateOp(key0, abi.encodePacked(address(v1), keyA));
            bytes memory rawSig = new bytes(65);
            for (uint256 i; i < 65; ++i) {
                rawSig[i] = migOp.signature[i];
            }

            // Tampering verifier in nextAuth invalidates signature (even with identical userOpHash!)
            EPUserOp memory tamperVerifier =
                _buildOp(address(account), account.MIGRATION_NONCE(), _emptyBatchCallData());
            tamperVerifier.signature = abi.encodePacked(rawSig, address(v2), keyA);
            vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
            _handleSingle(tamperVerifier);

            // Tampering key in nextAuth invalidates signature (even with identical userOpHash!)
            EPUserOp memory tamperKey = _buildOp(address(account), account.MIGRATION_NONCE(), _emptyBatchCallData());
            tamperKey.signature = abi.encodePacked(rawSig, address(v1), keyB);
            vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
            _handleSingle(tamperKey);
        }
    }

    // 4. Dedicated post-Bunker ERC-7913 migration, empty-key/coupled-call rejections, old ECDSA rejection, and updates.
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
            EPUserOp memory emptyKeyMig = _buildSignedMigrateOp(key0, abi.encodePacked(address(v1)));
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

        // Reject coupling terminal migration with an application action
        {
            EPUserOp memory coupledMig = _buildOp(
                address(account), account.MIGRATION_NONCE(), _batchCallData(_singleCall(recipient, 0.2 ether, ""))
            );
            coupledMig.signature = _signBunker(account, key0, entryPoint.getUserOpHash(coupledMig), cred1);
            vm.expectRevert(
                abi.encodeWithSelector(
                    IEntryPoint.FailedOpWithRevert.selector,
                    0,
                    "AA23 reverted",
                    abi.encodeWithSelector(BunkerAccount.InvalidMigrationCallData.selector)
                )
            );
            _handleSingle(coupledMig);
        }

        // Dedicated terminal migration s0 -> ERC-7913 (v1 || keyA)
        _handleSingle(_buildSignedMigrateOp(key0, cred1));

        assertEq(address(account), accountAddrBefore);
        assertEq(account.signer(), address(0));
        assertEq(account.emergencySigner(), address(0));
        assertEq(account.postBunkerSigner(), cred1);
        assertEq(uint8(account.authMode()), uint8(AccountBase.AuthMode.ERC7913));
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
            assertEq(recipient.balance, 0.3 ether);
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
            EPUserOp memory nextOp =
                _buildOp(address(account), entryPoint.getNonce(address(account), 0), _emptyBatchCallData());
            nextOp.signature = abi.encode(keyA, entryPoint.getUserOpHash(nextOp));
            vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
            _handleSingle(nextOp);

            nextOp.signature = abi.encode(keyB, entryPoint.getUserOpHash(nextOp));
            _handleSingle(nextOp);
        }
    }

    // 5. Full bundle rollback undoes terminal migration if a later op in the bundle fails validation.
    function test_bundleRollbackUndoesTerminalMigration() public {
        Mock7913Verifier v = new Mock7913Verifier();
        bytes memory key = hex"deadbeef";
        bytes memory cred = abi.encodePacked(address(v), key);

        EPUserOp memory migOp = _buildSignedMigrateOp(key0, cred);
        EPUserOp memory badPostOp =
            _buildOp(address(account), entryPoint.getNonce(address(account), 0), _emptyBatchCallData());
        badPostOp.signature = hex"dead";

        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 1, "AA24 signature error"));
        _handleTwo(migOp, badPostOp);

        assertEq(account.signer(), vm.addr(key0));
        assertEq(account.emergencySigner(), emergency0);
        assertEq(account.postBunkerSigner().length, 0);
        assertEq(uint64(entryPoint.getNonce(address(account), account.MIGRATION_NONCE_KEY())), 0);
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
            EPUserOp memory migOp = _buildOp(address(acc), acc.MIGRATION_NONCE(), _emptyBatchCallData());
            migOp.signature = _signBunker(acc, key0, entryPoint.getUserOpHash(migOp), cred);
            _handleSingle(migOp);

            EPUserOp memory nextOp = _buildOp(address(acc), entryPoint.getNonce(address(acc), 0), _emptyBatchCallData());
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
        EPUserOp memory op1 = _buildSignedMigrateOp(key1, cred1);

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

    // 7b. A subsequent post-Bunker op in the same bundle after dedicated migration CAN invoke updatePostBunkerSigner().
    function test_postBunkerUpdateAllowedInSubsequentOpAfterDedicatedMigration() public {
        Mock7913Verifier legitV1 = new Mock7913Verifier();
        Mock7913Verifier legitV2 = new Mock7913Verifier();
        bytes memory keyA = hex"1111";
        bytes memory cred1 = abi.encodePacked(address(legitV1), keyA);
        bytes memory cred2 = abi.encodePacked(address(legitV2), hex"2222");

        EPUserOp memory migOp = _buildSignedMigrateOp(key0, cred1);

        EPUserOp memory pbUpdateOp = _buildOp(
            address(account),
            entryPoint.getNonce(address(account), 0),
            _batchCallData(_singleCall(address(account), 0, abi.encodeCall(account.updatePostBunkerSigner, (cred2))))
        );
        pbUpdateOp.signature = abi.encode(keyA, entryPoint.getUserOpHash(pbUpdateOp));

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
            _handleSingle(_buildSignedMigrateOp(key2, abi.encodePacked(address(v1), key)));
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
        bytes memory xferCd = _batchCallData(_singleCall(recipient, 1 wei, ""));

        // Warm-up rotation #1 on both accounts (key0 -> key1)
        _handleSingle(_buildSignedRotateOp(key0, vm.addr(key1), _singleCall(recipient, 1 wei, "")));
        {
            EPUserOp memory op = _buildOp(address(localAcc), entryPoint.getNonce(address(localAcc), 0), xferCd);
            bytes memory nextAuth = abi.encodePacked(vm.addr(key1));
            op.signature = abi.encodePacked(
                _signRaw(key0, localAcc.bunkerAuthDigest(entryPoint.getUserOpHash(op), nextAuth)), nextAuth
            );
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
        EPUserOp memory localOp2 = _buildOp(address(localAcc), entryPoint.getNonce(address(localAcc), 0), xferCd);
        {
            bytes memory nextAuth = abi.encodePacked(vm.addr(key2));
            localOp2.signature = abi.encodePacked(
                _signRaw(key1, localAcc.bunkerAuthDigest(entryPoint.getUserOpHash(localOp2), nextAuth)), nextAuth
            );
        }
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
        EPUserOp memory replacementOp =
            _buildOp(address(account), _rotateNonce(s1, 0), _batchCallData(_singleCall(recipient, 0.05 ether, "")));
        replacementOp.gasFees = _packGas(2 gwei, 4 gwei);
        replacementOp.signature =
            _signBunker(account, key0, entryPoint.getUserOpHash(replacementOp), abi.encodePacked(s1));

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

    // 11. Bundler-free cold emergency recovery preserves one-time key admission and is permanently disabled after migration.
    function test_emergencyRecoveryAndNonceRetirementViaEntryPoint() public {
        address s0 = vm.addr(key0);
        address s1 = vm.addr(key1);
        address s2 = vm.addr(key2);
        address s3 = vm.addr(key3);
        address emergency1 = makeAddr("emergency1");
        address emergency2 = makeAddr("emergency2");
        address attacker = makeAddr("attacker");

        _handleSingle(_buildSignedRotateOp(key0, s1, new Execution[](0)));

        vm.prank(attacker);
        vm.expectRevert(abi.encodeWithSelector(OZAccount.AccountUnauthorized.selector, attacker));
        account.recover(s2, emergency1);

        vm.startPrank(emergency0);
        vm.expectRevert(BunkerAccount.InvalidNewSigner.selector);
        account.recover(s0, emergency1);
        vm.expectRevert(BunkerAccount.InvalidNewSigner.selector);
        account.recover(s1, emergency1);
        vm.expectRevert(BunkerAccount.InvalidNewSigner.selector);
        account.recover(emergency0, emergency1);
        vm.expectRevert(BunkerAccount.InvalidNewSigner.selector);
        account.recover(s2, s1);

        account.recover(s2, emergency1);
        vm.stopPrank();

        assertEq(account.signer(), s2);
        assertEq(account.emergencySigner(), emergency1);
        assertEq(uint64(entryPoint.getNonce(address(account), uint192(uint160(emergency0)))), 1);
        assertEq(uint64(entryPoint.getNonce(address(account), uint192(uint160(s2)))), 1);

        vm.prank(emergency0);
        vm.expectRevert(abi.encodeWithSelector(OZAccount.AccountUnauthorized.selector, emergency0));
        account.recover(s3, address(0));

        EPUserOp memory admitBurnedEmergency = _buildSignedRotateOp(key2, emergency0, new Execution[](0));
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA25 invalid account nonce"));
        _handleSingle(admitBurnedEmergency);

        _handleSingle(
            _buildSignedRotateOp(
                key2, s3, _singleCall(address(account), 0, abi.encodeCall(account.setEmergencySigner, (emergency2)))
            )
        );
        assertEq(account.signer(), s3);
        assertEq(account.emergencySigner(), emergency2);

        EPUserOp memory replayRecoveredS2 = _buildSignedRotateOp(key3, s2, new Execution[](0));
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA25 invalid account nonce"));
        _handleSingle(replayRecoveredS2);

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

        vm.prank(emergency2);
        vm.expectRevert(AccountBase.AlreadyMigrated.selector);
        account.recover(vm.addr(999), address(0));

        EPUserOp memory pbOp =
            _buildOp(address(account), entryPoint.getNonce(address(account), 0), _emptyBatchCallData());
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
            signature: abi.encodePacked(new bytes(65), s1)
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
        EPUserOp memory migOp = _buildSignedMigrateOp(key0, cred52);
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
            signature: abi.encodePacked(new bytes(65), cred52)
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
