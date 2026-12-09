// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {EntryPoint} from "account-abstraction/core/EntryPoint.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation as Op} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {ERC4337Utils} from "@openzeppelin/contracts/account/utils/ERC4337Utils.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {IERC7821} from "@openzeppelin/contracts/interfaces/draft-IERC7821.sol";
import {Execution} from "@openzeppelin/contracts/interfaces/draft-IERC7579.sol";
import {BunkerAccount} from "../../src/BunkerAccount.sol";
import {BATCH_OPDATA_MODE} from "../../src/Constants.sol";
import {MigrationValidator} from "../../src/modules/MigrationValidator.sol";
import {KernelNonceLaneValidator} from "../../src/modules/KernelNonceLaneValidator.sol";
import {KernelUUPSWithValidationContext} from "../../src/kernel/KernelUUPSWithValidationContext.sol";
import {KernelUUPS} from "kernel/KernelUUPS.sol";
import {Install} from "kernel/types/Structs.sol";
import {MSAAdvancedV09} from "../ERC7579PortableMigration.t.sol";
import {MSAAdvanced} from "erc7579/MSAAdvanced.sol";
import {MSAProxy} from "erc7579/utils/MSAProxy.sol";
import {Bootstrap, BootstrapConfig} from "erc7579/utils/Bootstrap.sol";

interface ISignerSlots {
    function bunkerSigner(address account, uint8 slot) external view returns (address);
    function setSigner(uint8 slot, address who) external;
}

abstract contract RotationFixture is Test {
    enum Host {
        Standalone,
        NonceKernel,
        PortableKernel,
        PortableMSA
    }
    EntryPoint ep;
    Host host;
    address account;
    address validator;
    address payable beneficiary = payable(address(0xbeef));
    address bundler = address(0xb0b);

    function _entry(string memory artifact) internal {
        deployCodeTo(artifact, address(ERC4337Utils.ENTRYPOINT_V09));
        ep = EntryPoint(payable(address(ERC4337Utils.ENTRYPOINT_V09)));
    }

    function _host(Host kind, string memory standaloneImpl) internal {
        host = kind;
        address first = vm.addr(1);
        if (kind == Host.Standalone) {
            account = address(
                new ERC1967Proxy(
                    deployCode(standaloneImpl), abi.encodeCall(BunkerAccount.initialize, (first, address(0)))
                )
            );
            validator = account;
        } else {
            validator = kind == Host.NonceKernel
                ? address(new KernelNonceLaneValidator(address(0)))
                : address(new MigrationValidator());
            if (kind == Host.PortableMSA) {
                BootstrapConfig[] memory validators = new BootstrapConfig[](1);
                validators[0] = BootstrapConfig(validator, abi.encodePacked(first));
                BootstrapConfig[] memory empty = new BootstrapConfig[](0);
                bytes memory init =
                    (new Bootstrap())._getInitMSACalldata(validators, empty, BootstrapConfig(address(0), ""), empty);
                account = address(
                    new MSAProxy(deployCode("MSAAdvancedV09"), abi.encodeCall(MSAAdvanced.initializeAccount, (init)))
                );
            } else {
                Install[] memory modules = new Install[](1);
                modules[0] = Install(1, validator, abi.encodePacked(first), "");
                address impl = kind == Host.NonceKernel
                    ? address(new KernelUUPSWithValidationContext(ep))
                    : address(new KernelUUPS(ep));
                account = address(new ERC1967Proxy(impl, abi.encodeCall(KernelUUPS.initialize, (modules))));
            }
        }
        ep.depositTo{value: 1 ether}(account);
    }

    function _slots(address first, address second) internal view {
        if (host == Host.Standalone) {
            assertEq(BunkerAccount(payable(account)).signer0(), first);
            assertEq(BunkerAccount(payable(account)).signer1(), second);
        } else {
            assertEq(ISignerSlots(validator).bunkerSigner(account, 0), first);
            assertEq(ISignerSlots(validator).bunkerSigner(account, 1), second);
        }
    }

    function _nonce(uint256 key, uint16 stream, uint64 seq) internal view returns (uint256) {
        if (host == Host.Standalone) return uint256(uint160(vm.addr(key))) << 64;
        if (host == Host.NonceKernel) return KernelNonceLaneValidator(validator).encodeSignerNonce(vm.addr(key));
        uint256 prefix = host == Host.PortableMSA ? uint256(uint160(validator)) << 96 : 0;
        return prefix | uint256(stream) << 64 | seq;
    }

    function _data(Execution[] memory calls, bytes memory auth) internal pure returns (bytes memory) {
        return abi.encodeCall(IERC7821.execute, (BATCH_OPDATA_MODE, abi.encode(calls, auth)));
    }

    function _op(uint256 key, uint256 nonce, Execution[] memory calls, bytes memory auth)
        internal
        view
        returns (Op memory op)
    {
        op.sender = account;
        op.nonce = nonce;
        op.callData = _data(calls, auth);
        op.accountGasLimits = bytes32((uint256(600000) << 128) | 1000000);
        op.preVerificationGas = 50000;
        op.gasFees = bytes32((uint256(1 gwei) << 128) | 2 gwei);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, ep.getUserOpHash(op));
        op.signature = abi.encodePacked(r, s, v);
    }

    function _rotate(uint256 key, uint256 nextKey, uint16 stream, uint64 seq) internal view returns (Op memory) {
        return _op(key, _nonce(key, stream, seq), new Execution[](0), abi.encodePacked(vm.addr(nextKey)));
    }

    function _send(Op memory a) internal {
        Op[] memory ops = new Op[](1);
        ops[0] = a;
        vm.prank(bundler, bundler);
        ep.handleOps(ops, beneficiary);
    }

    function _pair(Op memory a, Op memory b) internal {
        Op[] memory ops = new Op[](2);
        ops[0] = a;
        ops[1] = b;
        vm.prank(bundler, bundler);
        ep.handleOps(ops, beneficiary);
    }

    function _set(uint8 slot, uint256 key) internal view returns (Execution[] memory calls) {
        calls = new Execution[](1);
        calls[0] = Execution(validator, 0, abi.encodeCall(ISignerSlots.setSigner, (slot, vm.addr(key))));
    }

    function _seq(uint256 nonce) internal view returns (uint64) {
        return uint64(ep.getNonce(account, uint192(nonce >> 64)));
    }
}

contract RotationSafetyAndRecoveryTest is RotationFixture {
    function setUp() public {
        _entry("dependencies/account-abstraction-0.9.0/contracts/core/EntryPoint.sol:EntryPoint");
    }

    function _matrix(Host kind) internal {
        _host(kind, "BunkerAccount");
        for (uint256 slots = 1; slots <= 2; slots++) {
            uint256 initial = vm.snapshotState();
            // A valid first operation installs the sibling during execution when requested.
            _send(_op(1, _nonce(1, 0, 0), slots == 2 ? _set(1, 11) : new Execution[](0), abi.encodePacked(vm.addr(2))));
            address sibling = slots == 2 ? vm.addr(11) : address(0);
            _slots(vm.addr(2), sibling);
            uint256 nonce = _nonce(2, 0, 1);
            uint64 seq = _seq(nonce);
            Execution[] memory calls = new Execution[](0);
            Op memory original = _op(2, nonce, calls, abi.encodePacked(vm.addr(3)));
            bytes memory saved = original.callData;
            original.callData = _data(calls, abi.encodePacked(vm.addr(4)));
            vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
            _send(original);
            _slots(vm.addr(2), sibling);
            assertEq(_seq(nonce), seq);
            original.callData = saved;

            Op memory second = _rotate(3, 4, 0, 2);
            uint256 beforePair = vm.snapshotState();
            _pair(original, second);
            _slots(vm.addr(4), sibling);
            assertTrue(vm.revertToState(beforePair));

            if (slots == 2) {
                uint256 concurrent = vm.snapshotState();
                _pair(original, _rotate(11, 12, 1, 0));
                _slots(vm.addr(3), vm.addr(12));
                assertTrue(vm.revertToState(concurrent));
            }
            second.signature = new bytes(65);
            vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 1, "AA24 signature error"));
            _pair(original, second);
            _slots(vm.addr(2), sibling);
            assertEq(_seq(nonce), seq);
            Op[] memory ops = new Op[](1);
            ops[0] = original;
            vm.prank(bundler, bundler);
            (bool ok, bytes memory reason) =
                address(ep).call{gas: 650000}(abi.encodeCall(ep.handleOps, (ops, beneficiary)));
            assertFalse(ok);
            assertEq(reason, abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA95 out of gas"));
            _slots(vm.addr(2), sibling);
            assertEq(_seq(nonce), seq);

            uint256 beforeRevert = vm.snapshotState();
            calls = new Execution[](1);
            calls[0] = Execution(address(this), 0, abi.encodeCall(this.failApplication, ()));
            _send(_op(2, nonce, calls, abi.encodePacked(vm.addr(3))));
            _slots(vm.addr(3), sibling);
            assertEq(_seq(nonce), seq + 1);
            assertTrue(vm.revertToState(beforeRevert));

            if (slots == 2) {
                // Model a lost primary. For signer-lane hosts, seed a spent primary lane
                // through the public account-owned nonce increment in the fixture.
                if (kind == Host.Standalone || kind == Host.NonceKernel) {
                    vm.prank(account);
                    ep.incrementNonce(uint192(nonce >> 64));
                    assertEq(_seq(nonce), 1);
                }
                _send(_op(11, _nonce(11, 1, 0), _set(0, 5), abi.encodePacked(vm.addr(12))));
                _slots(vm.addr(5), vm.addr(12));
            } else {
                _send(_op(2, nonce, _set(1, 12), abi.encodePacked(vm.addr(5))));
                _slots(vm.addr(5), vm.addr(12));
            }
            assertTrue(vm.revertToState(initial));
            // Direct terminal migration starting with exactly the requested slot count.
            if (slots == 2) _send(_op(1, _nonce(1, 0, 0), _set(1, 11), abi.encodePacked(vm.addr(2))));
            uint256 terminalKey = slots;
            Op memory terminal = _op(
                terminalKey,
                _nonce(terminalKey, 0, uint64(slots - 1)),
                new Execution[](0),
                abi.encodePacked(address(this), bytes1(0x01))
            );
            _send(terminal);
            _slots(address(0), address(0));
            assertTrue(vm.revertToState(initial));
        }
    }

    function failApplication() external pure {
        revert("application");
    }

    function test_standaloneMatrix() public {
        _matrix(Host.Standalone);
    }

    function test_patchedKernelMatrix() public {
        _matrix(Host.NonceKernel);
    }

    function test_portableKernelMatrix() public {
        _matrix(Host.PortableKernel);
    }

    function test_portableMSAMatrix() public {
        _matrix(Host.PortableMSA);
    }
}
