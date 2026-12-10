// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {RotationFixture} from "./RotationSafetyAndRecovery.t.sol";
import {PackedUserOperation as Op} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {Execution} from "@openzeppelin/contracts/interfaces/draft-IERC7579.sol";
import {BunkerAccount} from "../../src/BunkerAccount.sol";

contract EntryPointNonceFreshnessTest is RotationFixture {
    function _run(bool patched, bool sibling) internal {
        _entry(
            patched
                ? "EntryPointNonceFreshness"
                : "dependencies/account-abstraction-0.9.0/contracts/core/EntryPoint.sol:EntryPoint"
        );
        _host(Host.Standalone, patched ? "BunkerAccountNonceFreshness" : "BunkerAccountNextLaneControl");
        _send(_op(1, _nonce(1, 0, 0), sibling ? _set(1, 11) : new Execution[](0), abi.encodePacked(vm.addr(2))));
        address backup = sibling ? vm.addr(11) : address(0);
        Op memory a = _rotate(2, 3, 0, 0);
        Op memory bad = _rotate(3, 2, 0, 0);
        bytes memory failure = patched
            ? abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 1, "next nonce lane unavailable")
            : abi.encodeWithSelector(
                IEntryPoint.FailedOpWithRevert.selector,
                1,
                "AA23 reverted",
                abi.encodeWithSelector(BunkerAccount.InvalidNewSigner.selector)
            );
        vm.expectRevert(failure);
        _pair(a, bad);
        _slots(vm.addr(2), backup);
        assertEq(_seq(a.nonce), 0);
        assertEq(_seq(bad.nonce), 0);
        Op memory spent = _rotate(2, 1, 0, 0);
        vm.expectRevert(
            patched
                ? abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "next nonce lane unavailable")
                : abi.encodeWithSelector(
                    IEntryPoint.FailedOpWithRevert.selector,
                    0,
                    "AA23 reverted",
                    abi.encodeWithSelector(BunkerAccount.InvalidNewSigner.selector)
                )
        );
        _send(spent);
        _slots(vm.addr(2), backup);
        assertEq(_seq(a.nonce), 0);
        if (sibling) {
            _pair(a, _rotate(11, 12, 0, 0));
            _slots(vm.addr(3), vm.addr(12));
        } else {
            _pair(a, _rotate(3, 4, 0, 0));
            _slots(vm.addr(4), address(0));
        }
    }

    function test_controlSingle() public {
        _run(false, false);
    }

    function test_controlSibling() public {
        _run(false, true);
    }

    function test_patchSingle() public {
        _run(true, false);
    }

    function test_patchSibling() public {
        _run(true, true);
    }
}
