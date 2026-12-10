// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Vm} from "forge-std/Vm.sol";
import {console2} from "forge-std/console2.sol";
import {RotationFixture} from "./RotationSafetyAndRecovery.t.sol";
import {PackedUserOperation as Op} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {Execution} from "@openzeppelin/contracts/interfaces/draft-IERC7579.sol";
import {Account as OZAccount} from "@openzeppelin/contracts/account/Account.sol";
import {BunkerAccount} from "../../src/BunkerAccount.sol";
import {MigrationValidator} from "../../src/modules/MigrationValidator.sol";
import {KernelNonceLaneValidator} from "../../src/modules/KernelNonceLaneValidator.sol";

/// @notice Part 1: consumed-signer deadlock audit across hosts.
/// Part 4B: Patch B signer-freshness correctness, fail-closed behaviour and forge-level gas/storage measurements.
/// Authoritative receipt-level numbers come from `scripts/experiments/part1_and_4b_eval.py` on Anvil.
contract Part1And4BMeasurementsTest is RotationFixture {
    string constant STOCK_EP = "dependencies/account-abstraction-0.9.0/contracts/core/EntryPoint.sol:EntryPoint";
    string constant PATCHED_EP = "EntryPointNonceFreshness";
    address constant RECIPIENT = 0x000000000000000000000000000000000000dEaD;

    enum Config {
        StockBunker, // (a) BunkerAccount + stock EntryPoint v0.9
        NextLaneControl, // (b) BunkerAccountNextLaneControl + stock EntryPoint v0.9
        PatchB, // (c) BunkerAccountNonceFreshness + EntryPointNonceFreshness
        PortableKernel // (d) MigrationValidator on KernelUUPS + stock EntryPoint v0.9
    }

    struct Fresh {
        uint256 entryPoint;
        uint256 account;
        uint256 validator;
        uint256 other;
    }

    // ---------------------------------------------------------------------
    // Helpers
    // ---------------------------------------------------------------------

    function _transfer() internal pure returns (Execution[] memory calls) {
        calls = new Execution[](1);
        calls[0] = Execution(RECIPIENT, 1, "");
    }

    function _withSet(Execution[] memory calls, uint8 slot, uint256 key)
        internal
        view
        returns (Execution[] memory out)
    {
        out = new Execution[](calls.length + 1);
        for (uint256 i; i < calls.length; i++) {
            out[i] = calls[i];
        }
        out[calls.length] = _set(slot, key)[0];
    }

    /// @dev Same shape as the fixture op, but with `callGasLimit = 40_000` so EntryPoint v0.9's 10% unused-gas
    /// penalty (charged only when unused call gas exceeds 40,000) never applies to measured `actualGasUsed`.
    function _opG(uint256 key, uint256 nonce, Execution[] memory calls, address next)
        internal
        view
        returns (Op memory)
    {
        return _opL(key, nonce, calls, next, 40_000);
    }

    function _opL(uint256 key, uint256 nonce, Execution[] memory calls, address next, uint256 callGas)
        internal
        view
        returns (Op memory op)
    {
        op.sender = account;
        op.nonce = nonce;
        op.callData = _data(calls, abi.encodePacked(next));
        op.accountGasLimits = bytes32((uint256(300_000) << 128) | callGas);
        op.preVerificationGas = 50_000;
        op.gasFees = bytes32((uint256(1 gwei) << 128) | 2 gwei);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, ep.getUserOpHash(op));
        op.signature = abi.encodePacked(r, s, v);
    }

    /// @dev Sends a single op and returns `UserOperationEvent.success` and `actualGasUsed`.
    function _sendRecord(Op memory op) internal returns (bool success, uint256 actualGasUsed) {
        vm.recordLogs();
        _send(op);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        for (uint256 i; i < logs.length; i++) {
            if (logs[i].emitter == address(ep) && logs[i].topics[0] == IEntryPoint.UserOperationEvent.selector) {
                (, success,, actualGasUsed) = abi.decode(logs[i].data, (uint256, bool, uint256, uint256));
                return (success, actualGasUsed);
            }
        }
        revert("no UserOperationEvent");
    }

    function _fresh(Vm.AccountAccess[] memory accesses) internal view returns (Fresh memory f) {
        address[96] memory who;
        bytes32[96] memory slot;
        bytes32[96] memory first;
        bytes32[96] memory last;
        uint256 n;
        for (uint256 i; i < accesses.length; i++) {
            Vm.StorageAccess[] memory s = accesses[i].storageAccesses;
            for (uint256 j; j < s.length; j++) {
                if (!s[j].isWrite || s[j].reverted) continue;
                uint256 k;
                while (k < n && (who[k] != s[j].account || slot[k] != s[j].slot)) {
                    k++;
                }
                if (k == n) {
                    who[n] = s[j].account;
                    slot[n] = s[j].slot;
                    first[n] = s[j].previousValue;
                    n++;
                }
                last[k] = s[j].newValue;
            }
        }
        for (uint256 k; k < n; k++) {
            if (first[k] != bytes32(0) || last[k] == bytes32(0)) continue;
            if (who[k] == address(ep)) f.entryPoint++;
            else if (who[k] == account) f.account++;
            else if (who[k] == validator) f.validator++;
            else f.other++;
        }
    }

    function _assertWedgedLaneHost(Host kind) internal {
        // Ops are built before `expectRevert` because building calls `getUserOpHash`.
        Op memory spent = _rotate(1, 5, 0, 0);
        Op memory retired = _rotate(2, 5, 0, 0);
        Op memory stranger = _rotate(5, 6, 0, 0);
        // Registered slot-0 signer (vm.addr(1)) has a consumed lane: seq 0 is rejected by EntryPoint.
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA25 invalid account nonce"));
        _send(spent);
        // Any non-zero sequence is rejected by the account/validator nonce policy (`InvalidNonce`). The standalone
        // account bubbles it as AA23; Kernel maps the validator revert to SIG_VALIDATION_FAILED (AA24).
        Op memory seq1 = _op(1, _nonce(1, 0, 0) | 1, new Execution[](0), abi.encodePacked(vm.addr(5)));
        vm.expectRevert(
            kind == Host.Standalone
                ? abi.encodeWithSelector(
                    IEntryPoint.FailedOpWithRevert.selector,
                    0,
                    "AA23 reverted",
                    abi.encodeWithSelector(BunkerAccount.InvalidNonce.selector)
                )
                : abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error")
        );
        _send(seq1);
        // Retired signer 2 (consumed lane) and an unregistered fresh key cannot authorize either.
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA25 invalid account nonce"));
        _send(retired);
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _send(stranger);
    }

    /// @dev The validator itself reverts `InvalidNewSigner` (called exactly as the host would call it).
    function _assertValidatorRejects(Op memory op) internal {
        bytes32 hash = ep.getUserOpHash(op);
        vm.prank(account);
        (bool ok, bytes memory reason) =
            validator.call(abi.encodeWithSelector(MigrationValidator.validateUserOp.selector, op, hash));
        assertFalse(ok);
        assertEq(reason, abi.encodeWithSelector(MigrationValidator.InvalidNewSigner.selector));
    }

    /// @dev How each portable host surfaces the validator's `InvalidNewSigner` revert to EntryPoint:
    /// MSAAdvanced bubbles it (AA23 with the inner selector); stock KernelUUPS (Kernel v4 c960b42
    /// `_validateUserOpValidator`) maps any validator revert to SIG_VALIDATION_FAILED (AA24).
    function _portableRejection(Host kind) internal pure returns (bytes memory) {
        if (kind == Host.PortableKernel) {
            return abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error");
        }
        return abi.encodeWithSelector(
            IEntryPoint.FailedOpWithRevert.selector,
            0,
            "AA23 reverted",
            abi.encodeWithSelector(MigrationValidator.InvalidNewSigner.selector)
        );
    }

    // ---------------------------------------------------------------------
    // Part 1: rotation into an already-consumed signer
    // ---------------------------------------------------------------------

    function _consumedRotation(Host kind, bool sibling) internal {
        _entry(STOCK_EP);
        _host(kind, "BunkerAccount");
        bool laneHost = kind == Host.Standalone || kind == Host.NonceKernel;
        address backup = sibling ? vm.addr(11) : address(0);

        // Op 0: signer 1 rotates to 2 (consuming signer 1); optionally installs sibling 11 in slot 1.
        _send(_op(1, _nonce(1, 0, 0), sibling ? _set(1, 11) : new Execution[](0), abi.encodePacked(vm.addr(2))));
        _slots(vm.addr(2), backup);

        // Op 1: signer 2 rotates slot 0 BACK into already-consumed signer 1.
        Op memory back = _rotate(2, 1, 0, 1);
        uint64 slot0Seq = 2; // next portable stream-0 sequence for slot 0
        if (!laneHost) {
            // Portable MigrationValidator rejects the consumed signer during validation.
            assertTrue(MigrationValidator(validator).isSignerUsed(account, vm.addr(1)));
            _assertValidatorRejects(back);
            vm.expectRevert(_portableRejection(kind));
            _send(back);
            _slots(vm.addr(2), backup);
            assertEq(_seq(back.nonce), 1);
            // The outgoing signer remains immediately usable to rotate to a fresh key.
            _send(_rotate(2, 3, 0, 1));
            _slots(vm.addr(3), backup);
            if (!sibling) return;
        } else {
            // Signer-lane hosts accept the rotation: validation has no lane-freshness check.
            _send(back);
            _slots(vm.addr(1), backup);
            assertEq(_seq(_nonce(1, 0, 0)), 1);
            assertEq(_seq(_nonce(2, 0, 0)), 1);
            _assertWedgedLaneHost(kind);
            _slots(vm.addr(1), backup);
            if (!sibling) {
                // Management entry points are reachable only through an authorized op: permanently wedged.
                if (kind == Host.Standalone) {
                    vm.expectRevert(abi.encodeWithSelector(OZAccount.AccountUnauthorized.selector, address(this)));
                    BunkerAccount(payable(account)).setSigner(0, vm.addr(5));
                } else {
                    vm.expectRevert(KernelNonceLaneValidator.NotBunkerMode.selector);
                    KernelNonceLaneValidator(validator).setSigner(0, vm.addr(5));
                }
                _slots(vm.addr(1), address(0));
                return;
            }
            slot0Seq = 0;
        }

        // Sibling's execution-phase setSigner rejects a consumed key; its own rotation (validation) persists.
        (bool ok,) = _sendRecord(_op(11, _nonce(11, 1, 0), _set(0, 2), abi.encodePacked(vm.addr(12))));
        assertFalse(ok);
        address slot0 = laneHost ? vm.addr(1) : vm.addr(3);
        _slots(slot0, vm.addr(12));
        // Healthy sibling replaces slot 0 with a fresh key, then the fresh slot-0 key operates normally.
        _send(_op(12, _nonce(12, 1, 1), _set(0, 5), abi.encodePacked(vm.addr(13))));
        _slots(vm.addr(5), vm.addr(13));
        _send(_rotate(5, 6, 0, slot0Seq));
        _slots(vm.addr(6), vm.addr(13));
    }

    function test_p1_standalone_singleSlot_wedged() public {
        _consumedRotation(Host.Standalone, false);
    }

    function test_p1_standalone_twoSlot_siblingRecovers() public {
        _consumedRotation(Host.Standalone, true);
    }

    function test_p1_nonceLaneKernel_singleSlot_wedged() public {
        _consumedRotation(Host.NonceKernel, false);
    }

    function test_p1_nonceLaneKernel_twoSlot_siblingRecovers() public {
        _consumedRotation(Host.NonceKernel, true);
    }

    function test_p1_portableKernel_rejectsConsumed_singleSlot() public {
        _consumedRotation(Host.PortableKernel, false);
    }

    function test_p1_portableKernel_rejectsConsumed_twoSlot() public {
        _consumedRotation(Host.PortableKernel, true);
    }

    function test_p1_portableMSA_rejectsConsumed_singleSlot() public {
        _consumedRotation(Host.PortableMSA, false);
    }

    function test_p1_portableMSA_rejectsConsumed_twoSlot() public {
        _consumedRotation(Host.PortableMSA, true);
    }

    // ---------------------------------------------------------------------
    // Part 4B: configurations, rejection, fail-closed, measurements
    // ---------------------------------------------------------------------

    /// @dev Deploys configuration `c` and performs the first-use warm-up rotation 1 -> 2 with a 1-wei transfer
    /// (installing sibling 11 in slot 1 when `sibling`), leaving the account in steady state.
    function _config(Config c, bool sibling) internal {
        _entry(c == Config.PatchB ? PATCHED_EP : STOCK_EP);
        string memory impl = c == Config.NextLaneControl
            ? "BunkerAccountNextLaneControl"
            : c == Config.PatchB ? "BunkerAccountNonceFreshness" : "BunkerAccount";
        _host(c == Config.PortableKernel ? Host.PortableKernel : Host.Standalone, impl);
        vm.deal(account, 1 ether);
        vm.deal(RECIPIENT, 1);
        Execution[] memory warm = sibling ? _withSet(_transfer(), 1, 11) : _transfer();
        (bool ok,) = _sendRecord(_opL(1, _nonce(1, 0, 0), warm, vm.addr(2), 200_000));
        assertTrue(ok);
        _slots(vm.addr(2), sibling ? vm.addr(11) : address(0));
    }

    function _spentLaneError(Config c) internal pure returns (bytes memory) {
        if (c == Config.PatchB) {
            return abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "next nonce lane unavailable");
        }
        if (c == Config.PortableKernel) return _portableRejection(Host.PortableKernel);
        return abi.encodeWithSelector(
            IEntryPoint.FailedOpWithRevert.selector,
            0,
            "AA23 reverted",
            abi.encodeWithSelector(BunkerAccount.InvalidNewSigner.selector)
        );
    }

    function _rejectSpent(Config c, bool sibling) internal {
        _config(c, sibling);
        address backup = sibling ? vm.addr(11) : address(0);
        Op memory bad = _opG(2, _nonce(2, 0, 1), _transfer(), vm.addr(1));
        uint64 outgoing = _seq(bad.nonce);
        if (c == Config.StockBunker) {
            // Baseline: the stock account ACCEPTS the rotation into the spent lane (Part 1 wedge precursor).
            (bool ok,) = _sendRecord(bad);
            assertTrue(ok);
            _slots(vm.addr(1), backup);
            Op memory stuck = _opG(1, _nonce(1, 0, 0), _transfer(), vm.addr(3));
            vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA25 invalid account nonce"));
            _send(stuck);
            return;
        }
        if (c == Config.PortableKernel) _assertValidatorRejects(bad);
        vm.expectRevert(_spentLaneError(c));
        _send(bad);
        // Both signer slots and the outgoing signer's nonce are unchanged.
        _slots(vm.addr(2), backup);
        assertEq(_seq(bad.nonce), outgoing);
        assertEq(RECIPIENT.balance, 2);
        // The outgoing signer remains immediately usable to rotate to a fresh key.
        (bool ok2,) = _sendRecord(_opG(2, _nonce(2, 0, 1), _transfer(), vm.addr(3)));
        assertTrue(ok2);
        _slots(vm.addr(3), backup);
        assertEq(_seq(bad.nonce), outgoing + 1);
        if (sibling) {
            // The sibling is also rejected when rotating into any spent signer, and remains usable.
            Op memory sib = _opG(11, _nonce(11, 1, 0), _transfer(), vm.addr(2));
            if (c == Config.PortableKernel) _assertValidatorRejects(sib);
            vm.expectRevert(_spentLaneError(c));
            _send(sib);
            _slots(vm.addr(3), vm.addr(11));
            (bool ok3,) = _sendRecord(_opG(11, _nonce(11, 1, 0), _transfer(), vm.addr(12)));
            assertTrue(ok3);
            _slots(vm.addr(3), vm.addr(12));
        }
    }

    function test_p4b_reject_stockBaselineAccepts_single() public {
        _rejectSpent(Config.StockBunker, false);
    }

    function test_p4b_reject_stockBaselineAccepts_sibling() public {
        _rejectSpent(Config.StockBunker, true);
    }

    function test_p4b_reject_nextLaneControl_single() public {
        _rejectSpent(Config.NextLaneControl, false);
    }

    function test_p4b_reject_nextLaneControl_sibling() public {
        _rejectSpent(Config.NextLaneControl, true);
    }

    function test_p4b_reject_patchB_single() public {
        _rejectSpent(Config.PatchB, false);
    }

    function test_p4b_reject_patchB_sibling() public {
        _rejectSpent(Config.PatchB, true);
    }

    function test_p4b_reject_portableKernel_single() public {
        _rejectSpent(Config.PortableKernel, false);
    }

    function test_p4b_reject_portableKernel_sibling() public {
        _rejectSpent(Config.PortableKernel, true);
    }

    /// @dev Patch B accounts return 64 bytes from `validateUserOp`; stock v0.9 treats any return size other than
    /// 32 as failure and bubbles the (successful) 64-byte return as the AA23 revert payload.
    function test_p4b_patchBAccountFailsClosedOnStockEntryPoint() public {
        _entry(STOCK_EP);
        _host(Host.Standalone, "BunkerAccountNonceFreshness");
        vm.deal(account, 1 ether);
        vm.deal(RECIPIENT, 1);
        Op memory op = _opG(1, _nonce(1, 0, 0), _transfer(), vm.addr(2));
        vm.expectRevert(
            abi.encodeWithSelector(
                IEntryPoint.FailedOpWithRevert.selector,
                0,
                "AA23 reverted",
                abi.encode(uint256(0), uint256(uint160(vm.addr(2))))
            )
        );
        _send(op);
        _slots(vm.addr(1), address(0));
        assertEq(_seq(op.nonce), 0);
        assertEq(RECIPIENT.balance, 1);

        // Scope note: the terminal Bunker -> ERC-7913 transition activates ERC-7913 mode during validation, so the
        // freshness hook is skipped and a 32-byte word is returned; it still succeeds on stock v0.9.
        Op memory terminal = _op(1, _nonce(1, 0, 0), new Execution[](0), abi.encodePacked(address(this), bytes1(0x01)));
        _send(terminal);
        _slots(address(0), address(0));
        assertEq(_seq(op.nonce), 1);
    }

    /// @dev Steady-state rotation (signer 2 -> 3, or sibling 11 -> 12) with a 1-wei transfer to a pre-funded
    /// recipient. Returns `UserOperationEvent.actualGasUsed` and fresh storage slots by owner.
    function _measure(Config c, bool sibling, bool slot1Signs) internal returns (uint256 used, Fresh memory f) {
        _config(c, sibling);
        // Portable hosts share stream 0 so the measured op is a steady-state (warm) EntryPoint nonce write.
        Op memory op = slot1Signs
            ? _opG(11, _nonce(11, 0, 1), _transfer(), vm.addr(12))
            : _opG(2, _nonce(2, 0, 1), _transfer(), vm.addr(3));
        vm.startStateDiffRecording();
        bool ok;
        (ok, used) = _sendRecord(op);
        f = _fresh(vm.stopAndReturnStateDiff());
        assertTrue(ok);
        assertEq(RECIPIENT.balance, 3);
        if (slot1Signs) _slots(vm.addr(2), vm.addr(12));
        else _slots(vm.addr(3), sibling ? vm.addr(11) : address(0));
        if (c == Config.PortableKernel) {
            // One fresh `_usedSigners[next][account]` slot in the validator; EntryPoint stream nonce is a warm write.
            assertEq(f.entryPoint, 0);
            assertEq(f.validator, 1);
        } else {
            // One fresh `nonceSequenceNumber[account][signer lane]` slot in EntryPoint; account writes are warm.
            assertEq(f.entryPoint, 1);
            assertEq(f.validator, 0);
        }
        assertEq(f.account, 0);
        assertEq(f.other, 0);
    }

    function test_p4b_gasAndStorageMatrix() public {
        string[4] memory names = ["a_stock", "b_nextLaneControl", "c_patchB", "d_portableKernel"];
        string[3] memory variants = ["1slot", "2slot_slot0Signs", "2slot_slot1Signs"];
        uint256[4][3] memory gas;
        for (uint256 v; v < 3; v++) {
            for (uint256 c; c < 4; c++) {
                uint256 snap = vm.snapshotState();
                (uint256 used, Fresh memory f) = _measure(Config(c), v > 0, v == 2);
                gas[v][c] = used;
                console2.log(
                    string.concat(variants[v], " ", names[c]),
                    used,
                    f.entryPoint * 1000 + f.validator /* EP*1000 + validator fresh slots */
                );
                assertTrue(vm.revertToState(snap));
            }
            // Freshness enforcement costs gas on every successful rotation relative to the wallet-preflight baseline.
            assertGt(gas[v][1], gas[v][0]);
            assertGt(gas[v][2], gas[v][0]);
            console2.log(string.concat(variants[v], " (b)-(a)"), gas[v][1] - gas[v][0]);
            console2.log(string.concat(variants[v], " (c)-(a)"), gas[v][2] - gas[v][0]);
            if (gas[v][1] >= gas[v][2]) console2.log(string.concat(variants[v], " (b)-(c)"), gas[v][1] - gas[v][2]);
            else console2.log(string.concat(variants[v], " (c)-(b)"), gas[v][2] - gas[v][1]);
        }
    }
}
