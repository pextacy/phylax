// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {PqTest} from "./MockPqc.sol";
import {PhylaxVault} from "../src/PhylaxVault.sol";
import {PqGuard} from "../src/PqGuard.sol";

/// Tests for the v2 additions of PhylaxVault: classical daily limit, emergency
/// freeze, time-locked withdrawal queue, ERC-20 support and owner rotation.
contract PhylaxVaultV2Test is PqTest {
    PhylaxVault v;
    address owner = makeAddr("owner");
    address owner2 = makeAddr("owner2");
    address guardian = makeAddr("guardian");
    address payable alice = payable(makeAddr("alice"));
    address payable mallory = payable(makeAddr("mallory"));

    uint256 constant THR = 0.1 ether;

    function setUp() public {
        _installPqc();
        _register(guardian);
        vm.deal(address(this), 100 ether);
        vm.warp(1_700_000_000);
        v = new PhylaxVault{value: 10 ether}(owner, guardian, THR, 1 hours);
    }

    function _g(bytes32 action, bytes memory args, uint256 d) internal view returns (bytes memory) {
        return _sig(guardian, v.pqMessage(guardian, action, args, d));
    }

    function _forged(bytes32 action, bytes memory args, uint256 d) internal view returns (bytes memory) {
        return _sig(mallory, v.pqMessage(guardian, action, args, d));
    }

    function _d() internal view returns (uint256) {
        return block.timestamp + 600;
    }

    // ================================================================ defaults

    function test_defaults() public view {
        assertEq(v.owner(), owner);
        assertEq(v.classicalDailyLimit(), 10 * THR);
        assertEq(v.instantPqLimit(), type(uint256).max);
        assertFalse(v.frozen());
        assertEq(v.queuedCount(), 0);
        (uint256 spent, uint256 limit, uint64 ends) = v.classicalUsage();
        assertEq(spent, 0);
        assertEq(limit, 1 ether);
        assertEq(ends, 0);
    }

    function test_defaultDailyLimitSaturates() public {
        PhylaxVault big = new PhylaxVault(owner, guardian, type(uint256).max / 5, 0);
        assertEq(big.classicalDailyLimit(), type(uint256).max);
    }

    // ============================================================ daily limit

    function test_dailyLimit_accumulatesAndBlocks() public {
        vm.startPrank(owner);
        for (uint256 i = 0; i < 10; i++) {
            v.withdraw(alice, THR);
        }
        vm.expectRevert(abi.encodeWithSelector(PhylaxVault.ClassicalDailyLimit.selector, 1, 1 ether, 1 ether));
        v.withdraw(alice, 1);
        vm.stopPrank();
        assertEq(alice.balance, 1 ether);
        (uint256 spent,, uint64 ends) = v.classicalUsage();
        assertEq(spent, 1 ether);
        assertEq(ends, block.timestamp + 1 days);
    }

    function test_dailyLimit_resetsAfterWindow() public {
        vm.startPrank(owner);
        for (uint256 i = 0; i < 10; i++) {
            v.withdraw(alice, THR);
        }
        vm.warp(block.timestamp + 1 days - 1);
        vm.expectRevert(abi.encodeWithSelector(PhylaxVault.ClassicalDailyLimit.selector, THR, 1 ether, 1 ether));
        v.withdraw(alice, THR);
        vm.warp(block.timestamp + 1);
        v.withdraw(alice, THR);
        vm.stopPrank();
        (uint256 spent,, uint64 ends) = v.classicalUsage();
        assertEq(spent, THR);
        assertEq(ends, block.timestamp + 1 days);
    }

    function test_dailyLimit_usageReportsZeroAfterExpiry() public {
        vm.prank(owner);
        v.withdraw(alice, THR);
        vm.warp(block.timestamp + 1 days);
        (uint256 spent,, uint64 ends) = v.classicalUsage();
        assertEq(spent, 0);
        assertEq(ends, 0);
    }

    function test_dailyLimit_pqPathNotCounted() public {
        uint256 d = _d();
        bytes memory sig = _g(v.ACTION_WITHDRAW(), abi.encode(alice, 5 ether), d);
        v.withdrawPq(alice, 5 ether, d, sig);
        (uint256 spent,,) = v.classicalUsage();
        assertEq(spent, 0);
    }

    function test_setClassicalLimit_pq() public {
        uint256 d = _d();
        bytes memory sig = _g(v.ACTION_SET_CLASSICAL_LIMIT(), abi.encode(uint256(0.25 ether)), d);
        vm.expectEmit(address(v));
        emit PhylaxVault.ClassicalLimitChanged(0.25 ether);
        v.setClassicalLimit(0.25 ether, d, sig);
        assertEq(v.classicalDailyLimit(), 0.25 ether);
        vm.startPrank(owner);
        v.withdraw(alice, THR);
        v.withdraw(alice, THR);
        vm.expectRevert(abi.encodeWithSelector(PhylaxVault.ClassicalDailyLimit.selector, THR, 0.2 ether, 0.25 ether));
        v.withdraw(alice, THR);
        vm.stopPrank();
    }

    function test_setClassicalLimit_loweredBelowSpent() public {
        vm.prank(owner);
        v.withdraw(alice, THR);
        uint256 d = _d();
        bytes memory sig = _g(v.ACTION_SET_CLASSICAL_LIMIT(), abi.encode(uint256(0.05 ether)), d);
        v.setClassicalLimit(0.05 ether, d, sig);
        vm.prank(owner);
        vm.expectRevert(abi.encodeWithSelector(PhylaxVault.ClassicalDailyLimit.selector, 1, THR, 0.05 ether));
        v.withdraw(alice, 1);
    }

    function test_setClassicalLimit_forgedByOwner() public {
        uint256 d = _d();
        bytes memory bad = _forged(v.ACTION_SET_CLASSICAL_LIMIT(), abi.encode(type(uint256).max), d);
        vm.prank(owner);
        vm.expectRevert(PqGuard.BadPqSignature.selector);
        v.setClassicalLimit(type(uint256).max, d, bad);
    }

    function test_setClassicalLimit_wrongActionSigRejected() public {
        // A genuine approval for a different action with identical args is useless.
        uint256 d = _d();
        bytes memory sig = _g(v.ACTION_SET_INSTANT_PQ_LIMIT(), abi.encode(uint256(5 ether)), d);
        vm.expectRevert(PqGuard.BadPqSignature.selector);
        v.setClassicalLimit(5 ether, d, sig);
    }

    function test_setClassicalLimit_replayAndExpiry() public {
        uint256 d = _d();
        bytes memory sig = _g(v.ACTION_SET_CLASSICAL_LIMIT(), abi.encode(uint256(2 ether)), d);
        v.setClassicalLimit(2 ether, d, sig);
        vm.expectRevert(PqGuard.BadPqSignature.selector);
        v.setClassicalLimit(2 ether, d, sig);
        uint256 d2 = block.timestamp + 10;
        bytes memory sig2 = _g(v.ACTION_SET_CLASSICAL_LIMIT(), abi.encode(uint256(3 ether)), d2);
        vm.warp(d2 + 1);
        vm.expectRevert(abi.encodeWithSelector(PqGuard.PqApprovalExpired.selector, d2));
        v.setClassicalLimit(3 ether, d2, sig2);
    }

    /// Model-based fuzz: a sequence of classical withdrawals at random times never
    /// exceeds the daily limit within any window, and accepts exactly what the model accepts.
    function testFuzz_dailyLimit(uint256[12] memory amounts, uint32[12] memory gaps) public {
        uint256 limit = v.classicalDailyLimit();
        uint256 start;
        uint256 spent;
        uint256 paid;
        for (uint256 i = 0; i < amounts.length; i++) {
            vm.warp(block.timestamp + bound(gaps[i], 0, 2 days));
            uint256 amt = bound(amounts[i], 0, THR);
            if (start == 0 || block.timestamp >= start + 1 days) {
                start = block.timestamp;
                spent = 0;
            }
            vm.prank(owner);
            if (spent + amt > limit) {
                vm.expectRevert(abi.encodeWithSelector(PhylaxVault.ClassicalDailyLimit.selector, amt, spent, limit));
                v.withdraw(alice, amt);
            } else {
                v.withdraw(alice, amt);
                spent += amt;
                paid += amt;
            }
            assertLe(spent, limit);
            (uint256 s,,) = v.classicalUsage();
            assertEq(s, block.timestamp < start + 1 days ? spent : 0);
        }
        assertEq(alice.balance, paid);
    }

    function testFuzz_dailyLimitNeverExceededInOneWindow(uint256 a, uint256 b, uint256 c) public {
        a = bound(a, 0, THR);
        b = bound(b, 0, THR);
        c = bound(c, 0, THR);
        uint256 d = _d();
        bytes memory sig = _g(v.ACTION_SET_CLASSICAL_LIMIT(), abi.encode(uint256(0.2 ether)), d);
        v.setClassicalLimit(0.2 ether, d, sig);
        uint256[3] memory xs = [a, b, c];
        for (uint256 i = 0; i < 3; i++) {
            vm.prank(owner);
            try v.withdraw(alice, xs[i]) {} catch {}
        }
        assertLe(alice.balance, 0.2 ether);
    }

    // ================================================================= freeze

    function test_ownerFreeze_instant_blocksClassical() public {
        vm.expectEmit(address(v));
        emit PhylaxVault.Frozen(owner, false);
        vm.prank(owner);
        v.ownerFreeze();
        assertTrue(v.frozen());
        vm.prank(owner);
        vm.expectRevert(PhylaxVault.VaultFrozen.selector);
        v.withdraw(alice, 0.01 ether);
    }

    function test_ownerFreeze_onlyOwner() public {
        vm.prank(mallory);
        vm.expectRevert(PhylaxVault.NotOwner.selector);
        v.ownerFreeze();
        vm.prank(guardian); // the guardian must use the PQ path
        vm.expectRevert(PhylaxVault.NotOwner.selector);
        v.ownerFreeze();
    }

    function test_ownerFreeze_twice() public {
        vm.startPrank(owner);
        v.ownerFreeze();
        vm.expectRevert(PhylaxVault.AlreadyFrozen.selector);
        v.ownerFreeze();
        vm.stopPrank();
    }

    function test_frozen_pqWithdrawStillWorks() public {
        vm.prank(owner);
        v.ownerFreeze();
        uint256 d = _d();
        bytes memory sig = _g(v.ACTION_WITHDRAW(), abi.encode(alice, 2 ether), d);
        v.withdrawPq(alice, 2 ether, d, sig);
        assertEq(alice.balance, 2 ether);
    }

    function test_guardianFreezeAndUnfreeze() public {
        uint256 d = _d();
        bytes memory f = _g(v.ACTION_FREEZE(), "", d);
        vm.expectEmit(address(v));
        emit PhylaxVault.Frozen(guardian, true);
        v.freeze(d, f);
        assertTrue(v.frozen());
        bytes memory u = _g(v.ACTION_UNFREEZE(), "", d);
        v.unfreeze(d, u);
        assertFalse(v.frozen());
        vm.prank(owner);
        v.withdraw(alice, THR);
    }

    function test_freeze_forgedRejected() public {
        uint256 d = _d();
        bytes memory bad = _forged(v.ACTION_FREEZE(), "", d);
        vm.expectRevert(PqGuard.BadPqSignature.selector);
        v.freeze(d, bad);
    }

    function test_freeze_whenFrozen() public {
        vm.prank(owner);
        v.ownerFreeze();
        uint256 d = _d();
        bytes memory f = _g(v.ACTION_FREEZE(), "", d);
        vm.expectRevert(PhylaxVault.AlreadyFrozen.selector);
        v.freeze(d, f);
    }

    function test_unfreeze_needsPq_ownerCannot() public {
        vm.prank(owner);
        v.ownerFreeze();
        uint256 d = _d();
        bytes memory bad = _forged(v.ACTION_UNFREEZE(), "", d);
        vm.prank(owner);
        vm.expectRevert(PqGuard.BadPqSignature.selector);
        v.unfreeze(d, bad);
        // a genuine FREEZE approval cannot be used to unfreeze
        bytes memory freezeSig = _g(v.ACTION_FREEZE(), "", d);
        vm.expectRevert(PqGuard.BadPqSignature.selector);
        v.unfreeze(d, freezeSig);
        assertTrue(v.frozen());
    }

    function test_unfreeze_whenNotFrozen() public {
        uint256 d = _d();
        bytes memory u = _g(v.ACTION_UNFREEZE(), "", d);
        vm.expectRevert(PhylaxVault.NotFrozen.selector);
        v.unfreeze(d, u);
    }

    function test_unfreeze_expiredAndReplayed() public {
        vm.prank(owner);
        v.ownerFreeze();
        uint256 d = block.timestamp + 10;
        bytes memory u = _g(v.ACTION_UNFREEZE(), "", d);
        vm.warp(d + 1);
        vm.expectRevert(abi.encodeWithSelector(PqGuard.PqApprovalExpired.selector, d));
        v.unfreeze(d, u);
        uint256 d2 = _d();
        bytes memory u2 = _g(v.ACTION_UNFREEZE(), "", d2);
        v.unfreeze(d2, u2);
        vm.prank(owner);
        v.ownerFreeze();
        vm.expectRevert(PqGuard.BadPqSignature.selector); // nonce moved on
        v.unfreeze(d2, u2);
    }

    // ================================================================== queue

    function _setInstant(uint256 limit) internal {
        uint256 d = _d();
        bytes memory sig = _g(v.ACTION_SET_INSTANT_PQ_LIMIT(), abi.encode(limit), d);
        v.setInstantPqLimit(limit, d, sig);
    }

    function _queue(address payable to, uint256 amt) internal returns (uint256) {
        uint256 d = _d();
        bytes memory sig = _g(v.ACTION_QUEUE_WITHDRAWAL(), abi.encode(to, amt), d);
        return v.queueWithdrawal(to, amt, d, sig);
    }

    function test_instantPqLimit_mustQueue() public {
        _setInstant(1 ether);
        assertEq(v.instantPqLimit(), 1 ether);
        uint256 d = _d();
        bytes memory sig = _g(v.ACTION_WITHDRAW(), abi.encode(alice, 2 ether), d);
        vm.expectRevert(abi.encodeWithSelector(PhylaxVault.MustQueue.selector, 2 ether, 1 ether));
        v.withdrawPq(alice, 2 ether, d, sig);
        // at the limit is fine (the unused approval above did not consume the nonce)
        bytes memory sig1 = _g(v.ACTION_WITHDRAW(), abi.encode(alice, 1 ether), d);
        v.withdrawPq(alice, 1 ether, d, sig1);
        assertEq(alice.balance, 1 ether);
    }

    function test_setInstantPqLimit_forged() public {
        uint256 d = _d();
        bytes memory bad = _forged(v.ACTION_SET_INSTANT_PQ_LIMIT(), abi.encode(uint256(0)), d);
        vm.expectRevert(PqGuard.BadPqSignature.selector);
        v.setInstantPqLimit(0, d, bad);
    }

    function test_queue_executeAfterTimelock() public {
        _setInstant(1 ether);
        uint256 eta = block.timestamp + 1 hours;
        vm.expectEmit(address(v));
        emit PhylaxVault.WithdrawalQueued(1, alice, 5 ether, uint64(eta));
        uint256 id = _queue(alice, 5 ether);
        assertEq(id, 1);
        (address to, uint256 amt, uint64 e, PhylaxVault.QueueStatus s) = v.queued(1);
        assertEq(to, alice);
        assertEq(amt, 5 ether);
        assertEq(e, eta);
        assertEq(uint8(s), uint8(PhylaxVault.QueueStatus.Pending));

        vm.expectRevert(abi.encodeWithSelector(PhylaxVault.TimelockActive.selector, uint64(eta)));
        v.executeQueued(id);
        vm.warp(eta);
        vm.expectEmit(address(v));
        emit PhylaxVault.WithdrawalExecuted(id, alice, 5 ether);
        vm.prank(makeAddr("anyone"));
        v.executeQueued(id);
        assertEq(alice.balance, 5 ether);
        (,,, s) = v.queued(1);
        assertEq(uint8(s), uint8(PhylaxVault.QueueStatus.Executed));
    }

    function test_queue_doubleExecute() public {
        uint256 id = _queue(alice, 1 ether);
        vm.warp(block.timestamp + 1 hours);
        v.executeQueued(id);
        vm.expectRevert(
            abi.encodeWithSelector(PhylaxVault.QueuedNotPending.selector, id, PhylaxVault.QueueStatus.Executed)
        );
        v.executeQueued(id);
        assertEq(alice.balance, 1 ether);
    }

    function test_queue_unknownId() public {
        vm.expectRevert(abi.encodeWithSelector(PhylaxVault.UnknownQueued.selector, 7));
        v.executeQueued(7);
    }

    function test_queue_cancel() public {
        uint256 id = _queue(alice, 1 ether);
        uint256 d = _d();
        bytes memory c = _g(v.ACTION_CANCEL_QUEUED(), abi.encode(id), d);
        vm.expectEmit(address(v));
        emit PhylaxVault.WithdrawalCancelled(id);
        v.cancelQueued(id, d, c);
        vm.warp(block.timestamp + 2 hours);
        vm.expectRevert(
            abi.encodeWithSelector(PhylaxVault.QueuedNotPending.selector, id, PhylaxVault.QueueStatus.Cancelled)
        );
        v.executeQueued(id);
        assertEq(alice.balance, 0);
    }

    function test_queue_cancelBoundToId() public {
        uint256 id1 = _queue(alice, 1 ether);
        uint256 id2 = _queue(alice, 2 ether);
        uint256 d = _d();
        bytes memory c1 = _g(v.ACTION_CANCEL_QUEUED(), abi.encode(id1), d);
        vm.expectRevert(PqGuard.BadPqSignature.selector);
        v.cancelQueued(id2, d, c1);
    }

    function test_queue_cancelForgedByOwner() public {
        uint256 id = _queue(alice, 1 ether);
        uint256 d = _d();
        bytes memory bad = _forged(v.ACTION_CANCEL_QUEUED(), abi.encode(id), d);
        vm.prank(owner);
        vm.expectRevert(PqGuard.BadPqSignature.selector);
        v.cancelQueued(id, d, bad);
    }

    function test_queue_cancelAfterExecute() public {
        uint256 id = _queue(alice, 1 ether);
        vm.warp(block.timestamp + 1 hours);
        v.executeQueued(id);
        uint256 d = _d();
        bytes memory c = _g(v.ACTION_CANCEL_QUEUED(), abi.encode(id), d);
        vm.expectRevert(
            abi.encodeWithSelector(PhylaxVault.QueuedNotPending.selector, id, PhylaxVault.QueueStatus.Executed)
        );
        v.cancelQueued(id, d, c);
    }

    function test_queue_forgedAndReplayed() public {
        uint256 d = _d();
        bytes memory bad = _forged(v.ACTION_QUEUE_WITHDRAWAL(), abi.encode(mallory, 9 ether), d);
        vm.prank(owner);
        vm.expectRevert(PqGuard.BadPqSignature.selector);
        v.queueWithdrawal(mallory, 9 ether, d, bad);

        bytes memory sig = _g(v.ACTION_QUEUE_WITHDRAWAL(), abi.encode(alice, 1 ether), d);
        v.queueWithdrawal(alice, 1 ether, d, sig);
        vm.expectRevert(PqGuard.BadPqSignature.selector);
        v.queueWithdrawal(alice, 1 ether, d, sig);
        // a withdraw approval is not a queue approval (and vice versa)
        bytes memory w = _g(v.ACTION_WITHDRAW(), abi.encode(alice, 1 ether), d);
        vm.expectRevert(PqGuard.BadPqSignature.selector);
        v.queueWithdrawal(alice, 1 ether, d, w);
    }

    function test_queue_expired() public {
        uint256 d = block.timestamp + 5;
        bytes memory sig = _g(v.ACTION_QUEUE_WITHDRAWAL(), abi.encode(alice, 1 ether), d);
        vm.warp(d + 1);
        vm.expectRevert(abi.encodeWithSelector(PqGuard.PqApprovalExpired.selector, d));
        v.queueWithdrawal(alice, 1 ether, d, sig);
    }

    function test_queue_zeroAddress() public {
        vm.expectRevert(PhylaxVault.ZeroAddress.selector);
        v.queueWithdrawal(payable(address(0)), 1 ether, _d(), hex"00");
    }

    function test_queue_insufficientBalanceAtExecution() public {
        uint256 id = _queue(alice, 50 ether);
        vm.warp(block.timestamp + 1 hours);
        vm.expectRevert(abi.encodeWithSelector(PhylaxVault.InsufficientBalance.selector, 50 ether, 10 ether));
        v.executeQueued(id);
        // still pending: a top-up makes it executable
        v.deposit{value: 40 ether}();
        v.executeQueued(id);
        assertEq(alice.balance, 50 ether);
    }

    function test_queue_worksWhileFrozen() public {
        vm.prank(owner);
        v.ownerFreeze();
        uint256 id = _queue(alice, 1 ether);
        vm.warp(block.timestamp + 1 hours);
        v.executeQueued(id);
        assertEq(alice.balance, 1 ether);
    }

    function test_queue_reentrantExecuteBlocked() public {
        QueueReenter r = new QueueReenter(v);
        uint256 id1 = _queue(payable(address(r)), 1 ether);
        _queue(payable(address(r)), 1 ether);
        r.setTarget(id1 + 1);
        vm.warp(block.timestamp + 1 hours);
        vm.expectRevert(PhylaxVault.TransferFailed.selector);
        v.executeQueued(id1);
        assertEq(address(v).balance, 10 ether);
    }

    function test_queue_etaUsesTimelockAtQueueTime() public {
        uint256 id = _queue(alice, 1 ether);
        (,, uint64 eta,) = v.queued(id);
        // raising the timelock later does not delay an already-queued withdrawal
        uint256 d = _d();
        bytes memory p = _g(v.ACTION_SET_PARAMS(), abi.encode(THR, uint64(10 hours)), d);
        v.setParams(THR, 10 hours, d, p);
        vm.warp(eta);
        v.executeQueued(id);
    }

    // ================================================================= tokens

    function _setTokenThr(address t, uint256 amt) internal {
        uint256 d = _d();
        bytes memory sig = _g(v.ACTION_SET_TOKEN_THRESHOLD(), abi.encode(t, amt), d);
        v.setTokenThreshold(t, amt, d, sig);
    }

    /// Let `t` be withdrawn instantly with a PQ approval (the default is: always queue).
    function _instant(address t) internal {
        uint256 d = _d();
        v.setTokenInstantPqLimit(t, type(uint256).max, d, _g(v.ACTION_SET_TOKEN_INSTANT_LIMIT(), abi.encode(t, type(uint256).max), d));
    }

    // a PQ token withdrawal above the token's instant limit must go through the time-locked queue
    function test_token_pqMustQueue_byDefault() public {
        MockERC20 t = new MockERC20(false);
        _fund(t, 1_000_000);
        uint256 d = _d();
        bytes memory sig = _g(v.ACTION_WITHDRAW_TOKEN(), abi.encode(address(t), mallory, uint256(1_000_000)), d);
        vm.expectRevert(abi.encodeWithSelector(PhylaxVault.MustQueue.selector, 1_000_000, 0));
        v.withdrawTokenPq(address(t), mallory, 1_000_000, d, sig);
    }

    function test_token_queue_executeAndCancel() public {
        MockERC20 t = new MockERC20(false);
        _fund(t, 1000);
        uint256 d = _d();
        bytes memory sig = _g(v.ACTION_QUEUE_TOKEN_WITHDRAWAL(), abi.encode(address(t), alice, uint256(600)), d);
        uint256 id = v.queueTokenWithdrawal(address(t), payable(alice), 600, d, sig);
        assertEq(v.queuedToken(id), address(t));
        vm.expectRevert(abi.encodeWithSelector(PhylaxVault.TimelockActive.selector, uint64(block.timestamp + 1 hours)));
        v.executeQueued(id);
        vm.warp(block.timestamp + 1 hours);
        vm.prank(mallory); // anyone
        v.executeQueued(id);
        assertEq(t.balanceOf(alice), 600);
        // a second queued token withdrawal can be cancelled by the guardian
        d = _d();
        sig = _g(v.ACTION_QUEUE_TOKEN_WITHDRAWAL(), abi.encode(address(t), mallory, uint256(400)), d);
        uint256 id2 = v.queueTokenWithdrawal(address(t), payable(mallory), 400, d, sig);
        v.cancelQueued(id2, d, _g(v.ACTION_CANCEL_QUEUED(), abi.encode(id2), d));
        vm.warp(block.timestamp + 1 hours);
        vm.expectRevert();
        v.executeQueued(id2);
        assertEq(t.balanceOf(mallory), 0);
    }

    function _fund(MockERC20 t, uint256 amt) internal {
        t.mint(address(this), amt);
        t.approve(address(v), amt);
        v.depositToken(address(t), amt);
    }

    function test_token_depositAndPqWithdraw() public {
        MockERC20 t = new MockERC20(false);
        _instant(address(t));
        t.mint(address(this), 1000);
        t.approve(address(v), 1000);
        vm.expectEmit(address(v));
        emit PhylaxVault.TokenDeposited(address(t), address(this), 1000);
        v.depositToken(address(t), 1000);
        assertEq(t.balanceOf(address(v)), 1000);

        uint256 d = _d();
        bytes memory sig = _g(v.ACTION_WITHDRAW_TOKEN(), abi.encode(address(t), alice, uint256(700)), d);
        vm.expectEmit(address(v));
        emit PhylaxVault.TokenWithdrawn(address(t), alice, 700, true);
        vm.prank(makeAddr("relayer"));
        v.withdrawTokenPq(address(t), alice, 700, d, sig);
        assertEq(t.balanceOf(alice), 700);
    }

    function test_token_noBoolReturn() public {
        MockERC20 t = new MockERC20(true); // USDT-style: no return value
        _instant(address(t));
        _fund(t, 500);
        assertEq(t.balanceOf(address(v)), 500);
        uint256 d = _d();
        bytes memory sig = _g(v.ACTION_WITHDRAW_TOKEN(), abi.encode(address(t), alice, uint256(200)), d);
        v.withdrawTokenPq(address(t), alice, 200, d, sig);
        assertEq(t.balanceOf(alice), 200);
        _setTokenThr(address(t), 50);
        vm.prank(owner);
        v.withdrawToken(address(t), alice, 50);
        assertEq(t.balanceOf(alice), 250);
    }

    function test_token_falseReturnRejected() public {
        FalseToken t = new FalseToken();
        _instant(address(t));
        vm.expectRevert(abi.encodeWithSelector(PhylaxVault.TokenTransferFailed.selector, address(t)));
        v.depositToken(address(t), 1);
        uint256 d = _d();
        bytes memory sig = _g(v.ACTION_WITHDRAW_TOKEN(), abi.encode(address(t), alice, uint256(1)), d);
        vm.expectRevert(abi.encodeWithSelector(PhylaxVault.TokenTransferFailed.selector, address(t)));
        v.withdrawTokenPq(address(t), alice, 1, d, sig);
    }

    function test_token_eoaRejected() public {
        vm.expectRevert(abi.encodeWithSelector(PhylaxVault.NotAContract.selector, mallory));
        v.depositToken(mallory, 1 ether);
    }

    function test_token_depositWithoutAllowance() public {
        MockERC20 t = new MockERC20(false);
        t.mint(address(this), 10);
        vm.expectRevert(abi.encodeWithSelector(PhylaxVault.TokenTransferFailed.selector, address(t)));
        v.depositToken(address(t), 10);
    }

    function test_token_feeOnTransferCreditsReceived() public {
        FeeToken t = new FeeToken();
        t.mint(address(this), 1000);
        t.approve(address(v), 1000);
        vm.expectEmit(address(v));
        emit PhylaxVault.TokenDeposited(address(t), address(this), 990);
        v.depositToken(address(t), 1000);
    }

    function test_token_classicalDefaultsToNever() public {
        MockERC20 t = new MockERC20(false);
        _fund(t, 100);
        vm.prank(owner);
        vm.expectRevert(abi.encodeWithSelector(PhylaxVault.PqApprovalRequired.selector, 1, 0));
        v.withdrawToken(address(t), alice, 1);
    }

    function test_token_classicalThresholdAndDailyCap() public {
        MockERC20 t = new MockERC20(false);
        _fund(t, 10_000);
        _setTokenThr(address(t), 100);
        vm.startPrank(owner);
        vm.expectRevert(abi.encodeWithSelector(PhylaxVault.PqApprovalRequired.selector, 101, 100));
        v.withdrawToken(address(t), alice, 101);
        for (uint256 i = 0; i < 10; i++) {
            v.withdrawToken(address(t), alice, 100);
        }
        vm.expectRevert(abi.encodeWithSelector(PhylaxVault.ClassicalDailyLimit.selector, 1, 1000, 1000));
        v.withdrawToken(address(t), alice, 1);
        vm.stopPrank();
        (uint256 spent, uint256 limit,) = v.tokenUsage(address(t));
        assertEq(spent, 1000);
        assertEq(limit, 1000);
        vm.warp(block.timestamp + 1 days);
        vm.prank(owner);
        v.withdrawToken(address(t), alice, 100);
        assertEq(t.balanceOf(alice), 1100);
    }

    function test_token_classicalOnlyOwnerAndNotFrozen() public {
        MockERC20 t = new MockERC20(false);
        _instant(address(t));
        _fund(t, 100);
        _setTokenThr(address(t), 100);
        vm.prank(mallory);
        vm.expectRevert(PhylaxVault.NotOwner.selector);
        v.withdrawToken(address(t), mallory, 1);
        vm.prank(owner);
        v.ownerFreeze();
        vm.prank(owner);
        vm.expectRevert(PhylaxVault.VaultFrozen.selector);
        v.withdrawToken(address(t), alice, 1);
        // PQ path still works while frozen
        uint256 d = _d();
        bytes memory sig = _g(v.ACTION_WITHDRAW_TOKEN(), abi.encode(address(t), alice, uint256(100)), d);
        v.withdrawTokenPq(address(t), alice, 100, d, sig);
        assertEq(t.balanceOf(alice), 100);
    }

    function test_token_pqBoundToTokenRecipientAmount() public {
        MockERC20 t = new MockERC20(false);
        MockERC20 t2 = new MockERC20(false);
        _instant(address(t));
        _instant(address(t2));
        _fund(t, 100);
        _fund(t2, 100);
        uint256 d = _d();
        bytes memory sig = _g(v.ACTION_WITHDRAW_TOKEN(), abi.encode(address(t), alice, uint256(10)), d);
        vm.expectRevert(PqGuard.BadPqSignature.selector);
        v.withdrawTokenPq(address(t2), alice, 10, d, sig);
        vm.expectRevert(PqGuard.BadPqSignature.selector);
        v.withdrawTokenPq(address(t), mallory, 10, d, sig);
        vm.expectRevert(PqGuard.BadPqSignature.selector);
        v.withdrawTokenPq(address(t), alice, 11, d, sig);
        // a native-withdraw approval with the same (to, amount) is useless for tokens
        bytes memory w = _g(v.ACTION_WITHDRAW(), abi.encode(alice, uint256(10)), d);
        vm.expectRevert(PqGuard.BadPqSignature.selector);
        v.withdrawTokenPq(address(t), alice, 10, d, w);
        v.withdrawTokenPq(address(t), alice, 10, d, sig);
        vm.expectRevert(PqGuard.BadPqSignature.selector); // replay
        v.withdrawTokenPq(address(t), alice, 10, d, sig);
    }

    function test_token_pqExpired() public {
        MockERC20 t = new MockERC20(false);
        _instant(address(t));
        _fund(t, 100);
        uint256 d = block.timestamp + 5;
        bytes memory sig = _g(v.ACTION_WITHDRAW_TOKEN(), abi.encode(address(t), alice, uint256(10)), d);
        vm.warp(d + 1);
        vm.expectRevert(abi.encodeWithSelector(PqGuard.PqApprovalExpired.selector, d));
        v.withdrawTokenPq(address(t), alice, 10, d, sig);
    }

    function test_setTokenThreshold_forgedByOwner() public {
        MockERC20 t = new MockERC20(false);
        uint256 d = _d();
        bytes memory bad = _forged(v.ACTION_SET_TOKEN_THRESHOLD(), abi.encode(address(t), type(uint256).max), d);
        vm.prank(owner);
        vm.expectRevert(PqGuard.BadPqSignature.selector);
        v.setTokenThreshold(address(t), type(uint256).max, d, bad);
        assertEq(v.tokenThreshold(address(t)), 0);
    }

    function test_token_reentrancyViaTransferHook() public {
        HookToken t = new HookToken(v);
        t.mint(address(this), 1000);
        t.approve(address(v), 1000);
        v.depositToken(address(t), 1000);
        // the token tries to re-enter the vault during transferFrom (deposit) ...
        assertEq(t.lastReentryError(), PhylaxVault.Reentrancy.selector);
        _setTokenThr(address(t), 100);
        // ... and during transfer (classical withdraw)
        t.resetReentry();
        vm.prank(owner);
        v.withdrawToken(address(t), alice, 100);
        assertEq(t.lastReentryError(), PhylaxVault.Reentrancy.selector);
        assertEq(t.balanceOf(alice), 100);
        (uint256 spent,,) = v.tokenUsage(address(t));
        assertEq(spent, 100); // the re-entrant attempt spent nothing
    }

    // ============================================================ owner rotation

    function test_setOwner_byGuardianPq() public {
        uint256 d = _d();
        bytes memory sig = _g(v.ACTION_SET_OWNER(), abi.encode(owner2), d);
        vm.expectEmit(address(v));
        emit PhylaxVault.OwnerChanged(owner, owner2);
        v.setOwner(owner2, d, sig);
        assertEq(v.owner(), owner2);
        // the old (compromised) key lost every classical power at once
        vm.startPrank(owner);
        vm.expectRevert(PhylaxVault.NotOwner.selector);
        v.withdraw(alice, 0.01 ether);
        vm.expectRevert(PhylaxVault.NotOwner.selector);
        v.ownerFreeze();
        vm.stopPrank();
        vm.prank(owner2);
        v.withdraw(alice, 0.01 ether);
    }

    function test_setOwner_ownerCannotRotateItself() public {
        uint256 d = _d();
        bytes memory bad = _forged(v.ACTION_SET_OWNER(), abi.encode(mallory), d);
        vm.prank(owner);
        vm.expectRevert(PqGuard.BadPqSignature.selector);
        v.setOwner(mallory, d, bad);
        assertEq(v.owner(), owner);
    }

    function test_setOwner_boundToNewOwnerAndReplay() public {
        uint256 d = _d();
        bytes memory sig = _g(v.ACTION_SET_OWNER(), abi.encode(owner2), d);
        vm.expectRevert(PqGuard.BadPqSignature.selector);
        v.setOwner(mallory, d, sig);
        v.setOwner(owner2, d, sig);
        vm.expectRevert(PqGuard.BadPqSignature.selector);
        v.setOwner(owner2, d, sig);
    }

    function test_setOwner_zeroAddress() public {
        vm.expectRevert(PhylaxVault.ZeroAddress.selector);
        v.setOwner(address(0), _d(), hex"00");
    }

    function test_setOwner_doesNotUnfreeze() public {
        vm.prank(owner);
        v.ownerFreeze();
        uint256 d = _d();
        bytes memory sig = _g(v.ACTION_SET_OWNER(), abi.encode(owner2), d);
        v.setOwner(owner2, d, sig);
        vm.prank(owner2);
        vm.expectRevert(PhylaxVault.VaultFrozen.selector);
        v.withdraw(alice, 0.01 ether);
    }

    // ================================================================== fuzz

    function testFuzz_randomSigNeverUnfreezes(bytes memory sig) public {
        vm.prank(owner);
        v.ownerFreeze();
        uint256 d = _d();
        vm.assume(keccak256(sig) != keccak256(_g(v.ACTION_UNFREEZE(), "", d)));
        vm.expectRevert(PqGuard.BadPqSignature.selector);
        v.unfreeze(d, sig);
    }

    function testFuzz_queueNeverExecutesEarly(uint256 wait) public {
        wait = bound(wait, 0, 1 hours - 1);
        uint256 id = _queue(alice, 1 ether);
        (,, uint64 eta,) = v.queued(id);
        vm.warp(block.timestamp + wait);
        vm.expectRevert(abi.encodeWithSelector(PhylaxVault.TimelockActive.selector, eta));
        v.executeQueued(id);
    }
}

// ------------------------------------------------------------------ helpers

/// Minimal ERC-20; with `noBool` it mimics USDT (transfer/transferFrom return nothing).
contract MockERC20 {
    bool immutable noBool;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    constructor(bool noBool_) {
        noBool = noBool_;
    }

    function mint(address to, uint256 a) external {
        balanceOf[to] += a;
    }

    function approve(address s, uint256 a) external returns (bool) {
        allowance[msg.sender][s] = a;
        return true;
    }

    function transfer(address to, uint256 a) external virtual returns (bool) {
        _move(msg.sender, to, a);
        _ret();
        return true;
    }

    function transferFrom(address f, address to, uint256 a) external virtual returns (bool) {
        require(allowance[f][msg.sender] >= a, "allowance");
        allowance[f][msg.sender] -= a;
        _move(f, to, a);
        _ret();
        return true;
    }

    function _move(address f, address to, uint256 a) internal virtual {
        require(balanceOf[f] >= a, "balance");
        balanceOf[f] -= a;
        balanceOf[to] += a;
    }

    function _ret() internal view {
        if (noBool) {
            assembly {
                return(0, 0)
            }
        }
    }
}

/// Returns false instead of reverting.
contract FalseToken {
    function balanceOf(address) external pure returns (uint256) {
        return 0;
    }

    function transfer(address, uint256) external pure returns (bool) {
        return false;
    }

    function transferFrom(address, address, uint256) external pure returns (bool) {
        return false;
    }
}

/// Burns 1% of every transfer.
contract FeeToken is MockERC20(false) {
    function _move(address f, address to, uint256 a) internal override {
        require(balanceOf[f] >= a, "balance");
        balanceOf[f] -= a;
        balanceOf[to] += a - a / 100;
    }
}

/// A token whose transfer hooks try to re-enter the vault.
contract HookToken is MockERC20(false) {
    PhylaxVault immutable vault;
    bytes4 public lastReentryError;

    constructor(PhylaxVault v_) {
        vault = v_;
    }

    function resetReentry() external {
        lastReentryError = bytes4(0);
    }

    function _move(address f, address to, uint256 a) internal override {
        super._move(f, to, a);
        try vault.depositToken(address(this), 0) {
            lastReentryError = bytes4(0xffffffff);
        } catch (bytes memory err) {
            lastReentryError = bytes4(err);
        }
    }
}

contract QueueReenter {
    PhylaxVault immutable v;
    uint256 target;

    constructor(PhylaxVault v_) {
        v = v_;
    }

    function setTarget(uint256 id) external {
        target = id;
    }

    receive() external payable {
        v.executeQueued(target);
    }
}
