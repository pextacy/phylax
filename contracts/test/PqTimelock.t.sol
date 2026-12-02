// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {PqTest} from "./MockPqc.sol";
import {PqTimelock} from "../src/PqTimelock.sol";
import {PqGuard} from "../src/PqGuard.sol";

contract Target {
    uint256 public x;
    uint256 public got;

    function set(uint256 v) external payable {
        x = v;
        got += msg.value;
    }

    function boom() external pure {
        revert("boom");
    }
}

contract PqTimelockTest is PqTest {
    PqTimelock t;
    Target target;
    address alice = makeAddr("alice");
    address bob = makeAddr("bob");
    address mallory = makeAddr("mallory");
    uint256 constant DELAY = 1 hours;

    function setUp() public {
        _installPqc();
        _register(alice);
        _register(bob);
        _register(mallory);
        address[] memory p = new address[](2);
        p[0] = alice;
        p[1] = bob;
        t = new PqTimelock(DELAY, p);
        target = new Target();
        vm.deal(address(t), 10 ether);
    }

    function _calls(uint256 v) internal view returns (PqTimelock.Call[] memory c) {
        c = new PqTimelock.Call[](1);
        c[0] = PqTimelock.Call(address(target), 0, abi.encodeCall(Target.set, (v)));
    }

    function _self(bytes memory data) internal view returns (PqTimelock.Call[] memory c) {
        c = new PqTimelock.Call[](1);
        c[0] = PqTimelock.Call(address(t), 0, data);
    }

    function _schedule(PqTimelock.Call[] memory c, bytes32 pred, bytes32 salt, uint256 delay, address who)
        internal
        returns (bytes32 id)
    {
        id = t.hashOperation(c, pred, salt);
        uint256 d = block.timestamp + 600;
        bytes memory sig = _sig(who, t.pqMessage(who, t.SCHEDULE(), abi.encode(id, delay), d));
        t.schedule(c, pred, salt, delay, who, d, sig);
    }

    // 1. schedule with a proposer's PQ approval; 9. state view
    function test_schedule_pending() public {
        bytes32 id = _schedule(_calls(7), 0, "s", DELAY, alice);
        assertEq(uint256(t.stateOf(id)), uint256(PqTimelock.State.Pending));
        assertEq(t.timestampOf(id), block.timestamp + DELAY);
        assertEq(t.pqNonce(alice), 1);
    }

    function test_schedule_forgedSig() public {
        PqTimelock.Call[] memory c = _calls(7);
        bytes32 id = t.hashOperation(c, 0, "s");
        uint256 d = block.timestamp + 600;
        bytes memory forged = _sig(mallory, t.pqMessage(alice, t.SCHEDULE(), abi.encode(id, DELAY), d));
        vm.expectRevert(PqGuard.BadPqSignature.selector);
        t.schedule(c, 0, "s", DELAY, alice, d, forged);
    }

    function test_schedule_notProposer() public {
        PqTimelock.Call[] memory c = _calls(7);
        vm.expectRevert(abi.encodeWithSelector(PqTimelock.NotProposer.selector, mallory));
        t.schedule(c, 0, "s", DELAY, mallory, block.timestamp + 1, "");
    }

    // 2. min delay enforced
    function test_schedule_delayTooShort() public {
        PqTimelock.Call[] memory c = _calls(7);
        vm.expectRevert(abi.encodeWithSelector(PqTimelock.BadDelay.selector, DELAY - 1));
        t.schedule(c, 0, "s", DELAY - 1, alice, block.timestamp + 1, "");
    }

    function test_schedule_duplicate() public {
        bytes32 id = _schedule(_calls(7), 0, "s", DELAY, alice);
        PqTimelock.Call[] memory c = _calls(7);
        vm.expectRevert(abi.encodeWithSelector(PqTimelock.AlreadyScheduled.selector, id));
        t.schedule(c, 0, "s", DELAY, alice, block.timestamp + 1, "");
    }

    function test_schedule_empty() public {
        PqTimelock.Call[] memory c = new PqTimelock.Call[](0);
        vm.expectRevert(PqTimelock.EmptyBatch.selector);
        t.schedule(c, 0, "s", DELAY, alice, block.timestamp + 1, "");
    }

    // 3. execute only after the delay, by anyone
    function test_execute_afterDelay() public {
        PqTimelock.Call[] memory c = _calls(42);
        bytes32 id = _schedule(c, 0, "s", DELAY, alice);
        vm.expectRevert(abi.encodeWithSelector(PqTimelock.NotReady.selector, id, PqTimelock.State.Pending));
        t.execute(c, 0, "s");
        vm.warp(block.timestamp + DELAY);
        vm.prank(mallory);
        t.execute(c, 0, "s");
        assertEq(target.x(), 42);
        assertEq(uint256(t.stateOf(id)), uint256(PqTimelock.State.Done));
        vm.expectRevert(abi.encodeWithSelector(PqTimelock.NotReady.selector, id, PqTimelock.State.Done));
        t.execute(c, 0, "s");
    }

    // 4. cancel with PQ approval
    function test_cancel() public {
        PqTimelock.Call[] memory c = _calls(1);
        bytes32 id = _schedule(c, 0, "s", DELAY, alice);
        uint256 d = block.timestamp + 600;
        bytes memory sig = _sig(bob, t.pqMessage(bob, t.CANCEL(), abi.encode(id), d));
        t.cancel(id, bob, d, sig);
        assertEq(uint256(t.stateOf(id)), uint256(PqTimelock.State.Unset));
        vm.warp(block.timestamp + DELAY);
        vm.expectRevert(abi.encodeWithSelector(PqTimelock.NotReady.selector, id, PqTimelock.State.Unset));
        t.execute(c, 0, "s");
    }

    function test_cancel_notPending() public {
        vm.expectRevert(abi.encodeWithSelector(PqTimelock.NotCancellable.selector, bytes32("x"), PqTimelock.State.Unset));
        t.cancel(bytes32("x"), bob, block.timestamp + 1, "");
    }

    // 5. batches, with value, all-or-nothing
    function test_batch_withValue() public {
        PqTimelock.Call[] memory c = new PqTimelock.Call[](2);
        c[0] = PqTimelock.Call(address(target), 1 ether, abi.encodeCall(Target.set, (1)));
        c[1] = PqTimelock.Call(address(target), 2 ether, abi.encodeCall(Target.set, (2)));
        _schedule(c, 0, "b", DELAY, alice);
        vm.warp(block.timestamp + DELAY);
        t.execute(c, 0, "b");
        assertEq(target.x(), 2);
        assertEq(target.got(), 3 ether);
    }

    function test_batch_atomic() public {
        PqTimelock.Call[] memory c = new PqTimelock.Call[](2);
        c[0] = PqTimelock.Call(address(target), 0, abi.encodeCall(Target.set, (9)));
        c[1] = PqTimelock.Call(address(target), 0, abi.encodeCall(Target.boom, ()));
        bytes32 id = _schedule(c, 0, "b", DELAY, alice);
        vm.warp(block.timestamp + DELAY);
        vm.expectRevert();
        t.execute(c, 0, "b");
        assertEq(target.x(), 0);
        assertEq(uint256(t.stateOf(id)), uint256(PqTimelock.State.Ready));
    }

    // 6. predecessor dependency
    function test_predecessor() public {
        PqTimelock.Call[] memory a = _calls(1);
        PqTimelock.Call[] memory b = _calls(2);
        bytes32 idA = _schedule(a, 0, "a", DELAY, alice);
        _schedule(b, idA, "b", DELAY, alice);
        vm.warp(block.timestamp + DELAY);
        vm.expectRevert(abi.encodeWithSelector(PqTimelock.PredecessorNotDone.selector, idA));
        t.execute(b, idA, "b");
        t.execute(a, 0, "a");
        t.execute(b, idA, "b");
        assertEq(target.x(), 2);
    }

    // 7. grace period: stale operations expire
    function test_expired() public {
        PqTimelock.Call[] memory c = _calls(1);
        bytes32 id = _schedule(c, 0, "s", DELAY, alice);
        vm.warp(block.timestamp + DELAY + t.GRACE_PERIOD() + 1);
        assertEq(uint256(t.stateOf(id)), uint256(PqTimelock.State.Expired));
        vm.expectRevert(abi.encodeWithSelector(PqTimelock.NotReady.selector, id, PqTimelock.State.Expired));
        t.execute(c, 0, "s");
    }

    // an expired operation can be scheduled again under the same id, then run
    function test_expired_canBeRescheduled() public {
        PqTimelock.Call[] memory c = _calls(5);
        bytes32 id = _schedule(c, 0, "s", DELAY, alice);
        vm.warp(block.timestamp + DELAY + t.GRACE_PERIOD() + 1);
        assertEq(_schedule(c, 0, "s", DELAY, alice), id);
        assertEq(uint256(t.stateOf(id)), uint256(PqTimelock.State.Pending));
        vm.warp(block.timestamp + DELAY);
        t.execute(c, 0, "s");
        assertEq(uint256(t.stateOf(id)), uint256(PqTimelock.State.Done));
    }

    function test_execute_logsValueSent() public {
        PqTimelock.Call[] memory c = _calls(9);
        _schedule(c, 0, "v", DELAY, alice);
        vm.warp(block.timestamp + DELAY);
        vm.deal(address(this), 1 ether);
        vm.expectEmit(true, false, false, true, address(t));
        emit PqTimelock.Received(address(this), 1 ether);
        t.execute{value: 1 ether}(c, 0, "v");
    }

    // 8. delay and proposer changes only through the timelock itself
    function test_updateDelay_onlySelf() public {
        vm.expectRevert(PqTimelock.OnlySelf.selector);
        t.updateDelay(2 hours);
        PqTimelock.Call[] memory c = _self(abi.encodeCall(PqTimelock.updateDelay, (2 hours)));
        _schedule(c, 0, "d", DELAY, alice);
        vm.warp(block.timestamp + DELAY);
        t.execute(c, 0, "d");
        assertEq(t.minDelay(), 2 hours);
    }

    function test_setProposer_viaTimelock() public {
        PqTimelock.Call[] memory c = _self(abi.encodeCall(PqTimelock.setProposer, (bob, false)));
        _schedule(c, 0, "p", DELAY, alice);
        vm.warp(block.timestamp + DELAY);
        t.execute(c, 0, "p");
        assertFalse(t.isProposer(bob));
    }

    function test_constructor_badDelay() public {
        address[] memory p = new address[](0);
        vm.expectRevert(abi.encodeWithSelector(PqTimelock.BadDelay.selector, 1));
        new PqTimelock(1, p);
    }

    // 10. events
    function test_events() public {
        PqTimelock.Call[] memory c = _calls(5);
        bytes32 id = t.hashOperation(c, 0, "e");
        uint256 d = block.timestamp + 600;
        bytes memory sig = _sig(alice, t.pqMessage(alice, t.SCHEDULE(), abi.encode(id, DELAY), d));
        vm.expectEmit(true, true, false, true, address(t));
        emit PqTimelock.Scheduled(id, alice, block.timestamp + DELAY, 0, c);
        t.schedule(c, 0, "e", DELAY, alice, d, sig);
        vm.warp(block.timestamp + DELAY);
        vm.expectEmit(true, true, false, false, address(t));
        emit PqTimelock.Executed(id, address(this));
        t.execute(c, 0, "e");
    }

    function testFuzz_delayBounds(uint256 delay) public {
        delay = bound(delay, DELAY, t.MAX_DELAY());
        bytes32 id = _schedule(_calls(1), 0, bytes32(delay), delay, alice);
        vm.warp(block.timestamp + delay - 1);
        assertEq(uint256(t.stateOf(id)), uint256(PqTimelock.State.Pending));
        vm.warp(block.timestamp + 1);
        assertEq(uint256(t.stateOf(id)), uint256(PqTimelock.State.Ready));
    }
}
