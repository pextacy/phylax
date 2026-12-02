// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {PqTest} from "./MockPqc.sol";
import {PqStream} from "../src/PqStream.sol";
import {PqGuard} from "../src/PqGuard.sol";

contract PqStreamTest is PqTest {
    PqStream s;
    address sender = makeAddr("sender");
    address agent = makeAddr("agent");
    address agent2 = makeAddr("agent2");
    address mallory = makeAddr("mallory");
    uint64 t0;

    function setUp() public {
        _installPqc();
        _register(sender);
        _register(agent);
        _register(mallory);
        s = new PqStream();
        vm.deal(sender, 100 ether);
        vm.warp(1_000_000);
        t0 = uint64(block.timestamp);
    }

    function _create(uint256 amt, uint64 cliffAfter, uint64 len) internal returns (uint256 id) {
        vm.prank(sender);
        id = s.create{value: amt}(agent, t0, t0 + cliffAfter, t0 + len);
    }

    function _ps(address who, bytes32 act, bytes memory args) internal view returns (uint256 d, bytes memory sig) {
        d = block.timestamp + 600;
        sig = _sig(who, s.pqMessage(who, act, args, d));
    }

    // 19. create with start / cliff / end
    function test_create() public {
        uint256 id = _create(10 ether, 0, 1000);
        PqStream.Stream memory st = s.getStream(id);
        assertEq(st.sender, sender);
        assertEq(st.recipient, agent);
        assertEq(st.deposit, 10 ether);
        assertEq(address(s).balance, 10 ether);
    }

    function test_create_validation() public {
        vm.startPrank(sender);
        vm.expectRevert(PqStream.ZeroDeposit.selector);
        s.create(agent, t0, t0, t0 + 1);
        vm.expectRevert(abi.encodeWithSelector(PqStream.BadSchedule.selector, t0, t0 + 5, t0 + 4));
        s.create{value: 1}(agent, t0, t0 + 5, t0 + 4);
        vm.expectRevert(PqStream.ZeroAddress.selector);
        s.create{value: 1}(address(0), t0, t0, t0 + 4);
        vm.stopPrank();
    }

    // 20. linear vesting with cliff
    function test_vesting_cliff() public {
        uint256 id = _create(10 ether, 200, 1000);
        vm.warp(t0 + 199);
        assertEq(s.vestedOf(id), 0);
        vm.warp(t0 + 200);
        assertEq(s.vestedOf(id), 2 ether);
        vm.warp(t0 + 500);
        assertEq(s.vestedOf(id), 5 ether);
        vm.warp(t0 + 5000);
        assertEq(s.vestedOf(id), 10 ether);
    }

    // 21. recipient withdraws (partial and all), nobody else can
    function test_withdraw() public {
        uint256 id = _create(10 ether, 0, 1000);
        vm.warp(t0 + 300);
        vm.prank(mallory);
        vm.expectRevert(abi.encodeWithSelector(PqStream.NotRecipient.selector, mallory));
        s.withdraw(id, 0);
        vm.startPrank(agent);
        vm.expectRevert(abi.encodeWithSelector(PqStream.Overdraw.selector, 4 ether, 3 ether));
        s.withdraw(id, 4 ether);
        s.withdraw(id, 1 ether);
        s.withdraw(id, 0); // all that's left
        vm.stopPrank();
        assertEq(agent.balance, 3 ether);
        assertEq(s.withdrawableOf(id), 0);
    }

    // 22. PQ cancel splits fairly
    function test_cancel_split() public {
        uint256 id = _create(10 ether, 0, 1000);
        vm.warp(t0 + 400);
        vm.prank(agent);
        s.withdraw(id, 1 ether);
        (uint256 d, bytes memory sig) = _ps(sender, s.CANCEL(), abi.encode(id));
        s.cancel(id, d, sig);
        // the unvested 6 go back at once; the vested-but-unwithdrawn 3 wait for the recipient
        assertEq(sender.balance, 90 ether + 6 ether);
        assertEq(s.withdrawableOf(id), 3 ether);
        vm.warp(t0 + 900); // frozen at cancellation
        assertEq(s.withdrawableOf(id), 3 ether);
        vm.prank(agent);
        s.withdraw(id, 0);
        assertEq(agent.balance, 4 ether);
        assertEq(address(s).balance, 0);
        vm.prank(agent);
        vm.expectRevert(abi.encodeWithSelector(PqStream.Overdraw.selector, 1, 0));
        s.withdraw(id, 1);
    }

    function test_cancel_needsSenderPq() public {
        uint256 id = _create(10 ether, 0, 1000);
        uint256 d = block.timestamp + 600;
        bytes memory forged = _sig(mallory, s.pqMessage(sender, s.CANCEL(), abi.encode(id), d));
        vm.expectRevert(PqGuard.BadPqSignature.selector);
        s.cancel(id, d, forged);
    }

    function test_cancel_twice() public {
        uint256 id = _create(10 ether, 0, 1000);
        (uint256 d, bytes memory sig) = _ps(sender, s.CANCEL(), abi.encode(id));
        s.cancel(id, d, sig);
        vm.expectRevert(abi.encodeWithSelector(PqStream.StreamClosed.selector, id));
        s.cancel(id, d, sig);
    }

    // 23. top-up
    function test_topUp() public {
        uint256 id = _create(10 ether, 0, 1000);
        vm.warp(t0 + 500);
        uint256 before = s.vestedOf(id);
        vm.prank(sender);
        s.topUp{value: 10 ether}(id);
        assertEq(s.vestedOf(id), before, "a top-up never vests retroactively");
        assertEq(before, 5 ether);
        vm.warp(t0 + 750); // 5 + (20 - 5) * 250 / 500
        assertEq(s.vestedOf(id), 12.5 ether);
        vm.warp(t0 + 1000);
        assertEq(s.vestedOf(id), 20 ether);
    }

    // 24. pause freezes vesting; resume shifts the schedule
    function test_pause_resume() public {
        uint256 id = _create(10 ether, 0, 1000);
        vm.warp(t0 + 300);
        (uint256 d, bytes memory sig) = _ps(sender, s.PAUSE(), abi.encode(id));
        s.pause(id, d, sig);
        vm.expectRevert(abi.encodeWithSelector(PqStream.AlreadyPaused.selector, id));
        s.pause(id, d, sig);
        vm.warp(t0 + 800);
        assertEq(s.vestedOf(id), 3 ether);
        (d, sig) = _ps(sender, s.RESUME(), abi.encode(id));
        s.resume(id, d, sig);
        assertEq(s.vestedOf(id), 3 ether);
        PqStream.Stream memory st = s.getStream(id);
        assertEq(st.end, t0 + 1500);
        vm.warp(t0 + 1500);
        assertEq(s.vestedOf(id), 10 ether);
    }

    function test_resume_notPaused() public {
        uint256 id = _create(10 ether, 0, 1000);
        vm.expectRevert(abi.encodeWithSelector(PqStream.NotPaused.selector, id));
        s.resume(id, block.timestamp + 1, "");
    }

    // 25. listings
    function test_listings() public {
        _create(1 ether, 0, 10);
        _create(1 ether, 0, 10);
        assertEq(s.streamsOf(agent).length, 2);
        assertEq(s.streamsBy(sender).length, 2);
        assertEq(s.streamCount(), 2);
        vm.expectRevert(abi.encodeWithSelector(PqStream.UnknownStream.selector, 9));
        s.getStream(9);
    }

    // 26. recipient transfers the stream with PQ
    function test_transferStream() public {
        uint256 id = _create(10 ether, 0, 1000);
        (uint256 d, bytes memory sig) = _ps(agent, s.TRANSFER(), abi.encode(id, agent2));
        s.transferStream(id, agent2, d, sig);
        vm.warp(t0 + 1000);
        vm.prank(agent2);
        s.withdraw(id, 0);
        assertEq(agent2.balance, 10 ether);
        assertEq(s.streamsOf(agent2)[0], id);
    }

    function test_transferStream_needsRecipientPq() public {
        uint256 id = _create(10 ether, 0, 1000);
        (uint256 d, bytes memory sig) = _ps(sender, s.TRANSFER(), abi.encode(id, mallory));
        vm.expectRevert(PqGuard.BadPqSignature.selector);
        s.transferStream(id, mallory, d, sig);
    }

    function testFuzz_conservation(uint96 amt, uint32 len, uint32 at, uint32 cancelAt) public {
        amt = uint96(bound(amt, 1, 50 ether));
        len = uint32(bound(len, 1, 365 days));
        uint256 id = _create(amt, 0, len);
        vm.warp(t0 + bound(at, 0, uint256(len) * 2));
        uint256 w = s.withdrawableOf(id);
        vm.prank(agent);
        s.withdraw(id, w);
        vm.warp(block.timestamp + bound(cancelAt, 0, len));
        (uint256 d, bytes memory sig) = _ps(sender, s.CANCEL(), abi.encode(id));
        s.cancel(id, d, sig);
        vm.prank(agent);
        s.withdraw(id, 0);
        assertEq(agent.balance + sender.balance, 100 ether);
        assertEq(address(s).balance, 0);
    }

    // --- audit regressions

    function test_topUp_whilePaused_staysFrozen() public {
        uint256 id = _create(10 ether, 0, 1000);
        vm.warp(t0 + 400);
        (uint256 d, bytes memory sig) = _ps(sender, s.PAUSE(), abi.encode(id));
        s.pause(id, d, sig);
        vm.warp(t0 + 600);
        vm.prank(sender);
        s.topUp{value: 6 ether}(id);
        assertEq(s.vestedOf(id), 4 ether, "paused streams stay frozen after a top-up");
        vm.warp(t0 + 700);
        (d, sig) = _ps(sender, s.RESUME(), abi.encode(id));
        s.resume(id, d, sig);
        assertEq(s.vestedOf(id), 4 ether);
        vm.warp(t0 + 1300); // end shifted by 300
        assertEq(s.vestedOf(id), 16 ether);
    }

    // anyone can top up, but a top-up before the cliff must not reset the time accrued towards it
    function test_topUp_beforeCliff_keepsTheSchedule() public {
        uint256 id = _create(10 ether, 500, 1000);
        vm.warp(t0 + 499);
        vm.deal(mallory, 1);
        vm.prank(mallory);
        s.topUp{value: 1}(id);
        vm.warp(t0 + 500);
        assertEq(s.vestedOf(id), uint256(10 ether + 1) / 2, "half vests at the cliff, as scheduled");
    }

    function test_topUp_afterEnd_refused() public {
        uint256 id = _create(10 ether, 0, 1000);
        vm.warp(t0 + 1000);
        vm.prank(sender);
        vm.expectRevert(abi.encodeWithSelector(PqStream.StreamEnded.selector, id));
        s.topUp{value: 1 ether}(id);
    }

    function test_cancel_recipientThatRejectsPushesCannotBlockIt() public {
        Rejecter rj = new Rejecter();
        vm.prank(sender);
        uint256 id = s.create{value: 10 ether}(address(rj), uint64(t0), uint64(t0), uint64(t0 + 1000));
        vm.warp(t0 + 500);
        (uint256 d, bytes memory sig) = _ps(sender, s.CANCEL(), abi.encode(id));
        s.cancel(id, d, sig);
        assertEq(sender.balance, 90 ether + 5 ether);
        assertEq(s.withdrawableOf(id), 5 ether);
    }

    function test_cancel_senderThatRejects_isCredited() public {
        Rejecter rj = new Rejecter();
        vm.deal(address(rj), 10 ether);
        _register(address(rj));
        vm.prank(address(rj));
        uint256 id = s.create{value: 10 ether}(agent, uint64(t0), uint64(t0), uint64(t0 + 1000));
        vm.warp(t0 + 250);
        (uint256 d, bytes memory sig) = _ps(address(rj), s.CANCEL(), abi.encode(id));
        s.cancel(id, d, sig);
        assertEq(s.credit(address(rj)), 7.5 ether);
        rj.setAccept(true);
        vm.prank(address(rj));
        s.withdrawCredit();
        assertEq(address(rj).balance, 7.5 ether);
        vm.prank(address(rj));
        vm.expectRevert(abi.encodeWithSelector(PqStream.NoCredit.selector, address(rj)));
        s.withdrawCredit();
    }

    function test_transfer_movesTheIndexWithoutDuplicates() public {
        address bob = makeAddr("bob");
        _register(bob);
        uint256 a = _create(1 ether, 0, 1000);
        uint256 b = _create(1 ether, 0, 1000);
        (uint256 d, bytes memory sig) = _ps(agent, s.TRANSFER(), abi.encode(a, bob));
        s.transferStream(a, bob, d, sig);
        uint256[] memory mine = s.streamsOf(agent);
        assertEq(mine.length, 1);
        assertEq(mine[0], b);
        (d, sig) = _ps(bob, s.TRANSFER(), abi.encode(a, agent));
        s.transferStream(a, agent, d, sig);
        assertEq(s.streamsOf(bob).length, 0);
        assertEq(s.streamsOf(agent).length, 2);
    }
}

/// Refuses plain value transfers until told otherwise.
contract Rejecter {
    bool public accept;

    function setAccept(bool a) external {
        accept = a;
    }

    receive() external payable {
        require(accept, "no");
    }
}
