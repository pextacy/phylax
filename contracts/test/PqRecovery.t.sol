// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {PqTest} from "./MockPqc.sol";
import {PqRecovery} from "../src/PqRecovery.sol";
import {PqGuard} from "../src/PqGuard.sol";

contract PqRecoveryTest is PqTest {
    PqRecovery r;
    address owner = makeAddr("owner");
    address g1 = makeAddr("g1");
    address g2 = makeAddr("g2");
    address g3 = makeAddr("g3");
    address fresh = makeAddr("fresh");
    address mallory = makeAddr("mallory");
    uint64 constant DELAY = 2 days;

    function setUp() public {
        _installPqc();
        _register(owner);
        _register(g1);
        _register(g2);
        _register(g3);
        _register(mallory);
        address[] memory gs = new address[](3);
        gs[0] = g1;
        gs[1] = g2;
        gs[2] = g3;
        r = new PqRecovery(owner, gs, 2, DELAY);
    }

    function _vote(address g, address cand) internal {
        uint256 d = block.timestamp + 600;
        bytes memory sig = _sig(g, r.pqMessage(g, r.VOTE(), r.voteArgs(cand), d));
        r.vote(cand, g, d, sig);
    }

    function _veto() internal {
        uint256 d = block.timestamp + 600;
        bytes memory sig = _sig(owner, r.pqMessage(owner, r.VETO(), abi.encode(r.epoch()), d));
        r.veto(d, sig);
    }

    // 11. guardian set + threshold
    function test_setup() public view {
        assertEq(r.owner(), owner);
        assertEq(r.guardians().length, 3);
        assertEq(r.threshold(), 2);
        assertTrue(r.isGuardian(g2));
    }

    function test_constructor_validation() public {
        address[] memory gs = new address[](2);
        gs[0] = g1;
        gs[1] = g1;
        vm.expectRevert(abi.encodeWithSelector(PqRecovery.DuplicateGuardian.selector, g1));
        new PqRecovery(owner, gs, 1, DELAY);
        gs[1] = g2;
        vm.expectRevert(abi.encodeWithSelector(PqRecovery.BadThreshold.selector, 3, 2));
        new PqRecovery(owner, gs, 3, DELAY);
        vm.expectRevert(abi.encodeWithSelector(PqRecovery.BadDelay.selector, 10));
        new PqRecovery(owner, gs, 1, 10);
    }

    // 12. a guardian starts a recovery with a PQ vote
    function test_start() public {
        _vote(g1, fresh);
        (address cand, uint64 startedAt, uint64 armedAt, uint8 votes) = r.pending();
        assertEq(cand, address(0), "nothing is armed after one vote");
        assertEq(startedAt, block.timestamp);
        assertEq(votes, 1);
        assertEq(r.tally(0, fresh), 1);
        assertEq(r.choiceOf(0, g1), fresh);
        assertTrue(r.voted(0, g1));
        assertEq(armedAt, 0);
        assertEq(r.executableAt(), 0);
    }

    function test_vote_nonGuardian() public {
        vm.expectRevert(abi.encodeWithSelector(PqRecovery.NotGuardian.selector, mallory));
        r.vote(fresh, mallory, block.timestamp + 1, "");
    }

    function test_vote_forged() public {
        uint256 d = block.timestamp + 600;
        bytes memory forged = _sig(mallory, r.pqMessage(g1, r.VOTE(), r.voteArgs(mallory), d));
        vm.expectRevert(PqGuard.BadPqSignature.selector);
        r.vote(mallory, g1, d, forged);
    }

    // 13. other guardians support; double votes refused; votes are tallied per candidate
    function test_support_andArm() public {
        _vote(g1, fresh);
        vm.expectRevert(abi.encodeWithSelector(PqRecovery.AlreadyVoted.selector, g1));
        r.vote(fresh, g1, block.timestamp + 1, "");
        _vote(g2, mallory); // a split vote arms nobody
        assertEq(r.executableAt(), 0);
        _vote(g3, fresh);
        assertEq(r.executableAt(), block.timestamp + DELAY);
        (address cand,,,) = r.pending();
        assertEq(cand, fresh);
    }

    // 14. delay before finalizing
    function test_finalize_afterDelay() public {
        vm.expectRevert(PqRecovery.NoRecovery.selector);
        r.finalize();
        _vote(g1, fresh);
        vm.expectRevert(PqRecovery.NotArmed.selector);
        r.finalize();
        _vote(g2, fresh);
        // once armed, the round takes no more votes
        vm.expectRevert(PqRecovery.RecoveryInProgress.selector);
        r.vote(fresh, g3, block.timestamp + 1, "");
        uint64 at = r.executableAt();
        vm.expectRevert(abi.encodeWithSelector(PqRecovery.StillLocked.selector, at));
        r.finalize();
        vm.warp(at);
        vm.prank(mallory); // anyone
        r.finalize();
        // 16. new owner, new epoch, state cleared
        assertEq(r.owner(), fresh);
        assertEq(r.epoch(), 1);
        (address cand,,,) = r.pending();
        assertEq(cand, address(0));
    }

    // 15. owner veto
    function test_veto() public {
        _vote(g1, mallory);
        _vote(g2, mallory);
        _veto();
        assertEq(r.epoch(), 1);
        assertEq(r.owner(), owner);
        vm.warp(block.timestamp + DELAY);
        vm.expectRevert(PqRecovery.NoRecovery.selector);
        r.finalize();
        // the old votes do not carry over into the new epoch
        _vote(g1, fresh);
        (,,, uint8 votes) = r.pending();
        assertEq(votes, 1);
    }

    function test_veto_needsOwnerKey() public {
        _vote(g1, mallory);
        uint256 d = block.timestamp + 600;
        bytes memory forged = _sig(mallory, r.pqMessage(owner, r.VETO(), abi.encode(uint64(0)), d));
        vm.expectRevert(PqGuard.BadPqSignature.selector);
        r.veto(d, forged);
    }

    function test_veto_nothingPending() public {
        vm.expectRevert(PqRecovery.NoRecovery.selector);
        r.veto(block.timestamp + 1, "");
    }

    // a rogue guardian voting first for a bogus candidate cannot block the honest majority
    function test_rogueGuardian_cannotBlock() public {
        _vote(g1, mallory);
        _vote(g2, fresh);
        _vote(g3, fresh);
        vm.warp(block.timestamp + DELAY);
        r.finalize();
        assertEq(r.owner(), fresh);
    }

    // votes after the window are refused, so a stale round cannot arm late
    function test_vote_afterWindow_refused() public {
        _vote(g1, fresh);
        uint64 closes = uint64(block.timestamp) + r.VOTE_WINDOW();
        vm.warp(closes + 1);
        uint256 d = block.timestamp + 600;
        bytes memory sig = _sig(g2, r.pqMessage(g2, r.VOTE(), r.voteArgs(fresh), d));
        vm.expectRevert(abi.encodeWithSelector(PqRecovery.VoteWindowClosed.selector, closes));
        r.vote(fresh, g2, d, sig);
    }

    function test_delay_andGuardianCount_bounded() public {
        address[] memory gs = new address[](1);
        gs[0] = g1;
        vm.expectRevert(abi.encodeWithSelector(PqRecovery.BadDelay.selector, type(uint64).max));
        new PqRecovery(owner, gs, 1, type(uint64).max);
        address[] memory many = new address[](17);
        for (uint256 i; i < 17; ++i) many[i] = address(uint160(i + 1));
        vm.expectRevert(abi.encodeWithSelector(PqRecovery.TooManyGuardians.selector, 17));
        new PqRecovery(owner, many, 1, DELAY);
    }

    // a lone round that never arms can be expired after the vote window
    function test_expire_rogueRound() public {
        _vote(g1, mallory);
        vm.expectRevert(abi.encodeWithSelector(PqRecovery.RoundStillOpen.selector, uint64(block.timestamp) + r.VOTE_WINDOW()));
        r.expire();
        vm.warp(block.timestamp + r.VOTE_WINDOW() + 1);
        r.expire();
        assertEq(r.epoch(), 1);
        _vote(g2, fresh);
        _vote(g3, fresh);
        vm.warp(block.timestamp + DELAY);
        r.finalize();
        assertEq(r.owner(), fresh);
    }

    function test_expire_notArmedRounds() public {
        vm.expectRevert(PqRecovery.NoRecovery.selector);
        r.expire();
        _vote(g1, fresh);
        _vote(g2, fresh);
        vm.warp(block.timestamp + 30 days);
        vm.expectRevert(PqRecovery.RecoveryInProgress.selector);
        r.expire();
    }

    // 17. owner rotates the guardian set with PQ
    function test_setGuardians() public {
        address[] memory gs = new address[](1);
        gs[0] = fresh;
        uint256 d = block.timestamp + 600;
        bytes memory sig =
            _sig(owner, r.pqMessage(owner, r.SET_GUARDIANS(), abi.encode(gs, uint8(1), uint64(1 days)), d));
        r.setGuardians(gs, 1, 1 days, d, sig);
        assertFalse(r.isGuardian(g1));
        assertTrue(r.isGuardian(fresh));
        assertEq(r.threshold(), 1);
        assertEq(r.delay(), 1 days);
    }

    function test_setGuardians_blockedDuringRecovery() public {
        _vote(g1, fresh);
        address[] memory gs = new address[](1);
        gs[0] = fresh;
        vm.expectRevert(PqRecovery.RecoveryInProgress.selector);
        r.setGuardians(gs, 1, 1 days, block.timestamp + 1, "");
    }

    // 18. events
    function test_events() public {
        uint256 d = block.timestamp + 600;
        bytes memory sig = _sig(g1, r.pqMessage(g1, r.VOTE(), r.voteArgs(fresh), d));
        vm.expectEmit(true, true, true, false, address(r));
        emit PqRecovery.RecoveryStarted(0, fresh, g1);
        r.vote(fresh, g1, d, sig);
        d = block.timestamp + 600;
        sig = _sig(g3, r.pqMessage(g3, r.VOTE(), r.voteArgs(fresh), d));
        vm.expectEmit(true, true, false, true, address(r));
        emit PqRecovery.RecoveryArmed(0, fresh, uint64(block.timestamp) + DELAY);
        r.vote(fresh, g3, d, sig);
        vm.warp(block.timestamp + DELAY);
        vm.expectEmit(true, true, true, false, address(r));
        emit PqRecovery.OwnerRecovered(0, owner, fresh);
        r.finalize();
    }
}
