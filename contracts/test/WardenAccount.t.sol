// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {PqTest} from "./MockPqc.sol";
import {WardenAccount} from "../src/WardenAccount.sol";
import {PqGuard, PqKeys} from "../src/PqGuard.sol";

contract Sink {
    uint256 public hits;

    function ping(uint256) external payable {
        hits++;
    }

    function other() external {}
}

contract WardenAccountTest is PqTest {
    WardenAccount w;
    address owner = makeAddr("owner");
    address agent = makeAddr("agent");
    address vendorA = makeAddr("vendorA");
    address vendorB = makeAddr("vendorB");
    address evil = makeAddr("evil");
    Sink sink;

    function setUp() public {
        _installPqc();
        _register(owner);
        _register(agent);
        sink = new Sink();
        w = new WardenAccount{value: 10 ether}(owner);
    }

    // ------------------------------------------------------------ helpers

    function _limits() internal view returns (WardenAccount.Limits memory) {
        return WardenAccount.Limits({perTxCap: 0.5 ether, periodCap: 1.5 ether, period: 1 days, expiry: uint64(block.timestamp + 1 days), maxTxs: 10});
    }

    function _perms() internal view returns (WardenAccount.Permission[] memory p) {
        p = new WardenAccount.Permission[](3);
        p[0] = WardenAccount.Permission(vendorA, bytes4(0));
        p[1] = WardenAccount.Permission(vendorB, bytes4(0));
        p[2] = WardenAccount.Permission(address(sink), Sink.ping.selector);
    }

    function _create(address a, WardenAccount.Limits memory l, WardenAccount.Permission[] memory p) internal {
        uint256 d = block.timestamp + 600;
        bytes memory sig = _sig(owner, w.pqMessage(owner, w.ACTION_CREATE_SESSION(), abi.encode(a, l, p), d));
        w.createSession(a, l, p, d, sig);
    }

    function _ownerSig(bytes32 action, bytes memory args, uint256 d) internal view returns (bytes memory) {
        return _sig(owner, w.pqMessage(owner, action, args, d));
    }

    function _pay(address to, uint256 v) internal {
        vm.prank(agent);
        w.execute(to, v, "", "invoice");
    }

    // ---------------------------------------------------------- sessions

    function test_createSession_withOwnerPqSignature() public {
        _create(agent, _limits(), _perms());
        WardenAccount.Session memory s = w.session(agent);
        assertTrue(s.active);
        assertEq(s.epoch, 1);
        assertEq(w.pqNonce(owner), 1);
        assertTrue(w.isAllowed(agent, vendorA, bytes4(0)));
        assertFalse(w.isAllowed(agent, evil, bytes4(0)));
    }

    function test_createSession_rejectsForgedSignature() public {
        WardenAccount.Limits memory l = _limits();
        WardenAccount.Permission[] memory p = _perms();
        uint256 d = block.timestamp + 600;
        // signed by the agent's key instead of the owner's
        bytes memory sig = _sig(agent, w.pqMessage(owner, w.ACTION_CREATE_SESSION(), abi.encode(agent, l, p), d));
        vm.expectRevert(PqGuard.BadPqSignature.selector);
        w.createSession(agent, l, p, d, sig);
    }

    function test_createSession_signatureBoundToLimits() public {
        WardenAccount.Limits memory l = _limits();
        WardenAccount.Permission[] memory p = _perms();
        uint256 d = block.timestamp + 600;
        bytes memory sig = _sig(owner, w.pqMessage(owner, w.ACTION_CREATE_SESSION(), abi.encode(agent, l, p), d));
        l.perTxCap = 5 ether; // the agent tries to raise its own cap
        l.periodCap = 50 ether;
        vm.expectRevert(PqGuard.BadPqSignature.selector);
        w.createSession(agent, l, p, d, sig);
    }

    function test_createSession_replayRejected() public {
        WardenAccount.Limits memory l = _limits();
        WardenAccount.Permission[] memory p = _perms();
        uint256 d = block.timestamp + 600;
        bytes memory sig = _sig(owner, w.pqMessage(owner, w.ACTION_CREATE_SESSION(), abi.encode(agent, l, p), d));
        w.createSession(agent, l, p, d, sig);
        vm.expectRevert(PqGuard.BadPqSignature.selector);
        w.createSession(agent, l, p, d, sig);
    }

    function test_createSession_expiredApproval() public {
        WardenAccount.Limits memory l = _limits();
        WardenAccount.Permission[] memory p = _perms();
        uint256 d = block.timestamp + 60;
        bytes memory sig = _sig(owner, w.pqMessage(owner, w.ACTION_CREATE_SESSION(), abi.encode(agent, l, p), d));
        vm.warp(d + 1);
        vm.expectRevert(abi.encodeWithSelector(PqGuard.PqApprovalExpired.selector, d));
        w.createSession(agent, l, p, d, sig);
    }

    function test_createSession_agentMustHavePqKey() public {
        address classical = makeAddr("classicalOnly");
        WardenAccount.Limits memory l = _limits();
        WardenAccount.Permission[] memory p = _perms();
        uint256 d = block.timestamp + 600;
        bytes memory sig = _sig(owner, w.pqMessage(owner, w.ACTION_CREATE_SESSION(), abi.encode(classical, l, p), d));
        vm.expectRevert(abi.encodeWithSelector(PqKeys.PqKeyNotRegistered.selector, classical));
        w.createSession(classical, l, p, d, sig);
    }

    function test_createSession_agentKeyMustBeProven() public {
        keys.setState(agent, 1); // registered without proof of possession
        WardenAccount.Limits memory l = _limits();
        WardenAccount.Permission[] memory p = _perms();
        uint256 d = block.timestamp + 600;
        bytes memory sig = _sig(owner, w.pqMessage(owner, w.ACTION_CREATE_SESSION(), abi.encode(agent, l, p), d));
        vm.expectRevert(abi.encodeWithSelector(PqKeys.PqKeyNotProven.selector, agent));
        w.createSession(agent, l, p, d, sig);
    }

    function test_createSession_ownerKeyMissing() public {
        keys.setState(owner, 0);
        WardenAccount.Limits memory l = _limits();
        WardenAccount.Permission[] memory p = _perms();
        vm.expectRevert(abi.encodeWithSelector(PqKeys.PqKeyNotRegistered.selector, owner));
        w.createSession(agent, l, p, block.timestamp + 600, hex"00");
    }

    function test_createSession_invalidLimits() public {
        WardenAccount.Limits memory l = _limits();
        l.periodCap = 0.1 ether; // below per-tx cap
        WardenAccount.Permission[] memory p = _perms();
        uint256 d = block.timestamp + 600;
        bytes memory sig = _sig(owner, w.pqMessage(owner, w.ACTION_CREATE_SESSION(), abi.encode(agent, l, p), d));
        vm.expectRevert(WardenAccount.InvalidLimits.selector);
        w.createSession(agent, l, p, d, sig);
    }

    // ----------------------------------------------------------- limits

    function test_paysWithinLimits() public {
        _create(agent, _limits(), _perms());
        _pay(vendorA, 0.4 ether);
        _pay(vendorB, 0.3 ether);
        assertEq(vendorA.balance, 0.4 ether);
        assertEq(vendorB.balance, 0.3 ether);
        WardenAccount.Session memory s = w.session(agent);
        assertEq(s.spentInPeriod, 0.7 ether);
        assertEq(s.txCount, 2);
        (uint256 perTx, uint256 inPeriod, uint256 txs) = w.remaining(agent);
        assertEq(perTx, 0.5 ether);
        assertEq(inPeriod, 0.8 ether);
        assertEq(txs, 8);
    }

    function test_perTxCap() public {
        _create(agent, _limits(), _perms());
        vm.prank(agent);
        vm.expectRevert(abi.encodeWithSelector(WardenAccount.OverPerTxCap.selector, 5 ether, uint128(0.5 ether)));
        w.execute(vendorA, 5 ether, "", "injected");
    }

    function test_periodCap_andReset() public {
        _create(agent, _limits(), _perms());
        _pay(vendorA, 0.5 ether);
        _pay(vendorA, 0.5 ether);
        _pay(vendorB, 0.4 ether);
        vm.prank(agent);
        vm.expectRevert(abi.encodeWithSelector(WardenAccount.OverPeriodCap.selector, 0.45 ether, uint128(1.4 ether), uint128(1.5 ether)));
        w.execute(vendorB, 0.45 ether, "", "monitoring");
        // A new period starts after `period` seconds (but before expiry we need a longer session)
        vm.warp(block.timestamp + 1 days - 1);
        _pay(vendorB, 0.1 ether);
    }

    function test_periodReset() public {
        WardenAccount.Limits memory l = _limits();
        l.period = 1 hours;
        _create(agent, l, _perms());
        _pay(vendorA, 0.5 ether);
        _pay(vendorA, 0.5 ether);
        _pay(vendorA, 0.5 ether);
        vm.prank(agent);
        vm.expectRevert();
        w.execute(vendorA, 0.1 ether, "", "");
        vm.warp(block.timestamp + 1 hours);
        _pay(vendorA, 0.5 ether);
        assertEq(w.session(agent).spentInPeriod, 0.5 ether);
    }

    function test_targetAllowList() public {
        _create(agent, _limits(), _perms());
        vm.prank(agent);
        vm.expectRevert(abi.encodeWithSelector(WardenAccount.TargetNotAllowed.selector, evil));
        w.execute(evil, 0.1 ether, "", "test payment");
    }

    function test_selectorAllowList() public {
        _create(agent, _limits(), _perms());
        vm.prank(agent);
        w.execute(address(sink), 0.1 ether, abi.encodeCall(Sink.ping, (1)), "call");
        assertEq(sink.hits(), 1);
        vm.prank(agent);
        vm.expectRevert(abi.encodeWithSelector(WardenAccount.SelectorNotAllowed.selector, address(sink), Sink.other.selector));
        w.execute(address(sink), 0, abi.encodeCall(Sink.other, ()), "other");
        // a plain transfer to a contract that is only allowed for one selector
        vm.prank(agent);
        vm.expectRevert(abi.encodeWithSelector(WardenAccount.TargetNotAllowed.selector, address(sink)));
        w.execute(address(sink), 0.1 ether, "", "");
    }

    function test_badCalldata() public {
        _create(agent, _limits(), _perms());
        vm.prank(agent);
        vm.expectRevert(WardenAccount.BadCalldata.selector);
        w.execute(address(sink), 0, hex"0102", "");
    }

    function test_expiry() public {
        _create(agent, _limits(), _perms());
        vm.warp(block.timestamp + 1 days + 1);
        vm.prank(agent);
        vm.expectRevert(abi.encodeWithSelector(WardenAccount.SessionExpired.selector, uint64(block.timestamp - 1)));
        w.execute(vendorA, 0.1 ether, "", "");
    }

    function test_txBudget() public {
        WardenAccount.Limits memory l = _limits();
        l.maxTxs = 2;
        l.perTxCap = 0.01 ether;
        _create(agent, l, _perms());
        _pay(vendorA, 0.01 ether);
        _pay(vendorA, 0.01 ether);
        vm.prank(agent);
        vm.expectRevert(abi.encodeWithSelector(WardenAccount.TxBudgetExhausted.selector, uint32(2)));
        w.execute(vendorA, 0.01 ether, "", "");
    }

    function test_noSession() public {
        vm.prank(evil);
        vm.expectRevert(abi.encodeWithSelector(WardenAccount.NoActiveSession.selector, evil));
        w.execute(vendorA, 0.1 ether, "", "");
    }

    function test_failedCallRevertsEverything() public {
        Reverter r = new Reverter();
        WardenAccount.Permission[] memory p = new WardenAccount.Permission[](1);
        p[0] = WardenAccount.Permission(address(r), bytes4(0));
        _create(agent, _limits(), p);
        vm.prank(agent);
        vm.expectRevert();
        w.execute(address(r), 0.1 ether, "", "");
        assertEq(w.session(agent).spentInPeriod, 0);
        assertEq(w.session(agent).txCount, 0);
    }

    // ------------------------------------------------- owner PQ actions

    function test_pause_blocksAgent_resume_restores() public {
        _create(agent, _limits(), _perms());
        uint256 d = block.timestamp + 600;
        w.pause(d, _ownerSig(w.ACTION_PAUSE(), "", d));
        assertTrue(w.paused());
        vm.prank(agent);
        vm.expectRevert(WardenAccount.AccountPaused.selector);
        w.execute(vendorA, 0.1 ether, "", "");
        (uint256 perTx,,) = w.remaining(agent);
        assertEq(perTx, 0);
        w.resume(d, _ownerSig(w.ACTION_RESUME(), "", d));
        _pay(vendorA, 0.1 ether);
    }

    function test_pause_needsOwnerPqSignature() public {
        uint256 d = block.timestamp + 600;
        // a classical-key attacker (even the owner's own ECDSA key) without the ML-DSA key
        bytes memory forged = _sig(evil, w.pqMessage(owner, w.ACTION_PAUSE(), "", d));
        vm.prank(owner);
        vm.expectRevert(PqGuard.BadPqSignature.selector);
        w.pause(d, forged);
        // a pause signature cannot be reused as a resume signature
        bytes memory pauseSig = _ownerSig(w.ACTION_PAUSE(), "", d);
        vm.expectRevert(PqGuard.BadPqSignature.selector);
        w.resume(d, pauseSig);
    }

    function test_revokeSession_killsPermissions() public {
        _create(agent, _limits(), _perms());
        uint256 d = block.timestamp + 600;
        w.revokeSession(agent, d, _ownerSig(w.ACTION_REVOKE_SESSION(), abi.encode(agent), d));
        vm.prank(agent);
        vm.expectRevert(abi.encodeWithSelector(WardenAccount.NoActiveSession.selector, agent));
        w.execute(vendorA, 0.1 ether, "", "");
        assertFalse(w.isAllowed(agent, vendorA, bytes4(0)));
        // a new session with fewer targets does not resurrect the old ones
        WardenAccount.Permission[] memory p = new WardenAccount.Permission[](1);
        p[0] = WardenAccount.Permission(vendorB, bytes4(0));
        _create(agent, _limits(), p);
        vm.prank(agent);
        vm.expectRevert(abi.encodeWithSelector(WardenAccount.TargetNotAllowed.selector, vendorA));
        w.execute(vendorA, 0.1 ether, "", "");
    }

    function test_ownerWithdraw() public {
        uint256 d = block.timestamp + 600;
        address payable to = payable(makeAddr("cold"));
        w.withdraw(to, 3 ether, d, _ownerSig(w.ACTION_WITHDRAW(), abi.encode(to, 3 ether), d));
        assertEq(to.balance, 3 ether);
        bytes memory sigForTo = _ownerSig(w.ACTION_WITHDRAW(), abi.encode(to, 3 ether), d);
        vm.expectRevert(PqGuard.BadPqSignature.selector);
        w.withdraw(payable(evil), 3 ether, d, sigForTo);
    }

    function test_agentCannotUseOwnerActions() public {
        _create(agent, _limits(), _perms());
        uint256 d = block.timestamp + 600;
        // the agent signs with its own (registered) PQ key: still not the owner
        bytes memory agentSig = _sig(agent, w.pqMessage(owner, w.ACTION_WITHDRAW(), abi.encode(agent, 1 ether), d));
        vm.prank(agent);
        vm.expectRevert(PqGuard.BadPqSignature.selector);
        w.withdraw(payable(agent), 1 ether, d, agentSig);
    }

    // -------------------------------------------------------------- fuzz

    /// No sequence of payments can exceed the per-tx cap or the period cap.
    function testFuzz_capsHold(uint96[8] memory amounts) public {
        _create(agent, _limits(), _perms());
        uint256 spent;
        for (uint256 i = 0; i < amounts.length; i++) {
            uint256 v = uint256(amounts[i]) % 1 ether;
            vm.prank(agent);
            try w.execute(vendorA, v, "", "") {
                spent += v;
                assertLe(v, 0.5 ether);
            } catch {}
            assertLe(spent, 1.5 ether);
        }
        assertEq(vendorA.balance, spent);
        assertEq(w.session(agent).spentInPeriod, spent);
    }

    function testFuzz_onlyAllowedTargets(address target, uint64 v) public {
        vm.assume(target != vendorA && target != vendorB && target != address(sink));
        _create(agent, _limits(), _perms());
        vm.prank(agent);
        vm.expectRevert();
        w.execute(target, uint256(v) % 0.5 ether, "", "");
    }
}

contract Reverter {
    receive() external payable {
        revert("no");
    }
}
