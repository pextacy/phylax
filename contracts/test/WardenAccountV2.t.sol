// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Vm} from "forge-std/Vm.sol";
import {PqTest} from "./MockPqc.sol";
import {WardenAccount} from "../src/WardenAccount.sol";
import {PqGuard, PqKeys} from "../src/PqGuard.sol";

/// Minimal ERC-20 for the token-limit tests.
contract MockToken {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    function mint(address to, uint256 a) external {
        balanceOf[to] += a;
    }

    function transfer(address to, uint256 a) external returns (bool) {
        balanceOf[msg.sender] -= a;
        balanceOf[to] += a;
        return true;
    }

    function approve(address s, uint256 a) external returns (bool) {
        allowance[msg.sender][s] = a;
        return true;
    }

    function increaseAllowance(address s, uint256 a) external returns (bool) {
        allowance[msg.sender][s] += a;
        return true;
    }

    function transferFrom(address f, address to, uint256 a) external returns (bool) {
        allowance[f][msg.sender] -= a;
        balanceOf[f] -= a;
        balanceOf[to] += a;
        return true;
    }

    function name() external pure returns (string memory) {
        return "Mock";
    }
}

contract Target {
    uint256 public hits;

    function hit() external payable {
        hits++;
    }

    receive() external payable {}
}

contract Boom {
    receive() external payable {
        revert("boom");
    }
}

/// Tries to re-enter executeApproved from inside the approved call.
contract Reenterer {
    WardenAccount public w;
    bytes32 public id;
    bool public reentered;

    function arm(WardenAccount w_, bytes32 id_) external {
        w = w_;
        id = id_;
    }

    receive() external payable {
        try w.executeApproved(id, address(this), msg.value, "", "again") {
            reentered = true;
        } catch {}
    }
}

contract WardenAccountV2Test is PqTest {
    WardenAccount w;
    MockToken token;
    MockToken freeToken; // allow-listed, no token limit
    Target tgt;
    address owner = makeAddr("owner");
    address agent = makeAddr("agent");
    address agent2 = makeAddr("agent2");
    address vendorA = makeAddr("vendorA");
    address vendorB = makeAddr("vendorB");
    address evil = makeAddr("evil");
    address newOwner = makeAddr("newOwner");

    event CallApproved(
        bytes32 indexed approvalId,
        address indexed agent,
        address indexed target,
        uint256 value,
        bytes32 dataHash,
        uint64 validUntil
    );
    event ApprovedCallExecuted(
        bytes32 indexed approvalId, address indexed agent, address target, uint256 value, string memo
    );
    event ApprovalRevoked(bytes32 indexed approvalId);
    event OwnerProposed(address indexed currentOwner, address indexed newOwner, uint64 eta);
    event OwnerChanged(address indexed previousOwner, address indexed newOwner);
    event OwnerProposalCancelled(address indexed newOwner);

    function setUp() public {
        _installPqc();
        _register(owner);
        _register(agent);
        _register(agent2);
        _register(newOwner);
        w = new WardenAccount{value: 100 ether}(owner);
        token = new MockToken();
        freeToken = new MockToken();
        tgt = new Target();
        token.mint(address(w), 1_000_000e6);
        freeToken.mint(address(w), 1_000_000e6);
    }

    // ------------------------------------------------------- audit regressions

    // An allowance outlives caps, pause and revocation: the agent may not grant one to itself.
    function test_approve_toAgentOrUnlistedSpender_refused() public {
        _session();
        _setTokenLimit(agent, address(token), 100e6, 250e6);
        vm.startPrank(agent);
        vm.expectRevert(abi.encodeWithSelector(WardenAccount.SpenderNotAllowed.selector, agent));
        w.execute(address(token), 0, abi.encodeCall(MockToken.approve, (agent, 100e6)), "");
        vm.expectRevert(abi.encodeWithSelector(WardenAccount.SpenderNotAllowed.selector, agent));
        w.execute(address(token), 0, abi.encodeCall(MockToken.increaseAllowance, (agent, 100e6)), "");
        // an allow-listed EOA (vendorA receives plain value) is not a valid spender either
        vm.expectRevert(abi.encodeWithSelector(WardenAccount.SpenderNotAllowed.selector, vendorA));
        w.execute(address(token), 0, abi.encodeCall(MockToken.approve, (vendorA, 1)), "");
        vm.stopPrank();
        // a contract that is not on the allow-list is refused
        MockToken unlisted = new MockToken();
        vm.prank(agent);
        vm.expectRevert(abi.encodeWithSelector(WardenAccount.SpenderNotAllowed.selector, address(unlisted)));
        w.execute(address(token), 0, abi.encodeCall(MockToken.approve, (address(unlisted), 1)), "");
        // tokens without a configured limit are covered too
        vm.prank(agent);
        vm.expectRevert(abi.encodeWithSelector(WardenAccount.SpenderNotAllowed.selector, agent));
        w.execute(address(token), 0, abi.encodeCall(MockToken.approve, (agent, 1)), "");
    }

    // a contract the agent may only send value to (e.g. its own smart wallet) is not a valid spender
    function test_valueOnlyContractTarget_isNotASpender() public {
        Target wallet = new Target();
        WardenAccount.Permission[] memory p = new WardenAccount.Permission[](2);
        p[0] = WardenAccount.Permission(address(wallet), bytes4(0));
        p[1] = WardenAccount.Permission(address(token), MockToken.approve.selector);
        _create(agent, _limits(), p);
        vm.prank(agent);
        vm.expectRevert(abi.encodeWithSelector(WardenAccount.SpenderNotAllowed.selector, address(wallet)));
        w.execute(address(token), 0, abi.encodeCall(MockToken.approve, (address(wallet), type(uint256).max)), "");
    }

    // short or dirty approve calldata cannot slip past the spender check
    function test_approve_shortOrDirtyCalldata_refused() public {
        _session();
        bytes memory full = abi.encodeCall(MockToken.approve, (agent, type(uint256).max));
        bytes memory short_ = new bytes(67);
        for (uint256 i; i < 67; ++i) short_[i] = full[i];
        vm.startPrank(agent);
        vm.expectRevert(WardenAccount.BadCalldata.selector);
        w.execute(address(token), 0, short_, "");
        // spender word with dirty upper bytes that a lax token might truncate to an allowed address
        bytes memory dirty = abi.encodePacked(MockToken.approve.selector, bytes32(uint256(uint160(address(tgt))) | (uint256(1) << 200)), uint256(1));
        vm.expectRevert(WardenAccount.BadCalldata.selector);
        w.execute(address(token), 0, dirty, "");
        vm.stopPrank();
    }

    // operator approvals (setApprovalForAll) and the legacy increaseApproval are spender grants too
    function test_operatorAndLegacyApprovals_checked() public {
        WardenAccount.Permission[] memory p = new WardenAccount.Permission[](2);
        p[0] = WardenAccount.Permission(address(token), bytes4(0xa22cb465)); // setApprovalForAll
        p[1] = WardenAccount.Permission(address(token), bytes4(0xd73dd623)); // increaseApproval
        _create(agent, _limits(), p);
        vm.startPrank(agent);
        vm.expectRevert(abi.encodeWithSelector(WardenAccount.SpenderNotAllowed.selector, agent));
        w.execute(address(token), 0, abi.encodeWithSelector(bytes4(0xa22cb465), agent, true), "");
        vm.expectRevert(abi.encodeWithSelector(WardenAccount.SpenderNotAllowed.selector, agent));
        w.execute(address(token), 0, abi.encodeWithSelector(bytes4(0xd73dd623), agent, uint256(1)), "");
        vm.stopPrank();
    }

    // "plain value transfer" permission (selector 0) does not admit calldata starting with 0x00000000
    function test_zeroSelectorCalldata_refused() public {
        _session();
        vm.prank(agent);
        vm.expectRevert(WardenAccount.BadCalldata.selector);
        w.execute(vendorA, 0, hex"00000000deadbeef", "");
    }

    // lowering a target's native cap below what was spent does not block value-free calls
    function test_loweredTargetCap_doesNotBlockZeroValueCalls() public {
        _session();
        _setTargetCap(agent, address(tgt), 1 ether);
        vm.prank(agent);
        w.execute(address(tgt), 0.4 ether, abi.encodeCall(Target.hit, ()), "");
        _setTargetCap(agent, address(tgt), 0.1 ether);
        vm.prank(agent);
        w.execute(address(tgt), 0, abi.encodeCall(Target.hit, ()), "");
    }

    function test_revokeSession_emitsRevokedEpoch_andNeedsActive() public {
        _session();
        uint256 d = block.timestamp + 600;
        bytes memory sig = _signAs(owner, w.ACTION_REVOKE_SESSION(), abi.encode(agent), d);
        vm.recordLogs();
        w.revokeSession(agent, d, sig);
        bool seen;
        Vm.Log[] memory logs = vm.getRecordedLogs();
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].topics[0] == keccak256("SessionRevoked(address,uint32)")) {
                assertEq(abi.decode(logs[i].data, (uint32)), 1, "the epoch SessionCreated announced");
                seen = true;
            }
        }
        assertTrue(seen);
        sig = _signAs(owner, w.ACTION_REVOKE_SESSION(), abi.encode(agent), d);
        vm.expectRevert(abi.encodeWithSelector(WardenAccount.NoActiveSession.selector, agent));
        w.revokeSession(agent, d, sig);
    }

    // ------------------------------------------------------------ helpers

    function _limits() internal view returns (WardenAccount.Limits memory) {
        return WardenAccount.Limits({
            perTxCap: 0.5 ether,
            periodCap: 1.5 ether,
            period: 1 days,
            expiry: uint64(block.timestamp + 7 days),
            maxTxs: 50
        });
    }

    function _perms() internal view returns (WardenAccount.Permission[] memory p) {
        p = new WardenAccount.Permission[](8);
        p[0] = WardenAccount.Permission(vendorA, bytes4(0));
        p[1] = WardenAccount.Permission(vendorB, bytes4(0));
        p[2] = WardenAccount.Permission(address(token), MockToken.transfer.selector);
        p[3] = WardenAccount.Permission(address(token), MockToken.approve.selector);
        p[4] = WardenAccount.Permission(address(token), MockToken.transferFrom.selector);
        p[5] = WardenAccount.Permission(address(token), MockToken.increaseAllowance.selector);
        p[6] = WardenAccount.Permission(address(freeToken), MockToken.transfer.selector);
        p[7] = WardenAccount.Permission(address(tgt), Target.hit.selector);
    }

    function _signAs(address signer, bytes32 action, bytes memory args, uint256 d) internal view returns (bytes memory) {
        return _sig(signer, w.pqMessage(signer, action, args, d));
    }

    function _create(address a, WardenAccount.Limits memory l, WardenAccount.Permission[] memory p) internal {
        uint256 d = block.timestamp + 600;
        bytes memory sig = _signAs(owner, w.ACTION_CREATE_SESSION(), abi.encode(a, l, p), d);
        w.createSession(a, l, p, d, sig);
    }

    function _session() internal {
        _create(agent, _limits(), _perms());
    }

    function _approve(address a, address target, uint256 value, bytes memory data, uint64 validUntil)
        internal
        returns (bytes32)
    {
        uint256 d = block.timestamp + 600;
        bytes32 h = keccak256(data);
        bytes memory sig = _signAs(owner, w.ACTION_APPROVE_CALL(), abi.encode(a, target, value, h, validUntil), d);
        return w.approveCall(a, target, value, h, validUntil, d, sig);
    }

    function _setTokenLimit(address a, address t, uint128 perTx, uint128 period) internal {
        uint256 d = block.timestamp + 600;
        bytes memory sig = _signAs(owner, w.ACTION_SET_TOKEN_LIMIT(), abi.encode(a, t, perTx, period), d);
        w.setTokenLimit(a, t, perTx, period, d, sig);
    }

    function _setTargetCap(address a, address t, uint128 cap) internal {
        uint256 d = block.timestamp + 600;
        bytes memory sig = _signAs(owner, w.ACTION_SET_TARGET_CAP(), abi.encode(a, t, cap), d);
        w.setTargetCap(a, t, cap, d, sig);
    }

    function _pause() internal {
        uint256 d = block.timestamp + 600;
        bytes memory sig = _signAs(owner, w.ACTION_PAUSE(), "", d);
        w.pause(d, sig);
    }

    function _xfer(address to, uint256 amount) internal pure returns (bytes memory) {
        return abi.encodeCall(MockToken.transfer, (to, amount));
    }

    function _exec(address target, uint256 value, bytes memory data) internal {
        vm.prank(agent);
        w.execute(target, value, data, "t");
    }

    // ======================================================= approve once

    function test_approveCall_idAndStorage() public {
        _session();
        uint64 until = uint64(block.timestamp + 1 hours);
        bytes32 h = keccak256("");
        bytes32 expected = keccak256(abi.encode(agent, evil, uint256(3 ether), h, until, w.pqNonce(owner)));
        vm.expectEmit(true, true, true, true, address(w));
        emit CallApproved(expected, agent, evil, 3 ether, h, until);
        bytes32 id = _approve(agent, evil, 3 ether, "", until);
        assertEq(id, expected);
        (address a, address t, uint256 v, bytes32 dh, uint64 vu, bool used) = w.approval(id);
        assertEq(a, agent);
        assertEq(t, evil);
        assertEq(v, 3 ether);
        assertEq(dh, h);
        assertEq(vu, until);
        assertFalse(used);
    }

    /// The whole point: one exact call over per-tx cap, over period cap and off the allow-list.
    function test_executeApproved_bypassesCapsAndAllowList() public {
        _session();
        _exec(vendorA, 0.5 ether, "");
        bytes32 id = _approve(agent, evil, 3 ether, "", uint64(block.timestamp + 1 hours));
        vm.expectEmit(true, true, false, true, address(w));
        emit ApprovedCallExecuted(id, agent, evil, 3 ether, "big invoice");
        vm.prank(agent);
        w.executeApproved(id, evil, 3 ether, "", "big invoice");
        assertEq(evil.balance, 3 ether);
        (,,,,, bool used) = w.approval(id);
        assertTrue(used);
        WardenAccount.Session memory s = w.session(agent);
        assertEq(s.txCount, 2);
        assertEq(s.spentInPeriod, 1.5 ether); // saturated at periodCap
        // the period now reads as used up: ordinary spends are refused
        vm.prank(agent);
        vm.expectRevert(
            abi.encodeWithSelector(WardenAccount.OverPeriodCap.selector, 1, uint128(1.5 ether), uint128(1.5 ether))
        );
        w.execute(vendorA, 1, "", "");
    }

    function test_executeApproved_withCalldata() public {
        _session();
        bytes memory data = abi.encodeCall(Target.hit, ());
        bytes32 id = _approve(agent, address(tgt), 0.1 ether, data, uint64(block.timestamp + 1 hours));
        vm.prank(agent);
        w.executeApproved(id, address(tgt), 0.1 ether, data, "");
        assertEq(tgt.hits(), 1);
        assertEq(w.session(agent).spentInPeriod, 0.1 ether); // under the cap: plain add
    }

    function test_executeApproved_tokenTransferBypassesTokenCap() public {
        _session();
        _setTokenLimit(agent, address(token), 100e6, 200e6);
        bytes memory data = _xfer(vendorA, 5_000e6);
        bytes32 id = _approve(agent, address(token), 0, data, uint64(block.timestamp + 1 hours));
        vm.prank(agent);
        w.executeApproved(id, address(token), 0, data, "");
        assertEq(token.balanceOf(vendorA), 5_000e6);
    }

    function test_approveCall_forgedOrRebound() public {
        _session();
        uint256 d = block.timestamp + 600;
        uint64 until = uint64(block.timestamp + 1 hours);
        bytes32 h = keccak256("");
        bytes memory agentSig =
            _sig(agent, w.pqMessage(owner, w.ACTION_APPROVE_CALL(), abi.encode(agent, evil, 1 ether, h, until), d));
        vm.expectRevert(PqGuard.BadPqSignature.selector);
        w.approveCall(agent, evil, 1 ether, h, until, d, agentSig);
        // a genuine owner signature cannot be stretched to a bigger value
        bytes memory ok = _signAs(owner, w.ACTION_APPROVE_CALL(), abi.encode(agent, evil, 1 ether, h, until), d);
        vm.expectRevert(PqGuard.BadPqSignature.selector);
        w.approveCall(agent, evil, 100 ether, h, until, d, ok);
        // ...nor to a later validUntil
        vm.expectRevert(PqGuard.BadPqSignature.selector);
        w.approveCall(agent, evil, 1 ether, h, until + 1, d, ok);
        // a createSession signature is not an approveCall signature
        bytes memory other = _signAs(owner, w.ACTION_CREATE_SESSION(), abi.encode(agent, evil, 1 ether, h, until), d);
        vm.expectRevert(PqGuard.BadPqSignature.selector);
        w.approveCall(agent, evil, 1 ether, h, until, d, other);
    }

    function test_approveCall_validUntilInPast() public {
        _session();
        vm.warp(block.timestamp + 100);
        uint64 until = uint64(block.timestamp - 1);
        uint256 d = block.timestamp + 600;
        bytes32 h = keccak256("");
        bytes32 id = keccak256(abi.encode(agent, evil, uint256(1), h, until, w.pqNonce(owner)));
        bytes memory sig = _signAs(owner, w.ACTION_APPROVE_CALL(), abi.encode(agent, evil, uint256(1), h, until), d);
        vm.expectRevert(abi.encodeWithSelector(WardenAccount.ApprovalExpired.selector, id, until));
        w.approveCall(agent, evil, 1, h, until, d, sig);
    }

    function test_approveCall_needsActiveSession() public {
        uint64 until = uint64(block.timestamp + 1 hours);
        uint256 d = block.timestamp + 600;
        bytes32 h = keccak256("");
        bytes memory sig = _signAs(owner, w.ACTION_APPROVE_CALL(), abi.encode(agent, evil, uint256(1), h, until), d);
        vm.expectRevert(abi.encodeWithSelector(WardenAccount.NoActiveSession.selector, agent));
        w.approveCall(agent, evil, 1, h, until, d, sig);
    }

    function test_executeApproved_reuseRejected() public {
        _session();
        bytes32 id = _approve(agent, evil, 1 ether, "", uint64(block.timestamp + 1 hours));
        vm.prank(agent);
        w.executeApproved(id, evil, 1 ether, "", "");
        vm.prank(agent);
        vm.expectRevert(abi.encodeWithSelector(WardenAccount.ApprovalUsed.selector, id));
        w.executeApproved(id, evil, 1 ether, "", "");
        assertEq(evil.balance, 1 ether);
    }

    function test_executeApproved_mismatch() public {
        _session();
        bytes memory data = abi.encodeCall(Target.hit, ());
        bytes32 id = _approve(agent, address(tgt), 1 ether, data, uint64(block.timestamp + 1 hours));
        bytes memory err = abi.encodeWithSelector(WardenAccount.ApprovalMismatch.selector, id);
        vm.startPrank(agent);
        vm.expectRevert(err); // other target
        w.executeApproved(id, evil, 1 ether, data, "");
        vm.expectRevert(err); // other value
        w.executeApproved(id, address(tgt), 2 ether, data, "");
        vm.expectRevert(err); // other data (one trailing byte)
        w.executeApproved(id, address(tgt), 1 ether, bytes.concat(data, hex"00"), "");
        vm.expectRevert(err); // other data (empty)
        w.executeApproved(id, address(tgt), 1 ether, "", "");
        vm.stopPrank();
        vm.prank(agent);
        w.executeApproved(id, address(tgt), 1 ether, data, "");
        assertEq(tgt.hits(), 1);
    }

    function test_executeApproved_otherAgentRejected() public {
        _session();
        _create(agent2, _limits(), _perms());
        bytes32 id = _approve(agent, evil, 1 ether, "", uint64(block.timestamp + 1 hours));
        vm.prank(agent2);
        vm.expectRevert(abi.encodeWithSelector(WardenAccount.NotApprovedAgent.selector, id, agent2));
        w.executeApproved(id, evil, 1 ether, "", "");
        vm.prank(evil);
        vm.expectRevert(abi.encodeWithSelector(WardenAccount.NotApprovedAgent.selector, id, evil));
        w.executeApproved(id, evil, 1 ether, "", "");
    }

    function test_executeApproved_unknown() public {
        _session();
        bytes32 id = keccak256("nope");
        vm.prank(agent);
        vm.expectRevert(abi.encodeWithSelector(WardenAccount.UnknownApproval.selector, id));
        w.executeApproved(id, evil, 0, "", "");
    }

    function test_executeApproved_afterValidUntil() public {
        _session();
        uint64 until = uint64(block.timestamp + 1 hours);
        bytes32 id = _approve(agent, evil, 1 ether, "", until);
        vm.warp(uint256(until) + 1);
        vm.prank(agent);
        vm.expectRevert(abi.encodeWithSelector(WardenAccount.ApprovalExpired.selector, id, until));
        w.executeApproved(id, evil, 1 ether, "", "");
    }

    function test_executeApproved_atValidUntilBoundary() public {
        _session();
        uint64 until = uint64(block.timestamp + 1 hours);
        bytes32 id = _approve(agent, evil, 1 ether, "", until);
        vm.warp(until);
        vm.prank(agent);
        w.executeApproved(id, evil, 1 ether, "", "");
    }

    function test_revokeApproval() public {
        _session();
        bytes32 id = _approve(agent, evil, 1 ether, "", uint64(block.timestamp + 1 hours));
        uint256 d = block.timestamp + 600;
        bytes memory sig = _signAs(owner, w.ACTION_REVOKE_APPROVAL(), abi.encode(id), d);
        vm.expectEmit(true, false, false, false, address(w));
        emit ApprovalRevoked(id);
        w.revokeApproval(id, d, sig);
        (,,,,, bool used) = w.approval(id);
        assertTrue(used);
        vm.prank(agent);
        vm.expectRevert(abi.encodeWithSelector(WardenAccount.ApprovalUsed.selector, id));
        w.executeApproved(id, evil, 1 ether, "", "");
        // revoking twice
        sig = _signAs(owner, w.ACTION_REVOKE_APPROVAL(), abi.encode(id), d);
        vm.expectRevert(abi.encodeWithSelector(WardenAccount.ApprovalUsed.selector, id));
        w.revokeApproval(id, d, sig);
    }

    function test_revokeApproval_unknownAndForged() public {
        bytes32 id = keccak256("nope");
        uint256 d = block.timestamp + 600;
        bytes memory sig = _signAs(owner, w.ACTION_REVOKE_APPROVAL(), abi.encode(id), d);
        vm.expectRevert(abi.encodeWithSelector(WardenAccount.UnknownApproval.selector, id));
        w.revokeApproval(id, d, sig);
        bytes memory forged = _sig(agent, w.pqMessage(owner, w.ACTION_REVOKE_APPROVAL(), abi.encode(id), d));
        vm.expectRevert(PqGuard.BadPqSignature.selector);
        w.revokeApproval(id, d, forged);
    }

    function test_executeApproved_whilePaused() public {
        _session();
        bytes32 id = _approve(agent, evil, 1 ether, "", uint64(block.timestamp + 1 hours));
        _pause();
        vm.prank(agent);
        vm.expectRevert(WardenAccount.AccountPaused.selector);
        w.executeApproved(id, evil, 1 ether, "", "");
    }

    function test_executeApproved_sessionRevokedOrReplaced() public {
        _session();
        bytes32 id = _approve(agent, evil, 1 ether, "", uint64(block.timestamp + 1 hours));
        assertTrue(w.approvalLive(id));
        uint256 d = block.timestamp + 600;
        bytes memory sig = _signAs(owner, w.ACTION_REVOKE_SESSION(), abi.encode(agent), d);
        w.revokeSession(agent, d, sig);
        assertFalse(w.approvalLive(id), "dead once the session is revoked");
        vm.prank(agent);
        vm.expectRevert(abi.encodeWithSelector(WardenAccount.NoActiveSession.selector, agent));
        w.executeApproved(id, evil, 1 ether, "", "");
        // a fresh session does not resurrect the old approval
        _session();
        assertFalse(w.approvalLive(id), "and stays dead in a new session");
        vm.prank(agent);
        vm.expectRevert(abi.encodeWithSelector(WardenAccount.ApprovalSessionChanged.selector, id));
        w.executeApproved(id, evil, 1 ether, "", "");
    }

    function test_executeApproved_sessionExpired() public {
        WardenAccount.Limits memory l = _limits();
        l.expiry = uint64(block.timestamp + 1 hours);
        _create(agent, l, _perms());
        bytes32 id = _approve(agent, evil, 1 ether, "", uint64(block.timestamp + 1 days));
        vm.warp(block.timestamp + 2 hours);
        vm.prank(agent);
        vm.expectRevert(abi.encodeWithSelector(WardenAccount.SessionExpired.selector, l.expiry));
        w.executeApproved(id, evil, 1 ether, "", "");
    }

    function test_executeApproved_txBudgetStillApplies() public {
        WardenAccount.Limits memory l = _limits();
        l.maxTxs = 1;
        _create(agent, l, _perms());
        _exec(vendorA, 0.1 ether, "");
        bytes32 id = _approve(agent, evil, 1 ether, "", uint64(block.timestamp + 1 hours));
        vm.prank(agent);
        vm.expectRevert(abi.encodeWithSelector(WardenAccount.TxBudgetExhausted.selector, uint32(1)));
        w.executeApproved(id, evil, 1 ether, "", "");
    }

    function test_executeApproved_failedCallKeepsApproval() public {
        _session();
        Boom b = new Boom();
        bytes32 id = _approve(agent, address(b), 1 ether, "", uint64(block.timestamp + 1 hours));
        vm.prank(agent);
        vm.expectRevert();
        w.executeApproved(id, address(b), 1 ether, "", "");
        (,,,,, bool used) = w.approval(id);
        assertFalse(used); // the revert rolled the whole thing back
        assertEq(w.session(agent).txCount, 0);
    }

    function test_executeApproved_reentrancyCannotDoubleSpend() public {
        _session();
        Reenterer r = new Reenterer();
        bytes32 id = _approve(agent, address(r), 1 ether, "", uint64(block.timestamp + 1 hours));
        r.arm(w, id);
        vm.prank(agent);
        w.executeApproved(id, address(r), 1 ether, "", "");
        assertFalse(r.reentered());
        assertEq(address(r).balance, 1 ether);
    }

    function test_executeApproved_countsTowardTargetCapSaturating() public {
        _session();
        _setTargetCap(agent, vendorA, 0.6 ether);
        bytes32 id = _approve(agent, vendorA, 2 ether, "", uint64(block.timestamp + 1 hours));
        vm.prank(agent);
        w.executeApproved(id, vendorA, 2 ether, "", "");
        (uint128 cap, uint128 spent) = w.targetCap(agent, vendorA);
        assertEq(cap, 0.6 ether);
        assertEq(spent, 0.6 ether);
    }

    // ======================================================== token limits

    function test_setTokenLimit_andView() public {
        _session();
        _setTokenLimit(agent, address(token), 100e6, 250e6);
        (uint128 perTx, uint128 period, uint128 spent) = w.tokenLimit(agent, address(token));
        assertEq(perTx, 100e6);
        assertEq(period, 250e6);
        assertEq(spent, 0);
        _exec(address(token), 0, _xfer(vendorA, 60e6));
        (,, spent) = w.tokenLimit(agent, address(token));
        assertEq(spent, 60e6);
        assertEq(token.balanceOf(vendorA), 60e6);
    }

    function test_setTokenLimit_invalid() public {
        uint256 d = block.timestamp + 600;
        bytes memory sig = _signAs(owner, w.ACTION_SET_TOKEN_LIMIT(), abi.encode(agent, address(token), uint128(0), uint128(5)), d);
        vm.expectRevert(WardenAccount.InvalidLimits.selector);
        w.setTokenLimit(agent, address(token), 0, 5, d, sig);
        sig = _signAs(owner, w.ACTION_SET_TOKEN_LIMIT(), abi.encode(agent, address(token), uint128(10), uint128(5)), d);
        vm.expectRevert(WardenAccount.InvalidLimits.selector);
        w.setTokenLimit(agent, address(token), 10, 5, d, sig);
    }

    function test_setTokenLimit_needsOwnerSig() public {
        uint256 d = block.timestamp + 600;
        bytes memory forged =
            _sig(agent, w.pqMessage(owner, w.ACTION_SET_TOKEN_LIMIT(), abi.encode(agent, address(token), uint128(1e30), uint128(1e30)), d));
        vm.prank(agent);
        vm.expectRevert(PqGuard.BadPqSignature.selector);
        w.setTokenLimit(agent, address(token), 1e30, 1e30, d, forged);
    }

    function test_tokenPerTxCap() public {
        _session();
        _setTokenLimit(agent, address(token), 100e6, 250e6);
        vm.prank(agent);
        vm.expectRevert(
            abi.encodeWithSelector(WardenAccount.OverTokenPerTxCap.selector, address(token), 100e6 + 1, uint128(100e6))
        );
        w.execute(address(token), 0, _xfer(vendorA, 100e6 + 1), "");
    }

    function test_tokenPeriodCap_andReset() public {
        _session();
        _setTokenLimit(agent, address(token), 100e6, 250e6);
        _exec(address(token), 0, _xfer(vendorA, 100e6));
        _exec(address(token), 0, _xfer(vendorA, 100e6));
        vm.prank(agent);
        vm.expectRevert(
            abi.encodeWithSelector(
                WardenAccount.OverTokenPeriodCap.selector, address(token), 60e6, uint128(200e6), uint128(250e6)
            )
        );
        w.execute(address(token), 0, _xfer(vendorA, 60e6), "");
        _exec(address(token), 0, _xfer(vendorA, 50e6)); // exactly to the cap
        vm.warp(block.timestamp + 1 days); // session period rolls: token total rolls with it
        (,, uint128 spentView) = w.tokenLimit(agent, address(token));
        assertEq(spentView, 0);
        _exec(address(token), 0, _xfer(vendorA, 100e6));
        (,, spentView) = w.tokenLimit(agent, address(token));
        assertEq(spentView, 100e6);
    }

    function test_tokenTotals_resetOnNewSession() public {
        _session();
        _setTokenLimit(agent, address(token), 100e6, 100e6);
        _exec(address(token), 0, _xfer(vendorA, 100e6));
        _session(); // re-created: limit persists, running total resets
        (uint128 perTx,, uint128 spent) = w.tokenLimit(agent, address(token));
        assertEq(perTx, 100e6);
        assertEq(spent, 0);
        _exec(address(token), 0, _xfer(vendorA, 100e6));
    }

    function test_tokenApproveMaxRefused() public {
        _session();
        _setTokenLimit(agent, address(token), 100e6, 250e6);
        vm.prank(agent);
        vm.expectRevert(
            abi.encodeWithSelector(
                WardenAccount.OverTokenPerTxCap.selector, address(token), type(uint256).max, uint128(100e6)
            )
        );
        w.execute(address(token), 0, abi.encodeCall(MockToken.approve, (address(tgt), type(uint256).max)), "");
    }

    function test_tokenApproveCountsAsSpend() public {
        _session();
        _setTokenLimit(agent, address(token), 100e6, 150e6);
        _exec(address(token), 0, abi.encodeCall(MockToken.approve, (address(tgt), 100e6)));
        assertEq(token.allowance(address(w), address(tgt)), 100e6);
        vm.prank(agent);
        vm.expectRevert(
            abi.encodeWithSelector(
                WardenAccount.OverTokenPeriodCap.selector, address(token), 100e6, uint128(100e6), uint128(150e6)
            )
        );
        w.execute(address(token), 0, _xfer(vendorA, 100e6), "");
    }

    function test_tokenIncreaseAllowanceCounted() public {
        _session();
        _setTokenLimit(agent, address(token), 100e6, 150e6);
        vm.prank(agent);
        vm.expectRevert(
            abi.encodeWithSelector(WardenAccount.OverTokenPerTxCap.selector, address(token), 1e30, uint128(100e6))
        );
        w.execute(address(token), 0, abi.encodeCall(MockToken.increaseAllowance, (address(tgt), 1e30)), "");
    }

    /// The account pulls tokens it was approved for: transferFrom is counted too.
    function test_tokenTransferFromCannotBypass() public {
        _session();
        _setTokenLimit(agent, address(token), 100e6, 150e6);
        address payer = makeAddr("payer");
        token.mint(payer, 1_000e6);
        vm.prank(payer);
        token.approve(address(w), 1_000e6);
        bytes memory big = abi.encodeCall(MockToken.transferFrom, (payer, evil, 500e6));
        vm.prank(agent);
        vm.expectRevert(
            abi.encodeWithSelector(WardenAccount.OverTokenPerTxCap.selector, address(token), 500e6, uint128(100e6))
        );
        w.execute(address(token), 0, big, "");
        _exec(address(token), 0, abi.encodeCall(MockToken.transferFrom, (payer, vendorA, 100e6)));
        // transfer + transferFrom share the same period total
        vm.prank(agent);
        vm.expectRevert(
            abi.encodeWithSelector(
                WardenAccount.OverTokenPeriodCap.selector, address(token), 60e6, uint128(100e6), uint128(150e6)
            )
        );
        w.execute(address(token), 0, _xfer(evil, 60e6), "");
    }

    function test_tokenMalformedCalldataRefused() public {
        _session();
        _setTokenLimit(agent, address(token), 100e6, 150e6);
        // transfer selector with the amount word cut off: some tokens would read 0, some garbage
        bytes memory shortData = abi.encodePacked(MockToken.transfer.selector, bytes32(uint256(uint160(evil))));
        vm.prank(agent);
        vm.expectRevert(WardenAccount.BadCalldata.selector);
        w.execute(address(token), 0, shortData, "");
    }

    function test_tokenWithoutLimit_followsAllowListOnly() public {
        _session();
        _exec(address(freeToken), 0, _xfer(vendorA, 900_000e6));
        assertEq(freeToken.balanceOf(vendorA), 900_000e6);
        // but the allow-list still applies
        vm.prank(agent);
        vm.expectRevert(
            abi.encodeWithSelector(WardenAccount.SelectorNotAllowed.selector, address(freeToken), MockToken.approve.selector)
        );
        w.execute(address(freeToken), 0, abi.encodeCall(MockToken.approve, (evil, 1)), "");
    }

    function test_tokenLimit_doesNotReplaceAllowList() public {
        WardenAccount.Permission[] memory p = new WardenAccount.Permission[](1);
        p[0] = WardenAccount.Permission(address(token), MockToken.transfer.selector);
        _create(agent, _limits(), p);
        _setTokenLimit(agent, address(token), 100e6, 150e6);
        vm.prank(agent);
        vm.expectRevert(
            abi.encodeWithSelector(WardenAccount.SelectorNotAllowed.selector, address(token), MockToken.approve.selector)
        );
        w.execute(address(token), 0, abi.encodeCall(MockToken.approve, (evil, 1)), "");
    }

    function test_tokenNonSpendingSelectorIgnoresLimit() public {
        WardenAccount.Permission[] memory p = new WardenAccount.Permission[](1);
        p[0] = WardenAccount.Permission(address(token), MockToken.name.selector);
        _create(agent, _limits(), p);
        _setTokenLimit(agent, address(token), 1, 1);
        _exec(address(token), 0, abi.encodeCall(MockToken.name, ()));
    }

    function test_tokenLimit_clear() public {
        _session();
        _setTokenLimit(agent, address(token), 100e6, 150e6);
        _setTokenLimit(agent, address(token), 0, 0);
        _exec(address(token), 0, _xfer(vendorA, 500e6));
        (uint128 a, uint128 b,) = w.tokenLimit(agent, address(token));
        assertEq(a + b, 0);
    }

    function test_tokenLimit_perAgent() public {
        _session();
        _create(agent2, _limits(), _perms());
        _setTokenLimit(agent, address(token), 100e6, 150e6);
        vm.prank(agent2);
        w.execute(address(token), 0, _xfer(vendorA, 500e6), ""); // agent2 has no token limit
        vm.prank(agent);
        vm.expectRevert();
        w.execute(address(token), 0, _xfer(vendorA, 500e6), "");
    }

    // ========================================================= target caps

    function test_targetCap() public {
        _session();
        _setTargetCap(agent, vendorA, 0.7 ether);
        _exec(vendorA, 0.5 ether, "");
        vm.prank(agent);
        vm.expectRevert(
            abi.encodeWithSelector(
                WardenAccount.OverTargetCap.selector, vendorA, 0.3 ether, uint128(0.5 ether), uint128(0.7 ether)
            )
        );
        w.execute(vendorA, 0.3 ether, "", "");
        _exec(vendorA, 0.2 ether, ""); // exactly to the cap
        _exec(vendorB, 0.5 ether, ""); // other targets unaffected
        (uint128 cap, uint128 spent) = w.targetCap(agent, vendorA);
        assertEq(cap, 0.7 ether);
        assertEq(spent, 0.7 ether);
        vm.warp(block.timestamp + 1 days);
        (, spent) = w.targetCap(agent, vendorA);
        assertEq(spent, 0);
        _exec(vendorA, 0.5 ether, "");
    }

    function test_targetCap_clearAndSig() public {
        _session();
        _setTargetCap(agent, vendorA, 0.1 ether);
        _setTargetCap(agent, vendorA, 0);
        _exec(vendorA, 0.5 ether, "");
        uint256 d = block.timestamp + 600;
        bytes memory forged =
            _sig(agent, w.pqMessage(owner, w.ACTION_SET_TARGET_CAP(), abi.encode(agent, vendorA, uint128(0)), d));
        vm.expectRevert(PqGuard.BadPqSignature.selector);
        w.setTargetCap(agent, vendorA, 0, d, forged);
    }

    // =============================================================== batch

    function _call(address t, uint256 v, bytes memory d) internal pure returns (WardenAccount.Call memory) {
        return WardenAccount.Call({target: t, value: v, data: d});
    }

    function test_batch_happy() public {
        _session();
        _setTokenLimit(agent, address(token), 100e6, 250e6);
        WardenAccount.Call[] memory c = new WardenAccount.Call[](3);
        c[0] = _call(vendorA, 0.4 ether, "");
        c[1] = _call(address(token), 0, _xfer(vendorB, 80e6));
        c[2] = _call(address(tgt), 0.1 ether, abi.encodeCall(Target.hit, ()));
        vm.prank(agent);
        bytes[] memory r = w.executeBatch(c, "payroll");
        assertEq(r.length, 3);
        assertEq(abi.decode(r[1], (bool)), true);
        assertEq(vendorA.balance, 0.4 ether);
        assertEq(token.balanceOf(vendorB), 80e6);
        assertEq(tgt.hits(), 1);
        WardenAccount.Session memory s = w.session(agent);
        assertEq(s.txCount, 3);
        assertEq(s.spentInPeriod, 0.5 ether);
    }

    function _assertNothingMoved() internal view {
        assertEq(vendorA.balance, 0);
        assertEq(vendorB.balance, 0);
        assertEq(token.balanceOf(vendorA), 0);
        assertEq(w.session(agent).txCount, 0);
        assertEq(w.session(agent).spentInPeriod, 0);
    }

    function test_batch_oneDisallowedTarget_revertsAll() public {
        _session();
        WardenAccount.Call[] memory c = new WardenAccount.Call[](3);
        c[0] = _call(vendorA, 0.1 ether, "");
        c[1] = _call(address(token), 0, _xfer(vendorA, 1e6));
        c[2] = _call(evil, 0.1 ether, "");
        vm.prank(agent);
        vm.expectRevert(abi.encodeWithSelector(WardenAccount.TargetNotAllowed.selector, evil));
        w.executeBatch(c, "");
        _assertNothingMoved();
    }

    function test_batch_cumulativePeriodCap() public {
        _session();
        WardenAccount.Call[] memory c = new WardenAccount.Call[](4);
        for (uint256 i = 0; i < 4; i++) {
            c[i] = _call(vendorA, 0.5 ether, ""); // each under per-tx cap, 2 ETH total > 1.5
        }
        vm.prank(agent);
        vm.expectRevert(
            abi.encodeWithSelector(WardenAccount.OverPeriodCap.selector, 0.5 ether, uint128(1.5 ether), uint128(1.5 ether))
        );
        w.executeBatch(c, "");
        _assertNothingMoved();
    }

    function test_batch_perTxCap() public {
        _session();
        WardenAccount.Call[] memory c = new WardenAccount.Call[](2);
        c[0] = _call(vendorA, 0.1 ether, "");
        c[1] = _call(vendorB, 0.6 ether, "");
        vm.prank(agent);
        vm.expectRevert(abi.encodeWithSelector(WardenAccount.OverPerTxCap.selector, 0.6 ether, uint128(0.5 ether)));
        w.executeBatch(c, "");
        _assertNothingMoved();
    }

    function test_batch_cumulativeTokenCap() public {
        _session();
        _setTokenLimit(agent, address(token), 100e6, 250e6);
        WardenAccount.Call[] memory c = new WardenAccount.Call[](3);
        c[0] = _call(address(token), 0, _xfer(vendorA, 100e6));
        c[1] = _call(address(token), 0, abi.encodeCall(MockToken.approve, (address(tgt), 100e6)));
        c[2] = _call(address(token), 0, _xfer(vendorA, 100e6));
        vm.prank(agent);
        vm.expectRevert(
            abi.encodeWithSelector(
                WardenAccount.OverTokenPeriodCap.selector, address(token), 100e6, uint128(200e6), uint128(250e6)
            )
        );
        w.executeBatch(c, "");
        _assertNothingMoved();
        assertEq(token.allowance(address(w), address(tgt)), 0);
    }

    function test_batch_targetCapAndTxBudget() public {
        WardenAccount.Limits memory l = _limits();
        l.maxTxs = 2;
        _create(agent, l, _perms());
        WardenAccount.Call[] memory c = new WardenAccount.Call[](3);
        c[0] = _call(vendorA, 0.1 ether, "");
        c[1] = _call(vendorA, 0.1 ether, "");
        c[2] = _call(vendorA, 0.1 ether, "");
        vm.prank(agent);
        vm.expectRevert(abi.encodeWithSelector(WardenAccount.TxBudgetExhausted.selector, uint32(2)));
        w.executeBatch(c, "");

        _create(agent, _limits(), _perms());
        _setTargetCap(agent, vendorA, 0.15 ether);
        vm.prank(agent);
        vm.expectRevert(
            abi.encodeWithSelector(
                WardenAccount.OverTargetCap.selector, vendorA, 0.1 ether, uint128(0.1 ether), uint128(0.15 ether)
            )
        );
        w.executeBatch(c, "");
        _assertNothingMoved();
    }

    function test_batch_failedCallRevertsAll() public {
        Boom b = new Boom();
        WardenAccount.Permission[] memory p = new WardenAccount.Permission[](2);
        p[0] = WardenAccount.Permission(vendorA, bytes4(0));
        p[1] = WardenAccount.Permission(address(b), bytes4(0));
        _create(agent, _limits(), p);
        WardenAccount.Call[] memory c = new WardenAccount.Call[](2);
        c[0] = _call(vendorA, 0.1 ether, "");
        c[1] = _call(address(b), 0.1 ether, "");
        vm.prank(agent);
        vm.expectRevert();
        w.executeBatch(c, "");
        _assertNothingMoved();
    }

    function test_batch_pausedEmptyNoSession() public {
        WardenAccount.Call[] memory none = new WardenAccount.Call[](0);
        WardenAccount.Call[] memory one = new WardenAccount.Call[](1);
        one[0] = _call(vendorA, 0.1 ether, "");
        vm.prank(evil);
        vm.expectRevert(abi.encodeWithSelector(WardenAccount.NoActiveSession.selector, evil));
        w.executeBatch(one, "");
        _session();
        vm.prank(agent);
        vm.expectRevert(WardenAccount.EmptyBatch.selector);
        w.executeBatch(none, "");
        _pause();
        vm.prank(agent);
        vm.expectRevert(WardenAccount.AccountPaused.selector);
        w.executeBatch(one, "");
    }

    // ========================================================= ownership

    function _propose(address n) internal {
        uint256 d = block.timestamp + 600;
        bytes memory sig = _signAs(owner, w.ACTION_PROPOSE_OWNER(), abi.encode(n), d);
        w.proposeOwner(n, d, sig);
    }

    function test_ownerTransfer_happy() public {
        uint64 eta = uint64(block.timestamp) + w.OWNER_TIMELOCK();
        vm.expectEmit(true, true, false, true, address(w));
        emit OwnerProposed(owner, newOwner, eta);
        _propose(newOwner);
        assertEq(w.pendingOwner(), newOwner);
        assertEq(w.pendingOwnerEta(), eta);
        assertEq(w.owner(), owner);
        vm.warp(eta);
        vm.expectEmit(true, true, false, false, address(w));
        emit OwnerChanged(owner, newOwner);
        vm.prank(evil); // anyone can finalise
        w.acceptOwner();
        assertEq(w.owner(), newOwner);
        assertEq(w.pendingOwner(), address(0));
        assertEq(w.pendingOwnerEta(), 0);
    }

    function test_ownerTransfer_beforeTimelock() public {
        _propose(newOwner);
        uint64 eta = w.pendingOwnerEta();
        vm.warp(eta - 1);
        vm.expectRevert(abi.encodeWithSelector(WardenAccount.OwnerTimelockActive.selector, eta));
        w.acceptOwner();
    }

    function test_ownerTransfer_cancel() public {
        _propose(newOwner);
        uint256 d = block.timestamp + 600;
        bytes memory sig = _signAs(owner, w.ACTION_CANCEL_OWNER(), abi.encode(newOwner), d);
        vm.expectEmit(true, false, false, false, address(w));
        emit OwnerProposalCancelled(newOwner);
        w.cancelOwner(d, sig);
        assertEq(w.pendingOwner(), address(0));
        vm.warp(block.timestamp + 3 days);
        vm.expectRevert(WardenAccount.NoPendingOwner.selector);
        w.acceptOwner();
        sig = _signAs(owner, w.ACTION_CANCEL_OWNER(), abi.encode(address(0)), d);
        vm.expectRevert(WardenAccount.NoPendingOwner.selector);
        w.cancelOwner(d, sig);
    }

    function test_ownerTransfer_cancelNeedsOwnerSig() public {
        _propose(newOwner);
        uint256 d = block.timestamp + 600;
        // the proposed owner cannot cancel nor speed anything up
        bytes memory sig = _signAs(newOwner, w.ACTION_CANCEL_OWNER(), abi.encode(newOwner), d);
        vm.expectRevert(PqGuard.BadPqSignature.selector);
        w.cancelOwner(d, sig);
    }

    function test_ownerTransfer_proposeChecks() public {
        uint256 d = block.timestamp + 600;
        address classical = makeAddr("classical");
        bytes memory sig = _signAs(owner, w.ACTION_PROPOSE_OWNER(), abi.encode(classical), d);
        vm.expectRevert(abi.encodeWithSelector(PqKeys.PqKeyNotRegistered.selector, classical));
        w.proposeOwner(classical, d, sig);
        sig = _signAs(owner, w.ACTION_PROPOSE_OWNER(), abi.encode(address(0)), d);
        vm.expectRevert(abi.encodeWithSelector(WardenAccount.InvalidOwner.selector, address(0)));
        w.proposeOwner(address(0), d, sig);
        sig = _signAs(owner, w.ACTION_PROPOSE_OWNER(), abi.encode(owner), d);
        vm.expectRevert(abi.encodeWithSelector(WardenAccount.InvalidOwner.selector, owner));
        w.proposeOwner(owner, d, sig);
        // an attacker signing with its own PQ key
        bytes memory evilSig = _sig(agent, w.pqMessage(owner, w.ACTION_PROPOSE_OWNER(), abi.encode(agent), d));
        vm.expectRevert(PqGuard.BadPqSignature.selector);
        w.proposeOwner(agent, d, evilSig);
    }

    function test_ownerTransfer_keyRemovedDuringTimelock() public {
        _propose(newOwner);
        keys.setState(newOwner, 1);
        vm.warp(block.timestamp + 2 days);
        vm.expectRevert(abi.encodeWithSelector(PqKeys.PqKeyNotProven.selector, newOwner));
        w.acceptOwner();
    }

    function test_ownerTransfer_newProposalRestartsClock() public {
        _propose(newOwner);
        vm.warp(block.timestamp + 1 days);
        _propose(agent2);
        assertEq(w.pendingOwner(), agent2);
        vm.warp(block.timestamp + 1 days);
        vm.expectRevert();
        w.acceptOwner();
        vm.warp(block.timestamp + 1 days);
        w.acceptOwner();
        assertEq(w.owner(), agent2);
    }

    function test_ownerTransfer_oldOwnerRefused_newOwnerAccepted() public {
        _propose(newOwner);
        vm.warp(block.timestamp + 2 days);
        w.acceptOwner();
        uint256 d = block.timestamp + 600;
        // old owner's valid-looking signature (for its own key) no longer authorises anything
        bytes memory oldSig = _sig(owner, w.pqMessage(owner, w.ACTION_PAUSE(), "", d));
        vm.expectRevert(PqGuard.BadPqSignature.selector);
        w.pause(d, oldSig);
        address payable cold = payable(makeAddr("cold"));
        oldSig = _sig(owner, w.pqMessage(owner, w.ACTION_WITHDRAW(), abi.encode(cold, 1 ether), d));
        vm.expectRevert(PqGuard.BadPqSignature.selector);
        w.withdraw(cold, 1 ether, d, oldSig);
        // the new owner's signature works
        bytes memory newSig = _signAs(newOwner, w.ACTION_WITHDRAW(), abi.encode(cold, 1 ether), d);
        w.withdraw(cold, 1 ether, d, newSig);
        assertEq(cold.balance, 1 ether);
        newSig = _signAs(newOwner, w.ACTION_PAUSE(), "", d);
        w.pause(d, newSig);
        assertTrue(w.paused());
    }

    /// A pre-signed (not yet submitted) old-owner approval dies with the ownership change.
    function test_ownerTransfer_preSignedOldOwnerApprovalDies() public {
        _session();
        uint256 d = block.timestamp + 3 days;
        uint64 until = uint64(block.timestamp + 3 days);
        bytes32 h = keccak256("");
        _propose(newOwner);
        // signed against the owner nonce that will be current after the proposal
        bytes memory sig = _signAs(owner, w.ACTION_APPROVE_CALL(), abi.encode(agent, evil, 5 ether, h, until), d);
        vm.warp(block.timestamp + 2 days);
        w.acceptOwner();
        vm.expectRevert(PqGuard.BadPqSignature.selector);
        w.approveCall(agent, evil, 5 ether, h, until, d, sig);
    }

    // ================================================================ fuzz

    /// No sequence of token operations moves more than the token caps allow.
    function testFuzz_tokenCapsHold(uint256 seed) public {
        _session();
        uint128 perTx = 100e6;
        uint128 periodCap = 250e6;
        _setTokenLimit(agent, address(token), perTx, periodCap);
        uint256 moved;
        for (uint256 i = 0; i < 10; i++) {
            seed = uint256(keccak256(abi.encode(seed, i)));
            uint256 amount = seed % 160e6;
            uint256 kind = (seed >> 200) % 3;
            bytes memory data = kind == 0
                ? _xfer(vendorA, amount)
                : kind == 1 ? abi.encodeCall(MockToken.approve, (vendorB, amount)) : _xfer(vendorB, amount);
            vm.prank(agent);
            try w.execute(address(token), 0, data, "") {
                assertLe(amount, perTx);
                moved += amount;
            } catch {}
            assertLe(moved, periodCap);
            (,, uint128 spent) = w.tokenLimit(agent, address(token));
            assertEq(spent, moved);
        }
        assertLe(token.balanceOf(vendorA) + token.balanceOf(vendorB) + token.allowance(address(w), vendorB), periodCap);
    }

    /// Batches never let the agent exceed the native or token caps, whatever their contents.
    function testFuzz_batchNeverExceedsCaps(uint256 seed, uint8 nBatches) public {
        _session();
        _setTokenLimit(agent, address(token), 100e6, 250e6);
        _setTargetCap(agent, vendorB, 0.8 ether);
        nBatches = uint8(bound(nBatches, 1, 6));
        for (uint256 b = 0; b < nBatches; b++) {
            seed = uint256(keccak256(abi.encode(seed, b)));
            uint256 n = 1 + seed % 4;
            WardenAccount.Call[] memory c = new WardenAccount.Call[](n);
            for (uint256 i = 0; i < n; i++) {
                uint256 r = uint256(keccak256(abi.encode(seed, i)));
                uint256 kind = r % 3;
                if (kind == 0) c[i] = _call(vendorA, (r >> 8) % 0.6 ether, "");
                else if (kind == 1) c[i] = _call(vendorB, (r >> 8) % 0.6 ether, "");
                else c[i] = _call(address(token), 0, _xfer(vendorA, (r >> 8) % 130e6));
            }
            vm.prank(agent);
            try w.executeBatch(c, "") {} catch {}
            assertLe(vendorA.balance + vendorB.balance, 1.5 ether);
            assertLe(vendorB.balance, 0.8 ether);
            assertLe(token.balanceOf(vendorA), 250e6);
            assertEq(w.session(agent).spentInPeriod, vendorA.balance + vendorB.balance);
        }
    }

    /// An approval only ever executes once, with exactly the approved parameters.
    function testFuzz_approvalExactAndSingleUse(address target, uint96 value, uint96 tryValue) public {
        vm.assume(target != address(0) && target.code.length == 0 && uint160(target) > 0xffff);
        vm.assume(target != address(w) && target != address(vm));
        _session();
        bytes32 id = _approve(agent, target, value, "", uint64(block.timestamp + 1 hours));
        uint256 before = target.balance;
        if (tryValue != value) {
            vm.prank(agent);
            vm.expectRevert(abi.encodeWithSelector(WardenAccount.ApprovalMismatch.selector, id));
            w.executeApproved(id, target, tryValue, "", "");
        }
        vm.deal(address(w), uint256(value));
        vm.prank(agent);
        w.executeApproved(id, target, value, "", "");
        assertEq(target.balance, before + value);
        vm.prank(agent);
        vm.expectRevert(abi.encodeWithSelector(WardenAccount.ApprovalUsed.selector, id));
        w.executeApproved(id, target, value, "", "");
    }
}
