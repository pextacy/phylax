// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {PqTest} from "./MockPqc.sol";
import {PqGuard, PqKeys} from "../src/PqGuard.sol";
import {WardenAccount} from "../src/WardenAccount.sol";
import {WardenFactory} from "../src/WardenFactory.sol";

contract WardenFactoryTest is PqTest {
    WardenFactory f;
    address owner = makeAddr("owner");
    address agent = makeAddr("agent");
    address vendor = makeAddr("vendor");
    address sponsor = makeAddr("sponsor");

    event AccountCreated(address indexed owner, address indexed account, bytes32 salt);

    function setUp() public {
        _installPqc();
        _register(owner);
        _register(agent);
        f = new WardenFactory();
        vm.deal(sponsor, 100 ether);
    }

    function test_predictMatchesActual() public {
        bytes32 salt = keccak256("main");
        address predicted = f.predict(owner, salt);
        assertEq(predicted.code.length, 0);
        vm.expectEmit(true, true, false, true, address(f));
        emit AccountCreated(owner, predicted, salt);
        WardenAccount a = f.createAccount(owner, salt);
        assertEq(address(a), predicted);
        assertGt(predicted.code.length, 0);
        assertEq(a.owner(), owner);
        assertTrue(f.isWarden(predicted));
    }

    function test_predictDependsOnOwnerAndSalt() public {
        address other = makeAddr("other");
        assertTrue(f.predict(owner, bytes32(0)) != f.predict(owner, bytes32(uint256(1))));
        assertTrue(f.predict(owner, bytes32(0)) != f.predict(other, bytes32(0)));
    }

    function test_valueForwardedAsTreasury() public {
        vm.prank(sponsor);
        WardenAccount a = f.createAccount{value: 3 ether}(owner, bytes32(0));
        assertEq(address(a).balance, 3 ether);
        assertEq(address(f).balance, 0);
    }

    function test_ownerKeyRequired_unregistered() public {
        address classical = makeAddr("classical");
        vm.expectRevert(abi.encodeWithSelector(PqKeys.PqKeyNotRegistered.selector, classical));
        f.createAccount(classical, bytes32(0));
    }

    function test_ownerKeyRequired_unproven() public {
        address half = makeAddr("half");
        keys.setState(half, 1);
        vm.expectRevert(abi.encodeWithSelector(PqKeys.PqKeyNotProven.selector, half));
        f.createAccount(half, bytes32(0));
    }

    function test_zeroOwnerRejected() public {
        vm.expectRevert(WardenFactory.ZeroOwner.selector);
        f.createAccount(address(0), bytes32(0));
    }

    function test_sameSaltTwiceReverts() public {
        address a = address(f.createAccount(owner, bytes32(0)));
        vm.expectRevert(abi.encodeWithSelector(WardenFactory.AccountAlreadyExists.selector, a));
        f.createAccount(owner, bytes32(0));
    }

    function test_multipleAccountsPerOwner() public {
        address a1 = address(f.createAccount(owner, bytes32(uint256(1))));
        address a2 = address(f.createAccount(owner, bytes32(uint256(2))));
        address a3 = address(f.createAccount(agent, bytes32(uint256(1))));
        address[] memory list = f.accountsOf(owner);
        assertEq(list.length, 2);
        assertEq(list[0], a1);
        assertEq(list[1], a2);
        assertEq(f.accountsOf(owner).length, 2);
        assertEq(f.accountsOf(agent).length, 1);
        assertEq(f.accountsOf(agent)[0], a3);
        assertTrue(a1 != a2 && a1 != a3);
    }

    function testFuzz_predict(address o, bytes32 salt) public {
        vm.assume(o != address(0));
        _register(o);
        address predicted = f.predict(o, salt);
        assertEq(address(f.createAccount(o, salt)), predicted);
    }

    /// Factory-made account works end to end: owner PQ-signs a session, the agent spends.
    function test_endToEnd_createSessionThenExecute() public {
        vm.prank(sponsor);
        WardenAccount w = f.createAccount{value: 5 ether}(owner, keccak256("ops"));

        WardenAccount.Limits memory l = WardenAccount.Limits({
            perTxCap: 1 ether, periodCap: 2 ether, period: 1 days, expiry: uint64(block.timestamp + 1 days), maxTxs: 5
        });
        WardenAccount.Permission[] memory p = new WardenAccount.Permission[](1);
        p[0] = WardenAccount.Permission(vendor, bytes4(0));
        uint256 d = block.timestamp + 600;
        bytes memory sig = _sig(owner, w.pqMessage(owner, w.ACTION_CREATE_SESSION(), abi.encode(agent, l, p), d));
        w.createSession(agent, l, p, d, sig);
        assertTrue(w.session(agent).active);

        vm.prank(agent);
        w.execute(vendor, 0.7 ether, "", "invoice #1");
        assertEq(vendor.balance, 0.7 ether);
        assertEq(address(w).balance, 4.3 ether);

        vm.prank(agent);
        vm.expectRevert(abi.encodeWithSelector(WardenAccount.OverPerTxCap.selector, 1.5 ether, uint128(1 ether)));
        w.execute(vendor, 1.5 ether, "", "too much");
    }

    /// Factory-made account supports the "approve once" escalation flow end to end.
    function test_endToEnd_escalationApproveOnce() public {
        vm.prank(sponsor);
        WardenAccount w = f.createAccount{value: 5 ether}(owner, keccak256("esc"));
        WardenAccount.Limits memory l = WardenAccount.Limits({
            perTxCap: 0.5 ether, periodCap: 1 ether, period: 1 days, expiry: uint64(block.timestamp + 1 days), maxTxs: 5
        });
        WardenAccount.Permission[] memory p = new WardenAccount.Permission[](1);
        p[0] = WardenAccount.Permission(vendor, bytes4(0));
        uint256 d = block.timestamp + 600;
        bytes memory sig = _sig(owner, w.pqMessage(owner, w.ACTION_CREATE_SESSION(), abi.encode(agent, l, p), d));
        w.createSession(agent, l, p, d, sig);

        // the agent hits its cap...
        vm.prank(agent);
        vm.expectRevert(abi.encodeWithSelector(WardenAccount.OverPerTxCap.selector, 2 ether, uint128(0.5 ether)));
        w.execute(vendor, 2 ether, "", "large invoice");

        // ...asks the owner, who PQ-approves exactly this call once
        uint64 until = uint64(block.timestamp + 1 hours);
        bytes32 h = keccak256("");
        bytes memory asig =
            _sig(owner, w.pqMessage(owner, w.ACTION_APPROVE_CALL(), abi.encode(agent, vendor, 2 ether, h, until), d));
        bytes32 id = w.approveCall(agent, vendor, 2 ether, h, until, d, asig);

        vm.prank(agent);
        w.executeApproved(id, vendor, 2 ether, "", "large invoice (owner-approved)");
        assertEq(vendor.balance, 2 ether);
        assertEq(address(w).balance, 3 ether);

        vm.prank(agent);
        vm.expectRevert(abi.encodeWithSelector(WardenAccount.ApprovalUsed.selector, id));
        w.executeApproved(id, vendor, 2 ether, "", "again");
    }
}
