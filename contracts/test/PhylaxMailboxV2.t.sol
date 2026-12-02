// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test, Vm} from "forge-std/Test.sol";
import {PhylaxMailbox} from "../src/PhylaxMailbox.sol";

/// Tests for the v2 additions of PhylaxMailbox: acknowledgements, card revocation, post metadata.
contract PhylaxMailboxV2Test is Test {
    PhylaxMailbox m;
    address alice = makeAddr("alice");
    address bob = makeAddr("bob");
    address carol = makeAddr("carol");
    address eve = makeAddr("eve");

    function setUp() public {
        m = new PhylaxMailbox();
    }

    function _post(address from, address[] memory to) internal returns (uint256 id) {
        vm.prank(from);
        id = m.post(to, keccak256("phylax.seal.message"), hex"c0ffee");
    }

    function _to2() internal view returns (address[] memory to) {
        to = new address[](2);
        to[0] = bob;
        to[1] = carol;
    }

    function test_postedByAndRecipients() public {
        uint256 id = _post(alice, _to2());
        assertEq(m.postedBy(id), alice);
        assertEq(m.recipientsCount(id), 2);
        assertTrue(m.isRecipient(id, bob));
        assertTrue(m.isRecipient(id, carol));
        assertFalse(m.isRecipient(id, eve));
        assertFalse(m.isRecipient(id, alice));
        assertEq(m.postedBy(99), address(0));
        assertEq(m.recipientsCount(99), 0);
    }

    function test_recipientsCount_dedupes() public {
        address[] memory to = new address[](3);
        to[0] = bob;
        to[1] = bob;
        to[2] = carol;
        uint256 id = _post(alice, to);
        assertEq(m.recipientsCount(id), 2);
    }

    function test_post_stillEmitsExactlyPostedAndDelivered() public {
        vm.recordLogs();
        _post(alice, _to2());
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(logs.length, 3);
    }

    function test_acknowledge() public {
        uint256 id = _post(alice, _to2());
        vm.expectEmit(true, true, false, true, address(m));
        emit PhylaxMailbox.Acknowledged(id, bob);
        vm.prank(bob);
        m.acknowledge(id);
        assertTrue(m.acknowledged(id, bob));
        assertFalse(m.acknowledged(id, carol));
        vm.prank(carol);
        m.acknowledge(id);
    }

    function test_acknowledge_nonRecipient() public {
        uint256 id = _post(alice, _to2());
        vm.prank(eve);
        vm.expectRevert(abi.encodeWithSelector(PhylaxMailbox.NotRecipient.selector, id, eve));
        m.acknowledge(id);
        // the sender is not a recipient either
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(PhylaxMailbox.NotRecipient.selector, id, alice));
        m.acknowledge(id);
    }

    function test_acknowledge_recipientOfOtherIdOnly() public {
        uint256 id1 = _post(alice, _to2());
        address[] memory to = new address[](1);
        to[0] = eve;
        uint256 id2 = _post(alice, to);
        vm.prank(eve);
        vm.expectRevert(abi.encodeWithSelector(PhylaxMailbox.NotRecipient.selector, id1, eve));
        m.acknowledge(id1);
        vm.prank(eve);
        m.acknowledge(id2);
    }

    function test_acknowledge_unknownId() public {
        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(PhylaxMailbox.NotRecipient.selector, 42, bob));
        m.acknowledge(42);
    }

    function test_acknowledge_twice() public {
        uint256 id = _post(alice, _to2());
        vm.startPrank(bob);
        m.acknowledge(id);
        vm.expectRevert(abi.encodeWithSelector(PhylaxMailbox.AlreadyAcknowledged.selector, id, bob));
        m.acknowledge(id);
        vm.stopPrank();
    }

    function test_revokeCard() public {
        vm.startPrank(bob);
        m.publishCard(bytes("{card}"));
        vm.expectEmit(true, false, false, true, address(m));
        emit PhylaxMailbox.CardRevoked(bob);
        m.revokeCard();
        vm.stopPrank();
    }

    function testFuzz_onlyRecipientsCanAck(address caller, uint8 n) public {
        n = uint8(bound(n, 1, 16));
        address[] memory to = new address[](n);
        bool member;
        for (uint256 i = 0; i < n; i++) {
            to[i] = address(uint160(0x1000 + i));
            if (to[i] == caller) member = true;
        }
        uint256 id = _post(alice, to);
        vm.prank(caller);
        if (!member) vm.expectRevert(abi.encodeWithSelector(PhylaxMailbox.NotRecipient.selector, id, caller));
        m.acknowledge(id);
    }
}
