// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test, Vm} from "forge-std/Test.sol";
import {PhylaxMailbox} from "../src/PhylaxMailbox.sol";

contract PhylaxMailboxTest is Test {
    PhylaxMailbox m;
    address bob = makeAddr("bob");
    address carol = makeAddr("carol");

    function setUp() public {
        m = new PhylaxMailbox();
    }

    function test_post_emitsPostedAndDelivered() public {
        address[] memory to = new address[](2);
        to[0] = bob;
        to[1] = carol;
        vm.recordLogs();
        uint256 id = m.post(to, keccak256("phylax.seal.message"), hex"c0ffee");
        assertEq(id, 1);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(logs.length, 3);
        assertEq(logs[0].topics[0], PhylaxMailbox.Posted.selector);
        assertEq(logs[1].topics[0], PhylaxMailbox.Delivered.selector);
        assertEq(address(uint160(uint256(logs[1].topics[1]))), bob);
        assertEq(address(uint160(uint256(logs[2].topics[1]))), carol);
        assertEq(m.post(to, bytes32(0), hex"01"), 2);
    }

    function test_post_limits() public {
        address[] memory to = new address[](1);
        to[0] = bob;
        vm.expectRevert(PhylaxMailbox.EmptyEnvelope.selector);
        m.post(to, bytes32(0), "");
        vm.expectRevert(abi.encodeWithSelector(PhylaxMailbox.EnvelopeTooLarge.selector, 64 * 1024 + 1));
        m.post(to, bytes32(0), new bytes(64 * 1024 + 1));
        vm.expectRevert(PhylaxMailbox.BadRecipients.selector);
        m.post(new address[](0), bytes32(0), hex"01");
        vm.expectRevert(PhylaxMailbox.BadRecipients.selector);
        m.post(new address[](17), bytes32(0), hex"01");
    }

    function test_publishCard() public {
        vm.expectEmit(true, false, false, true);
        emit PhylaxMailbox.CardPublished(bob, bytes("{card}"));
        vm.prank(bob);
        m.publishCard(bytes("{card}"));
        vm.expectRevert(PhylaxMailbox.EmptyCard.selector);
        m.publishCard("");
        vm.expectRevert(abi.encodeWithSelector(PhylaxMailbox.CardTooLarge.selector, 16 * 1024 + 1));
        m.publishCard(new bytes(16 * 1024 + 1));
    }

    // a real QoreSeal card (~6.8 KB with its 4627-byte ML-DSA-87 signature) fits
    function test_publishCard_realSize() public {
        vm.prank(bob);
        m.publishCard(new bytes(6758));
    }

    // duplicate recipients get one Delivered each, not one per array entry
    function test_post_duplicateRecipients_deliverOnce() public {
        address[] memory to = new address[](3);
        to[0] = bob;
        to[1] = bob;
        to[2] = bob;
        vm.recordLogs();
        uint256 id = m.post(to, bytes32(0), "x");
        assertEq(vm.getRecordedLogs().length, 2, "Posted + one Delivered");
        assertEq(m.recipientsCount(id), 1);
    }
}
