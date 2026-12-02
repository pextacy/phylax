// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {PqTest} from "./MockPqc.sol";
import {PqEscrow} from "../src/PqEscrow.sol";
import {PqGuard, PqKeys} from "../src/PqGuard.sol";

contract PqEscrowTest is PqTest {
    PqEscrow e;
    address buyer = makeAddr("buyer");
    address seller = makeAddr("seller");
    address arbiter = makeAddr("arbiter");
    address mallory = makeAddr("mallory");
    bytes32 constant H = keccak256("ciphertext");

    function setUp() public {
        _installPqc();
        _register(buyer);
        _register(arbiter);
        _register(mallory);
        e = new PqEscrow();
        vm.deal(buyer, 10 ether);
    }

    function _open() internal returns (uint256 id) {
        vm.prank(buyer);
        id = e.open{value: 1 ether}(seller, arbiter, uint64(block.timestamp + 1 days));
    }

    function _deliver(uint256 id) internal {
        vm.prank(seller);
        e.deliver(id, H, "ipfs://sealed");
    }

    function _rel(uint256 id, bytes32 h) internal view returns (uint256 d, bytes memory sig) {
        d = block.timestamp + 600;
        sig = _sig(buyer, e.pqMessage(buyer, e.RELEASE(), abi.encode(id, h), d));
    }

    // 27. open with arbiter + deadline
    function test_open() public {
        uint256 id = _open();
        PqEscrow.Escrow memory x = e.getEscrow(id);
        assertEq(x.amount, 1 ether);
        assertEq(uint256(x.status), uint256(PqEscrow.Status.Open));
        assertEq(address(e).balance, 1 ether);
    }

    function test_open_validation() public {
        vm.startPrank(buyer);
        vm.expectRevert(PqEscrow.ZeroAmount.selector);
        e.open(seller, arbiter, uint64(block.timestamp + 1));
        vm.expectRevert(PqEscrow.ZeroAddress.selector);
        e.open{value: 1}(address(0), arbiter, uint64(block.timestamp + 1));
        vm.expectRevert(abi.encodeWithSelector(PqEscrow.BadDeadline.selector, uint64(block.timestamp)));
        e.open{value: 1}(seller, arbiter, uint64(block.timestamp));
        vm.stopPrank();
    }

    // 32. sealed delivery pointer
    function test_deliver() public {
        uint256 id = _open();
        vm.prank(mallory);
        vm.expectRevert(abi.encodeWithSelector(PqEscrow.NotSeller.selector, mallory));
        e.deliver(id, H, "x");
        _deliver(id);
        PqEscrow.Escrow memory x = e.getEscrow(id);
        assertEq(x.deliveryHash, H);
        assertEq(x.deliveryUri, "ipfs://sealed");
        vm.prank(seller);
        vm.expectRevert(abi.encodeWithSelector(PqEscrow.WrongStatus.selector, id, PqEscrow.Status.Delivered));
        e.deliver(id, H, "again");
    }

    // 28. buyer releases with PQ, bound to the delivery hash
    function test_release() public {
        uint256 id = _open();
        _deliver(id);
        (uint256 d, bytes memory sig) = _rel(id, H);
        vm.prank(mallory); // relayer
        e.release(id, d, sig);
        assertEq(seller.balance, 1 ether);
    }

    function test_release_boundToDelivery() public {
        uint256 id = _open();
        (uint256 d, bytes memory sig) = _rel(id, bytes32(0)); // signed before delivery
        _deliver(id); // seller swaps in a delivery the buyer did not see
        vm.expectRevert(PqGuard.BadPqSignature.selector);
        e.release(id, d, sig);
    }

    function test_release_forged() public {
        uint256 id = _open();
        uint256 d = block.timestamp + 600;
        bytes memory forged = _sig(mallory, e.pqMessage(buyer, e.RELEASE(), abi.encode(id, bytes32(0)), d));
        vm.expectRevert(PqGuard.BadPqSignature.selector);
        e.release(id, d, forged);
    }

    // 29. refund after deadline without delivery; seller claim after review
    function test_refund() public {
        uint256 id = _open();
        vm.expectRevert(abi.encodeWithSelector(PqEscrow.TooEarly.selector, uint64(block.timestamp + 1 days)));
        e.refund(id);
        vm.warp(block.timestamp + 1 days + 1);
        e.refund(id);
        assertEq(buyer.balance, 10 ether);
    }

    function test_refund_notAfterDelivery() public {
        uint256 id = _open();
        _deliver(id);
        vm.warp(block.timestamp + 2 days);
        vm.expectRevert(abi.encodeWithSelector(PqEscrow.WrongStatus.selector, id, PqEscrow.Status.Delivered));
        e.refund(id);
    }

    function test_claim_afterReview() public {
        uint256 id = _open();
        _deliver(id);
        uint64 at = uint64(block.timestamp + 1 days) + e.REVIEW_PERIOD();
        vm.expectRevert(abi.encodeWithSelector(PqEscrow.TooEarly.selector, at));
        e.claim(id);
        vm.warp(at + 1);
        e.claim(id);
        assertEq(seller.balance, 1 ether);
    }

    // 30. dispute by a party
    function test_dispute() public {
        uint256 id = _open();
        vm.prank(mallory);
        vm.expectRevert(abi.encodeWithSelector(PqEscrow.NotParty.selector, mallory));
        e.dispute(id);
        vm.prank(buyer);
        e.dispute(id);
        vm.warp(block.timestamp + 2 days);
        vm.expectRevert(abi.encodeWithSelector(PqEscrow.WrongStatus.selector, id, PqEscrow.Status.Disputed));
        e.refund(id);
    }

    function test_dispute_cannotBlockTimeouts() public {
        uint256 id = _open();
        uint64 dl = uint64(block.timestamp + 1 days);
        vm.warp(dl + 1);
        vm.prank(seller); // missed the deadline, tries to freeze the buyer's refund
        vm.expectRevert(abi.encodeWithSelector(PqEscrow.DisputeWindowClosed.selector, dl));
        e.dispute(id);
        e.refund(id);

        uint256 id2 = _open();
        _deliver(id2);
        uint64 closes = uint64(block.timestamp + 1 days) + e.REVIEW_PERIOD();
        vm.warp(closes + 1);
        vm.prank(buyer); // silent through review, tries to freeze the seller's claim
        vm.expectRevert(abi.encodeWithSelector(PqEscrow.DisputeWindowClosed.selector, closes));
        e.dispute(id2);
        e.claim(id2);
        assertEq(seller.balance, 1 ether);
    }

    // 31. arbiter resolves with PQ
    function test_resolve_split() public {
        uint256 id = _open();
        _deliver(id);
        vm.prank(seller);
        e.dispute(id);
        uint256 d = block.timestamp + 600;
        bytes memory sig = _sig(arbiter, e.pqMessage(arbiter, e.RESOLVE(), abi.encode(id, uint16(7000)), d));
        e.resolve(id, 7000, d, sig);
        assertEq(seller.balance, 0.7 ether);
        assertEq(buyer.balance, 9.3 ether);
    }

    function test_resolve_validation() public {
        uint256 id = _open();
        vm.expectRevert(abi.encodeWithSelector(PqEscrow.WrongStatus.selector, id, PqEscrow.Status.Open));
        e.resolve(id, 1, block.timestamp + 1, "");
        vm.prank(buyer);
        e.dispute(id);
        vm.expectRevert(abi.encodeWithSelector(PqEscrow.BadSplit.selector, 10_001));
        e.resolve(id, 10_001, block.timestamp + 1, "");
        uint256 d = block.timestamp + 600;
        bytes memory forged = _sig(mallory, e.pqMessage(arbiter, e.RESOLVE(), abi.encode(id, uint16(10_000)), d));
        vm.expectRevert(PqGuard.BadPqSignature.selector);
        e.resolve(id, 10_000, d, forged);
    }

    // 33. per-party listings
    function test_listings() public {
        _open();
        _open();
        assertEq(e.escrowsOf(buyer).length, 2);
        assertEq(e.escrowsOf(seller).length, 2);
        assertEq(e.escrowsOf(arbiter).length, 2);
        assertEq(e.escrowCount(), 2);
        vm.expectRevert(abi.encodeWithSelector(PqEscrow.UnknownEscrow.selector, 5));
        e.getEscrow(5);
    }

    function testFuzz_resolveConserves(uint16 bps) public {
        bps = uint16(bound(bps, 0, 10_000));
        uint256 id = _open();
        vm.prank(buyer);
        e.dispute(id);
        uint256 d = block.timestamp + 600;
        bytes memory sig = _sig(arbiter, e.pqMessage(arbiter, e.RESOLVE(), abi.encode(id, bps), d));
        e.resolve(id, bps, d, sig);
        assertEq(seller.balance + buyer.balance, 10 ether);
        assertEq(address(e).balance, 0);
    }

    // --- audit regressions

    function test_deliver_afterDeadline_refused() public {
        uint256 id = _open();
        vm.warp(block.timestamp + 1 days + 1);
        vm.prank(seller);
        vm.expectRevert(abi.encodeWithSelector(PqEscrow.DeliveryTooLate.selector, uint64(block.timestamp - 1)));
        e.deliver(id, H, "late");
        e.refund(id); // the buyer's refund cannot be front-run
        assertEq(buyer.balance, 10 ether);
    }

    function test_open_arbiterRules() public {
        vm.startPrank(buyer);
        vm.expectRevert(abi.encodeWithSelector(PqEscrow.ArbiterIsParty.selector, buyer));
        e.open{value: 1}(seller, buyer, uint64(block.timestamp + 1));
        vm.expectRevert(abi.encodeWithSelector(PqEscrow.ArbiterIsParty.selector, seller));
        e.open{value: 1}(seller, seller, uint64(block.timestamp + 1));
        vm.expectRevert(abi.encodeWithSelector(PqEscrow.SameParty.selector, buyer));
        e.open{value: 1}(buyer, arbiter, uint64(block.timestamp + 1));
        address keyless = makeAddr("keyless");
        vm.expectRevert(abi.encodeWithSelector(PqKeys.PqKeyNotRegistered.selector, keyless));
        e.open{value: 1}(seller, keyless, uint64(block.timestamp + 1));
        uint64 tooFar = uint64(block.timestamp + 365 days + 1);
        vm.expectRevert(abi.encodeWithSelector(PqEscrow.BadDeadline.selector, tooFar));
        e.open{value: 1}(seller, arbiter, tooFar);
        vm.stopPrank();
    }

    function test_staleDispute_settles5050() public {
        uint256 id = _open();
        _deliver(id);
        vm.prank(buyer);
        e.dispute(id);
        uint64 at = uint64(block.timestamp) + e.ARBITRATION_PERIOD();
        vm.expectRevert(abi.encodeWithSelector(PqEscrow.TooEarly.selector, at));
        e.settleStale(id);
        vm.warp(at + 1);
        vm.prank(mallory); // anyone
        e.settleStale(id);
        assertEq(seller.balance, 0.5 ether);
        assertEq(buyer.balance, 9.5 ether);
        assertEq(uint256(e.getEscrow(id).status), uint256(PqEscrow.Status.Resolved));
    }

    // a seller who disputes instead of delivering gains nothing from a silent arbiter
    function test_staleDispute_undelivered_refundsBuyer() public {
        uint256 id = _open();
        vm.prank(seller);
        e.dispute(id);
        vm.warp(block.timestamp + e.ARBITRATION_PERIOD() + 1);
        e.settleStale(id);
        assertEq(seller.balance, 0);
        assertEq(buyer.balance, 10 ether);
    }

    function test_resolve_partyThatRejectsIsCredited() public {
        Refuser rf = new Refuser();
        vm.prank(buyer);
        uint256 id = e.open{value: 1 ether}(address(rf), arbiter, uint64(block.timestamp + 1 days));
        vm.prank(address(rf));
        e.deliver(id, H, "x");
        vm.prank(buyer);
        e.dispute(id);
        uint256 d = block.timestamp + 600;
        bytes memory sig = _sig(arbiter, e.pqMessage(arbiter, e.RESOLVE(), abi.encode(id, uint16(4000)), d));
        e.resolve(id, 4000, d, sig); // does not revert although the seller refuses ETH
        assertEq(buyer.balance, 9.6 ether);
        assertEq(e.credit(address(rf)), 0.4 ether);
        rf.open();
        vm.prank(address(rf));
        e.withdrawCredit();
        assertEq(address(rf).balance, 0.4 ether);
        assertEq(address(e).balance, 0);
    }
}

contract Refuser {
    bool public accepting;

    function open() external {
        accepting = true;
    }

    receive() external payable {
        require(accepting, "no");
    }
}
