// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {PqTest} from "./MockPqc.sol";
import {WardenAccount} from "../src/WardenAccount.sol";
import {InvoiceBook} from "../src/InvoiceBook.sol";
import {PhylaxToken} from "../src/PhylaxToken.sol";

/// A vendor that tries to pay the same invoice again while receiving the payment.
contract ReentrantVendor {
    InvoiceBook book;
    uint256 public target;
    bool public reentryBlocked;

    constructor(InvoiceBook b) {
        book = b;
    }

    function issue(address payer, uint256 amount) external returns (uint256 id) {
        id = book.issue(payer, address(0), amount, 0, "re");
        target = id;
    }

    receive() external payable {
        try book.payNative{value: msg.value}(target) {}
        catch {
            reentryBlocked = true;
        }
    }
}

contract InvoiceBookTest is PqTest {
    InvoiceBook book;
    PhylaxToken usd;
    WardenAccount w;
    address owner = makeAddr("owner");
    address agent = makeAddr("agent");
    address vendor = makeAddr("vendor");
    address payer = makeAddr("payer");
    address stranger = makeAddr("stranger");

    function setUp() public {
        _installPqc();
        _register(owner);
        _register(agent);
        book = new InvoiceBook();
        usd = new PhylaxToken();
        w = new WardenAccount{value: 10 ether}(owner);
        vm.deal(payer, 10 ether);
    }

    // ------------------------------------------------------------ helpers

    function _issue(address p, address token, uint256 amount) internal returns (uint256) {
        vm.prank(vendor);
        return book.issue(p, token, amount, uint64(block.timestamp + 7 days), keccak256("INV-1"));
    }

    function _createSession() internal {
        WardenAccount.Limits memory l = WardenAccount.Limits({
            perTxCap: 1 ether,
            periodCap: 3 ether,
            period: 1 days,
            expiry: uint64(block.timestamp + 1 days),
            maxTxs: 10
        });
        WardenAccount.Permission[] memory p = new WardenAccount.Permission[](1);
        p[0] = WardenAccount.Permission(address(book), InvoiceBook.payNative.selector);
        uint256 d = block.timestamp + 600;
        bytes memory sig = _sig(owner, w.pqMessage(owner, w.ACTION_CREATE_SESSION(), abi.encode(agent, l, p), d));
        w.createSession(agent, l, p, d, sig);
    }

    // ------------------------------------------------------------ registry

    function test_issue_storesInvoice() public {
        uint256 id = _issue(payer, address(0), 1 ether);
        assertEq(id, 1);
        assertEq(book.count(), 1);
        InvoiceBook.Invoice memory inv = book.invoice(id);
        assertEq(inv.vendor, vendor);
        assertEq(inv.payer, payer);
        assertEq(inv.amount, 1 ether);
        assertEq(inv.ref, keccak256("INV-1"));
        assertEq(uint8(inv.status), uint8(InvoiceBook.Status.Open));
    }

    function test_issue_rejectsZeroAmountAndPayer() public {
        vm.startPrank(vendor);
        vm.expectRevert(InvoiceBook.ZeroAmount.selector);
        book.issue(payer, address(0), 0, 0, "");
        vm.expectRevert(InvoiceBook.ZeroAddress.selector);
        book.issue(address(0), address(0), 1, 0, "");
        vm.stopPrank();
    }

    function test_payNative_forwardsToVendor() public {
        uint256 id = _issue(payer, address(0), 1 ether);
        vm.prank(payer);
        book.payNative{value: 1 ether}(id);
        assertEq(vendor.balance, 1 ether);
        assertEq(address(book).balance, 0);
        assertEq(uint8(book.invoice(id).status), uint8(InvoiceBook.Status.Paid));
    }

    function test_payNative_wrongAmount() public {
        uint256 id = _issue(payer, address(0), 1 ether);
        vm.prank(payer);
        vm.expectRevert(abi.encodeWithSelector(InvoiceBook.WrongAmount.selector, 0.5 ether, 1 ether));
        book.payNative{value: 0.5 ether}(id);
    }

    function test_payNative_onlyPayer() public {
        uint256 id = _issue(payer, address(0), 1 ether);
        vm.deal(stranger, 1 ether);
        vm.prank(stranger);
        vm.expectRevert(abi.encodeWithSelector(InvoiceBook.NotPayer.selector, stranger, payer));
        book.payNative{value: 1 ether}(id);
    }

    function test_payNative_unknownAndTokenInvoice() public {
        vm.prank(payer);
        vm.expectRevert(abi.encodeWithSelector(InvoiceBook.UnknownInvoice.selector, 42));
        book.payNative{value: 1}(42);
        uint256 id = _issue(payer, address(usd), 1e6);
        vm.prank(payer);
        vm.expectRevert(abi.encodeWithSelector(InvoiceBook.WrongCurrency.selector, id, address(usd)));
        book.payNative{value: 1e6}(id);
    }

    function test_payToken_pullsFromPayer() public {
        usd.mint(payer, 500e6);
        uint256 id = _issue(payer, address(usd), 200e6);
        vm.startPrank(payer);
        usd.approve(address(book), 200e6);
        book.payToken(id);
        vm.stopPrank();
        assertEq(usd.balanceOf(vendor), 200e6);
        assertEq(usd.balanceOf(payer), 300e6);
        vm.prank(payer);
        vm.expectRevert(abi.encodeWithSelector(InvoiceBook.AlreadySettled.selector, id, InvoiceBook.Status.Paid));
        book.payToken(id);
    }

    function test_payToken_withoutApprovalReverts() public {
        usd.mint(payer, 500e6);
        uint256 id = _issue(payer, address(usd), 200e6);
        vm.prank(payer);
        vm.expectRevert(InvoiceBook.TransferFailed.selector);
        book.payToken(id);
        assertEq(uint8(book.invoice(id).status), uint8(InvoiceBook.Status.Open));
    }

    function test_cancel_onlyVendor_thenUnpayable() public {
        uint256 id = _issue(payer, address(0), 1 ether);
        vm.prank(stranger);
        vm.expectRevert(abi.encodeWithSelector(InvoiceBook.NotVendor.selector, stranger, vendor));
        book.cancel(id);
        vm.prank(vendor);
        book.cancel(id);
        vm.prank(payer);
        vm.expectRevert(abi.encodeWithSelector(InvoiceBook.AlreadySettled.selector, id, InvoiceBook.Status.Cancelled));
        book.payNative{value: 1 ether}(id);
    }

    function test_openInvoicesOf_paginates() public {
        uint256 a = _issue(payer, address(0), 1 ether);
        uint256 b = _issue(payer, address(0), 2 ether);
        _issue(stranger, address(0), 3 ether);
        uint256 c = _issue(payer, address(0), 4 ether);
        vm.prank(vendor);
        book.cancel(b);
        (uint256[] memory ids, uint256 next) = book.openInvoicesOf(payer, 0, 10);
        assertEq(ids.length, 2);
        assertEq(ids[0], a);
        assertEq(ids[1], c);
        assertEq(next, 3);
        (ids, next) = book.openInvoicesOf(payer, 0, 1);
        assertEq(ids.length, 1);
        assertEq(next, 1);
        (ids, next) = book.openInvoicesOf(payer, next, 1);
        assertEq(ids.length, 0); // b was cancelled: an empty page, but the scan moves on
        assertEq(next, 2);
        (ids, next) = book.openInvoicesOf(payer, next, 1);
        assertEq(ids[0], c);
        assertEq(next, 3);
    }

    function test_openInvoicesOf_hugeOffsetOrLimit() public {
        _issue(payer, address(0), 1 ether);
        (uint256[] memory ids, uint256 next) = book.openInvoicesOf(payer, type(uint256).max, 10);
        assertEq(ids.length, 0);
        assertEq(next, type(uint256).max);
        (ids, next) = book.openInvoicesOf(payer, 0, type(uint256).max);
        assertEq(ids.length, 1);
        assertEq(next, 1);
    }

    // a page costs at most `limit` entries, however many cancelled invoices precede it
    function test_openInvoicesOf_boundedScan() public {
        for (uint256 i; i < 300; ++i) {
            uint256 id = _issue(payer, address(0), 1);
            vm.prank(vendor);
            book.cancel(id);
        }
        uint256 g = gasleft();
        (uint256[] memory ids, uint256 next) = book.openInvoicesOf(payer, 0, 10);
        assertLt(g - gasleft(), 100_000);
        assertEq(ids.length, 0);
        assertEq(next, 10);
    }

    function test_reentrantVendorCannotDoublePay() public {
        ReentrantVendor rv = new ReentrantVendor(book);
        uint256 id = rv.issue(address(rv), 1 ether);
        // the vendor is also the payer, so re-entering passes NotPayer and hits AlreadySettled
        vm.deal(address(rv), 1 ether);
        vm.prank(address(rv));
        book.payNative{value: 1 ether}(id);
        assertTrue(rv.reentryBlocked());
        assertEq(uint8(book.invoice(id).status), uint8(InvoiceBook.Status.Paid));
    }

    // --------------------------------------------- WardenAccount integration

    function test_warden_agentPaysInvoice() public {
        _createSession();
        uint256 id = _issue(address(w), address(0), 0.8 ether);
        bytes memory data = abi.encodeCall(InvoiceBook.payNative, (id));
        vm.prank(agent);
        w.execute(address(book), 0.8 ether, data, "pay INV-1");
        assertEq(vendor.balance, 0.8 ether);
        assertEq(address(w).balance, 9.2 ether);
        assertEq(uint8(book.invoice(id).status), uint8(InvoiceBook.Status.Paid));
    }

    function test_warden_doublePaymentRefused() public {
        _createSession();
        uint256 id = _issue(address(w), address(0), 0.8 ether);
        bytes memory data = abi.encodeCall(InvoiceBook.payNative, (id));
        vm.prank(agent);
        w.execute(address(book), 0.8 ether, data, "pay");
        bytes memory inner =
            abi.encodeWithSelector(InvoiceBook.AlreadySettled.selector, id, InvoiceBook.Status.Paid);
        vm.prank(agent);
        vm.expectRevert(abi.encodeWithSelector(WardenAccount.CallFailed.selector, inner));
        w.execute(address(book), 0.8 ether, data, "pay again");
        assertEq(vendor.balance, 0.8 ether);
    }

    function test_warden_overPerTxCapRefused() public {
        _createSession();
        uint256 id = _issue(address(w), address(0), 2 ether);
        bytes memory data = abi.encodeCall(InvoiceBook.payNative, (id));
        vm.prank(agent);
        vm.expectRevert(abi.encodeWithSelector(WardenAccount.OverPerTxCap.selector, 2 ether, uint128(1 ether)));
        w.execute(address(book), 2 ether, data, "too big");
    }

    function test_warden_otherSelectorRefused() public {
        _createSession();
        uint256 id = _issue(address(w), address(0), 0.5 ether);
        bytes memory data = abi.encodeCall(InvoiceBook.cancel, (id));
        vm.prank(agent);
        vm.expectRevert(
            abi.encodeWithSelector(WardenAccount.SelectorNotAllowed.selector, address(book), InvoiceBook.cancel.selector)
        );
        w.execute(address(book), 0, data, "cancel");
    }

    function test_warden_invoiceForOtherPayerRefused() public {
        _createSession();
        uint256 id = _issue(payer, address(0), 0.5 ether);
        bytes memory data = abi.encodeCall(InvoiceBook.payNative, (id));
        bytes memory inner = abi.encodeWithSelector(InvoiceBook.NotPayer.selector, address(w), payer);
        vm.prank(agent);
        vm.expectRevert(abi.encodeWithSelector(WardenAccount.CallFailed.selector, inner));
        w.execute(address(book), 0.5 ether, data, "not ours");
    }

    function test_warden_wrongAmountRefused() public {
        _createSession();
        uint256 id = _issue(address(w), address(0), 0.5 ether);
        bytes memory data = abi.encodeCall(InvoiceBook.payNative, (id));
        bytes memory inner = abi.encodeWithSelector(InvoiceBook.WrongAmount.selector, 0.9 ether, 0.5 ether);
        vm.prank(agent);
        vm.expectRevert(abi.encodeWithSelector(WardenAccount.CallFailed.selector, inner));
        w.execute(address(book), 0.9 ether, data, "overpay");
    }
}
