// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {PqTest} from "./MockPqc.sol";
import {CrossVmReceipts} from "../src/CrossVmReceipts.sol";
import {WardenAccount} from "../src/WardenAccount.sol";

/// Stand-in for the CrossVM bridge (Foundry's EVM has no QoreChain precompiles),
/// after the kit's workshop-3/02-cross-vm test. It is etched at 0x...0901, so its
/// storage lives there: tests configure it through FakeBridge(BRIDGE).
contract FakeBridge {
    uint8 public lastVm;
    string public lastTarget;
    bytes public lastPayload;
    uint256 public calls;
    bool public failNative; // the Native contract refuses
    bool public rawReply; // answer with raw bytes instead of ABI-encoded `bytes`

    function setFail(bool f) external {
        failNative = f;
    }

    function setRaw(bool r) external {
        rawReply = r;
    }

    function executeCrossVMCall(uint8 vm_, string calldata target, bytes calldata payload)
        external
        returns (bytes memory)
    {
        if (failNative) revert("refused on purpose by the Native contract");
        lastVm = vm_;
        lastTarget = target;
        lastPayload = payload;
        calls++;
        bytes memory reply = bytes('{"id":7}');
        if (rawReply) {
            assembly {
                return(add(reply, 32), mload(reply))
            }
        }
        return reply;
    }
}

contract RefusingVendor {
    receive() external payable {
        revert("no thanks");
    }
}

contract CrossVmReceiptsTest is PqTest {
    address constant BRIDGE = 0x0000000000000000000000000000000000000901;
    string constant TARGET = "qor1xjayq5ev55tkzpml9klxwyshr7gdrha0nurha9jhm0f0gdckksgs3gltw8";
    CrossVmReceipts router;
    FakeBridge bridge;
    address payable vendor = payable(address(uint160(0xC0FFEE)));
    address payer = makeAddr("payer");

    event PaidWithReceipt(
        address indexed payer, address indexed vendor, uint256 amount, string invoiceId, bytes nativeReply
    );

    function setUp() public {
        vm.etch(BRIDGE, address(new FakeBridge()).code);
        bridge = FakeBridge(BRIDGE);
        router = new CrossVmReceipts(TARGET);
        vm.deal(payer, 10 ether);
    }

    function test_paySendsExactPayloadAndValue() public {
        vm.expectEmit(true, true, false, true, address(router));
        emit PaidWithReceipt(payer, vendor, 0.25 ether, "INV-2026_001", bytes('{"id":7}'));
        vm.prank(payer);
        bytes memory reply = router.pay{value: 0.25 ether}(vendor, "INV-2026_001");

        assertEq(reply, bytes('{"id":7}'));
        assertEq(vendor.balance, 0.25 ether);
        assertEq(address(router).balance, 0);
        assertEq(router.receipts(), 1);
        assertEq(bridge.calls(), 1);
        assertEq(bridge.lastVm(), 1);
        assertEq(bridge.lastTarget(), TARGET);
        assertEq(
            bridge.lastPayload(),
            bytes(
                '{"record":{"note":"phylax:INV-2026_001:250000000000000000:0x0000000000000000000000000000000000c0ffee"}}'
            )
        );
        assertEq(router.payloadFor(vendor, 0.25 ether, "INV-2026_001"), bridge.lastPayload());
    }

    function test_rawReplyIsAccepted() public {
        bridge.setRaw(true);
        vm.prank(payer);
        bytes memory reply = router.pay{value: 1}(vendor, "a");
        assertEq(reply, bytes('{"id":7}'));
        assertEq(vendor.balance, 1);
    }

    function test_nativeFailureRevertsPayment() public {
        bridge.setFail(true);
        vm.prank(payer);
        vm.expectRevert(
            abi.encodeWithSelector(
                CrossVmReceipts.BridgeCallFailed.selector,
                abi.encodeWithSignature("Error(string)", "refused on purpose by the Native contract")
            )
        );
        router.pay{value: 1 ether}(vendor, "INV-1");
        assertEq(vendor.balance, 0);
        assertEq(payer.balance, 10 ether);
        assertEq(router.receipts(), 0);
    }

    function test_failingVendorUndoesReceipt() public {
        address payable bad = payable(address(new RefusingVendor()));
        vm.prank(payer);
        vm.expectRevert(CrossVmReceipts.TransferFailed.selector);
        router.pay{value: 1 ether}(bad, "INV-1");
        assertEq(router.receipts(), 0);
        assertEq(bridge.calls(), 0); // the Native write was rolled back with the tx
        assertEq(payer.balance, 10 ether);
    }

    function test_inactiveBridgeIsAnError() public {
        vm.etch(BRIDGE, hex"");
        vm.prank(payer);
        vm.expectRevert(CrossVmReceipts.BridgeNotActive.selector);
        router.pay{value: 1 ether}(vendor, "INV-1");
        assertEq(vendor.balance, 0);
    }

    function test_invoiceIdCannotInjectJson() public {
        string[6] memory bad = ['x"}},"fail":{"', "", "has space", "back\\slash", "colon:x", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"];
        for (uint256 i; i < bad.length; ++i) {
            vm.prank(payer);
            vm.expectRevert(CrossVmReceipts.BadInvoiceId.selector);
            router.pay{value: 1}(vendor, bad[i]);
            // the preview helpers refuse exactly what pay() refuses
            vm.expectRevert(CrossVmReceipts.BadInvoiceId.selector);
            router.noteFor(vendor, 1, bad[i]);
        }
        // 40 chars is the limit and is fine
        vm.prank(payer);
        router.pay{value: 1}(vendor, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        assertEq(router.receipts(), 1);
    }

    function test_zeroValueAndZeroVendorRefused() public {
        vm.prank(payer);
        vm.expectRevert(CrossVmReceipts.ZeroValue.selector);
        router.pay(vendor, "INV-1");
        vm.prank(payer);
        vm.expectRevert(CrossVmReceipts.ZeroVendor.selector);
        router.pay{value: 1}(payable(address(0)), "INV-1");
    }

    function test_noteStaysWithinNativeLimit() public view {
        string memory n = router.noteFor(address(type(uint160).max), type(uint128).max, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        assertLe(bytes(n).length, 140);
    }

    function test_absurdAmountRefusedByLengthGuard() public {
        vm.expectRevert(abi.encodeWithSelector(CrossVmReceipts.NoteTooLong.selector, 169));
        router.noteFor(vendor, type(uint256).max, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    }

    function test_targetFixedAtDeploy() public {
        assertEq(router.receiptsContract(), TARGET);
        vm.expectRevert(CrossVmReceipts.BadReceiptsContract.selector);
        new CrossVmReceipts("");
    }

    // ------------------------------------------------ Warden integration

    function test_wardenAgentPaysWithNativeReceipt() public {
        _installPqc();
        address owner = makeAddr("owner");
        address agent = makeAddr("agent");
        _register(owner);
        _register(agent);
        WardenAccount w = new WardenAccount{value: 5 ether}(owner);

        WardenAccount.Limits memory l = WardenAccount.Limits({
            perTxCap: 0.5 ether, periodCap: 1 ether, period: 1 days, expiry: uint64(block.timestamp + 1 days), maxTxs: 5
        });
        WardenAccount.Permission[] memory p = new WardenAccount.Permission[](1);
        p[0] = WardenAccount.Permission(address(router), CrossVmReceipts.pay.selector);
        uint256 d = block.timestamp + 600;
        bytes memory sig = _sig(owner, w.pqMessage(owner, w.ACTION_CREATE_SESSION(), abi.encode(agent, l, p), d));
        w.createSession(agent, l, p, d, sig);

        vm.prank(agent);
        bytes memory result =
            w.execute(address(router), 0.4 ether, abi.encodeCall(CrossVmReceipts.pay, (vendor, "INV-42")), "cloud bill");

        assertEq(abi.decode(result, (bytes)), bytes('{"id":7}'));
        assertEq(vendor.balance, 0.4 ether);
        assertEq(address(w).balance, 4.6 ether);
        assertEq(router.receipts(), 1);
        assertEq(
            bridge.lastPayload(),
            bytes('{"record":{"note":"phylax:INV-42:400000000000000000:0x0000000000000000000000000000000000c0ffee"}}')
        );

        // A selector the owner did not allow is refused by the Warden.
        bytes4 other = CrossVmReceipts.noteFor.selector;
        vm.prank(agent);
        vm.expectRevert(abi.encodeWithSelector(WardenAccount.SelectorNotAllowed.selector, address(router), other));
        w.execute(address(router), 0, abi.encodeCall(CrossVmReceipts.noteFor, (vendor, 1, "x")), "probe");

        // A Native failure surfaces through the Warden and spends nothing.
        bridge.setFail(true);
        vm.prank(agent);
        vm.expectRevert();
        w.execute(address(router), 0.1 ether, abi.encodeCall(CrossVmReceipts.pay, (vendor, "INV-43")), "x");
        assertEq(vendor.balance, 0.4 ether);
        assertEq(router.receipts(), 1);
    }
}
