// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title CrossVmReceipts
/// @notice A payment router for the Warden agent (called through
/// `WardenAccount.execute`). One `pay` does two things in ONE transaction:
///   1. forwards `msg.value` to the vendor on the EVM side, and
///   2. writes a receipt into the governance-approved QoreChain Native
///      (CosmWasm) contract `qday-receipts`, through the CrossVM bridge
///      precompile at 0x...0901.
/// Both succeed together or neither happens: a Native failure reverts the
/// payment, and a failed transfer reverts the transaction, which undoes the
/// Native receipt as well.
///
/// The Native message is `{"record":{"note":"phylax:<invoiceId>:<wei>:<vendor>"}}`
/// where `<vendor>` is the 0x-prefixed lowercase hex address. Every piece of the
/// note is built here from validated characters, so it cannot change the JSON.
/// There is no admin: the Native target is fixed at deployment.
contract CrossVmReceipts {
    /// The CrossVM bridge precompile.
    address public constant BRIDGE = 0x0000000000000000000000000000000000000901;
    /// Target VM 1 = QoreChain Native (CosmWasm).
    uint8 public constant NATIVE = 1;
    /// `qday-receipts` refuses notes longer than this (MAX_NOTE in its source).
    uint256 public constant MAX_NOTE = 140;
    uint256 public constant MAX_INVOICE_ID = 40;

    /// The Native receipts contract (bech32 qor1...). Set once, no setter.
    string public receiptsContract;
    /// Payments routed (each one wrote exactly one Native receipt).
    uint256 public receipts;

    event PaidWithReceipt(
        address indexed payer, address indexed vendor, uint256 amount, string invoiceId, bytes nativeReply
    );

    error BridgeCallFailed(bytes reason);
    error BridgeNotActive();
    error BadInvoiceId();
    error TransferFailed();
    error ZeroValue();
    error ZeroVendor();
    error NoteTooLong(uint256 length);
    error BadReceiptsContract();

    constructor(string memory receiptsContract_) {
        bytes memory r = bytes(receiptsContract_);
        if (r.length == 0) revert BadReceiptsContract();
        receiptsContract = receiptsContract_;
    }

    /// Pay `vendor` the attached value and record a Native receipt for `invoiceId`.
    /// @return nativeReply the Native contract's reply (the receipt as JSON).
    function pay(address payable vendor, string calldata invoiceId) external payable returns (bytes memory nativeReply) {
        if (msg.value == 0) revert ZeroValue();
        if (vendor == address(0)) revert ZeroVendor();
        _checkInvoiceId(bytes(invoiceId));

        string memory note = noteFor(vendor, msg.value, invoiceId);
        receipts += 1;
        nativeReply = _callNative(bytes(string.concat('{"record":{"note":"', note, '"}}')));

        (bool ok,) = vendor.call{value: msg.value}("");
        if (!ok) revert TransferFailed();

        emit PaidWithReceipt(msg.sender, vendor, msg.value, invoiceId, nativeReply);
    }

    /// The note written on the Native side: `phylax:<invoiceId>:<wei>:<0xvendor>`.
    function noteFor(address vendor, uint256 amount, string calldata invoiceId) public pure returns (string memory note) {
        _checkInvoiceId(bytes(invoiceId));
        note = string.concat("phylax:", invoiceId, ":", _toDecimal(amount), ":", _toHex(vendor));
        if (bytes(note).length > MAX_NOTE) revert NoteTooLong(bytes(note).length);
    }

    /// The exact JSON payload sent to the Native contract for a payment.
    function payloadFor(address vendor, uint256 amount, string calldata invoiceId) external pure returns (bytes memory) {
        return bytes(string.concat('{"record":{"note":"', noteFor(vendor, amount, invoiceId), '"}}'));
    }

    // ------------------------------------------------------------ internal

    function _callNative(bytes memory payload) private returns (bytes memory) {
        // A normal call: the bridge refuses static calls (the Native side writes state).
        (bool ok, bytes memory ret) = BRIDGE.call(
            abi.encodeWithSignature("executeCrossVMCall(uint8,string,bytes)", NATIVE, receiptsContract, payload)
        );
        if (!ok) revert BridgeCallFailed(ret);
        // Where the precompile is not active, the call "succeeds" with no data.
        if (ret.length == 0) revert BridgeNotActive();
        // Published interface: the reply ABI-encoded as `bytes`; older nodes return raw bytes.
        // safe: only reads the first word as an ABI offset
        // forge-lint: disable-next-line(unsafe-typecast)
        if (ret.length >= 64 && uint256(bytes32(ret)) == 32) return abi.decode(ret, (bytes));
        return ret;
    }

    /// 1 to 40 characters of [A-Za-z0-9-_]: nothing that could escape the JSON string.
    function _checkInvoiceId(bytes memory id) private pure {
        if (id.length == 0 || id.length > MAX_INVOICE_ID) revert BadInvoiceId();
        for (uint256 i; i < id.length; ++i) {
            bytes1 c = id[i];
            bool ok = (c >= "0" && c <= "9") || (c >= "A" && c <= "Z") || (c >= "a" && c <= "z") || c == "-"
                || c == "_";
            if (!ok) revert BadInvoiceId();
        }
    }

    function _toDecimal(uint256 v) private pure returns (string memory) {
        if (v == 0) return "0";
        uint256 len;
        for (uint256 t = v; t != 0; t /= 10) ++len;
        bytes memory out = new bytes(len);
        while (v != 0) {
            // safe: 48 + (v % 10) is at most 57
            // forge-lint: disable-next-line(unsafe-typecast)
            out[--len] = bytes1(uint8(48 + v % 10));
            v /= 10;
        }
        return string(out);
    }

    function _toHex(address a) private pure returns (string memory) {
        bytes16 digits = "0123456789abcdef";
        bytes memory out = new bytes(42);
        out[0] = "0";
        out[1] = "x";
        uint160 x = uint160(a);
        for (uint256 i = 41; i > 1; --i) {
            out[i] = digits[x & 0xf];
            x >>= 4;
        }
        return string(out);
    }
}
