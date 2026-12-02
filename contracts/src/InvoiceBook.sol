// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IERC20Like {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}

/// @title InvoiceBook
/// @notice On-chain invoice registry. Vendors issue invoices to a payer (e.g. a
/// WardenAccount); only that payer can settle them, for the exact amount, once.
/// `token == address(0)` means the invoice is payable in native QOR.
contract InvoiceBook {
    enum Status {
        None,
        Open,
        Paid,
        Cancelled
    }

    struct Invoice {
        address vendor;
        address payer;
        address token; // 0 = native QOR
        uint256 amount;
        uint64 issuedAt;
        uint64 dueAt;
        uint64 settledAt;
        Status status;
        bytes32 ref;
    }

    /// Max page size of `openInvoicesOf`.
    uint256 public constant MAX_PAGE = 100;

    uint256 public count;
    mapping(uint256 id => Invoice) internal _invoices;
    mapping(address payer => uint256[]) internal _byPayer;

    event InvoiceIssued(
        uint256 indexed id,
        address indexed vendor,
        address indexed payer,
        address token,
        uint256 amount,
        uint64 dueAt,
        bytes32 ref
    );
    event InvoicePaid(uint256 indexed id, address indexed payer, address indexed vendor, address token, uint256 amount);
    event InvoiceCancelled(uint256 indexed id, address indexed vendor);

    error ZeroAddress();
    error ZeroAmount();
    error UnknownInvoice(uint256 id);
    error NotPayer(address caller, address payer);
    error NotVendor(address caller, address vendor);
    error AlreadySettled(uint256 id, Status status);
    error WrongAmount(uint256 sent, uint256 due);
    error WrongCurrency(uint256 id, address token);
    error TransferFailed();

    // ---------------------------------------------------------------- vendor

    function issue(address payer, address token, uint256 amount, uint64 dueAt, bytes32 ref)
        external
        returns (uint256 id)
    {
        if (payer == address(0)) revert ZeroAddress();
        if (amount == 0) revert ZeroAmount();
        id = ++count; // ids start at 1; 0 is never a valid invoice
        _invoices[id] = Invoice({
            vendor: msg.sender,
            payer: payer,
            token: token,
            amount: amount,
            issuedAt: uint64(block.timestamp),
            dueAt: dueAt,
            settledAt: 0,
            status: Status.Open,
            ref: ref
        });
        _byPayer[payer].push(id);
        emit InvoiceIssued(id, msg.sender, payer, token, amount, dueAt, ref);
    }

    function cancel(uint256 id) external {
        Invoice storage inv = _open(id);
        if (msg.sender != inv.vendor) revert NotVendor(msg.sender, inv.vendor);
        inv.status = Status.Cancelled;
        inv.settledAt = uint64(block.timestamp);
        emit InvoiceCancelled(id, msg.sender);
    }

    // ----------------------------------------------------------------- payer

    function payNative(uint256 id) external payable {
        Invoice storage inv = _open(id);
        if (msg.sender != inv.payer) revert NotPayer(msg.sender, inv.payer);
        if (inv.token != address(0)) revert WrongCurrency(id, inv.token);
        if (msg.value != inv.amount) revert WrongAmount(msg.value, inv.amount);
        address vendor = inv.vendor;
        _settle(inv, id);
        (bool ok,) = vendor.call{value: msg.value}("");
        if (!ok) revert TransferFailed();
    }

    function payToken(uint256 id) external {
        Invoice storage inv = _open(id);
        if (msg.sender != inv.payer) revert NotPayer(msg.sender, inv.payer);
        address token = inv.token;
        if (token == address(0)) revert WrongCurrency(id, token);
        address vendor = inv.vendor;
        uint256 amount = inv.amount;
        _settle(inv, id);
        _safeTransferFrom(token, msg.sender, vendor, amount);
    }

    // ----------------------------------------------------------------- views

    function invoice(uint256 id) external view returns (Invoice memory) {
        if (_invoices[id].status == Status.None) revert UnknownInvoice(id);
        return _invoices[id];
    }

    /// Open invoices among entries [offset, offset + limit) of `payer`'s invoice list
    /// (`limit` capped at MAX_PAGE). The page scans at most `limit` entries, so its cost
    /// is bounded even when the list is full of settled or cancelled invoices; a page can
    /// therefore be empty while `next` < total. `next` is the `offset` of the next page.
    function openInvoicesOf(address payer, uint256 offset, uint256 limit)
        external
        view
        returns (uint256[] memory ids, uint256 next)
    {
        uint256[] storage all = _byPayer[payer];
        uint256 total = all.length;
        if (limit > MAX_PAGE) limit = MAX_PAGE;
        ids = new uint256[](limit);
        uint256 n;
        next = offset;
        uint256 end = offset < total && limit < total - offset ? offset + limit : total; // no overflow
        while (next < end) {
            uint256 id = all[next];
            if (_invoices[id].status == Status.Open) ids[n++] = id;
            next++;
        }
        assembly {
            mstore(ids, n)
        }
    }

    function invoiceCountOf(address payer) external view returns (uint256) {
        return _byPayer[payer].length;
    }

    // -------------------------------------------------------------- internal

    function _open(uint256 id) internal view returns (Invoice storage inv) {
        inv = _invoices[id];
        if (inv.status == Status.None) revert UnknownInvoice(id);
        if (inv.status != Status.Open) revert AlreadySettled(id, inv.status);
    }

    /// Effects before interactions: the invoice is marked paid before any value moves.
    function _settle(Invoice storage inv, uint256 id) internal {
        inv.status = Status.Paid;
        inv.settledAt = uint64(block.timestamp);
        emit InvoicePaid(id, inv.payer, inv.vendor, inv.token, inv.amount);
    }

    function _safeTransferFrom(address token, address from, address to, uint256 amount) internal {
        if (token.code.length == 0) revert TransferFailed();
        (bool ok, bytes memory ret) =
            token.call(abi.encodeCall(IERC20Like.transferFrom, (from, to, amount)));
        if (!ok || (ret.length != 0 && !abi.decode(ret, (bool)))) revert TransferFailed();
    }
}
