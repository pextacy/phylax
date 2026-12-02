// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {PqGuard} from "./PqGuard.sol";

/// @title PqEscrow
/// @notice Escrow for deliveries that travel as Phylax Seal envelopes: the
/// seller posts the hash and pointer of the encrypted delivery, the buyer
/// releases payment with an ML-DSA-87 approval, and an arbiter settles
/// disputes with its own PQ approval. Timeouts protect every side:
/// - no delivery by the deadline → the buyer gets a refund (late deliveries are refused);
/// - delivery but buyer silent for REVIEW_PERIOD after the deadline → the seller can claim;
/// - a dispute the arbiter leaves open for ARBITRATION_PERIOD → anyone settles it:
///   a full refund if nothing was delivered, otherwise 50/50.
/// Payouts are pushed; a recipient that refuses them is credited instead
/// (withdrawCredit), so no party can block another's payout.
contract PqEscrow is PqGuard {
    bytes32 public constant RELEASE = keccak256("escrow.release");
    bytes32 public constant RESOLVE = keccak256("escrow.resolve");
    uint64 public constant REVIEW_PERIOD = 3 days;
    uint64 public constant ARBITRATION_PERIOD = 14 days;
    uint64 public constant MAX_DURATION = 365 days;
    uint256 internal constant PUSH_GAS = 100_000;

    enum Status {
        None,
        Open,
        Delivered,
        Disputed,
        Released,
        Refunded,
        Resolved
    }

    struct Escrow {
        address buyer;
        address seller;
        address arbiter;
        uint128 amount;
        uint64 deadline;
        Status status;
        uint64 disputedAt;
        bytes32 deliveryHash; // sha256 of the sealed ciphertext
        string deliveryUri;
    }

    Escrow[] internal _escrows;
    mapping(address => uint256[]) internal _byParty;
    /// Payouts a recipient refused, claimable with withdrawCredit.
    mapping(address => uint256) public credit;
    uint256 private _lock = 1;

    event EscrowOpened(uint256 indexed id, address indexed buyer, address indexed seller, address arbiter, uint256 amount, uint64 deadline);
    event Delivered(uint256 indexed id, bytes32 deliveryHash, string deliveryUri);
    event Disputed(uint256 indexed id, address indexed by);
    event Released(uint256 indexed id, uint256 amount, bool byTimeout);
    event Refunded(uint256 indexed id, uint256 amount);
    event Resolved(uint256 indexed id, uint256 toSeller, uint256 toBuyer, bool byTimeout);
    event Credited(address indexed to, uint256 amount);
    event CreditWithdrawn(address indexed to, uint256 amount);

    error ZeroAddress();
    error ZeroAmount();
    error BadDeadline(uint64 deadline);
    error UnknownEscrow(uint256 id);
    error WrongStatus(uint256 id, Status status);
    error NotParty(address caller);
    error NotSeller(address caller);
    error ArbiterIsParty(address arbiter);
    error SameParty(address party);
    error DeliveryTooLate(uint64 deadline);
    error NoCredit(address account);
    error TooEarly(uint64 at);
    error DisputeWindowClosed(uint64 closedAt);
    error BadSplit(uint16 bps);
    error TransferFailed();
    error Reentrancy();

    modifier nonReentrant() {
        if (_lock != 1) revert Reentrancy();
        _lock = 2;
        _;
        _lock = 1;
    }

    // ---------------------------------------------------------------- views

    function escrowCount() external view returns (uint256) {
        return _escrows.length;
    }

    function getEscrow(uint256 id) public view returns (Escrow memory) {
        if (id >= _escrows.length) revert UnknownEscrow(id);
        return _escrows[id];
    }

    function escrowsOf(address party) external view returns (uint256[] memory) {
        return _byParty[party];
    }

    // ------------------------------------------------------------ lifecycle

    function open(address seller, address arbiter, uint64 deadline) external payable returns (uint256 id) {
        if (seller == address(0) || arbiter == address(0)) revert ZeroAddress();
        if (msg.value == 0) revert ZeroAmount();
        if (seller == msg.sender) revert SameParty(seller);
        if (arbiter == msg.sender || arbiter == seller) revert ArbiterIsParty(arbiter);
        if (deadline <= block.timestamp || deadline > block.timestamp + MAX_DURATION) revert BadDeadline(deadline);
        _pqKey(arbiter); // an arbiter that cannot sign a ruling would make every dispute a 50/50 timeout
        id = _escrows.length;
        _escrows.push(Escrow(msg.sender, seller, arbiter, uint128(msg.value), deadline, Status.Open, 0, 0, ""));
        _byParty[msg.sender].push(id);
        _byParty[seller].push(id);
        _byParty[arbiter].push(id);
        emit EscrowOpened(id, msg.sender, seller, arbiter, msg.value, deadline);
    }

    /// The seller records the sealed delivery (hash of the ciphertext + where it lives), by the deadline.
    function deliver(uint256 id, bytes32 deliveryHash, string calldata deliveryUri) external {
        Escrow storage e = _get(id);
        if (msg.sender != e.seller) revert NotSeller(msg.sender);
        if (e.status != Status.Open) revert WrongStatus(id, e.status);
        if (block.timestamp > e.deadline) revert DeliveryTooLate(e.deadline);
        e.status = Status.Delivered;
        e.deliveryHash = deliveryHash;
        e.deliveryUri = deliveryUri;
        emit Delivered(id, deliveryHash, deliveryUri);
    }

    /// The buyer releases payment with an ML-DSA-87 approval (any submitter).
    function release(uint256 id, uint256 deadline, bytes calldata buyerSig) external nonReentrant {
        Escrow storage e = _get(id);
        if (e.status != Status.Open && e.status != Status.Delivered) revert WrongStatus(id, e.status);
        _requirePq(e.buyer, RELEASE, abi.encode(id, e.deliveryHash), deadline, buyerSig);
        e.status = Status.Released;
        emit Released(id, e.amount, false);
        _pay(e.seller, e.amount);
    }

    /// No delivery by the deadline: anyone can return the funds to the buyer.
    function refund(uint256 id) external nonReentrant {
        Escrow storage e = _get(id);
        if (e.status != Status.Open) revert WrongStatus(id, e.status);
        if (block.timestamp <= e.deadline) revert TooEarly(e.deadline);
        e.status = Status.Refunded;
        emit Refunded(id, e.amount);
        _pay(e.buyer, e.amount);
    }

    /// Delivered, undisputed and the review period is over: the seller is paid.
    function claim(uint256 id) external nonReentrant {
        Escrow storage e = _get(id);
        if (e.status != Status.Delivered) revert WrongStatus(id, e.status);
        uint64 at = e.deadline + REVIEW_PERIOD;
        if (block.timestamp <= at) revert TooEarly(at);
        e.status = Status.Released;
        emit Released(id, e.amount, true);
        _pay(e.seller, e.amount);
    }

    function dispute(uint256 id) external {
        Escrow storage e = _get(id);
        if (msg.sender != e.buyer && msg.sender != e.seller) revert NotParty(msg.sender);
        if (e.status != Status.Open && e.status != Status.Delivered) revert WrongStatus(id, e.status);
        // A dispute cannot be used to block the timeout that protects the other side:
        // an undelivered escrow is disputable until its deadline (then the buyer's refund wins),
        // a delivered one until the review period ends (then the seller's claim wins).
        uint64 closesAt = e.status == Status.Open ? e.deadline : e.deadline + REVIEW_PERIOD;
        if (block.timestamp > closesAt) revert DisputeWindowClosed(closesAt);
        e.status = Status.Disputed;
        e.disputedAt = uint64(block.timestamp);
        emit Disputed(id, msg.sender);
    }

    /// The arbiter splits a disputed escrow (basis points to the seller) with a PQ approval.
    function resolve(uint256 id, uint16 toSellerBps, uint256 deadline, bytes calldata arbiterSig) external nonReentrant {
        Escrow storage e = _get(id);
        if (e.status != Status.Disputed) revert WrongStatus(id, e.status);
        if (toSellerBps > 10_000) revert BadSplit(toSellerBps);
        _requirePq(e.arbiter, RESOLVE, abi.encode(id, toSellerBps), deadline, arbiterSig);
        _split(id, e, toSellerBps, false);
    }

    /// The arbiter left the dispute open for ARBITRATION_PERIOD: anyone settles it.
    /// Nothing delivered: the buyer is refunded in full (a seller cannot dispute instead of
    /// delivering and wait for a silent arbiter). Delivered: split evenly.
    function settleStale(uint256 id) external nonReentrant {
        Escrow storage e = _get(id);
        if (e.status != Status.Disputed) revert WrongStatus(id, e.status);
        uint64 at = e.disputedAt + ARBITRATION_PERIOD;
        if (block.timestamp <= at) revert TooEarly(at);
        _split(id, e, e.deliveryHash == bytes32(0) ? 0 : 5_000, true);
    }

    /// Withdraw payouts that could not be pushed to this account.
    function withdrawCredit() external nonReentrant {
        uint256 amount = credit[msg.sender];
        if (amount == 0) revert NoCredit(msg.sender);
        credit[msg.sender] = 0;
        emit CreditWithdrawn(msg.sender, amount);
        (bool ok,) = payable(msg.sender).call{value: amount}("");
        if (!ok) revert TransferFailed();
    }

    // ------------------------------------------------------------- internal

    function _get(uint256 id) internal view returns (Escrow storage) {
        if (id >= _escrows.length) revert UnknownEscrow(id);
        return _escrows[id];
    }

    function _split(uint256 id, Escrow storage e, uint16 toSellerBps, bool byTimeout) internal {
        e.status = Status.Resolved;
        uint256 toSeller = uint256(e.amount) * toSellerBps / 10_000;
        uint256 toBuyer = e.amount - toSeller;
        emit Resolved(id, toSeller, toBuyer, byTimeout);
        if (toSeller != 0) _pay(e.seller, toSeller);
        if (toBuyer != 0) _pay(e.buyer, toBuyer);
    }

    /// Push `amount` to `to` with bounded gas; if it refuses, credit it instead.
    function _pay(address to, uint256 amount) internal {
        (bool ok,) = payable(to).call{value: amount, gas: PUSH_GAS}("");
        if (!ok) {
            credit[to] += amount;
            emit Credited(to, amount);
        }
    }
}
