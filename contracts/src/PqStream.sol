// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {PqGuard} from "./PqGuard.sol";

/// @title PqStream
/// @notice Linear payment streams in native QOR (e.g. an AI agent's running budget
/// or a contractor's salary) with an optional cliff. The recipient withdraws what
/// has vested at any time. The sender's control actions (cancel, pause, resume)
/// and the recipient's hand-over of a stream need ML-DSA-87 approvals (pqcVerify),
/// so a stolen ECDSA key cannot redirect or claw back a stream.
///
/// Vesting is linear from `start` to `end` (nothing before `cliff`), on top of
/// `baseVested`: the amount already vested when the stream was last topped up
/// after its cliff, so new money vests only over the time that is left (a top-up
/// before the cliff simply joins the original schedule). A cancelled stream keeps
/// what had vested for the recipient to withdraw; the rest goes back to the sender.
contract PqStream is PqGuard {
    bytes32 public constant CANCEL = keccak256("stream.cancel");
    bytes32 public constant PAUSE = keccak256("stream.pause");
    bytes32 public constant RESUME = keccak256("stream.resume");
    bytes32 public constant TRANSFER = keccak256("stream.transfer");

    struct Stream {
        address sender;
        address recipient;
        uint128 deposit;
        uint128 withdrawn;
        uint128 baseVested; // vested before `start` was last moved by a top-up
        uint64 start;
        uint64 cliff;
        uint64 end;
        uint64 pausedAt; // 0 when running
        bool cancelled;
    }

    Stream[] internal _streams;
    mapping(address => uint256[]) internal _byRecipient;
    mapping(address => uint256[]) internal _bySender;
    mapping(uint256 => uint256) internal _recipientSlot; // id -> index in _byRecipient[recipient]
    /// Refunds a sender's address refused, claimable with withdrawCredit.
    mapping(address => uint256) public credit;
    uint256 private _lock = 1;

    event StreamCreated(
        uint256 indexed id, address indexed sender, address indexed recipient, uint256 deposit, uint64 start, uint64 cliff, uint64 end
    );
    event Withdrawn(uint256 indexed id, address indexed recipient, uint256 amount);
    event ToppedUp(uint256 indexed id, address indexed from, uint256 amount);
    event StreamCancelled(uint256 indexed id, uint256 toRecipient, uint256 toSender);
    event StreamPaused(uint256 indexed id, uint64 at);
    event StreamResumed(uint256 indexed id, uint64 shiftedBy);
    event StreamTransferred(uint256 indexed id, address indexed from, address indexed to);
    event Credited(address indexed to, uint256 amount);
    event CreditWithdrawn(address indexed to, uint256 amount);

    error ZeroAddress();
    error ZeroDeposit();
    error BadSchedule(uint64 start, uint64 cliff, uint64 end);
    error UnknownStream(uint256 id);
    error NotRecipient(address caller);
    error StreamClosed(uint256 id);
    error AlreadyPaused(uint256 id);
    error NotPaused(uint256 id);
    error StreamEnded(uint256 id);
    error NoCredit(address account);
    error Overdraw(uint256 amount, uint256 available);
    error TransferFailed();
    error Reentrancy();

    modifier nonReentrant() {
        if (_lock != 1) revert Reentrancy();
        _lock = 2;
        _;
        _lock = 1;
    }

    // ---------------------------------------------------------------- views

    function streamCount() external view returns (uint256) {
        return _streams.length;
    }

    function getStream(uint256 id) public view returns (Stream memory) {
        if (id >= _streams.length) revert UnknownStream(id);
        return _streams[id];
    }

    function streamsOf(address recipient) external view returns (uint256[] memory) {
        return _byRecipient[recipient];
    }

    function streamsBy(address sender) external view returns (uint256[] memory) {
        return _bySender[sender];
    }

    /// Total vested so far (frozen while paused, fixed at cancellation, everything once ended).
    function vestedOf(uint256 id) public view returns (uint256) {
        Stream memory s = getStream(id);
        if (s.cancelled) return s.deposit; // cancel() cut the deposit down to what had vested
        return _vested(s, _clock(s));
    }

    /// What the recipient can withdraw right now.
    function withdrawableOf(uint256 id) public view returns (uint256) {
        return vestedOf(id) - _streams[id].withdrawn;
    }

    // ------------------------------------------------------------ mutations

    function create(address recipient, uint64 start, uint64 cliff, uint64 end) external payable returns (uint256 id) {
        if (recipient == address(0)) revert ZeroAddress();
        if (msg.value == 0) revert ZeroDeposit();
        if (!(start <= cliff && cliff <= end && start < end)) revert BadSchedule(start, cliff, end);
        id = _streams.length;
        _streams.push(Stream(msg.sender, recipient, uint128(msg.value), 0, 0, start, cliff, end, 0, false));
        _recipientSlot[id] = _byRecipient[recipient].length;
        _byRecipient[recipient].push(id);
        _bySender[msg.sender].push(id);
        emit StreamCreated(id, msg.sender, recipient, msg.value, start, cliff, end);
    }

    /// Add funds to a stream that has not ended. What has vested so far is kept as
    /// `baseVested` and the schedule restarts now, so the new money (and the unvested
    /// rest) vests over the remaining time only: a top-up never vests retroactively.
    function topUp(uint256 id) external payable {
        Stream storage s = _open(id);
        if (msg.value == 0) revert ZeroDeposit();
        uint64 t = _clock(s);
        if (t >= s.end) revert StreamEnded(id);
        // Rebase only once the cliff has passed: before it nothing has vested, and moving
        // `start` would throw away the time already accrued towards the cliff.
        if (t > s.start && t >= s.cliff) {
            s.baseVested = uint128(_vested(s, t));
            s.start = t;
            if (s.cliff < t) s.cliff = t;
        }
        s.deposit += uint128(msg.value);
        emit ToppedUp(id, msg.sender, msg.value);
    }

    function withdraw(uint256 id, uint256 amount) external nonReentrant {
        Stream storage s = _get(id);
        if (msg.sender != s.recipient) revert NotRecipient(msg.sender);
        uint256 avail = withdrawableOf(id);
        if (amount == 0) amount = avail;
        if (amount > avail) revert Overdraw(amount, avail);
        s.withdrawn += uint128(amount);
        emit Withdrawn(id, s.recipient, amount);
        _send(s.recipient, amount);
    }

    /// Sender ends the stream: what has vested stays for the recipient to withdraw,
    /// the unvested rest goes back to the sender (credited if the sender refuses it).
    function cancel(uint256 id, uint256 deadline, bytes calldata senderSig) external nonReentrant {
        Stream storage s = _open(id);
        _requirePq(s.sender, CANCEL, abi.encode(id), deadline, senderSig);
        uint256 vested = _vested(s, _clock(s));
        uint256 toSender = s.deposit - vested;
        s.cancelled = true;
        s.deposit = uint128(vested);
        emit StreamCancelled(id, vested - s.withdrawn, toSender);
        if (toSender != 0) {
            (bool ok,) = payable(s.sender).call{value: toSender, gas: 100_000}("");
            if (!ok) {
                credit[s.sender] += toSender;
                emit Credited(s.sender, toSender);
            }
        }
    }

    /// Withdraw a refund that could not be pushed to this account.
    function withdrawCredit() external nonReentrant {
        uint256 amount = credit[msg.sender];
        if (amount == 0) revert NoCredit(msg.sender);
        credit[msg.sender] = 0;
        emit CreditWithdrawn(msg.sender, amount);
        _send(msg.sender, amount);
    }

    function pause(uint256 id, uint256 deadline, bytes calldata senderSig) external {
        Stream storage s = _open(id);
        if (s.pausedAt != 0) revert AlreadyPaused(id);
        _requirePq(s.sender, PAUSE, abi.encode(id), deadline, senderSig);
        s.pausedAt = uint64(block.timestamp);
        emit StreamPaused(id, s.pausedAt);
    }

    /// Resume: the schedule shifts by the paused time, so the recipient loses nothing.
    function resume(uint256 id, uint256 deadline, bytes calldata senderSig) external {
        Stream storage s = _open(id);
        if (s.pausedAt == 0) revert NotPaused(id);
        _requirePq(s.sender, RESUME, abi.encode(id), deadline, senderSig);
        uint64 shift = uint64(block.timestamp) - s.pausedAt;
        // Shifting the whole schedule keeps vested(now) == vested(pausedAt) for linear vesting.
        // A stream that had already ended when paused has nothing left to shift.
        if (s.pausedAt < s.end) {
            s.start += shift;
            s.cliff += shift;
            s.end += shift;
        }
        s.pausedAt = 0;
        emit StreamResumed(id, shift);
    }

    /// The recipient hands the stream to a new address with their PQ key.
    function transferStream(uint256 id, address to, uint256 deadline, bytes calldata recipientSig) external {
        if (to == address(0)) revert ZeroAddress();
        Stream storage s = _open(id);
        address from = s.recipient;
        _requirePq(from, TRANSFER, abi.encode(id, to), deadline, recipientSig);
        s.recipient = to;
        uint256[] storage old = _byRecipient[from];
        uint256 slot = _recipientSlot[id];
        uint256 last = old[old.length - 1];
        old[slot] = last;
        _recipientSlot[last] = slot;
        old.pop();
        _recipientSlot[id] = _byRecipient[to].length;
        _byRecipient[to].push(id);
        emit StreamTransferred(id, from, to);
    }

    // ------------------------------------------------------------- internal

    /// The stream's own clock: frozen at pausedAt while paused.
    function _clock(Stream memory s) internal view returns (uint64) {
        return s.pausedAt != 0 ? s.pausedAt : uint64(block.timestamp);
    }

    function _vested(Stream memory s, uint64 t) internal pure returns (uint256) {
        if (t >= s.end) return s.deposit;
        if (t < s.cliff) return s.baseVested;
        if (t <= s.start) return s.baseVested;
        return s.baseVested + uint256(s.deposit - s.baseVested) * (t - s.start) / (s.end - s.start);
    }

    function _get(uint256 id) internal view returns (Stream storage) {
        if (id >= _streams.length) revert UnknownStream(id);
        return _streams[id];
    }

    function _open(uint256 id) internal view returns (Stream storage s) {
        s = _get(id);
        if (s.cancelled) revert StreamClosed(id);
    }

    function _send(address to, uint256 amount) internal {
        (bool ok,) = payable(to).call{value: amount}("");
        if (!ok) revert TransferFailed();
    }
}
