// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {PqGuard} from "./PqGuard.sol";

/// @title PqTimelock
/// @notice A timelock for admin operations on Phylax contracts where every
/// schedule and every cancel needs an ML-DSA-87 approval (pqcVerify) from a
/// registered proposer. Anyone may execute a ready operation, so the timelock
/// never depends on a single classical key being online.
///
/// Operation lifecycle: Unset → Pending → Ready (after the delay) → Done,
/// or → Expired when nobody executes it within the grace period, or back to
/// Unset when a proposer cancels it.
contract PqTimelock is PqGuard {
    bytes32 public constant SCHEDULE = keccak256("timelock.schedule");
    bytes32 public constant CANCEL = keccak256("timelock.cancel");

    uint256 public constant MIN_DELAY_FLOOR = 60;
    uint256 public constant MAX_DELAY = 30 days;
    uint256 public constant GRACE_PERIOD = 14 days;
    uint256 internal constant DONE = 1;

    enum State {
        Unset,
        Pending,
        Ready,
        Done,
        Expired
    }

    struct Call {
        address target;
        uint256 value;
        bytes data;
    }

    uint256 public minDelay;
    mapping(address => bool) public isProposer;
    /// operation id → ready timestamp (0 unset, 1 done)
    mapping(bytes32 => uint256) public timestampOf;

    event Scheduled(bytes32 indexed id, address indexed proposer, uint256 readyAt, bytes32 predecessor, Call[] calls);
    event Executed(bytes32 indexed id, address indexed executor);
    event Cancelled(bytes32 indexed id, address indexed proposer);
    event DelayChanged(uint256 previous, uint256 current);
    event ProposerChanged(address indexed proposer, bool allowed);
    event Received(address indexed from, uint256 amount);

    error NotProposer(address account);
    error OnlySelf();
    error BadDelay(uint256 delay);
    error AlreadyScheduled(bytes32 id);
    error NotReady(bytes32 id, State state);
    error NotCancellable(bytes32 id, State state);
    error PredecessorNotDone(bytes32 predecessor);
    error EmptyBatch();
    error CallFailed(uint256 index, bytes returndata);
    error ZeroAddress();

    modifier onlySelf() {
        if (msg.sender != address(this)) revert OnlySelf();
        _;
    }

    constructor(uint256 delay, address[] memory proposers) {
        _setDelay(delay);
        for (uint256 i; i < proposers.length; ++i) {
            _setProposer(proposers[i], true);
        }
    }

    receive() external payable {
        emit Received(msg.sender, msg.value);
    }

    // ---------------------------------------------------------------- views

    function hashOperation(Call[] calldata calls, bytes32 predecessor, bytes32 salt) public pure returns (bytes32) {
        return keccak256(abi.encode(calls, predecessor, salt));
    }

    function stateOf(bytes32 id) public view returns (State) {
        uint256 ts = timestampOf[id];
        if (ts == 0) return State.Unset;
        if (ts == DONE) return State.Done;
        if (block.timestamp < ts) return State.Pending;
        if (block.timestamp > ts + GRACE_PERIOD) return State.Expired;
        return State.Ready;
    }

    /// ABI-encoded args a proposer signs to schedule an operation.
    function scheduleArgs(bytes32 id, uint256 delay) external pure returns (bytes memory) {
        return abi.encode(id, delay);
    }

    // ------------------------------------------------------------ mutations

    /// Schedule a batch of calls. `proposer` signs (id, delay) with ML-DSA-87.
    function schedule(
        Call[] calldata calls,
        bytes32 predecessor,
        bytes32 salt,
        uint256 delay,
        address proposer,
        uint256 deadline,
        bytes calldata proposerSig
    ) external returns (bytes32 id) {
        if (calls.length == 0) revert EmptyBatch();
        if (!isProposer[proposer]) revert NotProposer(proposer);
        if (delay < minDelay || delay > MAX_DELAY) revert BadDelay(delay);
        id = hashOperation(calls, predecessor, salt);
        // An operation that expired unexecuted can be scheduled again (same id).
        if (timestampOf[id] != 0 && stateOf(id) != State.Expired) revert AlreadyScheduled(id);
        _requirePq(proposer, SCHEDULE, abi.encode(id, delay), deadline, proposerSig);
        uint256 readyAt = block.timestamp + delay;
        timestampOf[id] = readyAt;
        emit Scheduled(id, proposer, readyAt, predecessor, calls);
    }

    /// Cancel a pending or ready operation with a proposer's PQ approval.
    function cancel(bytes32 id, address proposer, uint256 deadline, bytes calldata proposerSig) external {
        if (!isProposer[proposer]) revert NotProposer(proposer);
        State s = stateOf(id);
        if (s != State.Pending && s != State.Ready) revert NotCancellable(id, s);
        _requirePq(proposer, CANCEL, abi.encode(id), deadline, proposerSig);
        delete timestampOf[id];
        emit Cancelled(id, proposer);
    }

    /// Execute a ready operation. Anyone may call.
    /// Value sent along is added to the timelock's balance (and logged) before the calls run.
    function execute(Call[] calldata calls, bytes32 predecessor, bytes32 salt) external payable {
        if (msg.value != 0) emit Received(msg.sender, msg.value);
        bytes32 id = hashOperation(calls, predecessor, salt);
        State s = stateOf(id);
        if (s != State.Ready) revert NotReady(id, s);
        if (predecessor != bytes32(0) && timestampOf[predecessor] != DONE) revert PredecessorNotDone(predecessor);
        timestampOf[id] = DONE; // effects before interactions
        for (uint256 i; i < calls.length; ++i) {
            (bool ok, bytes memory ret) = calls[i].target.call{value: calls[i].value}(calls[i].data);
            if (!ok) revert CallFailed(i, ret);
        }
        emit Executed(id, msg.sender);
    }

    /// Only through an executed operation.
    function updateDelay(uint256 delay) external onlySelf {
        _setDelay(delay);
    }

    /// Only through an executed operation.
    function setProposer(address proposer, bool allowed) external onlySelf {
        _setProposer(proposer, allowed);
    }

    function _setDelay(uint256 delay) internal {
        if (delay < MIN_DELAY_FLOOR || delay > MAX_DELAY) revert BadDelay(delay);
        emit DelayChanged(minDelay, delay);
        minDelay = delay;
    }

    function _setProposer(address proposer, bool allowed) internal {
        if (proposer == address(0)) revert ZeroAddress();
        isProposer[proposer] = allowed;
        emit ProposerChanged(proposer, allowed);
    }
}
