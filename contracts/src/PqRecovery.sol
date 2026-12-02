// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {PqGuard} from "./PqGuard.sol";

/// @title PqRecovery
/// @notice Post-quantum social recovery for a Phylax owner key. The contract
/// records who the owner is; other contracts and apps read `owner()`.
///
/// - Guardians vote for a new owner with ML-DSA-87 approvals (pqcVerify). Each
///   guardian has one vote per round and may name any candidate; votes are tallied
///   per candidate, so a rogue guardian voting for someone else cannot block the
///   honest ones.
/// - The first candidate to reach `threshold` votes arms the recovery. It can be
///   finalized `delay` seconds later; until it is finalized, the current owner can
///   veto the round with their own PQ approval.
/// - A round that is not armed within VOTE_WINDOW of its first vote stops taking
///   votes and anyone can expire it.
/// - Every finished, vetoed or expired round bumps `epoch`, so old votes never count again.
contract PqRecovery is PqGuard {
    bytes32 public constant VOTE = keccak256("recovery.vote");
    bytes32 public constant VETO = keccak256("recovery.veto");
    bytes32 public constant SET_GUARDIANS = keccak256("recovery.setGuardians");
    uint256 public constant MAX_GUARDIANS = 16;
    uint256 public constant MIN_DELAY = 1 hours;
    uint256 public constant MAX_DELAY = 30 days;
    uint64 public constant VOTE_WINDOW = 7 days;

    address public owner;
    uint64 public epoch;
    uint64 public delay;
    uint8 public threshold;
    address[] internal _guardians;
    mapping(address => bool) public isGuardian;

    struct Pending {
        address newOwner; // the armed candidate; 0 while votes are being collected
        uint64 startedAt; // first vote of the round; 0 when no round is running
        uint64 thresholdReachedAt; // 0 while no candidate has `threshold` votes
        uint8 votes; // votes cast this round, for any candidate
    }

    Pending public pending;
    /// epoch → guardian → the candidate they voted for (0 = not voted)
    mapping(uint64 => mapping(address => address)) public choiceOf;
    /// epoch → candidate → votes
    mapping(uint64 => mapping(address => uint8)) public tally;

    event RecoveryStarted(uint64 indexed epoch, address indexed newOwner, address indexed guardian);
    event RecoveryVoted(uint64 indexed epoch, address indexed guardian, uint8 votes);
    event RecoveryArmed(uint64 indexed epoch, address indexed newOwner, uint64 executableAt);
    event RecoveryVetoed(uint64 indexed epoch);
    event RecoveryExpired(uint64 indexed epoch);
    event OwnerRecovered(uint64 indexed epoch, address indexed previous, address indexed current);
    event GuardiansChanged(address[] guardians, uint8 threshold, uint64 delay);

    error ZeroAddress();
    error NotGuardian(address account);
    error DuplicateGuardian(address account);
    error BadThreshold(uint256 threshold, uint256 guardians);
    error BadDelay(uint64 delay);
    error AlreadyVoted(address guardian);
    error NoRecovery();
    error TooManyGuardians(uint256 guardians);
    error VoteWindowClosed(uint64 closedAt);
    error RecoveryInProgress();
    error NotArmed();
    error StillLocked(uint64 executableAt);
    error RoundStillOpen(uint64 expiresAt);

    constructor(address owner_, address[] memory guardians_, uint8 threshold_, uint64 delay_) {
        if (owner_ == address(0)) revert ZeroAddress();
        owner = owner_;
        _setGuardians(guardians_, threshold_, delay_);
    }

    // ---------------------------------------------------------------- views

    function guardians() external view returns (address[] memory) {
        return _guardians;
    }

    /// When the pending recovery can be finalized (0 if not armed).
    function executableAt() public view returns (uint64) {
        uint64 t = pending.thresholdReachedAt;
        return t == 0 ? 0 : t + delay;
    }

    /// Whether `guardian` has voted in `epoch_`.
    function voted(uint64 epoch_, address guardian) external view returns (bool) {
        return choiceOf[epoch_][guardian] != address(0);
    }

    /// Args a guardian signs to vote for `newOwner` in the current epoch.
    function voteArgs(address newOwner) external view returns (bytes memory) {
        return abi.encode(epoch, newOwner);
    }

    // ------------------------------------------------------------ guardians

    /// Vote for `newOwner` in the current round (the first vote starts the round).
    function vote(address newOwner, address guardian, uint256 deadline, bytes calldata sig) external {
        if (newOwner == address(0)) revert ZeroAddress();
        if (!isGuardian[guardian]) revert NotGuardian(guardian);
        if (choiceOf[epoch][guardian] != address(0)) revert AlreadyVoted(guardian);
        Pending storage p = pending;
        if (p.thresholdReachedAt != 0) revert RecoveryInProgress();
        if (p.startedAt != 0 && block.timestamp > p.startedAt + VOTE_WINDOW) revert VoteWindowClosed(p.startedAt + VOTE_WINDOW);
        _requirePq(guardian, VOTE, abi.encode(epoch, newOwner), deadline, sig);
        choiceOf[epoch][guardian] = newOwner;
        if (p.startedAt == 0) {
            p.startedAt = uint64(block.timestamp);
            emit RecoveryStarted(epoch, newOwner, guardian);
        }
        p.votes += 1;
        uint8 n = ++tally[epoch][newOwner];
        emit RecoveryVoted(epoch, guardian, n);
        if (n == threshold) {
            p.newOwner = newOwner;
            p.thresholdReachedAt = uint64(block.timestamp);
            emit RecoveryArmed(epoch, newOwner, executableAt());
        }
    }

    /// Anyone may finalize an armed recovery after the delay.
    function finalize() external {
        Pending memory p = pending;
        if (p.startedAt == 0) revert NoRecovery();
        if (p.thresholdReachedAt == 0) revert NotArmed();
        uint64 at = executableAt();
        if (block.timestamp < at) revert StillLocked(at);
        address previous = owner;
        owner = p.newOwner;
        emit OwnerRecovered(epoch, previous, p.newOwner);
        _nextEpoch();
    }

    /// Anyone may close a round that failed to arm within VOTE_WINDOW.
    function expire() external {
        Pending memory p = pending;
        if (p.startedAt == 0) revert NoRecovery();
        if (p.thresholdReachedAt != 0) revert RecoveryInProgress();
        uint64 at = p.startedAt + VOTE_WINDOW;
        if (block.timestamp <= at) revert RoundStillOpen(at);
        emit RecoveryExpired(epoch);
        _nextEpoch();
    }

    // ---------------------------------------------------------------- owner

    /// The current owner ends the running round (armed or not) with their PQ key.
    function veto(uint256 deadline, bytes calldata ownerSig) external {
        if (pending.startedAt == 0) revert NoRecovery();
        _requirePq(owner, VETO, abi.encode(epoch), deadline, ownerSig);
        emit RecoveryVetoed(epoch);
        _nextEpoch();
    }

    /// The owner replaces the guardian set (not while a recovery is running).
    function setGuardians(
        address[] calldata guardians_,
        uint8 threshold_,
        uint64 delay_,
        uint256 deadline,
        bytes calldata ownerSig
    ) external {
        if (pending.startedAt != 0) revert RecoveryInProgress();
        _requirePq(owner, SET_GUARDIANS, abi.encode(guardians_, threshold_, delay_), deadline, ownerSig);
        for (uint256 i; i < _guardians.length; ++i) {
            isGuardian[_guardians[i]] = false;
        }
        delete _guardians;
        _setGuardians(guardians_, threshold_, delay_);
    }

    // ------------------------------------------------------------- internal

    function _nextEpoch() internal {
        delete pending;
        epoch += 1;
    }

    function _setGuardians(address[] memory gs, uint8 t, uint64 d) internal {
        if (gs.length > MAX_GUARDIANS) revert TooManyGuardians(gs.length);
        if (t == 0 || t > gs.length) revert BadThreshold(t, gs.length);
        if (d < MIN_DELAY || d > MAX_DELAY) revert BadDelay(d);
        for (uint256 i; i < gs.length; ++i) {
            address g = gs[i];
            if (g == address(0)) revert ZeroAddress();
            if (isGuardian[g]) revert DuplicateGuardian(g);
            isGuardian[g] = true;
            _guardians.push(g);
        }
        threshold = t;
        delay = d;
        emit GuardiansChanged(gs, t, d);
    }
}
