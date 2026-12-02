// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {PqGuard} from "./PqGuard.sol";
import {SpendPolicy} from "./SpendPolicy.sol";

/// @title WardenAccount
/// @notice A smart account an AI agent spends from, under rules the chain enforces.
///
/// - The **owner** is a QoreChain account with a registered ML-DSA-87 key. Every
///   owner action (open a session, revoke it, pause, resume, withdraw, set token or
///   target caps, approve one call, hand the account to a new owner) needs the
///   owner's ML-DSA-87 signature, checked on chain by `pqcVerify`. A stolen
///   secp256k1 key of the owner can do nothing here.
/// - The **agent** gets a session: its own QoreChain account (which must hold a
///   registered, proven ML-DSA-87 key when the session opens) plus limits: per-transaction cap, per-period cap, period length, expiry, a
///   transaction budget, a target allow-list and a function-selector allow-list.
///   Optional extras: ERC-20 caps per token and native-value caps per target.
/// - The agent can only call `execute`, `executeBatch` (the same checks per call,
///   all-or-nothing) and `executeApproved` (one exact call the owner PQ-approved).
///   Anything outside its limits reverts on chain with a typed reason, no matter
///   what the agent's LLM was told. The agent's own calls are authenticated by its
///   EVM transaction (secp256k1, inside a hybrid-opened scoped window), not by a PQ
///   signature per call: a stolen agent key is bounded by these limits, and the
///   owner's PQ key can revoke the session or pause the account at any time.
/// - Ownership can move to another PQ-keyed account, but only through a
///   PQ-signed proposal plus a public `OWNER_TIMELOCK` delay, during which the
///   current owner can cancel.
contract WardenAccount is PqGuard {
    bytes32 public constant ACTION_CREATE_SESSION = keccak256("warden.createSession");
    bytes32 public constant ACTION_REVOKE_SESSION = keccak256("warden.revokeSession");
    bytes32 public constant ACTION_PAUSE = keccak256("warden.pause");
    bytes32 public constant ACTION_RESUME = keccak256("warden.resume");
    bytes32 public constant ACTION_WITHDRAW = keccak256("warden.withdraw");
    /// args: abi.encode(agent, target, value, dataHash, validUntil)
    bytes32 public constant ACTION_APPROVE_CALL = keccak256("warden.approveCall");
    /// args: abi.encode(approvalId)
    bytes32 public constant ACTION_REVOKE_APPROVAL = keccak256("warden.revokeApproval");
    /// args: abi.encode(agent, token, perTxCap, periodCap)   (uint128 caps)
    bytes32 public constant ACTION_SET_TOKEN_LIMIT = keccak256("warden.setTokenLimit");
    /// args: abi.encode(agent, target, perPeriodCap)          (uint128 cap)
    bytes32 public constant ACTION_SET_TARGET_CAP = keccak256("warden.setTargetCap");
    /// args: abi.encode(newOwner)
    bytes32 public constant ACTION_PROPOSE_OWNER = keccak256("warden.proposeOwner");
    /// args: abi.encode(pendingOwner)
    bytes32 public constant ACTION_CANCEL_OWNER = keccak256("warden.cancelOwner");

    /// Delay between an owner proposal and the moment anyone may finalise it.
    uint64 public constant OWNER_TIMELOCK = 2 days;

    /// The limits of one agent session.
    struct Limits {
        uint128 perTxCap; // max value (wei) of one execute
        uint128 periodCap; // max total value (wei) per period
        uint64 period; // period length in seconds (e.g. 86400)
        uint64 expiry; // unix seconds after which the session is dead
        uint32 maxTxs; // max number of executes in the whole session
    }

    /// One allowed (target, selector) pair. `selector == 0` allows a plain value
    /// transfer to `target` (empty calldata).
    struct Permission {
        address target;
        bytes4 selector;
    }

    struct Session {
        Limits limits;
        uint128 spentInPeriod;
        uint64 periodStart;
        uint32 txCount;
        uint32 epoch; // bumps on every create/revoke: old permissions die with it
        bool active;
    }

    /// One call of an `executeBatch`.
    struct Call {
        address target;
        uint256 value;
        bytes data;
    }

    /// ERC-20 caps of one (agent, token). `periodCap == 0` means "no limit configured".
    struct TokenLimit {
        uint128 perTxCap;
        uint128 periodCap;
    }

    /// One owner-approved call. `used` is true once executed or revoked.
    struct Approval {
        address agent;
        uint64 validUntil;
        uint32 epoch; // session epoch at approval time: revoking the session kills it
        bool used;
        address target;
        uint256 value;
        bytes32 dataHash;
    }

    /// Current owner. Storage (not immutable) so it can move via the timelocked flow.
    address public owner;
    bool public paused;
    /// Proposed next owner (zero when none) and when it may be accepted.
    address public pendingOwner;
    uint64 public pendingOwnerEta;

    mapping(address agent => Session) internal _sessions;
    /// keccak256(agent, epoch, target, selector) => allowed
    mapping(bytes32 => bool) internal _allowed;

    mapping(bytes32 approvalId => Approval) internal _approvals;
    mapping(address agent => mapping(address token => TokenLimit)) internal _tokenLimits;
    mapping(address agent => mapping(address token => SpendPolicy.Counter)) internal _tokenSpent;
    mapping(address agent => mapping(address target => uint128)) internal _targetCaps;
    mapping(address agent => mapping(address target => SpendPolicy.Counter)) internal _targetSpent;

    event Deposited(address indexed from, uint256 amount);
    event SessionCreated(address indexed agent, uint32 epoch, Limits limits, Permission[] permissions);
    event SessionRevoked(address indexed agent, uint32 epoch);
    event Executed(
        address indexed agent,
        address indexed target,
        uint256 value,
        bytes4 selector,
        string memo,
        uint128 spentInPeriod,
        uint32 txCount
    );
    event Paused(address indexed by);
    event Resumed(address indexed by);
    event OwnerWithdrawal(address indexed to, uint256 amount);

    event CallApproved(
        bytes32 indexed approvalId,
        address indexed agent,
        address indexed target,
        uint256 value,
        bytes32 dataHash,
        uint64 validUntil
    );
    event ApprovedCallExecuted(
        bytes32 indexed approvalId, address indexed agent, address target, uint256 value, string memo
    );
    event ApprovalRevoked(bytes32 indexed approvalId);
    event TokenLimitSet(address indexed agent, address indexed token, uint128 perTxCap, uint128 periodCap);
    event TargetCapSet(address indexed agent, address indexed target, uint128 perPeriodCap);
    event BatchExecuted(address indexed agent, uint256 calls, string memo);
    event OwnerProposed(address indexed currentOwner, address indexed newOwner, uint64 eta);
    event OwnerChanged(address indexed previousOwner, address indexed newOwner);
    event OwnerProposalCancelled(address indexed newOwner);

    error AccountPaused();
    error NoActiveSession(address agent);
    error SessionExpired(uint64 expiry);
    error TxBudgetExhausted(uint32 maxTxs);
    error OverPerTxCap(uint256 value, uint128 cap);
    error OverPeriodCap(uint256 value, uint128 spent, uint128 cap);
    error TargetNotAllowed(address target);
    error SelectorNotAllowed(address target, bytes4 selector);
    error BadCalldata();
    error SpenderNotAllowed(address spender);
    error CallFailed(bytes returndata);
    error InvalidLimits();
    error TransferFailed();

    error UnknownApproval(bytes32 approvalId);
    error ApprovalUsed(bytes32 approvalId);
    error ApprovalExpired(bytes32 approvalId, uint64 validUntil);
    error ApprovalMismatch(bytes32 approvalId);
    error NotApprovedAgent(bytes32 approvalId, address caller);
    error ApprovalSessionChanged(bytes32 approvalId);
    error OverTokenPerTxCap(address token, uint256 amount, uint128 cap);
    error OverTokenPeriodCap(address token, uint256 amount, uint128 spent, uint128 cap);
    error OverTargetCap(address target, uint256 value, uint128 spent, uint128 cap);
    error EmptyBatch();
    error InvalidOwner(address newOwner);
    error NoPendingOwner();
    error OwnerTimelockActive(uint64 eta);

    constructor(address owner_) payable {
        owner = owner_;
        if (msg.value > 0) emit Deposited(msg.sender, msg.value);
    }

    receive() external payable {
        emit Deposited(msg.sender, msg.value);
    }

    // ---------------------------------------------------------------- views

    function session(address agent) external view returns (Session memory) {
        return _sessions[agent];
    }

    function isAllowed(address agent, address target, bytes4 selector) public view returns (bool) {
        return _allowed[_permKey(agent, _sessions[agent].epoch, target, selector)];
    }

    /// What the agent could still spend right now in one call (0 when it can do nothing).
    function remaining(address agent) external view returns (uint256 perTx, uint256 inPeriod, uint256 txs) {
        Session storage s = _sessions[agent];
        if (!s.active || paused) return (0, 0, 0);
        return SpendPolicy.remaining(_policy(s.limits), _state(s), block.timestamp);
    }

    /// ABI encoding of the createSession arguments, as signed by the owner.
    function createSessionArgs(address agent, Limits calldata limits, Permission[] calldata permissions)
        external
        pure
        returns (bytes memory)
    {
        return abi.encode(agent, limits, permissions);
    }

    /// An owner-approved call. All zero for an unknown id.
    function approval(bytes32 approvalId)
        external
        view
        returns (address agent, address target, uint256 value, bytes32 dataHash, uint64 validUntil, bool used)
    {
        Approval storage a = _approvals[approvalId];
        return (a.agent, a.target, a.value, a.dataHash, a.validUntil, a.used);
    }

    /// Whether approval `approvalId` can still be spent now: not used, not expired,
    /// and made in its agent's current, active session (what executeApproved requires,
    /// apart from the account being paused and the session's own expiry and tx budget).
    function approvalLive(bytes32 approvalId) external view returns (bool) {
        Approval storage a = _approvals[approvalId];
        if (a.agent == address(0) || a.used || block.timestamp > a.validUntil) return false;
        Session storage s = _sessions[a.agent];
        return s.active && s.epoch == a.epoch;
    }

    /// The ERC-20 caps of `agent` for `token` and what it has moved in the current
    /// session period. `periodCap == 0` means no limit is configured.
    function tokenLimit(address agent, address token)
        external
        view
        returns (uint128 perTxCap, uint128 periodCap, uint128 spentInPeriod)
    {
        TokenLimit memory tl = _tokenLimits[agent][token];
        return (tl.perTxCap, tl.periodCap, _counterNow(agent, _tokenSpent[agent][token]));
    }

    /// The native-value cap per period of `agent` towards `target` (0 = none) and
    /// what it has sent there in the current session period.
    function targetCap(address agent, address target) external view returns (uint128 perPeriodCap, uint128 spentInPeriod) {
        return (_targetCaps[agent][target], _counterNow(agent, _targetSpent[agent][target]));
    }

    // ---------------------------------------------------------- owner (PQ)

    function createSession(
        address agent,
        Limits calldata limits,
        Permission[] calldata permissions,
        uint256 deadline,
        bytes calldata ownerSig
    ) external {
        _requirePq(owner, ACTION_CREATE_SESSION, abi.encode(agent, limits, permissions), deadline, ownerSig);
        // The session key must itself be post-quantum: a registered, proven ML-DSA-87 key.
        _pqKey(agent);
        if (!SpendPolicy.isValid(_policy(limits), block.timestamp) || permissions.length == 0) {
            revert InvalidLimits();
        }

        Session storage s = _sessions[agent];
        uint32 epoch = s.epoch + 1;
        s.limits = limits;
        s.spentInPeriod = 0;
        s.periodStart = uint64(block.timestamp);
        s.txCount = 0;
        s.epoch = epoch;
        s.active = true;
        for (uint256 i = 0; i < permissions.length; i++) {
            _allowed[_permKey(agent, epoch, permissions[i].target, permissions[i].selector)] = true;
            // only targets the agent may CALL can be token spenders; a value-only payee cannot
            if (permissions[i].selector != bytes4(0)) _allowed[_targetKey(agent, epoch, permissions[i].target)] = true;
        }
        emit SessionCreated(agent, epoch, limits, permissions);
    }

    function revokeSession(address agent, uint256 deadline, bytes calldata ownerSig) external {
        _requirePq(owner, ACTION_REVOKE_SESSION, abi.encode(agent), deadline, ownerSig);
        Session storage s = _sessions[agent];
        if (!s.active) revert NoActiveSession(agent);
        uint32 revoked = s.epoch;
        s.active = false;
        s.epoch = revoked + 1; // every permission and pending approval of the old session is now unreachable
        emit SessionRevoked(agent, revoked);
    }

    /// Emergency stop. Only an ML-DSA-87-signed owner message can trigger it.
    function pause(uint256 deadline, bytes calldata ownerSig) external {
        _requirePq(owner, ACTION_PAUSE, "", deadline, ownerSig);
        paused = true;
        emit Paused(owner);
    }

    function resume(uint256 deadline, bytes calldata ownerSig) external {
        _requirePq(owner, ACTION_RESUME, "", deadline, ownerSig);
        paused = false;
        emit Resumed(owner);
    }

    function withdraw(address payable to, uint256 amount, uint256 deadline, bytes calldata ownerSig) external {
        _requirePq(owner, ACTION_WITHDRAW, abi.encode(to, amount), deadline, ownerSig);
        emit OwnerWithdrawal(to, amount);
        (bool ok,) = to.call{value: amount}("");
        if (!ok) revert TransferFailed();
    }

    /// Cap the ERC-20 amounts `agent` may move with `token` (transfer, approve,
    /// transferFrom, increaseAllowance) per call and per session period.
    /// `perTxCap == periodCap == 0` removes the limit (only the allow-list applies).
    /// Limits are per (agent, token) and outlive session re-creation; the running
    /// total resets with the session's period and on every new session.
    function setTokenLimit(
        address agent,
        address token,
        uint128 perTxCap,
        uint128 periodCap,
        uint256 deadline,
        bytes calldata ownerSig
    ) external {
        _requirePq(owner, ACTION_SET_TOKEN_LIMIT, abi.encode(agent, token, perTxCap, periodCap), deadline, ownerSig);
        bool clear = perTxCap == 0 && periodCap == 0;
        if (!clear && (perTxCap == 0 || periodCap < perTxCap)) revert InvalidLimits();
        _tokenLimits[agent][token] = TokenLimit({perTxCap: perTxCap, periodCap: periodCap});
        emit TokenLimitSet(agent, token, perTxCap, periodCap);
    }

    /// Cap the native value `agent` may send to `target` per session period, on top
    /// of the session's own caps. `perPeriodCap == 0` removes the cap.
    function setTargetCap(address agent, address target, uint128 perPeriodCap, uint256 deadline, bytes calldata ownerSig)
        external
    {
        _requirePq(owner, ACTION_SET_TARGET_CAP, abi.encode(agent, target, perPeriodCap), deadline, ownerSig);
        _targetCaps[agent][target] = perPeriodCap;
        emit TargetCapSet(agent, target, perPeriodCap);
    }

    /// "Approve once": the owner PQ-signs one exact call (target, value, keccak256(data))
    /// that `agent` may run once with `executeApproved` until `validUntil`, outside the
    /// session's caps and allow-list. The agent needs an active session now, and the
    /// approval dies if that session is revoked or replaced.
    /// approvalId = keccak256(abi.encode(agent, target, value, dataHash, validUntil, ownerNonce))
    /// with the owner's pqNonce before this approval consumed it, so ids never repeat.
    function approveCall(
        address agent,
        address target,
        uint256 value,
        bytes32 dataHash,
        uint64 validUntil,
        uint256 deadline,
        bytes calldata ownerSig
    ) external returns (bytes32 approvalId) {
        address o = owner;
        approvalId = keccak256(abi.encode(agent, target, value, dataHash, validUntil, pqNonce[o]));
        _requirePq(o, ACTION_APPROVE_CALL, abi.encode(agent, target, value, dataHash, validUntil), deadline, ownerSig);
        _storeApproval(approvalId, agent, target, value, dataHash, validUntil);
    }

    /// Cancel an unused approval. Afterwards `approval(id).used` is true.
    function revokeApproval(bytes32 approvalId, uint256 deadline, bytes calldata ownerSig) external {
        _requirePq(owner, ACTION_REVOKE_APPROVAL, abi.encode(approvalId), deadline, ownerSig);
        Approval storage a = _approvals[approvalId];
        if (a.agent == address(0)) revert UnknownApproval(approvalId);
        if (a.used) revert ApprovalUsed(approvalId);
        a.used = true;
        emit ApprovalRevoked(approvalId);
    }

    /// Start handing the account to `newOwner`, which must hold a registered, proven
    /// ML-DSA-87 key (otherwise the account would be frozen). Anyone can finalise
    /// with `acceptOwner` after `OWNER_TIMELOCK`; the current owner can cancel until
    /// then. A new proposal replaces the pending one and restarts the clock.
    function proposeOwner(address newOwner, uint256 deadline, bytes calldata ownerSig) external {
        _requirePq(owner, ACTION_PROPOSE_OWNER, abi.encode(newOwner), deadline, ownerSig);
        if (newOwner == address(0) || newOwner == owner) revert InvalidOwner(newOwner);
        _pqKey(newOwner);
        uint64 eta = uint64(block.timestamp) + OWNER_TIMELOCK;
        pendingOwner = newOwner;
        pendingOwnerEta = eta;
        emit OwnerProposed(owner, newOwner, eta);
    }

    /// Finalise a proposal once its timelock has passed. Callable by anyone: the
    /// decision was already PQ-signed by the owner and publicly visible for 2 days.
    /// The new owner's key is re-checked, in case it was removed meanwhile.
    function acceptOwner() external {
        address next = pendingOwner;
        if (next == address(0)) revert NoPendingOwner();
        uint64 eta = pendingOwnerEta;
        if (block.timestamp < eta) revert OwnerTimelockActive(eta);
        _pqKey(next);
        address previous = owner;
        owner = next;
        pendingOwner = address(0);
        pendingOwnerEta = 0;
        emit OwnerChanged(previous, next);
    }

    /// Drop the pending proposal (signed args: abi.encode(pendingOwner)).
    function cancelOwner(uint256 deadline, bytes calldata ownerSig) external {
        address pending = pendingOwner;
        if (pending == address(0)) revert NoPendingOwner();
        _requirePq(owner, ACTION_CANCEL_OWNER, abi.encode(pending), deadline, ownerSig);
        pendingOwner = address(0);
        pendingOwnerEta = 0;
        emit OwnerProposalCancelled(pending);
    }

    // ---------------------------------------------------------------- agent

    /// The agent's normal path. Every limit is checked here, on chain.
    function execute(address target, uint256 value, bytes calldata data, string calldata memo)
        external
        returns (bytes memory result)
    {
        if (paused) revert AccountPaused();
        return _execute(target, value, data, memo);
    }

    /// Several calls, each through exactly the checks of `execute`, in order, all or
    /// nothing: if any call breaks a limit or fails, the whole batch reverts. Caps
    /// are cumulative across the batch (each call sees the totals of the previous).
    function executeBatch(Call[] calldata calls, string calldata memo) external returns (bytes[] memory results) {
        if (paused) revert AccountPaused();
        if (calls.length == 0) revert EmptyBatch();
        results = new bytes[](calls.length);
        for (uint256 i = 0; i < calls.length; i++) {
            results[i] = _execute(calls[i].target, calls[i].value, calls[i].data, memo);
        }
        emit BatchExecuted(msg.sender, calls.length, memo);
    }

    /// Run the one call the owner approved with `approveCall`. Only the approved
    /// agent, once, before `validUntil`, with exactly the approved target, value and
    /// calldata, while not paused and while the same session is active and unexpired.
    /// It bypasses the per-tx cap, the period cap, token/target caps and the
    /// allow-list (the owner signed this exact call) but still respects the tx
    /// budget, counts one transaction, and adds `value` to the session's (and the
    /// target's) period total, saturating at the cap so the period reads as used up.
    function executeApproved(bytes32 approvalId, address target, uint256 value, bytes calldata data, string calldata memo)
        external
        returns (bytes memory result)
    {
        if (paused) revert AccountPaused();
        Approval storage a = _approvals[approvalId];
        _checkApproval(a, approvalId, target, value, data);
        a.used = true; // effects before the interaction: single use even under reentrancy

        Session storage s = _sessions[msg.sender];
        if (!s.active) revert NoActiveSession(msg.sender);
        if (s.epoch != a.epoch) revert ApprovalSessionChanged(approvalId);
        SpendPolicy.Limits memory l = _policy(s.limits);
        SpendPolicy.State memory st = _state(s);
        // expiry and tx budget only (value 0: the per-tx cap is bypassed)
        SpendPolicy.Violation v = SpendPolicy.tryCheckTx(l, st, 0, block.timestamp);
        if (v != SpendPolicy.Violation.None) _raise(v, l, value, 0);
        st = SpendPolicy.consumeApproved(l, st, value, block.timestamp);
        _writeState(s, st);
        _countTargetApproved(s.epoch, st.periodStart, target, value);
        emit ApprovedCallExecuted(approvalId, msg.sender, target, value, memo);

        bool ok;
        (ok, result) = target.call{value: value}(data);
        if (!ok) revert CallFailed(result);
    }

    // ------------------------------------------------------------- internal

    /// One agent call under every rule (pause is checked by the external entry point).
    /// Order: session, expiry/budget/per-tx cap, allow-list, period cap, target cap,
    /// token caps; all effects are written before the external call.
    function _execute(address target, uint256 value, bytes calldata data, string calldata memo)
        internal
        returns (bytes memory result)
    {
        Session storage s = _sessions[msg.sender];
        if (!s.active) revert NoActiveSession(msg.sender);
        SpendPolicy.Limits memory l = _policy(s.limits);
        SpendPolicy.State memory st = _state(s);
        // expiry, tx budget, per-tx cap
        SpendPolicy.Violation v = SpendPolicy.tryCheckTx(l, st, value, block.timestamp);
        if (v != SpendPolicy.Violation.None) _raise(v, l, value, 0);

        bytes4 selector = _checkPermission(s.epoch, target, data);
        _checkSpender(s.epoch, data);

        // period reset, period cap, tx count; effects before the interaction
        (v, st) = SpendPolicy.tryConsume(l, st, value, block.timestamp);
        if (v != SpendPolicy.Violation.None) _raise(v, l, value, st.spentInPeriod);
        _writeState(s, st);
        _enforceTargetCap(s.epoch, st.periodStart, target, value);
        _enforceTokenLimit(s.epoch, st.periodStart, target, data);
        emit Executed(msg.sender, target, value, selector, memo, st.spentInPeriod, st.txCount);

        bool ok;
        (ok, result) = target.call{value: value}(data);
        if (!ok) revert CallFailed(result);
    }

    /// Native value towards a capped target must fit the target's period cap.
    function _enforceTargetCap(uint32 epoch, uint64 periodStart, address target, uint256 value) internal {
        uint128 cap = _targetCaps[msg.sender][target];
        if (cap == 0 || value == 0) return; // a value-free call is never blocked by a lowered cap
        SpendPolicy.Counter storage c = _targetSpent[msg.sender][target];
        uint128 spent = SpendPolicy.counterSpent(c, epoch, periodStart);
        (bool ok, uint128 next) = SpendPolicy.tryAdd(spent, value, cap);
        if (!ok) revert OverTargetCap(target, value, spent, cap);
        _writeCounter(c, next, epoch, periodStart);
    }

    /// An owner-approved call counts towards a capped target, saturating at the cap.
    function _countTargetApproved(uint32 epoch, uint64 periodStart, address target, uint256 value) internal {
        uint128 cap = _targetCaps[msg.sender][target];
        if (cap == 0) return;
        SpendPolicy.Counter storage c = _targetSpent[msg.sender][target];
        uint128 spent = SpendPolicy.counterSpent(c, epoch, periodStart);
        _writeCounter(c, SpendPolicy.saturatingAdd(spent, value, cap), epoch, periodStart);
    }

    /// ERC-20 spending calldata to a token with a configured limit must fit its caps.
    /// approve(type(uint256).max) exceeds any uint128 cap and is therefore refused.
    /// Approvals count as spending: an allowance is a promise to pay.
    function _enforceTokenLimit(uint32 epoch, uint64 periodStart, address token, bytes calldata data) internal {
        TokenLimit memory tl = _tokenLimits[msg.sender][token];
        if (tl.periodCap == 0) return;
        (SpendPolicy.TokenOp op, uint256 amount) = SpendPolicy.tokenSpend(data);
        if (op == SpendPolicy.TokenOp.None) return;
        if (op == SpendPolicy.TokenOp.Malformed) revert BadCalldata();
        if (amount > tl.perTxCap) revert OverTokenPerTxCap(token, amount, tl.perTxCap);
        SpendPolicy.Counter storage c = _tokenSpent[msg.sender][token];
        uint128 spent = SpendPolicy.counterSpent(c, epoch, periodStart);
        (bool ok, uint128 next) = SpendPolicy.tryAdd(spent, amount, tl.periodCap);
        if (!ok) revert OverTokenPeriodCap(token, amount, spent, tl.periodCap);
        _writeCounter(c, next, epoch, periodStart);
    }

    function _writeCounter(SpendPolicy.Counter storage c, uint128 spent, uint32 epoch, uint64 periodStart) internal {
        c.spent = spent;
        c.epoch = epoch;
        c.periodStart = periodStart;
    }

    /// A side counter's value as the agent would see it now (0 once the period rolled).
    function _counterNow(address agent, SpendPolicy.Counter storage c) internal view returns (uint128) {
        Session storage s = _sessions[agent];
        if (SpendPolicy.periodElapsed(_policy(s.limits), _state(s), block.timestamp)) return 0;
        return SpendPolicy.counterSpent(c, s.epoch, s.periodStart);
    }

    function _storeApproval(
        bytes32 approvalId,
        address agent,
        address target,
        uint256 value,
        bytes32 dataHash,
        uint64 validUntil
    ) internal {
        if (validUntil < block.timestamp) revert ApprovalExpired(approvalId, validUntil);
        Session storage s = _sessions[agent];
        if (!s.active) revert NoActiveSession(agent);
        _approvals[approvalId] = Approval({
            agent: agent,
            validUntil: validUntil,
            epoch: s.epoch,
            used: false,
            target: target,
            value: value,
            dataHash: dataHash
        });
        emit CallApproved(approvalId, agent, target, value, dataHash, validUntil);
    }

    function _checkApproval(
        Approval storage a,
        bytes32 approvalId,
        address target,
        uint256 value,
        bytes calldata data
    ) internal view {
        if (a.agent == address(0)) revert UnknownApproval(approvalId);
        if (a.agent != msg.sender) revert NotApprovedAgent(approvalId, msg.sender);
        if (a.used) revert ApprovalUsed(approvalId);
        if (block.timestamp > a.validUntil) revert ApprovalExpired(approvalId, a.validUntil);
        if (a.target != target || a.value != value || a.dataHash != keccak256(data)) {
            revert ApprovalMismatch(approvalId);
        }
    }

    function _permKey(address agent, uint32 epoch, address target, bytes4 selector) internal pure returns (bytes32) {
        return SpendPolicy.permKey(agent, epoch, target, selector);
    }

    /// Storage key marking `target` as on the allow-list (with any selector) of `agent`'s session `epoch`.
    function _targetKey(address agent, uint32 epoch, address target) internal pure returns (bytes32) {
        return keccak256(abi.encode("warden.target", agent, epoch, target));
    }

    /// A token allowance (or operator approval) survives the session, its caps and a
    /// pause, so the agent may only grant one to a contract it is allowed to CALL in its
    /// current session (one that pulls for this account, such as InvoiceBook), never to
    /// an address it controls. Covers approve, increaseAllowance, the legacy
    /// increaseApproval and setApprovalForAll; the spender is the first argument of each.
    /// (A spender that is the agent's own EIP-7702-delegated address would pass the code
    /// check; QoreChain does not support EIP-7702.)
    function _checkSpender(uint32 epoch, bytes calldata data) internal view {
        if (data.length < 4) return;
        bytes4 sel = bytes4(data[:4]);
        if (sel != 0x095ea7b3 && sel != 0x39509351 && sel != 0xd73dd623 && sel != 0xa22cb465) return;
        // short or dirty arguments could be read differently by a lax token: refuse them
        if (data.length < 68) revert BadCalldata();
        uint256 word = uint256(bytes32(data[4:36]));
        if (word >> 160 != 0) revert BadCalldata();
        address spender = address(uint160(word));
        if (!_allowed[_targetKey(msg.sender, epoch, spender)] || spender.code.length == 0) revert SpenderNotAllowed(spender);
    }

    /// The (target, selector) the agent is calling must be on its current session's allow-list.
    function _checkPermission(uint32 epoch, address target, bytes calldata data)
        internal
        view
        returns (bytes4 selector)
    {
        if (data.length == 0) {
            if (!_allowed[_permKey(msg.sender, epoch, target, bytes4(0))]) revert TargetNotAllowed(target);
        } else {
            if (data.length < 4) revert BadCalldata();
            selector = bytes4(data[:4]);
            // selector 0 is the key of "plain value transfer": calldata may not borrow it
            if (selector == bytes4(0)) revert BadCalldata();
            if (!_allowed[_permKey(msg.sender, epoch, target, selector)]) {
                revert SelectorNotAllowed(target, selector);
            }
        }
    }

    /// Revert with this contract's typed error for a SpendPolicy violation.
    function _raise(SpendPolicy.Violation v, SpendPolicy.Limits memory l, uint256 value, uint128 spent)
        internal
        pure
    {
        if (v == SpendPolicy.Violation.Expired) revert SessionExpired(l.expiry);
        if (v == SpendPolicy.Violation.TxBudget) revert TxBudgetExhausted(l.maxTxs);
        if (v == SpendPolicy.Violation.PerTxCap) revert OverPerTxCap(value, l.perTxCap);
        revert OverPeriodCap(value, spent, l.periodCap);
    }

    function _policy(Limits memory l) internal pure returns (SpendPolicy.Limits memory) {
        return SpendPolicy.Limits({
            perTxCap: l.perTxCap, periodCap: l.periodCap, period: l.period, expiry: l.expiry, maxTxs: l.maxTxs
        });
    }

    function _state(Session storage s) internal view returns (SpendPolicy.State memory) {
        return SpendPolicy.State({spentInPeriod: s.spentInPeriod, periodStart: s.periodStart, txCount: s.txCount});
    }

    function _writeState(Session storage s, SpendPolicy.State memory st) internal {
        s.spentInPeriod = st.spentInPeriod;
        s.periodStart = st.periodStart;
        s.txCount = st.txCount;
    }
}
