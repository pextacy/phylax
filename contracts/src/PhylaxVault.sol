// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {PqGuard} from "./PqGuard.sol";

/// @title PhylaxVault
/// @notice An EVM vault where every sensitive action needs a post-quantum approval.
///
/// - Deposits (native QOR and ERC-20 tokens) are open to anyone.
/// - The **owner** (a normal secp256k1 / ECDSA account) may withdraw small amounts,
///   up to `threshold` per transaction and `classicalDailyLimit` per 24 h window,
///   with a classical transaction. Tokens work the same way with a per-token
///   threshold (default 0: tokens never move classically).
/// - Anything above those limits, every guardian rotation, every owner change and
///   every parameter change needs an **ML-DSA-87 signature from the guardian**,
///   verified on chain by QoreChain's `pqcVerify` precompile against the key the
///   guardian registered (and proved) in the chain's PQC key registry. A stolen
///   ECDSA key can move at most `threshold` per transaction and
///   `classicalDailyLimit` per day, and cannot change any rule.
/// - Guardian rotation is time-locked: a new guardian only takes over after
///   `timelock` seconds, and the current guardian can cancel in between.
///
/// More rules:
/// - **Classical daily limit**: a fixed 24 h window that opens at the first
///   classical withdrawal after the previous window expired. Fixed windows are
///   cheap and predictable; the price is that a thief who times the boundary can
///   move at most 2 x `classicalDailyLimit` in a short span (end of one window +
///   start of the next). The guardian can freeze the vault in between.
/// - **Emergency freeze**: while `frozen`, every classical (ECDSA-only) path is
///   closed; PQ-approved paths keep working. Freezing is deliberately asymmetric:
///   the owner may freeze INSTANTLY with ECDSA (`ownerFreeze`), because freezing
///   only removes power from the classical key; a thief holding that key gains
///   nothing by freezing. Unfreezing restores classical power, so it needs the
///   guardian's ML-DSA-87 approval. The guardian may also freeze with PQ.
/// - **Time-locked large withdrawals**: native amounts above `instantPqLimit`, and
///   token amounts above that token's `tokenInstantPqLimit` (default 0: every PQ
///   token withdrawal), cannot be paid instantly; they must be queued with a PQ
///   approval and become executable by anyone after `timelock` seconds. The
///   guardian can cancel a queued withdrawal in between, so a single leaked
///   approval for a large amount leaves a reaction window.
/// - **ERC-20 support** with a non-reentrant, no-bool-tolerant transfer helper.
/// - **Owner rotation**: the guardian can replace a compromised ECDSA owner.
contract PhylaxVault is PqGuard {
    bytes32 public constant ACTION_WITHDRAW = keccak256("vault.withdraw");
    bytes32 public constant ACTION_PROPOSE_GUARDIAN = keccak256("vault.proposeGuardian");
    bytes32 public constant ACTION_CANCEL_GUARDIAN = keccak256("vault.cancelGuardian");
    bytes32 public constant ACTION_SET_PARAMS = keccak256("vault.setParams");
    bytes32 public constant ACTION_SET_CLASSICAL_LIMIT = keccak256("vault.setClassicalLimit");
    bytes32 public constant ACTION_FREEZE = keccak256("vault.freeze");
    bytes32 public constant ACTION_UNFREEZE = keccak256("vault.unfreeze");
    bytes32 public constant ACTION_QUEUE_WITHDRAWAL = keccak256("vault.queueWithdrawal");
    bytes32 public constant ACTION_CANCEL_QUEUED = keccak256("vault.cancelQueued");
    bytes32 public constant ACTION_SET_INSTANT_PQ_LIMIT = keccak256("vault.setInstantPqLimit");
    bytes32 public constant ACTION_WITHDRAW_TOKEN = keccak256("vault.withdrawToken");
    bytes32 public constant ACTION_SET_TOKEN_THRESHOLD = keccak256("vault.setTokenThreshold");
    bytes32 public constant ACTION_SET_OWNER = keccak256("vault.setOwner");
    bytes32 public constant ACTION_QUEUE_TOKEN_WITHDRAWAL = keccak256("vault.queueTokenWithdrawal");
    bytes32 public constant ACTION_SET_TOKEN_INSTANT_LIMIT = keccak256("vault.setTokenInstantPqLimit");

    /// Longest timelock the vault accepts, so a mistake cannot lock rotation forever.
    uint64 public constant MAX_TIMELOCK = 30 days;
    /// Length of one classical spending window.
    uint64 public constant CLASSICAL_WINDOW = 1 days;
    /// The classical daily cap of a token is this multiple of its per-tx threshold.
    uint256 public constant TOKEN_DAILY_MULTIPLIER = 10;

    /// The ECDSA owner. Replaceable by the guardian (`setOwner`).
    address public owner;
    address public guardian;
    uint256 public threshold;
    uint64 public timelock;

    address public pendingGuardian;
    uint64 public pendingGuardianEta;

    bool private _entered;

    /// Max total the owner may withdraw classically within one `CLASSICAL_WINDOW`.
    uint256 public classicalDailyLimit;
    /// Start of the current classical window and what was spent in it (see `classicalUsage`).
    uint64 public classicalWindowStart;
    uint256 public classicalSpent;

    /// While true, every ECDSA-only path is closed.
    bool public frozen;

    /// Largest native amount `withdrawPq` may pay instantly; above it, use the queue.
    uint256 public instantPqLimit;

    enum QueueStatus {
        None,
        Pending,
        Executed,
        Cancelled
    }

    struct QueuedWithdrawal {
        address payable to;
        uint256 amount;
        uint64 eta;
        QueueStatus status;
    }

    /// Number of withdrawals ever queued; ids are 1..queuedCount.
    uint256 public queuedCount;
    mapping(uint256 => QueuedWithdrawal) public queued;

    /// Per-token classical per-tx threshold (0 = the token never moves classically).
    mapping(address => uint256) public tokenThreshold;
    mapping(address => uint64) public tokenWindowStart;
    mapping(address => uint256) public tokenSpent;
    /// Largest amount of a token `withdrawTokenPq` may pay instantly (default 0: always queue).
    mapping(address => uint256) public tokenInstantPqLimit;
    /// The token of queued withdrawal `id` (address(0) for native QOR).
    mapping(uint256 => address) public queuedToken;

    event Deposited(address indexed from, uint256 amount);
    event Withdrawn(address indexed to, uint256 amount, bool pqApproved);
    event GuardianProposed(address indexed current, address indexed proposed, uint64 eta);
    event GuardianCancelled(address indexed proposed);
    event GuardianChanged(address indexed previous, address indexed current);
    event ParamsChanged(uint256 threshold, uint64 timelock);
    event ClassicalLimitChanged(uint256 dailyLimit);
    event Frozen(address indexed by, bool pqApproved);
    event Unfrozen(address indexed by);
    event TokenInstantPqLimitChanged(address indexed token, uint256 limit);
    event TokenWithdrawalQueued(uint256 indexed id, address indexed token, address indexed to, uint256 amount, uint64 eta);
    event InstantPqLimitChanged(uint256 limit);
    event WithdrawalQueued(uint256 indexed id, address indexed to, uint256 amount, uint64 eta);
    event WithdrawalExecuted(uint256 indexed id, address indexed to, uint256 amount);
    event WithdrawalCancelled(uint256 indexed id);
    event TokenDeposited(address indexed token, address indexed from, uint256 amount);
    event TokenWithdrawn(address indexed token, address indexed to, uint256 amount, bool pqApproved);
    event TokenThresholdChanged(address indexed token, uint256 threshold);
    event OwnerChanged(address indexed previous, address indexed current);

    error NotOwner();
    error PqApprovalRequired(uint256 amount, uint256 threshold);
    error InsufficientBalance(uint256 amount, uint256 balance);
    error TransferFailed();
    error Reentrancy();
    error NoPendingGuardian();
    error NotOwnerOrGuardian();
    error TimelockActive(uint64 eta);
    error TimelockTooLong(uint64 timelock);
    error ZeroAddress();

    error ClassicalDailyLimit(uint256 amount, uint256 spent, uint256 limit);
    error VaultFrozen();
    error AlreadyFrozen();
    error NotFrozen();
    error MustQueue(uint256 amount, uint256 limit);
    error UnknownQueued(uint256 id);
    error QueuedNotPending(uint256 id, QueueStatus status);
    error NotAContract(address token);
    error TokenTransferFailed(address token);

    modifier nonReentrant() {
        if (_entered) revert Reentrancy();
        _entered = true;
        _;
        _entered = false;
    }

    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner();
        _;
    }

    modifier notFrozen() {
        if (frozen) revert VaultFrozen();
        _;
    }

    constructor(address owner_, address guardian_, uint256 threshold_, uint64 timelock_) payable {
        if (owner_ == address(0) || guardian_ == address(0)) revert ZeroAddress();
        if (timelock_ > MAX_TIMELOCK) revert TimelockTooLong(timelock_);
        owner = owner_;
        guardian = guardian_;
        threshold = threshold_;
        timelock = timelock_;
        // Default: ten max-size classical withdrawals per day (saturating).
        classicalDailyLimit = threshold_ > type(uint256).max / 10 ? type(uint256).max : threshold_ * 10;
        // Default: native PQ withdrawals are instant until the guardian sets a limit.
        instantPqLimit = type(uint256).max;
        if (msg.value > 0) emit Deposited(msg.sender, msg.value);
        emit GuardianChanged(address(0), guardian_);
        emit ParamsChanged(threshold_, timelock_);
        emit OwnerChanged(address(0), owner_);
        emit ClassicalLimitChanged(classicalDailyLimit);
        emit InstantPqLimitChanged(type(uint256).max);
    }

    receive() external payable {
        emit Deposited(msg.sender, msg.value);
    }

    function deposit() external payable {
        emit Deposited(msg.sender, msg.value);
    }

    // ------------------------------------------------------------ withdrawals

    /// Classical (ECDSA-only) withdrawal by the owner: allowed only up to `threshold`
    /// per transaction and `classicalDailyLimit` per window, and never while frozen.
    function withdraw(address payable to, uint256 amount) external nonReentrant onlyOwner notFrozen {
        if (amount > threshold) revert PqApprovalRequired(amount, threshold);
        (classicalWindowStart, classicalSpent) =
            _spend(classicalWindowStart, classicalSpent, amount, classicalDailyLimit);
        _pay(to, amount, false);
    }

    /// Any amount up to `instantPqLimit`, approved by the guardian's ML-DSA-87
    /// signature. Anyone may submit it. Works while frozen.
    function withdrawPq(address payable to, uint256 amount, uint256 deadline, bytes calldata guardianSig)
        external
        nonReentrant
    {
        if (amount > instantPqLimit) revert MustQueue(amount, instantPqLimit);
        _requirePq(guardian, ACTION_WITHDRAW, abi.encode(to, amount), deadline, guardianSig);
        _pay(to, amount, true);
    }

    /// What the owner has spent classically in the current window, the cap, and
    /// when the window ends (0 when no window is open: the next spend opens one).
    function classicalUsage() external view returns (uint256 spent, uint256 limit, uint64 windowEnds) {
        (spent, windowEnds) = _usage(classicalWindowStart, classicalSpent);
        limit = classicalDailyLimit;
    }

    // ----------------------------------------------------------------- freeze

    /// Instant emergency brake for the owner's ECDSA key. Safe to allow classically:
    /// it only removes classical power (see the contract notes).
    function ownerFreeze() external onlyOwner {
        _freeze(false);
    }

    /// Guardian-approved freeze (e.g. the owner's key is lost and suspected stolen). Signed args: "" (empty).
    function freeze(uint256 deadline, bytes calldata guardianSig) external {
        _requirePq(guardian, ACTION_FREEZE, "", deadline, guardianSig);
        _freeze(true);
    }

    /// Re-open the classical paths. Always needs the guardian's ML-DSA-87 approval. Signed args: "" (empty).
    function unfreeze(uint256 deadline, bytes calldata guardianSig) external {
        if (!frozen) revert NotFrozen();
        _requirePq(guardian, ACTION_UNFREEZE, "", deadline, guardianSig);
        frozen = false;
        emit Unfrozen(guardian);
    }

    // ------------------------------------------------------------------ queue

    /// Queue a (large) native withdrawal with the guardian's approval; anyone can
    /// execute it after `timelock` seconds unless the guardian cancels it first.
    /// Signed args: abi.encode(to, amount).
    function queueWithdrawal(address payable to, uint256 amount, uint256 deadline, bytes calldata guardianSig)
        external
        returns (uint256 id)
    {
        if (to == address(0)) revert ZeroAddress();
        _requirePq(guardian, ACTION_QUEUE_WITHDRAWAL, abi.encode(to, amount), deadline, guardianSig);
        id = ++queuedCount;
        uint64 eta = uint64(block.timestamp) + timelock;
        queued[id] = QueuedWithdrawal({to: to, amount: amount, eta: eta, status: QueueStatus.Pending});
        emit WithdrawalQueued(id, to, amount, eta);
    }

    /// Pay a queued withdrawal once its timelock has passed. Anyone may call.
    /// The status flips to Executed before the transfer, so it can never pay twice.
    function executeQueued(uint256 id) external nonReentrant {
        QueuedWithdrawal storage q = _pending(id);
        if (block.timestamp < q.eta) revert TimelockActive(q.eta);
        q.status = QueueStatus.Executed;
        emit WithdrawalExecuted(id, q.to, q.amount);
        address token = queuedToken[id];
        if (token == address(0)) _pay(q.to, q.amount, true);
        else _sendToken(token, q.to, q.amount, true);
    }

    /// Cancel a pending queued withdrawal. Signed args: abi.encode(id).
    function cancelQueued(uint256 id, uint256 deadline, bytes calldata guardianSig) external {
        QueuedWithdrawal storage q = _pending(id);
        _requirePq(guardian, ACTION_CANCEL_QUEUED, abi.encode(id), deadline, guardianSig);
        q.status = QueueStatus.Cancelled;
        emit WithdrawalCancelled(id);
    }

    // ----------------------------------------------------------------- tokens

    /// Deposit `amount` of an ERC-20 (needs a prior `approve`). Credits what actually
    /// arrived, so fee-on-transfer tokens are reported honestly.
    function depositToken(address token, uint256 amount) external nonReentrant {
        uint256 before = _tokenBalance(token);
        _callToken(token, abi.encodeWithSelector(0x23b872dd, msg.sender, address(this), amount)); // transferFrom
        emit TokenDeposited(token, msg.sender, _tokenBalance(token) - before);
    }

    /// Classical token withdrawal by the owner: up to `tokenThreshold[token]` per
    /// transaction and TOKEN_DAILY_MULTIPLIER x that per window; never while frozen.
    function withdrawToken(address token, address to, uint256 amount) external nonReentrant onlyOwner notFrozen {
        uint256 thr = tokenThreshold[token];
        if (amount > thr) revert PqApprovalRequired(amount, thr);
        (tokenWindowStart[token], tokenSpent[token]) =
            _spend(tokenWindowStart[token], tokenSpent[token], amount, _tokenDailyLimit(thr));
        _sendToken(token, to, amount, false);
    }

    /// A token amount up to `tokenInstantPqLimit[token]`, approved by the guardian, paid at once.
    /// Signed args: abi.encode(token, to, amount).
    function withdrawTokenPq(address token, address to, uint256 amount, uint256 deadline, bytes calldata guardianSig)
        external
        nonReentrant
    {
        uint256 limit = tokenInstantPqLimit[token];
        if (amount > limit) revert MustQueue(amount, limit);
        _requirePq(guardian, ACTION_WITHDRAW_TOKEN, abi.encode(token, to, amount), deadline, guardianSig);
        _sendToken(token, to, amount, true);
    }

    /// Queue a token withdrawal with the guardian's approval; executable by anyone
    /// (executeQueued) after `timelock` unless cancelled. Signed args: abi.encode(token, to, amount).
    function queueTokenWithdrawal(address token, address payable to, uint256 amount, uint256 deadline, bytes calldata guardianSig)
        external
        returns (uint256 id)
    {
        if (to == address(0) || token == address(0)) revert ZeroAddress();
        _requirePq(guardian, ACTION_QUEUE_TOKEN_WITHDRAWAL, abi.encode(token, to, amount), deadline, guardianSig);
        id = ++queuedCount;
        uint64 eta = uint64(block.timestamp) + timelock;
        queued[id] = QueuedWithdrawal({to: to, amount: amount, eta: eta, status: QueueStatus.Pending});
        queuedToken[id] = token;
        emit TokenWithdrawalQueued(id, token, to, amount, eta);
    }

    /// Set a token's instant PQ limit. Signed args: abi.encode(token, limit).
    function setTokenInstantPqLimit(address token, uint256 limit, uint256 deadline, bytes calldata guardianSig) external {
        _requirePq(guardian, ACTION_SET_TOKEN_INSTANT_LIMIT, abi.encode(token, limit), deadline, guardianSig);
        tokenInstantPqLimit[token] = limit;
        emit TokenInstantPqLimitChanged(token, limit);
    }

    /// Classical usage of `token` in its current window: (spent, daily limit, window end or 0).
    function tokenUsage(address token) external view returns (uint256 spent, uint256 limit, uint64 windowEnds) {
        (spent, windowEnds) = _usage(tokenWindowStart[token], tokenSpent[token]);
        limit = _tokenDailyLimit(tokenThreshold[token]);
    }

    // --------------------------------------------------------------- guardian

    /// Start a guardian rotation. The new guardian must already hold a registered,
    /// proven ML-DSA-87 key, and takes over after `timelock` seconds.
    function proposeGuardian(address newGuardian, uint256 deadline, bytes calldata guardianSig) external {
        if (newGuardian == address(0)) revert ZeroAddress();
        _requirePq(guardian, ACTION_PROPOSE_GUARDIAN, abi.encode(newGuardian), deadline, guardianSig);
        _pqKey(newGuardian);
        if (pendingGuardian != address(0)) emit GuardianCancelled(pendingGuardian); // replaced
        pendingGuardian = newGuardian;
        pendingGuardianEta = uint64(block.timestamp) + timelock;
        emit GuardianProposed(guardian, newGuardian, pendingGuardianEta);
    }

    function cancelGuardian(uint256 deadline, bytes calldata guardianSig) external {
        address p = pendingGuardian;
        if (p == address(0)) revert NoPendingGuardian();
        _requirePq(guardian, ACTION_CANCEL_GUARDIAN, abi.encode(p), deadline, guardianSig);
        delete pendingGuardian;
        delete pendingGuardianEta;
        emit GuardianCancelled(p);
    }

    /// Finalise a rotation once its timelock has passed. The rotation itself was
    /// approved with the guardian's ML-DSA-87 signature; only the owner, the current
    /// guardian or the incoming guardian may finalise it (QCAI stage 1, finding 1).
    function activateGuardian() external {
        address p = pendingGuardian;
        if (p == address(0)) revert NoPendingGuardian();
        if (msg.sender != owner && msg.sender != guardian && msg.sender != p) revert NotOwnerOrGuardian();
        if (block.timestamp < pendingGuardianEta) revert TimelockActive(pendingGuardianEta);
        // A guardian without a live key would lock every PQ path (and, while frozen, the vault).
        _pqKey(p);
        emit GuardianChanged(guardian, p);
        guardian = p;
        delete pendingGuardian;
        delete pendingGuardianEta;
    }

    /// Replace the ECDSA owner (e.g. its key leaked). Takes effect immediately:
    /// the old key loses every classical power in the same block. Signed args: abi.encode(newOwner).
    function setOwner(address newOwner, uint256 deadline, bytes calldata guardianSig) external {
        if (newOwner == address(0)) revert ZeroAddress();
        _requirePq(guardian, ACTION_SET_OWNER, abi.encode(newOwner), deadline, guardianSig);
        emit OwnerChanged(owner, newOwner);
        owner = newOwner;
    }

    // ----------------------------------------------------------------- params

    function setParams(uint256 newThreshold, uint64 newTimelock, uint256 deadline, bytes calldata guardianSig)
        external
    {
        if (newTimelock > MAX_TIMELOCK) revert TimelockTooLong(newTimelock);
        _requirePq(guardian, ACTION_SET_PARAMS, abi.encode(newThreshold, newTimelock), deadline, guardianSig);
        threshold = newThreshold;
        timelock = newTimelock;
        emit ParamsChanged(newThreshold, newTimelock);
    }

    /// Set the classical daily cap. Signed args: abi.encode(dailyLimit). Spending
    /// already recorded in the current window still counts against the new cap.
    function setClassicalLimit(uint256 dailyLimit, uint256 deadline, bytes calldata guardianSig) external {
        _requirePq(guardian, ACTION_SET_CLASSICAL_LIMIT, abi.encode(dailyLimit), deadline, guardianSig);
        classicalDailyLimit = dailyLimit;
        emit ClassicalLimitChanged(dailyLimit);
    }

    /// Set the largest instant PQ withdrawal. Signed args: abi.encode(limit).
    function setInstantPqLimit(uint256 limit, uint256 deadline, bytes calldata guardianSig) external {
        _requirePq(guardian, ACTION_SET_INSTANT_PQ_LIMIT, abi.encode(limit), deadline, guardianSig);
        instantPqLimit = limit;
        emit InstantPqLimitChanged(limit);
    }

    /// Set a token's classical per-tx threshold. Signed args: abi.encode(token, amount).
    function setTokenThreshold(address token, uint256 amount, uint256 deadline, bytes calldata guardianSig) external {
        _requirePq(guardian, ACTION_SET_TOKEN_THRESHOLD, abi.encode(token, amount), deadline, guardianSig);
        tokenThreshold[token] = amount;
        emit TokenThresholdChanged(token, amount);
    }

    // --------------------------------------------------------------- internal

    function _pay(address payable to, uint256 amount, bool pq) private {
        if (to == address(0)) revert ZeroAddress();
        if (amount > address(this).balance) revert InsufficientBalance(amount, address(this).balance);
        emit Withdrawn(to, amount, pq);
        (bool ok,) = to.call{value: amount}("");
        if (!ok) revert TransferFailed();
    }

    function _freeze(bool pq) private {
        if (frozen) revert AlreadyFrozen();
        frozen = true;
        emit Frozen(pq ? guardian : msg.sender, pq);
    }

    function _pending(uint256 id) private view returns (QueuedWithdrawal storage q) {
        q = queued[id];
        if (q.status == QueueStatus.None) revert UnknownQueued(id);
        if (q.status != QueueStatus.Pending) revert QueuedNotPending(id, q.status);
    }

    /// Fixed-window accounting: a window opens at the first spend after the previous
    /// one expired and lasts CLASSICAL_WINDOW. Returns the updated (start, spent).
    function _spend(uint64 start, uint256 spent, uint256 amount, uint256 limit)
        private
        view
        returns (uint64, uint256)
    {
        if (start == 0 || block.timestamp >= uint256(start) + CLASSICAL_WINDOW) {
            start = uint64(block.timestamp);
            spent = 0;
        }
        // `spent <= limit` held when recorded, but the limit may have been lowered since.
        if (amount > limit || spent > limit - amount) revert ClassicalDailyLimit(amount, spent, limit);
        return (start, spent + amount);
    }

    function _usage(uint64 start, uint256 spent) private view returns (uint256, uint64) {
        if (start == 0 || block.timestamp >= uint256(start) + CLASSICAL_WINDOW) return (0, 0);
        return (spent, start + CLASSICAL_WINDOW);
    }

    function _tokenDailyLimit(uint256 thr) private pure returns (uint256) {
        return thr > type(uint256).max / TOKEN_DAILY_MULTIPLIER ? type(uint256).max : thr * TOKEN_DAILY_MULTIPLIER;
    }

    function _sendToken(address token, address to, uint256 amount, bool pq) private {
        if (to == address(0)) revert ZeroAddress();
        emit TokenWithdrawn(token, to, amount, pq);
        _callToken(token, abi.encodeWithSelector(0xa9059cbb, to, amount)); // transfer
    }

    /// Call an ERC-20 and accept both standard (returns true) and legacy
    /// (returns nothing) tokens. A call to an address without code would
    /// "succeed" silently, so that is refused.
    function _callToken(address token, bytes memory data) private {
        if (token.code.length == 0) revert NotAContract(token);
        (bool ok, bytes memory ret) = token.call(data);
        if (!ok || (ret.length != 0 && (ret.length < 32 || !abi.decode(ret, (bool))))) {
            revert TokenTransferFailed(token);
        }
    }

    function _tokenBalance(address token) private view returns (uint256) {
        if (token.code.length == 0) revert NotAContract(token);
        (bool ok, bytes memory ret) = token.staticcall(abi.encodeWithSelector(0x70a08231, address(this))); // balanceOf
        if (!ok || ret.length < 32) revert TokenTransferFailed(token);
        return abi.decode(ret, (uint256));
    }
}
