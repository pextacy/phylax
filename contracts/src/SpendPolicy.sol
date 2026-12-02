// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title SpendPolicy
/// @notice The limit maths of an agent spending session, as a pure library:
/// per-transaction cap, per-period cap with rolling period reset, expiry and a
/// transaction budget, plus the (agent, epoch, target, selector) permission key.
///
/// Usage pattern (checks, then effects), as in WardenAccount:
///   v = SpendPolicy.tryCheckTx(limits, state, value, now);        // expiry, budget, per-tx cap
///   ... caller checks its own permissions ...
///   (v, state) = SpendPolicy.tryConsume(limits, state, value, now); // period reset, period cap, count
/// The functions never revert: they return a Violation, and the caller reverts with
/// its own typed errors.
library SpendPolicy {
    /// The limits of one session.
    struct Limits {
        uint128 perTxCap; // max value (wei) of one spend
        uint128 periodCap; // max total value (wei) per period
        uint64 period; // period length in seconds
        uint64 expiry; // unix seconds after which the session is dead
        uint32 maxTxs; // max number of spends in the whole session
    }

    /// The mutable counters of one session.
    struct State {
        uint128 spentInPeriod;
        uint64 periodStart;
        uint32 txCount;
    }

    /// Which limit a spend would break.
    enum Violation {
        None,
        Expired,
        TxBudget,
        PerTxCap,
        PeriodCap
    }

    // ------------------------------------------------------------ limits

    /// Whether `l` is a sane set of limits at time `nowTs`.
    function isValid(Limits memory l, uint256 nowTs) internal pure returns (bool) {
        return l.perTxCap != 0 && l.periodCap >= l.perTxCap && l.period != 0 && l.expiry > nowTs && l.maxTxs != 0;
    }

    // ------------------------------------------------------------ periods

    /// Whether the period that began at `st.periodStart` is over at `nowTs`.
    function periodElapsed(Limits memory l, State memory st, uint256 nowTs) internal pure returns (bool) {
        return nowTs >= uint256(st.periodStart) + l.period;
    }

    /// Amount spent in the current period as seen at `nowTs` (0 once the period rolled).
    function spentNow(Limits memory l, State memory st, uint256 nowTs) internal pure returns (uint128) {
        return periodElapsed(l, st, nowTs) ? 0 : st.spentInPeriod;
    }

    /// What one spend could still move at `nowTs`, ignoring pause/active flags
    /// (those belong to the caller). Returns zeros once expired.
    function remaining(Limits memory l, State memory st, uint256 nowTs)
        internal
        pure
        returns (uint256 perTx, uint256 inPeriod, uint256 txs)
    {
        if (nowTs > l.expiry) return (0, 0, 0);
        uint128 spent = spentNow(l, st, nowTs);
        inPeriod = spent >= l.periodCap ? 0 : l.periodCap - spent;
        perTx = l.perTxCap < inPeriod ? l.perTxCap : inPeriod;
        txs = st.txCount >= l.maxTxs ? 0 : l.maxTxs - st.txCount;
    }

    // ------------------------------------------------------------ checks
    //
    // Two flavours of each check: `try*` returns a `Violation` code and never
    // reverts (so a contract can revert with its own, ABI-declared errors), and
    // the plain variant reverts with this library's typed errors.

    /// Stateless per-transaction checks: expiry, tx budget, per-tx cap (in that order).
    function tryCheckTx(Limits memory l, State memory st, uint256 value, uint256 nowTs)
        internal
        pure
        returns (Violation)
    {
        if (nowTs > l.expiry) return Violation.Expired;
        if (st.txCount >= l.maxTxs) return Violation.TxBudget;
        if (value > l.perTxCap) return Violation.PerTxCap;
        return Violation.None;
    }

    /// Apply a spend of `value` at `nowTs`: roll the period if it elapsed, enforce
    /// the period cap, then count the spend. Does not re-run `tryCheckTx`.
    /// On `Violation.PeriodCap`, `next` holds the (possibly rolled) counters
    /// before the spend, so `next.spentInPeriod` is the amount already spent.
    function tryConsume(Limits memory l, State memory st, uint256 value, uint256 nowTs)
        internal
        pure
        returns (Violation v, State memory next)
    {
        next = State({spentInPeriod: st.spentInPeriod, periodStart: st.periodStart, txCount: st.txCount});
        if (periodElapsed(l, st, nowTs)) {
            // forge-lint: disable-next-line(unsafe-typecast)
            next.periodStart = uint64(nowTs);
            next.spentInPeriod = 0;
        }
        uint128 spent = next.spentInPeriod;
        if (uint256(spent) + value > l.periodCap) return (Violation.PeriodCap, next);
        // value + spent <= periodCap, a uint128: the cast cannot truncate
        // forge-lint: disable-next-line(unsafe-typecast)
        next.spentInPeriod = spent + uint128(value);
        next.txCount = st.txCount + 1;
    }

    // ------------------------------------------------------------ owner-approved spends

    /// `spent + amount`, clamped to `cap` (never below `spent`). Used to count an
    /// owner-approved spend that is allowed to exceed the cap: the counter shows the
    /// period as fully used instead of overflowing past the cap, so later ordinary
    /// spends in the same period are refused.
    function saturatingAdd(uint128 spent, uint256 amount, uint128 cap) internal pure returns (uint128) {
        if (spent >= cap) return spent;
        // compare before adding: `amount` may be up to 2^256-1
        if (amount > cap - spent) return cap;
        // amount <= cap - spent: the sum fits under cap, a uint128
        // forge-lint: disable-next-line(unsafe-typecast)
        return spent + uint128(amount);
    }

    /// Count an owner-approved spend of `value` at `nowTs`: roll the period if it
    /// elapsed, add `value` to the period total saturating at `periodCap`, and count
    /// the transaction. No cap is enforced (the owner signed this exact call); the
    /// caller still runs `tryCheckTx` with value 0 for expiry and the tx budget.
    function consumeApproved(Limits memory l, State memory st, uint256 value, uint256 nowTs)
        internal
        pure
        returns (State memory next)
    {
        next = State({spentInPeriod: st.spentInPeriod, periodStart: st.periodStart, txCount: st.txCount});
        if (periodElapsed(l, st, nowTs)) {
            // forge-lint: disable-next-line(unsafe-typecast)
            next.periodStart = uint64(nowTs);
            next.spentInPeriod = 0;
        }
        next.spentInPeriod = saturatingAdd(next.spentInPeriod, value, l.periodCap);
        next.txCount = st.txCount + 1;
    }

    // ------------------------------------------------------------ side counters
    //
    // Token caps and per-target caps keep their own running totals that share the
    // session's period: a counter is only meaningful while it was written in the
    // same session (epoch) and the same period (periodStart). Anything else reads 0,
    // so the counters roll over together with the session's own period.

    /// A per-period running total tied to one session period.
    struct Counter {
        uint128 spent;
        uint64 periodStart;
        uint32 epoch;
    }

    /// Amount already counted in the session period (`epoch`, `periodStart`).
    function counterSpent(Counter memory c, uint32 epoch, uint64 periodStart) internal pure returns (uint128) {
        return (c.epoch == epoch && c.periodStart == periodStart) ? c.spent : 0;
    }

    /// Whether `spent + amount` fits under `cap`, and the new total if it does.
    function tryAdd(uint128 spent, uint256 amount, uint128 cap) internal pure returns (bool ok, uint128 next) {
        // compare before adding: `amount` may be up to 2^256-1
        if (spent > cap || amount > cap - spent) return (false, spent);
        // amount <= cap - spent: the sum fits under cap, a uint128
        // forge-lint: disable-next-line(unsafe-typecast)
        return (true, spent + uint128(amount));
    }

    // ------------------------------------------------------------ ERC-20 calldata

    /// ERC-20 operations whose amount counts against a token limit.
    enum TokenOp {
        None, // not a spending selector: only the allow-list applies
        Transfer, // transfer(address,uint256)
        Approve, // approve(address,uint256)
        TransferFrom, // transferFrom(address,address,uint256)
        IncreaseAllowance, // increaseAllowance(address,uint256) (OpenZeppelin extension)
        Malformed // a spending selector with calldata too short to hold the amount
    }

    bytes4 internal constant ERC20_TRANSFER = 0xa9059cbb;
    bytes4 internal constant ERC20_APPROVE = 0x095ea7b3;
    bytes4 internal constant ERC20_TRANSFER_FROM = 0x23b872dd;
    bytes4 internal constant ERC20_INCREASE_ALLOWANCE = 0x39509351;

    /// Classify ERC-20 calldata and extract the token amount it moves or approves.
    /// The amount is read from its ABI position (the last static word of the
    /// signature); trailing bytes are ignored, as the token itself would.
    function tokenSpend(bytes calldata data) internal pure returns (TokenOp op, uint256 amount) {
        if (data.length < 4) return (TokenOp.None, 0);
        bytes4 sel = bytes4(data[:4]);
        uint256 end;
        if (sel == ERC20_TRANSFER) {
            (op, end) = (TokenOp.Transfer, 68);
        } else if (sel == ERC20_APPROVE) {
            (op, end) = (TokenOp.Approve, 68);
        } else if (sel == ERC20_INCREASE_ALLOWANCE) {
            (op, end) = (TokenOp.IncreaseAllowance, 68);
        } else if (sel == ERC20_TRANSFER_FROM) {
            (op, end) = (TokenOp.TransferFrom, 100);
        } else {
            return (TokenOp.None, 0);
        }
        if (data.length < end) return (TokenOp.Malformed, 0);
        amount = uint256(bytes32(data[end - 32:end]));
    }

    // ------------------------------------------------------------ permissions

    /// Storage key of one allowed (target, selector) pair of `agent` in session `epoch`.
    /// `selector == 0` stands for a plain value transfer (empty calldata).
    function permKey(address agent, uint32 epoch, address target, bytes4 selector) internal pure returns (bytes32) {
        return keccak256(abi.encode(agent, epoch, target, selector));
    }
}
