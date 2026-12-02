// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {SpendPolicy} from "../src/SpendPolicy.sol";

/// External wrapper around the library's non-reverting forms (what WardenAccount
/// uses), turning a Violation into a typed revert so tests can assert it.
contract SpendPolicyHarness {
    error SessionExpired(uint64 expiry);
    error TxBudgetExhausted(uint32 maxTxs);
    error OverPerTxCap(uint256 value, uint128 cap);
    error OverPeriodCap(uint256 value, uint128 spent, uint128 cap);
    error InvalidLimits();

    function _raise(SpendPolicy.Violation v, SpendPolicy.Limits memory l, uint256 value, uint128 spent) internal pure {
        if (v == SpendPolicy.Violation.None) return;
        if (v == SpendPolicy.Violation.Expired) revert SessionExpired(l.expiry);
        if (v == SpendPolicy.Violation.TxBudget) revert TxBudgetExhausted(l.maxTxs);
        if (v == SpendPolicy.Violation.PerTxCap) revert OverPerTxCap(value, l.perTxCap);
        revert OverPeriodCap(value, spent, l.periodCap);
    }

    function checkTx(SpendPolicy.Limits memory l, SpendPolicy.State memory st, uint256 value, uint256 nowTs) public pure {
        _raise(SpendPolicy.tryCheckTx(l, st, value, nowTs), l, value, 0);
    }

    function consume(SpendPolicy.Limits memory l, SpendPolicy.State memory st, uint256 value, uint256 nowTs)
        public
        pure
        returns (SpendPolicy.State memory next)
    {
        SpendPolicy.Violation v;
        (v, next) = SpendPolicy.tryConsume(l, st, value, nowTs);
        _raise(v, l, value, next.spentInPeriod);
    }

    function check(SpendPolicy.Limits memory l, SpendPolicy.State memory st, uint256 value, uint256 nowTs)
        external
        pure
        returns (SpendPolicy.State memory)
    {
        checkTx(l, st, value, nowTs);
        return consume(l, st, value, nowTs);
    }

    function validate(SpendPolicy.Limits memory l, uint256 nowTs) external pure {
        if (!SpendPolicy.isValid(l, nowTs)) revert InvalidLimits();
    }

    function tokenSpend(bytes calldata data) external pure returns (SpendPolicy.TokenOp, uint256) {
        return SpendPolicy.tokenSpend(data);
    }
}

contract SpendPolicyTest is Test {
    SpendPolicyHarness h;
    uint256 constant T0 = 1_700_000_000;

    function setUp() public {
        h = new SpendPolicyHarness();
    }

    function _l() internal pure returns (SpendPolicy.Limits memory) {
        return SpendPolicy.Limits({perTxCap: 0.5 ether, periodCap: 1.5 ether, period: 1 days, expiry: uint64(T0 + 7 days), maxTxs: 10});
    }

    function _st() internal pure returns (SpendPolicy.State memory) {
        return SpendPolicy.State({spentInPeriod: 0, periodStart: uint64(T0), txCount: 0});
    }

    // ------------------------------------------------------------ validity

    function test_validLimits() public pure {
        assertTrue(SpendPolicy.isValid(_l(), T0));
    }

    function test_invalidLimits() public {
        SpendPolicy.Limits memory l = _l();
        l.perTxCap = 0;
        assertFalse(SpendPolicy.isValid(l, T0));
        l = _l();
        l.periodCap = l.perTxCap - 1;
        assertFalse(SpendPolicy.isValid(l, T0));
        l = _l();
        l.period = 0;
        assertFalse(SpendPolicy.isValid(l, T0));
        l = _l();
        l.expiry = uint64(T0);
        assertFalse(SpendPolicy.isValid(l, T0));
        l = _l();
        l.maxTxs = 0;
        assertFalse(SpendPolicy.isValid(l, T0));
        vm.expectRevert(SpendPolicyHarness.InvalidLimits.selector);
        h.validate(l, T0);
    }

    // ------------------------------------------------------------ checks

    function test_consume_countsSpend() public view {
        SpendPolicy.State memory st = h.check(_l(), _st(), 0.4 ether, T0 + 1);
        assertEq(st.spentInPeriod, 0.4 ether);
        assertEq(st.txCount, 1);
        assertEq(st.periodStart, T0);
    }

    function test_expired() public {
        SpendPolicy.Limits memory l = _l();
        vm.expectRevert(abi.encodeWithSelector(SpendPolicyHarness.SessionExpired.selector, l.expiry));
        h.check(l, _st(), 1, uint256(l.expiry) + 1);
        // exactly at expiry is still alive
        h.check(l, _st(), 1, l.expiry);
    }

    function test_txBudget() public {
        SpendPolicy.State memory st = _st();
        st.txCount = 10;
        vm.expectRevert(abi.encodeWithSelector(SpendPolicyHarness.TxBudgetExhausted.selector, uint32(10)));
        h.check(_l(), st, 1, T0);
    }

    function test_perTxCap() public {
        vm.expectRevert(abi.encodeWithSelector(SpendPolicyHarness.OverPerTxCap.selector, 0.5 ether + 1, uint128(0.5 ether)));
        h.checkTx(_l(), _st(), 0.5 ether + 1, T0);
    }

    function test_periodCap() public {
        SpendPolicy.State memory st = _st();
        st.spentInPeriod = 1.4 ether;
        vm.expectRevert(abi.encodeWithSelector(SpendPolicyHarness.OverPeriodCap.selector, 0.2 ether, uint128(1.4 ether), uint128(1.5 ether)));
        h.consume(_l(), st, 0.2 ether, T0 + 1 days - 1);
        // one second later the period rolls and the same spend fits
        st = h.consume(_l(), st, 0.2 ether, T0 + 1 days);
        assertEq(st.spentInPeriod, 0.2 ether);
        assertEq(st.periodStart, T0 + 1 days);
    }

    function test_tryForms_doNotRevert() public pure {
        SpendPolicy.Limits memory l = _l();
        SpendPolicy.State memory st = _st();
        assertTrue(SpendPolicy.tryCheckTx(l, st, 1 ether, T0) == SpendPolicy.Violation.PerTxCap);
        st.spentInPeriod = 1.5 ether;
        (SpendPolicy.Violation v, SpendPolicy.State memory next) = SpendPolicy.tryConsume(l, st, 1, T0);
        assertTrue(v == SpendPolicy.Violation.PeriodCap);
        assertEq(next.spentInPeriod, 1.5 ether);
        assertEq(next.txCount, 0);
    }

    function test_remaining() public pure {
        SpendPolicy.Limits memory l = _l();
        SpendPolicy.State memory st = _st();
        st.spentInPeriod = 1.2 ether;
        st.txCount = 3;
        (uint256 perTx, uint256 inPeriod, uint256 txs) = SpendPolicy.remaining(l, st, T0 + 10);
        assertEq(inPeriod, 0.3 ether);
        assertEq(perTx, 0.3 ether);
        assertEq(txs, 7);
        (perTx, inPeriod,) = SpendPolicy.remaining(l, st, T0 + 1 days);
        assertEq(inPeriod, 1.5 ether);
        assertEq(perTx, 0.5 ether);
        (perTx, inPeriod, txs) = SpendPolicy.remaining(l, st, uint256(l.expiry) + 1);
        assertEq(perTx + inPeriod + txs, 0);
    }

    function test_permKey() public pure {
        address a = address(0xA);
        address t = address(0xB);
        assertEq(SpendPolicy.permKey(a, 1, t, 0x12345678), keccak256(abi.encode(a, uint32(1), t, bytes4(0x12345678))));
        assertTrue(SpendPolicy.permKey(a, 1, t, 0) != SpendPolicy.permKey(a, 2, t, 0));
    }

    // ------------------------------------------------------------ fuzz

    /// A spend passes the per-tx check iff value <= perTxCap.
    function testFuzz_perTxCap(uint128 perTxCap, uint256 value) public {
        perTxCap = uint128(bound(perTxCap, 1, type(uint128).max));
        SpendPolicy.Limits memory l = _l();
        l.perTxCap = perTxCap;
        if (value > perTxCap) {
            vm.expectRevert(abi.encodeWithSelector(SpendPolicyHarness.OverPerTxCap.selector, value, perTxCap));
        }
        h.checkTx(l, _st(), value, T0);
    }

    /// Within one period, the spend passes iff spent + value <= periodCap, and is added exactly.
    function testFuzz_periodCap(uint128 periodCap, uint128 spent, uint128 value, uint64 dt) public {
        periodCap = uint128(bound(periodCap, 1, type(uint128).max));
        spent = uint128(bound(spent, 0, periodCap));
        SpendPolicy.Limits memory l = _l();
        l.periodCap = periodCap;
        SpendPolicy.State memory st = _st();
        st.spentInPeriod = spent;
        uint256 nowTs = T0 + bound(dt, 0, l.period - 1);
        if (uint256(spent) + value > periodCap) {
            vm.expectRevert(abi.encodeWithSelector(SpendPolicyHarness.OverPeriodCap.selector, uint256(value), spent, periodCap));
            h.consume(l, st, value, nowTs);
        } else {
            SpendPolicy.State memory next = h.consume(l, st, value, nowTs);
            assertEq(next.spentInPeriod, spent + value);
            assertEq(next.periodStart, T0);
            assertEq(next.txCount, 1);
        }
    }

    /// The period resets exactly at periodStart + period, never one second earlier.
    function testFuzz_periodResetBoundary(uint64 period, uint64 start, uint64 dt) public pure {
        period = uint64(bound(period, 1, 365 days));
        start = uint64(bound(start, 1, type(uint32).max));
        dt = uint64(bound(dt, 0, 3 * uint256(period)));
        SpendPolicy.Limits memory l = SpendPolicy.Limits({perTxCap: 10, periodCap: 10, period: period, expiry: type(uint64).max, maxTxs: 1000});
        SpendPolicy.State memory st = SpendPolicy.State({spentInPeriod: 10, periodStart: start, txCount: 0});
        uint256 nowTs = uint256(start) + dt;

        bool rolled = dt >= period;
        assertEq(SpendPolicy.periodElapsed(l, st, nowTs), rolled);
        assertEq(SpendPolicy.spentNow(l, st, nowTs), rolled ? 0 : 10);

        (SpendPolicy.Violation v, SpendPolicy.State memory next) = SpendPolicy.tryConsume(l, st, 1, nowTs);
        if (rolled) {
            assertTrue(v == SpendPolicy.Violation.None);
            assertEq(next.periodStart, nowTs);
            assertEq(next.spentInPeriod, 1);
        } else {
            assertTrue(v == SpendPolicy.Violation.PeriodCap);
            assertEq(next.periodStart, start);
        }
    }

    /// Spending in a loop never exceeds periodCap within a period, nor maxTxs overall.
    function testFuzz_sequenceRespectsCaps(uint256 seed, uint8 n) public pure {
        SpendPolicy.Limits memory l = _l();
        SpendPolicy.State memory st = _st();
        uint256 nowTs = T0;
        uint256 total;
        for (uint256 i = 0; i < bound(n, 1, 40); i++) {
            seed = uint256(keccak256(abi.encode(seed, i)));
            uint256 value = seed % 0.6 ether;
            nowTs += (seed >> 128) % 6 hours;
            if (SpendPolicy.tryCheckTx(l, st, value, nowTs) != SpendPolicy.Violation.None) continue;
            (SpendPolicy.Violation v, SpendPolicy.State memory next) = SpendPolicy.tryConsume(l, st, value, nowTs);
            if (v != SpendPolicy.Violation.None) continue;
            st = next;
            total++;
            assertLe(st.spentInPeriod, l.periodCap);
            assertLe(value, l.perTxCap);
        }
        assertLe(st.txCount, l.maxTxs);
        assertEq(st.txCount, total);
    }

    // ------------------------------------------------------------ v2 helpers

    function test_saturatingAdd() public pure {
        assertEq(SpendPolicy.saturatingAdd(1, 2, 10), 3);
        assertEq(SpendPolicy.saturatingAdd(8, 2, 10), 10);
        assertEq(SpendPolicy.saturatingAdd(8, 5, 10), 10);
        assertEq(SpendPolicy.saturatingAdd(8, type(uint256).max - 7, 10), 10); // no overflow
        assertEq(SpendPolicy.saturatingAdd(12, 1, 10), 12); // never decreases
    }

    function test_tryAdd() public pure {
        (bool ok, uint128 next) = SpendPolicy.tryAdd(4, 6, 10);
        assertTrue(ok);
        assertEq(next, 10);
        (ok, next) = SpendPolicy.tryAdd(4, 7, 10);
        assertFalse(ok);
        assertEq(next, 4);
        (ok,) = SpendPolicy.tryAdd(0, type(uint256).max, type(uint128).max);
        assertFalse(ok);
        (ok,) = SpendPolicy.tryAdd(5, type(uint256).max, 10); // no overflow panic
        assertFalse(ok);
    }

    function test_consumeApproved() public pure {
        SpendPolicy.Limits memory l = _l();
        SpendPolicy.State memory st = _st();
        st.spentInPeriod = 1 ether;
        st.txCount = 2;
        SpendPolicy.State memory next = SpendPolicy.consumeApproved(l, st, 5 ether, T0 + 1);
        assertEq(next.spentInPeriod, 1.5 ether); // saturates at periodCap
        assertEq(next.txCount, 3);
        assertEq(next.periodStart, T0);
        next = SpendPolicy.consumeApproved(l, st, 0.2 ether, T0 + 1 days); // period rolled
        assertEq(next.spentInPeriod, 0.2 ether);
        assertEq(next.periodStart, T0 + 1 days);
    }

    function test_counterSpent() public pure {
        SpendPolicy.Counter memory c = SpendPolicy.Counter({spent: 7, periodStart: uint64(T0), epoch: 3});
        assertEq(SpendPolicy.counterSpent(c, 3, uint64(T0)), 7);
        assertEq(SpendPolicy.counterSpent(c, 4, uint64(T0)), 0); // new session
        assertEq(SpendPolicy.counterSpent(c, 3, uint64(T0 + 1)), 0); // new period
    }

    function test_tokenSpend() public view {
        address to = address(0xBEEF);
        (SpendPolicy.TokenOp op, uint256 amt) = h.tokenSpend(abi.encodeWithSelector(0xa9059cbb, to, 5));
        assertTrue(op == SpendPolicy.TokenOp.Transfer);
        assertEq(amt, 5);
        (op, amt) = h.tokenSpend(abi.encodeWithSelector(0x095ea7b3, to, type(uint256).max));
        assertTrue(op == SpendPolicy.TokenOp.Approve);
        assertEq(amt, type(uint256).max);
        (op, amt) = h.tokenSpend(abi.encodeWithSelector(0x23b872dd, address(1), to, 9));
        assertTrue(op == SpendPolicy.TokenOp.TransferFrom);
        assertEq(amt, 9);
        (op, amt) = h.tokenSpend(abi.encodeWithSelector(0x39509351, to, 11));
        assertTrue(op == SpendPolicy.TokenOp.IncreaseAllowance);
        assertEq(amt, 11);
        // trailing bytes are ignored, the amount stays at its ABI position
        (op, amt) = h.tokenSpend(bytes.concat(abi.encodeWithSelector(0xa9059cbb, to, 5), hex"ffff"));
        assertEq(amt, 5);
        (op,) = h.tokenSpend(abi.encodeWithSelector(0xa9059cbb, to));
        assertTrue(op == SpendPolicy.TokenOp.Malformed);
        (op,) = h.tokenSpend(abi.encodeWithSelector(0x23b872dd, address(1), to));
        assertTrue(op == SpendPolicy.TokenOp.Malformed);
        (op,) = h.tokenSpend(abi.encodeWithSelector(0x12345678, to, 5));
        assertTrue(op == SpendPolicy.TokenOp.None);
        (op,) = h.tokenSpend(hex"a905");
        assertTrue(op == SpendPolicy.TokenOp.None);
    }

    /// tryAdd accepts iff spent + amount <= cap, and never panics.
    function testFuzz_tryAdd(uint128 spent, uint256 amount, uint128 cap) public pure {
        (bool ok, uint128 next) = SpendPolicy.tryAdd(spent, amount, cap);
        bool fits = uint256(spent) <= cap && amount <= uint256(cap) - spent;
        assertEq(ok, fits);
        assertEq(next, fits ? spent + uint128(amount) : spent);
    }

    /// consumeApproved never leaves spentInPeriod above periodCap (from a state at or under it).
    function testFuzz_consumeApprovedSaturates(uint128 spent, uint256 value) public pure {
        SpendPolicy.Limits memory l = _l();
        SpendPolicy.State memory st = _st();
        st.spentInPeriod = uint128(bound(spent, 0, l.periodCap));
        SpendPolicy.State memory next = SpendPolicy.consumeApproved(l, st, value, T0);
        assertLe(next.spentInPeriod, l.periodCap);
        assertGe(next.spentInPeriod, st.spentInPeriod);
        assertEq(next.txCount, 1);
    }
}
