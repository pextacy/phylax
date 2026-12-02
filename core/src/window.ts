/**
 * Awareness of QoreChain's scoped EVM authorisation window.
 *
 * Every EVM transaction must fit inside a live window that was opened by a
 * hybrid-signed (secp256k1 + ML-DSA-87) native message. When it does not, the
 * chain answers with an opaque "invalid parameters". This module reads the
 * window BEFORE a transaction is sent and explains, in one actionable sentence,
 * exactly which bound would be violated (no window, expired, out of
 * transactions, out of value, target not allowed, contract creation through a
 * scoped window). It never opens a window by itself: spending is authorised on
 * purpose, by the owner of the ML-DSA-87 key (QoreChain's design, kept).
 */
import { classifyEvmWindowRejection, type EvmWindow } from "@qorechain/evm/window";
import { NETWORK } from "./config.ts";
import { accountSequence, restFetch, windowStatus, type RestFetch } from "./chain.ts";
import { PhylaxError, WindowError, type WindowProblem } from "./errors.ts";
import type { Identity } from "./identity.ts";
import { toEvmAddress, toQorAddress } from "@qorechain/evm/window";

/** What a planned batch of EVM transactions needs from the window. */
export interface WindowNeeds {
  /** EVM transactions about to be sent (default 1). */
  needTxs?: number;
  /** Contracts/addresses the transactions go to; each must be in a scoped window's allowedTargets. */
  targets?: readonly string[];
  /** A contract creation (refused by any window that lists targets). */
  create?: boolean;
  /** Whether the transactions carry calldata (refused by a native-only window). Default true. */
  calldata?: boolean;
  /**
   * Lower bound of the window value the batch consumes, in uqor (value + gas
   * limit × fee cap). Only a clear shortfall is reported: the real fee cap is
   * at least the base fee, so callers pass gas × base fee as the bound.
   */
  valueUqor?: bigint;
}

const who = (s: string) => (s.length > 20 ? `${s.slice(0, 10)}…${s.slice(-6)}` : s);

/** The CLI command that opens a window covering `needs` (printed in every hint). */
export function windowCommand(name: string | undefined, needs: WindowNeeds = {}): string {
  const txs = Math.max(needs.needTxs ?? 1, 1) + 2;
  const targets = needs.create ? "" : needs.targets?.length ? ` --targets ${needs.targets.join(",")}` : "";
  return `npm run phylax -- window ${name ?? "<name>"} --txs ${txs}${targets}`;
}

/**
 * Pure check of a window against what a batch needs. Returns the problem as a
 * WindowError (not thrown), or null when the window admits the batch.
 */
export function checkWindow(w: EvmWindow, needs: WindowNeeds = {}, account = "this account", name?: string): WindowError | null {
  const needTxs = BigInt(Math.max(needs.needTxs ?? 1, 1));
  const fix = windowCommand(name, needs);
  const err = (p: WindowProblem, msg: string, hint: string) => new WindowError(p, `${msg} (${who(account)})`, { hint });
  if (!w.found) return err("no-window", "no EVM authorisation window is open", `open one with: ${fix}`);
  if (w.remainingBlocks <= 0n) return err("expired", `the EVM window expired at block ${w.expiryHeight}`, `open a new one with: ${fix}`);
  if (w.remainingTxs < needTxs)
    return err(
      "exhausted-txs",
      `the EVM window has ${w.remainingTxs} transaction${w.remainingTxs === 1n ? "" : "s"} left, ${needTxs} needed`,
      `open a new one with: ${fix}`,
    );
  if (needs.valueUqor !== undefined && w.remainingValue < needs.valueUqor)
    return err(
      "exhausted-value",
      `the EVM window has ${w.remainingValue} uqor of value left, at least ${needs.valueUqor} uqor needed (value + gas × fee cap)`,
      `open a new one with a larger --qor: ${fix} --qor <QOR>`,
    );
  if (needs.create && w.allowedTargets.length)
    return err(
      "creation-with-targets",
      "contract creation is refused through a scoped window (it lists allowedTargets)",
      `open an unscoped window (no --targets) for deployments: npm run phylax -- window ${name ?? "<name>"} --txs ${Number(needTxs) + 2}`,
    );
  if (w.nativeOnly && (needs.create || needs.calldata !== false))
    return err("native-only", "the EVM window admits only plain QOR transfers (nativeOnly)", `open a window without nativeOnly: ${fix}`);
  if (w.allowedTargets.length && needs.targets?.length) {
    const allowed = new Set(w.allowedTargets.map((t) => t.toLowerCase()));
    const missing = needs.targets.filter((t) => !allowed.has(t.toLowerCase()));
    if (missing.length)
      return err(
        "target-not-allowed",
        `${missing.join(", ")} ${missing.length === 1 ? "is" : "are"} not in the window's allowedTargets [${w.allowedTargets.join(", ")}]`,
        `open a window scoped to it: ${fix}`,
      );
  }
  if (!w.live) return err("not-live", "the EVM window is stored but not usable right now", `open a new one with: ${fix}`);
  return null;
}

/** Turn a chain refusal into a WindowError (or undefined when it is something else). */
export function windowErrorFromRejection(e: unknown, account = "this account", name?: string): WindowError | undefined {
  const kind = classifyEvmWindowRejection(e);
  if (!kind) return undefined;
  const fix = windowCommand(name);
  switch (kind) {
    case "no-window":
      return new WindowError("no-window", `the chain refused: no open EVM authorisation window (${who(account)})`, { hint: `open one with: ${fix}`, cause: e });
    case "exhausted":
      return new WindowError("exhausted-txs", `the chain refused: the EVM window is used up or does not admit this transaction (${who(account)})`, {
        hint: `check its targets/limits with npm run phylax -- status ${name ?? "<name>"}, then: ${fix}`,
        cause: e,
      });
    case "no-pqc-key":
      return new WindowError("no-pqc-key", `the chain refused: ${who(account)} has no registered ML-DSA-87 key`, {
        hint: `register it first: npm run phylax -- register ${name ?? "<name>"}`,
        cause: e,
      });
    default:
      return new WindowError("invalid", `the chain refused the EVM window parameters (${who(account)})`, { hint: `open a valid window: ${fix}`, cause: e });
  }
}

type Who = Identity | string;
const qorOf = (x: Who) => (typeof x === "string" ? (x.startsWith("qor1") ? x : toQorAddress(x)) : x.cosmos);
const nameOf = (x: Who) => (typeof x === "string" ? undefined : x.name);

/**
 * Read the window and throw a WindowError when it does not admit `needs`.
 * Returns the window when it does.
 */
export async function ensureWindow(id: Who, needs: WindowNeeds = {}, opts: { fetch?: RestFetch } = {}): Promise<EvmWindow> {
  const account = qorOf(id);
  const w = await windowStatus(account, opts);
  const problem = checkWindow(w, needs, account, nameOf(id));
  if (problem) throw problem;
  return w;
}

/**
 * The lightweight pre-send check used by write() and deploy(): like
 * ensureWindow, but a failure to READ the window (endpoint down) is not an
 * error — the chain stays the authority and its refusal is classified later.
 */
export async function preflightWindow(id: Who, needs: WindowNeeds, opts: { fetch?: RestFetch } = {}): Promise<void> {
  let w: EvmWindow;
  try {
    w = await windowStatus(qorOf(id), opts);
  } catch {
    return;
  }
  const problem = checkWindow(w, needs, qorOf(id), nameOf(id));
  if (problem) throw problem;
}

/** Whether pre-send window checks are disabled for this process (PHYLAX_SKIP_WINDOW_CHECK=1). */
export function windowCheckDisabled(): boolean {
  const p = (globalThis as { process?: { env?: Record<string, string | undefined> } }).process;
  return p?.env?.PHYLAX_SKIP_WINDOW_CHECK === "1";
}

/** Lower bound (uqor) of what `gas` + `valueWei` consume from a window: gas × base fee + value, rounded up. */
export function minWindowCostUqor(gas: bigint, valueWei = 0n): bigint {
  const wei = gas * BigInt(NETWORK.baseFeeGwei) * 1_000_000_000n + valueWei;
  return (wei + 999_999_999_999n) / 1_000_000_000_000n;
}

// ------------------------------------------------- wait for the nonce

export interface WaitWindowResult {
  window: EvmWindow;
  /** Native sequence (= the EVM nonce the next EVM tx must use). */
  sequence: bigint;
  /** EVM nonce the EVM JSON-RPC reports (pending). */
  evmNonce: bigint;
  waitedMs: number;
}

/** eth_getTransactionCount over raw JSON-RPC (no viem: keeps this module light and injectable). */
export async function evmNonce(address: string, opts: { fetch?: RestFetch; rpc?: string } = {}): Promise<bigint> {
  const f = opts.fetch ?? restFetch;
  const evm = address.startsWith("qor1") ? toEvmAddress(address) : address;
  const r = await f(opts.rpc ?? NETWORK.evmRpc, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_getTransactionCount", params: [evm, "pending"] }),
  });
  if (!r.ok) throw new Error(`eth_getTransactionCount: HTTP ${r.status}`);
  const body = (await r.json()) as { result?: string; error?: { message?: string } };
  if (!body.result) throw new Error(`eth_getTransactionCount: ${body.error?.message ?? "no result"}`);
  return BigInt(body.result);
}

/**
 * After opening a window: poll until the window is live (and admits `needs`)
 * AND the EVM RPC's pending nonce has caught up with the native sequence.
 * Opening a window is a native tx: it advances the unified account's nonce, and
 * an EVM tx signed with the stale nonce is refused. Replaces fixed sleeps.
 */
export async function waitForWindowNonce(
  id: Who,
  opts: WindowNeeds & { timeoutMs?: number; intervalMs?: number; fetch?: RestFetch; onPoll?: (msg: string) => void } = {},
): Promise<WaitWindowResult> {
  const account = qorOf(id);
  const start = Date.now();
  const timeout = opts.timeoutMs ?? 90_000;
  const interval = opts.intervalMs ?? 1_500;
  let last: Error | null = null;
  for (;;) {
    try {
      const [w, acc, nonce] = await Promise.all([
        windowStatus(account, { fetch: opts.fetch }),
        accountSequence(account, { fetch: opts.fetch }),
        evmNonce(account, { fetch: opts.fetch }),
      ]);
      const problem = checkWindow(w, opts, account, nameOf(id));
      if (!problem && nonce >= acc.sequence) return { window: w, sequence: acc.sequence, evmNonce: nonce, waitedMs: Date.now() - start };
      last = problem ?? new Error(`EVM nonce ${nonce} has not caught up with the native sequence ${acc.sequence} yet`);
      opts.onPoll?.(last.message);
    } catch (e) {
      last = e as Error;
    }
    if (Date.now() - start + interval > timeout) {
      if (last instanceof PhylaxError) throw last;
      throw new WindowError("not-live", `the window did not become usable within ${Math.round(timeout / 1000)} s: ${last?.message ?? "unknown"}`, {
        hint: `check it with npm run phylax -- status ${nameOf(id) ?? "<name>"}`,
      });
    }
    await new Promise((r) => setTimeout(r, interval));
  }
}
