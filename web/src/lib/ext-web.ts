/**
 * Pure helpers for the Pro page (PqStream, PqEscrow, PqNotary, PqTimelock,
 * PqRecovery). No React and no network here, so test/ext-web.test.ts can check
 * every rule the page relies on.
 */
import { isAddress, isHex, parseEther, type Hex } from "viem";
import { deployment } from "@phylax/core";
import { escrowNextSteps, type EscrowStatus, type TimelockCall } from "../../../tools/src/ext.ts";

export type ExtName = "PqStream" | "PqEscrow" | "PqNotary" | "PqTimelock" | "PqRecovery";
export const EXT_NAMES: ExtName[] = ["PqStream", "PqEscrow", "PqNotary", "PqTimelock", "PqRecovery"];

export const ZERO_ADDR = "0x0000000000000000000000000000000000000000" as Hex;
export const ZERO_B32 = `0x${"0".repeat(64)}` as Hex;

const eq = (a?: string, b?: string) => Boolean(a && b && a.toLowerCase() === b.toLowerCase());
export { eq as sameAddress };

/** A QOR amount typed by a person ("1.5") to wei; rejects empty, negative and malformed input. */
export function parseQor(s: string): bigint {
  const t = s.trim();
  if (!/^\d+(\.\d{1,18})?$/.test(t)) throw new Error(`"${s}" is not a QOR amount (e.g. 0.5)`);
  return parseEther(t);
}

/** "0x…" address check with a readable error naming the field. */
export function requireAddress(v: string, field: string): Hex {
  const t = v.trim();
  if (!isAddress(t)) throw new Error(`${field} must be a 0x address`);
  return t as Hex;
}

/** A 32-byte hex value (docHash, schema id, uid, salt). */
export function requireBytes32(v: string, field: string): Hex {
  const t = v.trim();
  if (!isHex(t) || t.length !== 66) throw new Error(`${field} must be 32 bytes of hex (0x + 64 hex digits)`);
  return t.toLowerCase() as Hex;
}

/** A comma/space/newline separated list of distinct addresses. */
export function parseAddressList(v: string, field = "address list"): Hex[] {
  const parts = v
    .split(/[\s,;]+/)
    .map((x) => x.trim())
    .filter(Boolean);
  const out: Hex[] = [];
  for (const p of parts) {
    if (!isAddress(p)) throw new Error(`${field}: "${p}" is not a 0x address`);
    if (out.some((x) => eq(x, p))) throw new Error(`${field}: ${p} appears twice`);
    out.push(p as Hex);
  }
  return out;
}

// ------------------------------------------------------------------ stream

export interface StreamPlan {
  start: bigint;
  cliff: bigint;
  end: bigint;
}

/**
 * Stream timestamps from minutes relative to `now`: start after `startIn`,
 * cliff `cliffAfter` minutes after start, end `duration` minutes after start.
 * Mirrors PqStream.create's checks (start < end, start <= cliff <= end, end in the future).
 */
export function planStream(nowSec: number, startInMin: number, cliffAfterMin: number, durationMin: number): StreamPlan {
  if (![startInMin, cliffAfterMin, durationMin].every((x) => Number.isFinite(x) && x >= 0)) throw new Error("times must be zero or positive minutes");
  if (durationMin <= 0) throw new Error("duration must be at least one minute");
  if (cliffAfterMin > durationMin) throw new Error("the cliff cannot be after the end");
  const start = BigInt(Math.floor(nowSec + startInMin * 60));
  const cliff = start + BigInt(Math.round(cliffAfterMin * 60));
  const end = start + BigInt(Math.round(durationMin * 60));
  return { start, cliff, end };
}

/** Fraction 0..1 of a stream's schedule elapsed at `t` (paused streams freeze at pausedAt). */
export function streamProgress(s: { start: bigint; end: bigint; pausedAt: bigint; cancelled: boolean }, now: bigint): number {
  const t = s.pausedAt !== 0n ? s.pausedAt : now;
  if (t <= s.start || s.end <= s.start) return 0;
  if (t >= s.end) return 1;
  return Number(t - s.start) / Number(s.end - s.start);
}

export function streamPhase(s: { start: bigint; cliff: bigint; end: bigint; pausedAt: bigint; cancelled: boolean; deposit: bigint; withdrawn: bigint }, now: bigint) {
  if (s.cancelled) return "cancelled";
  if (s.pausedAt !== 0n) return "paused";
  if (now < s.start) return "not started";
  if (now < s.cliff) return "before cliff";
  if (now >= s.end) return s.withdrawn >= s.deposit ? "settled" : "fully vested";
  return "streaming";
}

// ------------------------------------------------------------------ escrow

export type EscrowRole = "buyer" | "seller" | "arbiter" | "other";

export function escrowRoles(e: { buyer: string; seller: string; arbiter: string }, me?: string): EscrowRole[] {
  if (!me) return ["other"];
  const r: EscrowRole[] = [];
  if (eq(e.buyer, me)) r.push("buyer");
  if (eq(e.seller, me)) r.push("seller");
  if (eq(e.arbiter, me)) r.push("arbiter");
  return r.length ? r : ["other"];
}

export type EscrowAction = "deliver" | "release" | "dispute" | "refund" | "claim" | "resolve" | "settle";

/**
 * The escrow actions `me` can take now, derived from the same rules as
 * tools/src/ext.ts escrowNextSteps (which mirrors PqEscrow).
 */
export function escrowActionsFor(status: EscrowStatus, deadline: bigint, now: bigint, roles: EscrowRole[], disputedAt: bigint): EscrowAction[] {
  const { steps } = escrowNextSteps(status, deadline, now, disputedAt);
  const has = (r: EscrowRole) => roles.includes(r);
  const out: EscrowAction[] = [];
  for (const s of steps) {
    const [who, what] = s.split(": ");
    const allowed = who === "anyone" || who.split("|").some((w) => has(w as EscrowRole));
    if (!allowed) continue;
    if (what.startsWith("deliver")) out.push("deliver");
    else if (what.startsWith("release")) out.push("release");
    else if (what.startsWith("dispute")) out.push("dispute");
    else if (what.startsWith("refund")) out.push("refund");
    else if (what.startsWith("claim")) out.push("claim");
    else if (what.startsWith("resolve")) out.push("resolve");
    else if (what.startsWith("settle")) out.push("settle");
  }
  return [...new Set(out)];
}

// ------------------------------------------------------------------ notary

export const NOTARY_STATUS = ["Unknown", "Valid", "Revoked", "Expired"] as const;
export type NotaryStatus = (typeof NOTARY_STATUS)[number];

/** Expiry timestamp from days (0 = never expires). */
export function expiryFromDays(nowSec: number, days: number): bigint {
  if (!Number.isFinite(days) || days < 0) throw new Error("expiry must be zero (never) or a positive number of days");
  return days === 0 ? 0n : BigInt(Math.floor(nowSec + days * 86400));
}

// ---------------------------------------------------------------- timelock

export const TIMELOCK_STATE = ["Unset", "Pending", "Ready", "Done", "Expired"] as const;

/**
 * Parse a timelock batch typed as JSON: one call `{target,value,data}` or an
 * array of them. `value` is in QOR (string or number) and `data` defaults to "0x".
 */
export function parseCalls(json: string): TimelockCall[] {
  let raw: unknown;
  try {
    raw = JSON.parse(json);
  } catch {
    throw new Error("calls must be JSON: [{\"target\":\"0x…\",\"value\":\"0\",\"data\":\"0x\"}]");
  }
  const list = Array.isArray(raw) ? raw : [raw];
  if (list.length === 0) throw new Error("a batch needs at least one call");
  return list.map((c, i) => {
    if (!c || typeof c !== "object") throw new Error(`call ${i}: not an object`);
    const o = c as Record<string, unknown>;
    const target = requireAddress(String(o.target ?? ""), `call ${i} target`);
    const value = o.value === undefined || o.value === "" ? 0n : parseQor(String(o.value));
    const data = (o.data === undefined || o.data === "" ? "0x" : String(o.data)) as Hex;
    if (!isHex(data) || data.length % 2) throw new Error(`call ${i}: data must be even-length hex`);
    return { target, value, data };
  });
}

export const callsValue = (calls: TimelockCall[]) => calls.reduce((s, c) => s + c.value, 0n);

/** A random 32-byte salt from the browser's CSPRNG. */
export function randomSalt(): Hex {
  const b = new Uint8Array(32);
  crypto.getRandomValues(b);
  return `0x${[...b].map((x) => x.toString(16).padStart(2, "0")).join("")}` as Hex;
}

// ---------------------------------------------------------------- recovery

/** Validate a guardian set before deploying or rotating: PqRecovery._setGuardians' rules (max 16, 1 <= t <= n, delay >= 1 h, no zero, no duplicates via parseAddressList). */
export function checkGuardianSet(guardians: Hex[], threshold: number, delaySec: number, maxGuardians = 16, minDelay = 3600) {
  if (guardians.length === 0) throw new Error("add at least one guardian");
  if (guardians.length > maxGuardians) throw new Error(`at most ${maxGuardians} guardians`);
  if (!Number.isInteger(threshold) || threshold < 1 || threshold > guardians.length) throw new Error(`threshold must be 1..${guardians.length}`);
  if (!Number.isFinite(delaySec) || delaySec < minDelay) throw new Error(`veto delay must be at least ${minDelay} s`);
  if (guardians.some((g) => eq(g, ZERO_ADDR))) throw new Error("the zero address cannot be a guardian");
}

// -------------------------------------------------------------- addresses

/** Where the page keeps a contract address the user deployed or pasted. */
export const addrKey = (name: ExtName) => `phylax:ext:${name}`;

/**
 * The address a tab starts with: one the user pasted or deployed (from `get`,
 * i.e. localStorage), else the testnet deployment in config/chains.json, else none.
 */
export function bindingFor(name: ExtName, get: (k: string) => string): { raw: string; block: bigint } {
  const saved = get(addrKey(name));
  if (saved) return { raw: saved, block: BigInt(get(`${addrKey(name)}:block`) || "0") };
  const d = deployment(name);
  return { raw: d.address, block: BigInt(d.block || 0) };
}
