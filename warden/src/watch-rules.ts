/**
 * Watchtower rules: pure functions over what the watchtower has observed.
 *
 * The chain already refuses anything outside an agent's session. The
 * watchtower looks for patterns that are allowed one by one but suspicious
 * together, and for signs that the agent is being steered:
 *   refusal-burst   N on-chain refusals from one agent within M minutes
 *                   (an agent hammering its limits: prompt injection, a loop, a stolen key)
 *   new-target      a payment to a target never paid before (and not a known vendor)
 *   velocity        spending more than X% of the period cap within Y minutes
 *   session-expiry  an active session that expires within H hours (or already has)
 * Critical rules may auto-pause the account (owner identity + --auto-pause only).
 */
import type { Hex } from "viem";

export interface ObservedPayment {
  agent: Hex;
  target: Hex;
  value: bigint;
  ts: number; // unix seconds (block time)
  block: bigint;
  tx: Hex;
  /** Position of the event in its block: a batch emits several payments in one tx. */
  logIndex?: number;
  via: "session" | "approval";
}

export interface ObservedRefusal {
  agent: Hex;
  ts: number;
  block: bigint;
  tx: Hex;
  reason?: string;
}

export interface SessionSnapshot {
  agent: Hex;
  active: boolean;
  periodCap: bigint;
  expiry: bigint; // unix seconds
}

export interface WatchConfig {
  refusalCount: number;
  refusalMinutes: number;
  velocityPercent: number;
  velocityMinutes: number;
  expiryHours: number;
}

export const DEFAULT_WATCH_CONFIG: WatchConfig = { refusalCount: 3, refusalMinutes: 10, velocityPercent: 50, velocityMinutes: 10, expiryHours: 2 };

export interface RuleHit {
  rule: "refusal-burst" | "new-target" | "velocity" | "session-expiry";
  severity: "warn" | "critical";
  /** Dedupe key: the same key alerts once per cooldown. */
  key: string;
  agent?: Hex;
  message: string;
  detail: Record<string, string>;
}

export interface RuleInput {
  now: number;
  payments: ObservedPayment[];
  /** Payments first seen in this poll (only these can be "new target"). */
  newPayments: ObservedPayment[];
  refusals: ObservedRefusal[];
  sessions: SessionSnapshot[];
  /** Lowercase targets paid before this poll, plus the known vendors. */
  seenTargets: Set<string>;
}

const qor = (wei: bigint) => `${(Number(wei) / 1e18).toLocaleString("en-US", { maximumFractionDigits: 6 })} QOR`;

export function evaluateRules(cfg: WatchConfig, x: RuleInput): RuleHit[] {
  const hits: RuleHit[] = [];
  const lower = (a: string) => a.toLowerCase();

  // refusal-burst
  const since = x.now - cfg.refusalMinutes * 60;
  const byAgent = new Map<string, ObservedRefusal[]>();
  for (const r of x.refusals) if (r.ts >= since) byAgent.set(lower(r.agent), [...(byAgent.get(lower(r.agent)) ?? []), r]);
  for (const [agent, rs] of byAgent) {
    if (rs.length < cfg.refusalCount) continue;
    const reasons = [...new Set(rs.map((r) => r.reason ?? "reverted"))].slice(0, 4).join("; ");
    hits.push({
      rule: "refusal-burst",
      severity: "critical",
      key: `refusal-burst:${agent}`,
      agent: rs[0].agent,
      message: `${rs.length} on-chain refusals from agent ${rs[0].agent} in the last ${cfg.refusalMinutes} min (${reasons})`,
      detail: { count: String(rs.length), minutes: String(cfg.refusalMinutes), reasons, lastTx: rs.at(-1)!.tx },
    });
  }

  // new-target (in order, so two payments to the same new target in one poll alert once)
  const seen = new Set(x.seenTargets);
  for (const p of x.newPayments) {
    if (seen.has(lower(p.target))) continue;
    seen.add(lower(p.target));
    hits.push({
      rule: "new-target",
      // the owner signed this exact call with ML-DSA-87: worth a note, not an emergency pause
      severity: p.via === "approval" ? "warn" : "critical",
      key: `new-target:${lower(p.target)}`,
      agent: p.agent,
      message: `payment of ${qor(p.value)} to a never-seen target ${p.target} by ${p.agent}${p.via === "approval" ? " (owner-approved call)" : ""}`,
      detail: { target: p.target, value: p.value.toString(), tx: p.tx, via: p.via },
    });
  }

  // velocity
  const vSince = x.now - cfg.velocityMinutes * 60;
  for (const s of x.sessions) {
    if (s.periodCap <= 0n) continue;
    // owner-approved calls are the owner's own decision, not the agent's velocity
    const spent = x.payments
      .filter((p) => lower(p.agent) === lower(s.agent) && p.ts >= vSince && p.via === "session")
      .reduce((a, p) => a + p.value, 0n);
    if (spent * 100n > s.periodCap * BigInt(Math.round(cfg.velocityPercent))) {
      hits.push({
        rule: "velocity",
        severity: "critical",
        key: `velocity:${lower(s.agent)}`,
        agent: s.agent,
        message: `agent ${s.agent} spent ${qor(spent)} in ${cfg.velocityMinutes} min, over ${cfg.velocityPercent}% of its period cap ${qor(s.periodCap)}`,
        detail: { spent: spent.toString(), periodCap: s.periodCap.toString(), minutes: String(cfg.velocityMinutes) },
      });
    }
  }

  // session-expiry
  for (const s of x.sessions) {
    if (!s.active) continue;
    const left = Number(s.expiry) - x.now;
    if (left > cfg.expiryHours * 3600) continue;
    hits.push({
      rule: "session-expiry",
      severity: "warn",
      key: `session-expiry:${lower(s.agent)}:${s.expiry}`,
      agent: s.agent,
      message: left <= 0 ? `session of ${s.agent} has expired (payments now revert with SessionExpired)` : `session of ${s.agent} expires in ${Math.max(1, Math.round(left / 60))} min`,
      detail: { expiry: new Date(Number(s.expiry) * 1000).toISOString() },
    });
  }
  return hits;
}

/** Drop hits whose key alerted within the cooldown; record the rest. Session-expiry keys alert once per expiry. */
export function dedupe(hits: RuleHit[], alerted: Record<string, number>, now: number, cooldownSec: number): RuleHit[] {
  const out: RuleHit[] = [];
  for (const h of hits) {
    const last = alerted[h.key];
    const once = h.rule === "session-expiry" || h.rule === "new-target";
    if (last !== undefined && (once || now - last < cooldownSec)) continue;
    alerted[h.key] = now;
    out.push(h);
  }
  return out;
}
