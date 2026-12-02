/**
 * Offline linter for Warden session limits, run before the owner signs a
 * `createSession` approval. Errors are settings the chain would refuse
 * (SpendPolicy.isValid) or a session that could do nothing (no permissions),
 * either way a wasted PQ signature and window tx; warnings are legal but risky. It also computes the worst-case amount the agent could
 * move over the whole session, which is the number the owner is really approving.
 */
import { isAddress, type Hex } from "viem";

export interface SessionLimits {
  perTxCap: bigint;
  periodCap: bigint;
  period: bigint; // seconds
  expiry: bigint; // unix seconds
  maxTxs: number;
}

export interface SessionPermission {
  target: Hex;
  selector: Hex; // bytes4; 0x00000000 = plain value transfer
}

export interface LintResult {
  ok: boolean;
  errors: string[];
  warnings: string[];
  /** Upper bound on value the agent can move before the session dies. */
  worstCase: bigint;
}

const DAY = 86_400n;

export function lintSession(
  l: SessionLimits,
  permissions: SessionPermission[],
  now = BigInt(Math.floor(Date.now() / 1000)),
  opts: { treasury?: bigint } = {},
): LintResult {
  const errors: string[] = [];
  const warnings: string[] = [];

  // --- what SpendPolicy.isValid rejects
  if (l.perTxCap === 0n) errors.push("perTxCap is 0: the agent could never spend");
  if (l.periodCap < l.perTxCap) errors.push("periodCap is below perTxCap");
  if (l.period === 0n) errors.push("period is 0");
  if (l.expiry <= now) errors.push("expiry is not in the future");
  if (l.maxTxs <= 0) errors.push("maxTxs is 0");
  if (l.perTxCap >= 2n ** 128n || l.periodCap >= 2n ** 128n) errors.push("caps must fit in uint128");
  if (l.maxTxs >= 2 ** 32) errors.push("maxTxs must fit in uint32");

  // --- permissions
  if (permissions.length === 0) errors.push("no permissions: the agent could not call anything");
  const seen = new Set<string>();
  for (const p of permissions) {
    if (!isAddress(p.target)) errors.push(`target ${p.target} is not an address`);
    else if (/^0x0{40}$/i.test(p.target)) errors.push("target is the zero address");
    if (!/^0x[0-9a-fA-F]{8}$/.test(p.selector)) errors.push(`selector ${p.selector} is not 4 bytes`);
    const k = `${p.target.toLowerCase()}:${p.selector.toLowerCase()}`;
    if (seen.has(k)) warnings.push(`duplicate permission ${k}`);
    seen.add(k);
  }

  // --- risky but legal
  const duration = l.expiry > now ? l.expiry - now : 0n;
  if (duration > 30n * DAY) warnings.push(`session lasts ${duration / DAY} days: prefer short sessions and renew them`);
  if (l.period > 0n && l.period < 60n) warnings.push("period shorter than a minute: the period cap barely limits anything");
  if (l.periodCap > l.perTxCap * 20n) warnings.push("periodCap is more than 20× perTxCap");
  if (l.maxTxs > 1000) warnings.push(`maxTxs ${l.maxTxs} is very high`);

  const periods = l.period > 0n ? (duration + l.period - 1n) / l.period : 0n;
  const byPeriods = l.periodCap * (periods === 0n ? 1n : periods);
  const byTxs = l.perTxCap * BigInt(Math.max(l.maxTxs, 0));
  const worstCase = byPeriods < byTxs ? byPeriods : byTxs;
  if (opts.treasury !== undefined && worstCase > opts.treasury)
    warnings.push("worst case exceeds the whole treasury: the limits do not bound this session, the balance does");

  return { ok: errors.length === 0, errors, warnings, worstCase };
}
