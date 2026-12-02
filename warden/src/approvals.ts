/**
 * Reading owner approvals (WardenAccount v2) from the chain.
 *
 * The CallApproved event says an approval was made; the `approvalLive(id)` view
 * is the source of truth for whether it can still be spent (not used, not
 * expired, made in the agent's current, active session). ApprovalRevoked events
 * mark revoked ones.
 */
import type { Hex } from "viem";
import { deployment, getLogsChunked, publicClient } from "@phylax/core";
import { WardenAbi } from "./abi-v2.ts";

export interface ApprovalInfo {
  id: Hex;
  agent: Hex;
  target: Hex;
  value: bigint;
  dataHash: Hex;
  validUntil: bigint;
  used: boolean;
  revoked: boolean;
  /** The contract says it can be spent now (false once its session was revoked or replaced). */
  live: boolean;
  block: bigint;
}

export type ApprovalState = "open" | "used" | "expired" | "revoked" | "stale";

export function approvalState(a: ApprovalInfo, nowSec = BigInt(Math.floor(Date.now() / 1000))): ApprovalState {
  if (a.revoked) return "revoked";
  if (a.used) return "used";
  if (a.validUntil < nowSec) return "expired";
  if (!a.live) return "stale"; // made in a session that has since been revoked or replaced
  return "open";
}

/** The first block worth scanning for a WardenAccount's events. */
export async function startBlock(warden: Hex): Promise<bigint> {
  const d = deployment("WardenAccount");
  if (d.address && d.address.toLowerCase() === warden.toLowerCase() && d.block) return BigInt(d.block);
  const latest = await publicClient().getBlockNumber();
  return latest > 50_000n ? latest - 50_000n : 0n;
}

/** All approvals ever made on `warden` (optionally for one agent), with their current state. */
export async function listApprovals(warden: Hex, opts: { agent?: Hex; fromBlock?: bigint } = {}): Promise<ApprovalInfo[]> {
  const pub = publicClient();
  const from = opts.fromBlock ?? (await startBlock(warden));
  const [approved, revoked] = await Promise.all([
    getLogsChunked(
      (a, b) =>
        pub.getContractEvents({ address: warden, abi: WardenAbi, eventName: "CallApproved", args: opts.agent ? { agent: opts.agent } : undefined, fromBlock: a, toBlock: b }),
      from,
    ),
    getLogsChunked((a, b) => pub.getContractEvents({ address: warden, abi: WardenAbi, eventName: "ApprovalRevoked", fromBlock: a, toBlock: b }), from),
  ]);
  const revokedIds = new Set(revoked.map((l) => String((l.args as { approvalId: Hex }).approvalId).toLowerCase()));
  const out: ApprovalInfo[] = [];
  for (const l of approved) {
    const ev = l.args as { approvalId: Hex; agent: Hex; target: Hex; value: bigint; dataHash: Hex; validUntil: bigint };
    let used = false;
    let live = false;
    try {
      const [r, l] = await Promise.all([
        pub.readContract({ address: warden, abi: WardenAbi, functionName: "approval", args: [ev.approvalId] }) as Promise<readonly [Hex, Hex, bigint, Hex, bigint, boolean]>,
        pub.readContract({ address: warden, abi: WardenAbi, functionName: "approvalLive", args: [ev.approvalId] }) as Promise<boolean>,
      ]);
      used = r[5];
      live = l;
    } catch {
      /* unknown: treated as not live, so the agent escalates instead of trying a dead approval */
    }
    out.push({
      id: ev.approvalId,
      agent: ev.agent,
      target: ev.target,
      value: ev.value,
      dataHash: ev.dataHash,
      validUntil: BigInt(ev.validUntil),
      used,
      revoked: revokedIds.has(ev.approvalId.toLowerCase()),
      live,
      block: l.blockNumber ?? 0n,
    });
  }
  return out;
}
