/**
 * Human-readable revert reasons and event timelines for the extension
 * contracts. A failed tx returns opaque revert data (a 4-byte selector + args):
 * this turns it into "PqStream.Overdraw(amount=4 QOR, available=3 QOR)" and
 * adds the hint an operator needs.
 */
import { decodeErrorResult, decodeEventLog, formatEther, type Abi, type Hex } from "viem";
import { PqEscrowAbi, PqNotaryAbi, PqRecoveryAbi, PqStreamAbi, PqTimelockAbi } from "../../core/src/abi.ts";

export const EXT_ABIS: Record<string, Abi> = {
  PqTimelock: PqTimelockAbi as Abi,
  PqRecovery: PqRecoveryAbi as Abi,
  PqStream: PqStreamAbi as Abi,
  PqEscrow: PqEscrowAbi as Abi,
  PqNotary: PqNotaryAbi as Abi,
};

const HINTS: Record<string, string> = {
  BadPqSignature: "the ML-DSA-87 signature does not match the signer's registered key, the args, or the current nonce: re-sign",
  PqApprovalExpired: "the approval's deadline passed: sign a new one",
  PqKeyNotRegistered: "the signer has no ML-DSA-87 key on chain: run `phylax register` first",
  PqKeyNotProven: "the signer's key has no proof of possession: re-register with MsgRegisterPQCKeyV2",
  NotReady: "the timelock operation is not executable yet (or no longer)",
  PredecessorNotDone: "execute the predecessor operation first",
  StillLocked: "the recovery is armed but its veto delay has not passed",
  Overdraw: "ask for at most `withdrawableOf(id)`, or pass 0 to take everything vested",
  TooEarly: "wait until the given time",
  WrongStatus: "the escrow is not in a state that allows this action",
  DisputeWindowClosed: "too late to dispute: the timeout (refund or claim) now decides",
  RoundStillOpen: "the recovery round can only be expired after its vote window",
};

const fmt = (v: unknown): string => {
  if (typeof v === "bigint") return v >= 10n ** 15n ? `${v} (${formatEther(v)} QOR)` : `${v}`;
  if (Array.isArray(v)) return `[${v.map(fmt).join(", ")}]`;
  return String(v);
};

export interface DecodedRevert {
  contract: string;
  error: string;
  args: Record<string, string>;
  text: string;
  hint?: string;
}

/** Decode revert data against one ABI (when the contract is known) or all of them. */
export function decodeRevert(data: Hex, contract?: keyof typeof EXT_ABIS): DecodedRevert | undefined {
  const entries = contract ? [[contract, EXT_ABIS[contract]] as const] : Object.entries(EXT_ABIS);
  for (const [name, abi] of entries) {
    try {
      const r = decodeErrorResult({ abi, data });
      const def = abi.find((x) => x.type === "error" && x.name === r.errorName) as { inputs?: { name: string }[] } | undefined;
      const args: Record<string, string> = {};
      (r.args ?? []).forEach((v, i) => (args[def?.inputs?.[i]?.name || `arg${i}`] = fmt(v)));
      const list = Object.entries(args).map(([k, v]) => `${k}=${v}`).join(", ");
      return { contract: name, error: r.errorName, args, text: `${name}.${r.errorName}(${list})`, hint: HINTS[r.errorName] };
    } catch {
      /* not this contract */
    }
  }
  return undefined;
}

export interface TimelineEntry {
  block: bigint;
  contract: string;
  event: string;
  text: string;
}

/** Turn raw logs from the extension contracts into a readable, block-ordered timeline. */
export function decodeTimeline(
  logs: { address: Hex; topics: [Hex, ...Hex[]] | []; data: Hex; blockNumber: bigint | null }[],
  addresses: Partial<Record<keyof typeof EXT_ABIS, Hex>>,
): TimelineEntry[] {
  const byAddr = new Map(Object.entries(addresses).map(([n, a]) => [a!.toLowerCase(), n]));
  const out: TimelineEntry[] = [];
  for (const log of logs) {
    const name = byAddr.get(log.address.toLowerCase());
    if (!name) continue;
    try {
      const ev = decodeEventLog({ abi: EXT_ABIS[name], topics: log.topics, data: log.data });
      const args = Object.entries((ev.args ?? {}) as Record<string, unknown>)
        .map(([k, v]) => `${k}=${fmt(v)}`)
        .join(" ");
      out.push({ block: log.blockNumber ?? 0n, contract: name, event: ev.eventName ?? "?", text: `${name}.${ev.eventName} ${args}` });
    } catch {
      out.push({ block: log.blockNumber ?? 0n, contract: name, event: "unknown", text: `${name}: undecodable log ${log.topics[0] ?? ""}` });
    }
  }
  return out.sort((x, y) => (x.block < y.block ? -1 : x.block > y.block ? 1 : 0));
}
