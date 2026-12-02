/**
 * Client-side helpers for the Phylax extension contracts
 * (PqTimelock, PqRecovery, PqStream, PqEscrow, PqNotary).
 *
 * Every function here reproduces, byte for byte, an encoding or a calculation
 * the contract does, so a signer can see exactly what they approve and an app
 * can show state without extra RPC calls. test/ext-parity.test.ts checks each
 * one against the deployed bytecode on a local anvil.
 *
 * No Node built-ins: the same module runs in the CLI and in the web app.
 */
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, encodeAbiParameters, keccak256, toHex, type Hex } from "viem";

const a = (name: string): Hex => keccak256(toHex(name));

/** PqGuard action ids of the extension contracts. */
export const EXT_ACTIONS = {
  timelock: { schedule: a("timelock.schedule"), cancel: a("timelock.cancel") },
  recovery: { vote: a("recovery.vote"), veto: a("recovery.veto"), setGuardians: a("recovery.setGuardians") },
  stream: { cancel: a("stream.cancel"), pause: a("stream.pause"), resume: a("stream.resume"), transfer: a("stream.transfer") },
  escrow: { release: a("escrow.release"), resolve: a("escrow.resolve") },
  notary: { attest: a("notary.attest"), revoke: a("notary.revoke"), cosign: a("notary.cosign") },
} as const;

// ------------------------------------------------------------ args builders

const enc = encodeAbiParameters;
export const EXT_ARGS = {
  timelockSchedule: (id: Hex, delay: bigint) => enc([{ type: "bytes32" }, { type: "uint256" }], [id, delay]),
  timelockCancel: (id: Hex) => enc([{ type: "bytes32" }], [id]),
  recoveryVote: (epoch: bigint, newOwner: Hex) => enc([{ type: "uint64" }, { type: "address" }], [epoch, newOwner]),
  recoveryVeto: (epoch: bigint) => enc([{ type: "uint64" }], [epoch]),
  recoverySetGuardians: (guardians: Hex[], threshold: number, delay: bigint) =>
    enc([{ type: "address[]" }, { type: "uint8" }, { type: "uint64" }], [guardians, threshold, delay]),
  streamId: (id: bigint) => enc([{ type: "uint256" }], [id]),
  streamTransfer: (id: bigint, to: Hex) => enc([{ type: "uint256" }, { type: "address" }], [id, to]),
  escrowRelease: (id: bigint, deliveryHash: Hex) => enc([{ type: "uint256" }, { type: "bytes32" }], [id, deliveryHash]),
  escrowResolve: (id: bigint, toSellerBps: number) => enc([{ type: "uint256" }, { type: "uint16" }], [id, toSellerBps]),
  notaryAttest: (docHash: Hex, schema: Hex, expiresAt: bigint) =>
    enc([{ type: "bytes32" }, { type: "bytes32" }, { type: "uint64" }], [docHash, schema, expiresAt]),
  notaryUid: (uid: Hex) => enc([{ type: "bytes32" }], [uid]),
} as const;

// ----------------------------------------------------------------- timelock

export interface TimelockCall {
  target: Hex;
  value: bigint;
  data: Hex;
}

/** PqTimelock.hashOperation: keccak256(abi.encode(calls, predecessor, salt)). */
export function hashOperation(calls: TimelockCall[], predecessor: Hex, salt: Hex): Hex {
  return keccak256(
    enc(
      [
        { type: "tuple[]", components: [{ name: "target", type: "address" }, { name: "value", type: "uint256" }, { name: "data", type: "bytes" }] },
        { type: "bytes32" },
        { type: "bytes32" },
      ],
      [calls, predecessor, salt],
    ),
  );
}

export type TimelockState = "Unset" | "Pending" | "Ready" | "Done" | "Expired";
export const TIMELOCK_GRACE = 14n * 86400n;

/** PqTimelock.stateOf from a raw timestampOf value. */
export function timelockState(timestamp: bigint, now: bigint): TimelockState {
  if (timestamp === 0n) return "Unset";
  if (timestamp === 1n) return "Done";
  if (now < timestamp) return "Pending";
  if (now > timestamp + TIMELOCK_GRACE) return "Expired";
  return "Ready";
}

// ------------------------------------------------------------------- stream

export interface StreamSchedule {
  deposit: bigint;
  withdrawn: bigint;
  /** Vested before `start` was last moved by a top-up. */
  baseVested: bigint;
  start: bigint;
  cliff: bigint;
  end: bigint;
  pausedAt: bigint;
  cancelled: boolean;
}

/** PqStream.vestedOf, computed locally. */
export function vested(s: StreamSchedule, now: bigint): bigint {
  if (s.cancelled) return s.deposit; // cancel() cut the deposit down to what had vested
  const t = s.pausedAt !== 0n ? s.pausedAt : now;
  if (t >= s.end) return s.deposit;
  if (t < s.cliff || t <= s.start) return s.baseVested;
  return s.baseVested + ((s.deposit - s.baseVested) * (t - s.start)) / (s.end - s.start);
}

export const withdrawable = (s: StreamSchedule, now: bigint) => vested(s, now) - s.withdrawn;

/** Wei per second while running (integer floor, for display). */
export const streamRate = (s: StreamSchedule) => (s.end > s.start ? (s.deposit - s.baseVested) / (s.end - s.start) : 0n);

// ------------------------------------------------------------------- escrow

export type EscrowStatus = "None" | "Open" | "Delivered" | "Disputed" | "Released" | "Refunded" | "Resolved";
export const ESCROW_STATUS: EscrowStatus[] = ["None", "Open", "Delivered", "Disputed", "Released", "Refunded", "Resolved"];
export const ESCROW_REVIEW = 3n * 86400n;
export const ESCROW_ARBITRATION = 14n * 86400n;
export const RECOVERY_VOTE_WINDOW = 7n * 86400n;

/**
 * Which actions are possible on an escrow right now (PqEscrow's rules), and from
 * when the next timeout path opens. `disputedAt` is needed for Disputed escrows.
 */
export function escrowNextSteps(status: EscrowStatus, deadline: bigint, now: bigint, disputedAt: bigint) {
  const steps: string[] = [];
  let opensAt: bigint | undefined;
  switch (status) {
    case "Open":
      if (now <= deadline) steps.push("seller: deliver", "buyer: release (PQ)", "buyer|seller: dispute");
      else steps.push("buyer: release (PQ)", "anyone: refund");
      if (now <= deadline) opensAt = deadline + 1n;
      break;
    case "Delivered":
      steps.push("buyer: release (PQ)");
      if (now > deadline + ESCROW_REVIEW) steps.push("anyone: claim for seller");
      else {
        steps.push("buyer|seller: dispute");
        opensAt = deadline + ESCROW_REVIEW + 1n;
      }
      break;
    case "Disputed":
      steps.push("arbiter: resolve (PQ)");
      if (now > disputedAt + ESCROW_ARBITRATION) steps.push("anyone: settle (full refund if nothing was delivered, else 50/50)");
      else opensAt = disputedAt + ESCROW_ARBITRATION + 1n;
      break;
    default:
      break; // settled or unknown: nothing left to do
  }
  return { steps, opensAt };
}

/** The split PqEscrow.resolve pays out. */
export function escrowSplit(amount: bigint, toSellerBps: number) {
  if (!Number.isInteger(toSellerBps) || toSellerBps < 0 || toSellerBps > 10_000) throw new RangeError("bps must be 0..10000");
  const toSeller = (amount * BigInt(toSellerBps)) / 10_000n;
  return { toSeller, toBuyer: amount - toSeller };
}

// ------------------------------------------------------------------- notary

/** sha256 of a document, as the bytes32 the notary stores. */
export const docHash = (bytes: Uint8Array | string): Hex =>
  bytesToHex(sha256(typeof bytes === "string" ? new TextEncoder().encode(bytes) : bytes));

export const schemaId = (creator: Hex, name: string): Hex =>
  keccak256(enc([{ type: "address" }, { type: "string" }], [creator, name]));

export const attestationUid = (attester: Hex, doc: Hex, schema: Hex, n: bigint): Hex =>
  keccak256(enc([{ type: "address" }, { type: "bytes32" }, { type: "bytes32" }, { type: "uint256" }], [attester, doc, schema, n]));

// ----------------------------------------------------------------- recovery

export interface RecoveryView {
  owner: Hex;
  epoch: bigint;
  threshold: number;
  delay: bigint;
  guardians: Hex[];
  /** PqRecovery.pending: newOwner is the armed candidate (zero while collecting); startedAt 0 = no round. */
  pending: { newOwner: Hex; startedAt: bigint; thresholdReachedAt: bigint; votes: number };
  /** This epoch's votes: guardian -> candidate (PqRecovery.choiceOf), for guardians who voted. */
  choices: { guardian: Hex; candidate: Hex }[];
}

/** Votes per candidate in the current round, most votes first. */
export function recoveryTally(v: RecoveryView): { candidate: Hex; votes: number }[] {
  const m = new Map<string, { candidate: Hex; votes: number }>();
  for (const c of v.choices) {
    const k = c.candidate.toLowerCase();
    const e = m.get(k) ?? { candidate: c.candidate, votes: 0 };
    e.votes += 1;
    m.set(k, e);
  }
  return [...m.values()].sort((a, b) => b.votes - a.votes);
}

/** One-line state of a recovery round and what remains to be done (PqRecovery's rules). */
export function recoveryStatus(v: RecoveryView, now: bigint) {
  const p = v.pending;
  if (p.startedAt === 0n) return { phase: "idle" as const, message: `owner ${v.owner}, no recovery running` };
  if (p.thresholdReachedAt === 0n) {
    if (now > p.startedAt + RECOVERY_VOTE_WINDOW)
      return { phase: "stale" as const, message: "the round missed its 7-day vote window: anyone can expire it" };
    const lead = recoveryTally(v)[0];
    const missing = v.guardians.filter((g) => !v.choices.some((c) => c.guardian.toLowerCase() === g.toLowerCase()));
    return {
      phase: "collecting" as const,
      message: `${p.votes} vote(s) cast; leading ${lead?.candidate ?? "-"} with ${lead?.votes ?? 0}/${v.threshold}; not yet voted: ${missing.join(", ") || "none"}`,
    };
  }
  const at = p.thresholdReachedAt + v.delay;
  if (now < at) return { phase: "armed" as const, executableAt: at, message: `armed for ${p.newOwner}: the owner can veto; final in ${at - now}s` };
  return { phase: "ready" as const, executableAt: at, message: `ready: anyone can finalize ownership to ${p.newOwner} (the owner can still veto until then)` };
}
