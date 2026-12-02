/**
 * Escalations: the agent asks the owner to approve one specific call its session
 * caps refused, and the owner answers with an ML-DSA-87 signed `approveCall`.
 *
 * Channel: the request is signed by the agent (secp256k1 + ML-DSA-87, checked
 * against the key it registered on chain) and sealed to the owner's ML-KEM-1024
 * key, then posted on the PhylaxMailbox. A request is only a REQUEST: it moves
 * no money. The owner reviews the exact target, value and calldata and signs an
 * approval bound to those bytes (keccak256(data)), to one agent, until a time.
 *
 * Watchtower alerts travel the same way on their own topic.
 */
import { encodeAbiParameters, getAddress, isAddress, isHex, keccak256, toHex, type Hex } from "viem";
import { receiveSigned, sendSigned, type Identity, type ReceivedMessage } from "@phylax/core";

export const PURPOSE_ESCALATION = "phylax-warden-escalation-v1";
export const TOPIC_ESCALATION: Hex = keccak256(toHex("phylax.warden.escalation"));
export const KIND_ESCALATION = "warden.escalation";

export const PURPOSE_ALERT = "phylax-warden-alert-v1";
export const TOPIC_ALERT: Hex = keccak256(toHex("phylax.warden.alert"));
export const KIND_ALERT = "warden.alert";

/** What the agent asks the owner to approve. `value` is a decimal wei string (JSON has no bigint). */
export interface EscalationRequest {
  invoiceId: string;
  vendor?: string;
  target: Hex;
  value: string;
  data: Hex;
  reason: string;
  /** The on-chain refusal that triggered the request, e.g. "OverPerTxCap(5000…, 500…)". */
  refusal?: string;
  /** The agent's EVM address (the approval is bound to it). */
  agent: Hex;
}

/** Strict shape check of a request body after its signature verified (a valid signer can still send garbage). */
export function validateEscalation(x: unknown): EscalationRequest {
  const o = x as Record<string, unknown>;
  if (!o || typeof o !== "object") throw new Error("escalation body is not an object");
  const s = (k: string, max: number) => {
    if (typeof o[k] !== "string" || !(o[k] as string).length || (o[k] as string).length > max) throw new Error(`escalation field "${k}" must be a non-empty string ≤ ${max} chars`);
    return o[k] as string;
  };
  const invoiceId = s("invoiceId", 64);
  const target = s("target", 42);
  const agent = s("agent", 42);
  if (!isAddress(target, { strict: false })) throw new Error("escalation target is not an address");
  if (!isAddress(agent, { strict: false })) throw new Error("escalation agent is not an address");
  const value = s("value", 78);
  if (!/^\d+$/.test(value) || BigInt(value) <= 0n) throw new Error("escalation value must be a positive wei integer");
  const data = s("data", 20_000);
  if (!isHex(data) || data.length % 2 !== 0) throw new Error("escalation data must be 0x-prefixed even-length hex");
  const reason = s("reason", 1000);
  return {
    invoiceId,
    vendor: typeof o.vendor === "string" ? o.vendor.slice(0, 120) : undefined,
    target: getAddress(target),
    value,
    data: data as Hex,
    reason,
    refusal: typeof o.refusal === "string" ? o.refusal.slice(0, 300) : undefined,
    agent: getAddress(agent),
  };
}

/** keccak256 of the calldata: what the contract stores and compares (empty calldata hashes the empty string). */
export function dataHashOf(data: Hex): Hex {
  return keccak256(data);
}

/** abi.encode(agent, target, value, dataHash, validUntil): the args the owner's `warden.approveCall` signature covers. */
export function encodeApproveCallArgs(p: { agent: Hex; target: Hex; value: bigint; dataHash: Hex; validUntil: bigint }): Hex {
  return encodeAbiParameters(
    [{ type: "address" }, { type: "address" }, { type: "uint256" }, { type: "bytes32" }, { type: "uint64" }],
    [p.agent, p.target, p.value, p.dataHash, p.validUntil],
  );
}

/** abi.encode(approvalId): the args of `warden.revokeApproval`. */
export function encodeRevokeApprovalArgs(approvalId: Hex): Hex {
  return encodeAbiParameters([{ type: "bytes32" }], [approvalId]);
}

export async function sendEscalation(agent: Identity, ownerQor: string, req: EscalationRequest) {
  return sendSigned(agent, ownerQor, KIND_ESCALATION, validateEscalation(req), PURPOSE_ESCALATION, TOPIC_ESCALATION);
}

export interface VerifiedEscalation {
  /** 1-based position among verified requests, oldest first (stable while the mailbox only grows). */
  no: number;
  mailId: string;
  ts: number;
  request: EscalationRequest;
}

/**
 * Every escalation addressed to `owner` from `agentQor`. Only messages whose
 * signature verified against the agent's on-chain ML-DSA-87 key, whose mailbox
 * poster is the signer, whose kind is right and whose body is well-formed are
 * numbered; the rest come back in `rejected` with the reason.
 */
export async function readEscalations(owner: Identity, agentQor: string, maxAgeMs = 7 * 86400_000) {
  const msgs = await receiveSigned<EscalationRequest>(owner, TOPIC_ESCALATION, PURPOSE_ESCALATION, { from: agentQor, maxAgeMs });
  const verified: VerifiedEscalation[] = [];
  const rejected: { message: ReceivedMessage<EscalationRequest>; error: string }[] = [];
  for (const m of msgs) {
    if (!m.verified || !m.signed) {
      rejected.push({ message: m, error: m.error ?? "not verified" });
      continue;
    }
    if (m.signed.payload.kind !== KIND_ESCALATION) {
      rejected.push({ message: m, error: `unexpected kind ${m.signed.payload.kind}` });
      continue;
    }
    try {
      verified.push({ no: verified.length + 1, mailId: String(m.item.id), ts: m.signed.payload.ts, request: validateEscalation(m.signed.payload.body) });
    } catch (e) {
      rejected.push({ message: m, error: (e as Error).message });
    }
  }
  return { verified, rejected };
}

/** Pick a request by its number ("3") or by invoice id (the latest request for it). */
export function pickEscalation(list: VerifiedEscalation[], sel: string): VerifiedEscalation | undefined {
  if (/^\d+$/.test(sel)) return list.find((e) => e.no === Number(sel));
  return list.filter((e) => e.request.invoiceId === sel).at(-1);
}

export interface WatchAlert {
  rule: string;
  severity: "warn" | "critical";
  message: string;
  warden: Hex;
  agent?: Hex;
  detail?: Record<string, string>;
  autoPaused?: boolean;
}
