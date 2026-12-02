/**
 * Multisig "approval bundles": the portable form of a PqMultisig proposal that
 * guardians pass around (chat, email, QR) to collect ML-DSA-87 signatures.
 *
 * Security reasoning:
 * - A bundle carries the call (to, value, data, deadline, nonce) AND the message
 *   bytes. On import we recompute the message locally from the call fields and
 *   reject the bundle if it differs, so a co-guardian is never tricked into
 *   signing bytes that do not match the call shown on screen.
 * - Signatures inside a bundle are untrusted until verified locally with
 *   pqcVerify against each guardian's key registered on chain; the contract
 *   checks them again on execute, so a forged bundle can only waste gas.
 */
import { msigMessageLocal } from "@phylax/core";
import { isAddress, isHex, type Hex } from "viem";
import { b64url, unb64 } from "./bytes.ts";

export interface ApprovalBundle {
  v: 1;
  kind: "phylax-msig-approval";
  chainId: number;
  wallet: Hex;
  nonce: bigint;
  to: Hex;
  value: bigint;
  data: Hex;
  deadline: bigint;
  message: Hex;
  /** signer address (lowercase) → ML-DSA-87 signature hex. */
  sigs: Record<string, Hex>;
}

const PREFIX = "phylax-msig:";

export function encodeBundle(b: ApprovalBundle): string {
  const json = JSON.stringify(b, (_k, v) => (typeof v === "bigint" ? v.toString() : v));
  return PREFIX + b64url(new TextEncoder().encode(json));
}

export function decodeBundle(text: string): ApprovalBundle {
  const t = text.trim();
  const raw = t.startsWith("{") ? t : new TextDecoder().decode(unb64(t.startsWith(PREFIX) ? t.slice(PREFIX.length) : t));
  const o = JSON.parse(raw) as Record<string, unknown>;
  if (o.kind !== "phylax-msig-approval" || o.v !== 1) throw new Error("not a Phylax multisig approval bundle");
  for (const k of ["wallet", "to"] as const) if (!isAddress(String(o[k]))) throw new Error(`bundle field "${k}" is not an address`);
  for (const k of ["data", "message"] as const) if (!isHex(o[k])) throw new Error(`bundle field "${k}" is not hex`);
  const sigs: Record<string, Hex> = {};
  for (const [a, s] of Object.entries((o.sigs ?? {}) as Record<string, unknown>)) {
    if (!isAddress(a) || !isHex(s)) throw new Error("bundle has a malformed signature entry");
    sigs[a.toLowerCase()] = s;
  }
  const b: ApprovalBundle = {
    v: 1,
    kind: "phylax-msig-approval",
    chainId: Number(o.chainId),
    wallet: o.wallet as Hex,
    nonce: BigInt(String(o.nonce)),
    to: o.to as Hex,
    value: BigInt(String(o.value)),
    data: o.data as Hex,
    deadline: BigInt(String(o.deadline)),
    message: o.message as Hex,
    sigs,
  };
  if (bundleMessage(b).toLowerCase() !== b.message.toLowerCase())
    throw new Error("bundle rejected: its message bytes do not match its call fields (possible tampering)");
  return b;
}

/** The exact bytes every guardian signs, recomputed from the call fields. */
export const bundleMessage = (b: Omit<ApprovalBundle, "message" | "sigs" | "v" | "kind">) =>
  msigMessageLocal({ chainId: b.chainId, wallet: b.wallet, nonce: b.nonce, deadline: b.deadline, to: b.to, value: b.value, data: b.data });

/** Merge the signatures of two bundles for the same message. */
export function mergeBundles(a: ApprovalBundle, b: ApprovalBundle): ApprovalBundle {
  if (a.message.toLowerCase() !== b.message.toLowerCase()) throw new Error("these bundles approve different calls (message bytes differ)");
  return { ...a, sigs: { ...a.sigs, ...b.sigs } };
}
