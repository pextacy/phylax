/**
 * Authenticated, encrypted messages between QoreChain accounts.
 *
 * A message is JSON, signed with the sender's secp256k1 AND ML-DSA-87 keys
 * (QoreSign `signMessage`), then sealed to the recipient's ML-KEM-1024 key
 * (QoreSeal) and posted on the PhylaxMailbox. The recipient opens it, then
 * verifies the signature against the ML-DSA-87 key the sender registered on
 * chain (`verifyMessageWithChain`). Forged, stale (older than maxAgeMs) or
 * misaddressed messages are refused, and the envelope is bound to the account
 * that posted it (sealAad), so a copy re-posted by someone else does not open.
 * The same message is returned on every read: callers act on the latest one.
 */
import { signMessage, type MessageSignature } from "@qorechain/qoresign";
import { verifyMessageWithChain } from "@qorechain/qoresign/network";
import type { Hex } from "viem";
import { NETWORK } from "./config.ts";
import type { Identity } from "./identity.ts";
import { currentSealIndex, inbox, post, resolveRecipient, sealAad, sealTo, toQorAddress, tryOpen, type MailItem } from "./seal.ts";

export interface Payload<T = unknown> {
  v: 1;
  kind: string;
  from: string; // qor1
  to: string; // qor1
  ts: number; // unix ms
  nonce: string; // random hex
  body: T;
}

export interface SignedPayload<T = unknown> {
  payload: Payload<T>;
  signature: MessageSignature;
}

/** Canonical bytes of a payload (stable key order). */
export function canonical(p: Payload): string {
  return JSON.stringify({ v: p.v, kind: p.kind, from: p.from, to: p.to, ts: p.ts, nonce: p.nonce, body: p.body });
}

export function signPayload<T>(id: Identity, to: string, kind: string, body: T): SignedPayload<T> {
  const nonce = Array.from(crypto.getRandomValues(new Uint8Array(12)), (b) => b.toString(16).padStart(2, "0")).join("");
  const payload: Payload<T> = { v: 1, kind, from: id.cosmos, to: to.startsWith("qor1") ? to : toQorAddress(to), ts: Date.now(), nonce, body };
  const signature = signMessage({
    chainId: NETWORK.cosmosChainId,
    signer: id.cosmos,
    data: canonical(payload),
    classicalKey: id.classical,
    pqKey: id.pq,
  });
  return { payload, signature };
}

/** Verify a signed payload against the sender's ML-DSA-87 key registered on chain. Throws on failure. */
export async function verifyPayload(sp: SignedPayload, expect: { to?: string; from?: string; maxAgeMs?: number } = {}) {
  if (sp.signature.signatureType !== "ml-dsa-87-hybrid" || !sp.signature.pq) throw new Error("not signed with ML-DSA-87");
  if (expect.from && sp.payload.from !== expect.from) throw new Error(`unexpected sender ${sp.payload.from}`);
  if (expect.to && sp.payload.to !== expect.to) throw new Error(`addressed to ${sp.payload.to}, not to us`);
  if (expect.maxAgeMs !== undefined && Date.now() - sp.payload.ts > expect.maxAgeMs) throw new Error("message too old");
  await verifyMessageWithChain({
    rest: NETWORK.rest,
    chainId: NETWORK.cosmosChainId,
    signer: sp.payload.from,
    data: canonical(sp.payload),
    signature: sp.signature,
    requirePq: true,
  });
}

/** Sign, seal to the recipient's registered ML-KEM key, and post on the mailbox. */
export async function sendSigned<T>(id: Identity, to: string, kind: string, body: T, purpose: string, topic: Hex) {
  const r = await resolveRecipient(to);
  const sp = signPayload(id, r.address, kind, body);
  const envelope = sealTo([r.recipient], new TextEncoder().encode(JSON.stringify(sp)), purpose, sealAad(id.evm, topic));
  const res = await post(id, [r.evm], topic, envelope);
  return { ...res, payload: sp.payload, envelopeBytes: envelope.length };
}

export interface ReceivedMessage<T = unknown> {
  item: MailItem;
  signed?: SignedPayload<T>;
  verified: boolean;
  error?: string;
}

/** Read, open and verify every message on `topic` addressed to `id`. */
export async function receiveSigned<T>(id: Identity, topic: Hex, purpose: string, opts: { from?: string; maxAgeMs?: number } = {}) {
  const items = await inbox(id.cosmos, topic);
  // After `seal rotate`, senders seal to the newest key: try every index up to the current one.
  const maxIndex = await currentSealIndex(id).catch(() => 8);
  const out: ReceivedMessage<T>[] = [];
  for (const item of items) {
    const opened = tryOpen(id, item.envelope, purpose, maxIndex, sealAad(item.from, item.topic));
    if (!opened) {
      out.push({ item, verified: false, error: "cannot open: not sealed to our keys" });
      continue;
    }
    try {
      const signed = JSON.parse(new TextDecoder().decode(opened.plaintext)) as SignedPayload<T>;
      try {
        await verifyPayload(signed, { to: id.cosmos, ...opts });
        // The mailbox records who posted; it must be the signer.
        if (toQorAddress(item.from) !== signed.payload.from) throw new Error("posted by a different account than the signer");
        out.push({ item, signed, verified: true });
      } catch (e) {
        out.push({ item, signed, verified: false, error: (e as Error).message });
      }
    } catch {
      out.push({ item, verified: false, error: "malformed message" });
    }
  }
  return out;
}
