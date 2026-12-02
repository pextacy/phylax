/**
 * Post-quantum sealed messages to QoreChain addresses (QoreSeal), with the
 * PhylaxMailbox contract as the public dead-drop.
 *
 * - Keys: ML-KEM-1024 + X25519, derived from the identity's mnemonic (QoreSeal spec §4).
 * - Registration: the ML-KEM-1024 public key goes into the chain's native KEM
 *   registry (hybrid-signed tx, see chain.ts).
 * - Binding: a recipient card, signed by the account's secp256k1 AND ML-DSA-87
 *   keys, binds both encryption keys to the account. It is published on the
 *   mailbox and verified by every sender against the keys on chain.
 * - Sealing and opening happen client-side only. The chain stores ciphertext.
 */
import {
  deriveSealKeys,
  open,
  parseEnvelope,
  seal,
  signRecipientCard,
  verifyRecipientCard,
  type RecipientCard,
  type SealKeyPair,
  type SealRecipient,
} from "@qorechain/qoreseal";
import { fetchKemKey } from "@qorechain/qoreseal/network";
import { fetchPqKeyStatus } from "@qorechain/qoresign/network";
import { bytesToHex, encodeAbiParameters, hexToBytes, keccak256, toHex, type Abi, type AbiEvent, type AbiFunction, type Hex } from "viem";
import { KeyRegistryAbi, PhylaxMailboxAbi } from "./abi.ts";
import { equalBytes, kemStatus, registerKemKey, type NativeResult, type RestFetch } from "./chain.ts";
import { NETWORK, contractAddress, deployment } from "./config.ts";
import { PhylaxError } from "./errors.ts";
import { getLogsChunked, publicClient, write, type WriteResult } from "./evm.ts";
import type { Identity } from "./identity.ts";
import { ACTIONS, approve } from "./pq.ts";
import { ensureWindow, waitForWindowNonce } from "./window.ts";
import { toEvmAddress, toQorAddress } from "@qorechain/evm/window";

export const PURPOSE = {
  seal: "phylax-seal-v1",
  wardenCommand: "phylax-warden-command-v1",
  wardenReport: "phylax-warden-report-v1",
} as const;

export const TOPIC = {
  sealMessage: keccak256(toHex("phylax.seal.message")),
  sealFile: keccak256(toHex("phylax.seal.file")),
  wardenCommand: keccak256(toHex("phylax.warden.command")),
  wardenReport: keccak256(toHex("phylax.warden.report")),
} as const;

export { parseEnvelope, toEvmAddress, toQorAddress };

/** The identity's sealing keys number `index` (rotate by moving to the next index). */
export function sealKeys(id: Identity, index = 0): SealKeyPair {
  return deriveSealKeys({ mnemonic: id.mnemonic, index });
}

/** Sign a recipient card: binds the KEM keys to the account with both of its signing keys. */
export function makeCard(id: Identity, keys: SealKeyPair): RecipientCard {
  return signRecipientCard({
    chainId: NETWORK.cosmosChainId,
    address: id.cosmos,
    keys,
    classicalKey: id.classical,
    pqKey: id.pq,
  });
}

// ------------------------------------------------------------- mailbox I/O

const mailbox = () => contractAddress("PhylaxMailbox");
const fromBlock = () => BigInt(deployment("PhylaxMailbox").block || 0);

export async function publishCard(id: Identity, card: RecipientCard): Promise<WriteResult> {
  return write(id, {
    address: mailbox(),
    abi: PhylaxMailboxAbi,
    functionName: "publishCard",
    args: [toHex(JSON.stringify(card))],
    gas: 400_000n,
  });
}

// --------------------------------------------- mailbox feature detection

/**
 * Whether the PhylaxMailbox ABI this build was generated from has a function or
 * event (newer mailboxes add revokeCard / acknowledge / CardRevoked). Features
 * are detected on the ABI at runtime so this library works with both.
 */
export function mailboxHas(kind: "function" | "event", name: string): boolean {
  return (PhylaxMailboxAbi as Abi).some((x) => x.type === kind && "name" in x && x.name === name);
}

const mailboxItem = <T extends AbiFunction | AbiEvent>(kind: "function" | "event", name: string) =>
  (PhylaxMailboxAbi as Abi).find((x) => x.type === kind && "name" in x && x.name === name) as T | undefined;

/** A CardPublished / CardRevoked log reduced to what the card logic needs. */
export interface CardLog {
  blockNumber: bigint;
  logIndex: number;
  /** Hex of the card JSON (CardPublished only). */
  card?: Hex;
}

const after = (a: CardLog, b: CardLog) => a.blockNumber > b.blockNumber || (a.blockNumber === b.blockNumber && a.logIndex > b.logIndex);

/**
 * The account's current card from its published and revoked logs: the newest
 * well-formed card for the account, unless a revocation came after it (a card
 * published after a revocation is valid again). Pure: tested offline.
 */
export function pickLatestCard(published: CardLog[], revoked: CardLog[], account: string): RecipientCard | null {
  const qor = account.startsWith("qor1") ? account : toQorAddress(account);
  const lastRevoke = revoked.reduce<CardLog | null>((m, r) => (!m || after(r, m) ? r : m), null);
  // Publishing needs only the account's classical key, so whoever holds it could re-post an
  // older card. Among the cards published after the last revocation, the one with the newest
  // issuedAt wins: that date sits inside the card's ML-DSA-87 signature and cannot be faked.
  const sorted = [...published].sort((a, b) => (after(a, b) ? -1 : after(b, a) ? 1 : 0));
  let best: { card: RecipientCard; t: number } | null = null;
  for (const log of sorted) {
    if (lastRevoke && !after(log, lastRevoke)) break;
    try {
      const card = JSON.parse(new TextDecoder().decode(hexToBytes(log.card as Hex))) as RecipientCard;
      if (card.address !== qor) continue;
      const t = Date.parse(card.issuedAt);
      if (!best || (Number.isFinite(t) && t > best.t)) best = { card, t: Number.isFinite(t) ? t : -Infinity };
    } catch {
      /* not a card: skip */
    }
  }
  return best?.card ?? null;
}

/** CardRevoked logs of an account (empty when the mailbox has no such event). */
async function revokedLogs(account: Hex): Promise<CardLog[]> {
  const ev = mailboxItem<AbiEvent>("event", "CardRevoked");
  if (!ev) return [];
  const indexedAddr = ev.inputs.find((i) => i.indexed && i.type === "address");
  const pub = publicClient();
  const logs = await getLogsChunked(
    (from, to) =>
      pub.getContractEvents({
        address: mailbox(),
        abi: [ev],
        eventName: ev.name,
        ...(indexedAddr?.name ? { args: { [indexedAddr.name]: account } } : {}),
        fromBlock: from,
        toBlock: to,
      } as never) as Promise<{ args: Record<string, unknown>; blockNumber: bigint; logIndex: number }[]>,
    fromBlock(),
  );
  const firstAddr = ev.inputs.find((i) => i.type === "address")?.name;
  return logs
    .filter((l) => !firstAddr || String(l.args[firstAddr]).toLowerCase() === account.toLowerCase())
    .map((l) => ({ blockNumber: l.blockNumber, logIndex: l.logIndex }));
}

/** The latest card an account published on the mailbox (unverified); null when none, or when it was revoked since. */
export async function latestCard(address: string): Promise<RecipientCard | null> {
  const account = address.startsWith("qor1") ? toEvmAddress(address) : (address as Hex);
  const pub = publicClient();
  const [logs, revoked] = await Promise.all([
    getLogsChunked(
      (from, to) =>
        pub.getContractEvents({ address: mailbox(), abi: PhylaxMailboxAbi, eventName: "CardPublished", args: { account }, fromBlock: from, toBlock: to }),
      fromBlock(),
    ),
    revokedLogs(account),
  ]);
  return pickLatestCard(
    logs.map((l) => ({ blockNumber: l.blockNumber, logIndex: l.logIndex, card: l.args.card as Hex })),
    revoked,
    account,
  );
}

/** Whether the account revoked its card after its last publication. */
export async function cardRevoked(address: string): Promise<boolean> {
  if (!mailboxHas("event", "CardRevoked")) return false;
  const account = address.startsWith("qor1") ? toEvmAddress(address) : (address as Hex);
  const revoked = await revokedLogs(account);
  if (!revoked.length) return false;
  return (await latestCard(account)) === null;
}

export interface ResolvedRecipient {
  address: string; // qor1
  evm: Hex;
  recipient: SealRecipient;
  card: RecipientCard;
  kemRegisteredHeight?: bigint;
}

/**
 * Resolve a recipient by address: read its ML-KEM-1024 key from the chain's KEM
 * registry and its ML-DSA-87 key from the PQC registry, fetch its card from the
 * mailbox and verify the card against both. Throws when anything does not match.
 */
export async function resolveRecipient(address: string): Promise<ResolvedRecipient> {
  const qor = address.startsWith("qor1") ? address : toQorAddress(address);
  const [kem, pq, card] = await Promise.all([
    fetchKemKey({ rest: NETWORK.rest, address: qor }),
    fetchPqKeyStatus({ rest: NETWORK.rest, address: qor }),
    latestCard(qor),
  ]);
  const hint = "they need to run: npm run seal -- setup <their name>";
  if (!kem.registered || !kem.publicKey) throw new PhylaxError("KEM_KEY_MISSING", `${qor} has no ML-KEM-1024 key registered on chain`, { hint });
  if (!pq.registered || !pq.publicKey) throw new PhylaxError("PQ_KEY_MISSING", `${qor} has no ML-DSA-87 key registered on chain`, { hint });
  if (!card) throw new PhylaxError("CARD_INVALID", `${qor} has no current recipient card on the Phylax mailbox (never published, or revoked)`, { hint });
  let recipient: SealRecipient;
  try {
    recipient = verifyRecipientCard({ card, chainId: NETWORK.cosmosChainId, address: qor, mlkemPublicKey: kem.publicKey, pqPublicKey: pq.publicKey });
  } catch (e) {
    // A stale card (published before a key rotation) or a forged one: never seal to it.
    throw new PhylaxError("CARD_INVALID", `${qor}'s recipient card does not verify against its keys on chain (${(e as Error).message})`, {
      hint: "the recipient must publish a fresh card (npm run seal -- rotate <name> or setup <name>)",
      cause: e,
    });
  }
  return { address: qor, evm: toEvmAddress(qor), recipient, card, kemRegisteredHeight: kem.registeredHeight };
}

/** Seal bytes to recipients (hybrid ML-KEM-1024 + X25519, AES-256-GCM payload). */
export function sealTo(
  recipients: SealRecipient[],
  plaintext: Uint8Array,
  purpose: string,
  aad?: Uint8Array,
  opts: { anonymous?: boolean; mode?: "hybrid" | "mlkem" } = {},
): Uint8Array {
  // anonymous: zero recipient hints, so the envelope itself does not say which entry is whose
  // (the mailbox's Delivered events still list the addresses it was delivered to).
  return seal({ chainId: NETWORK.cosmosChainId, purpose, recipients, plaintext, aad, ...opts });
}

/**
 * Additional authenticated data that binds an envelope to the account that posts
 * it and the mailbox topic. Anyone can copy an envelope out of the logs and post
 * it again; with this AAD the copy no longer opens, so "from" cannot be faked.
 */
export function sealAad(poster: string, topic: Hex): Uint8Array {
  const evm = poster.startsWith("qor1") ? toEvmAddress(poster) : poster;
  return new TextEncoder().encode(`phylax-seal-v1|${evm.toLowerCase()}|${topic.toLowerCase()}`);
}

/** Try to open an envelope with the current and older key indexes. */
export function tryOpen(id: Identity, envelope: Uint8Array, purpose: string, maxIndex = 0, aad?: Uint8Array) {
  for (let i = maxIndex; i >= 0; i--) {
    try {
      return { plaintext: open({ chainId: NETWORK.cosmosChainId, purpose, envelope, keys: sealKeys(id, i), aad }), keyIndex: i };
    } catch {
      /* next key */
    }
  }
  return null;
}

export async function post(id: Identity, to: Hex[], topic: Hex, envelope: Uint8Array): Promise<WriteResult> {
  const gas = 300_000n + BigInt(envelope.length) * 40n + BigInt(to.length) * 10_000n;
  return write(id, { address: mailbox(), abi: PhylaxMailboxAbi, functionName: "post", args: [to, topic, bytesToHex(envelope)], gas });
}

export interface MailItem {
  id: bigint;
  from: Hex;
  topic: Hex;
  to: readonly Hex[];
  envelope: Uint8Array;
  txHash: Hex;
  blockNumber: bigint;
}

/** Every envelope delivered to `address` (optionally on one topic), oldest first. */
export async function inbox(address: string, topic?: Hex): Promise<MailItem[]> {
  const to = address.startsWith("qor1") ? toEvmAddress(address) : (address as Hex);
  const pub = publicClient();
  const delivered = await getLogsChunked(
    (from, toB) =>
      pub.getContractEvents({ address: mailbox(), abi: PhylaxMailboxAbi, eventName: "Delivered", args: { to }, fromBlock: from, toBlock: toB }),
    fromBlock(),
  );
  const wanted = delivered.filter((d) => !topic || d.args.topic === topic);
  const items: MailItem[] = [];
  for (const d of wanted) {
    const posted = await pub.getContractEvents({
      address: mailbox(),
      abi: PhylaxMailboxAbi,
      eventName: "Posted",
      args: { id: d.args.id },
      fromBlock: d.blockNumber,
      toBlock: d.blockNumber,
    });
    const p = posted[0];
    if (!p) continue;
    items.push({
      id: p.args.id as bigint,
      from: p.args.from as Hex,
      topic: p.args.topic as Hex,
      to: p.args.to as readonly Hex[],
      envelope: hexToBytes(p.args.envelope as Hex),
      txHash: p.transactionHash,
      blockNumber: p.blockNumber,
    });
  }
  return items;
}

/** Everything posted on the mailbox, as any observer with chain access sees it. */
export async function observe(limit = 20): Promise<MailItem[]> {
  const pub = publicClient();
  const posted = await getLogsChunked(
    (from, to) => pub.getContractEvents({ address: mailbox(), abi: PhylaxMailboxAbi, eventName: "Posted", fromBlock: from, toBlock: to }),
    fromBlock(),
  );
  return posted.slice(-limit).map((p) => ({
    id: p.args.id as bigint,
    from: p.args.from as Hex,
    topic: p.args.topic as Hex,
    to: p.args.to as readonly Hex[],
    envelope: hexToBytes(p.args.envelope as Hex),
    txHash: p.transactionHash,
    blockNumber: p.blockNumber,
  }));
}

// ------------------------------------------------- EVM key registry (mirror)

/**
 * Also bind the sealing keys in the EVM KeyRegistry contract: the registration
 * carries the account's ML-DSA-87 signature over the key hashes, checked on chain
 * with pqcVerify. EVM contracts can then read a recipient's ML-KEM key directly.
 */
export async function registerEvmKeys(id: Identity, keys: SealKeyPair) {
  const registry = contractAddress("KeyRegistry");
  // KeyRegistry.registerArgs, built locally so the signed args cannot come from the RPC
  const args = encodeAbiParameters([{ type: "bytes32" }, { type: "bytes32" }], [keccak256(keys.mlkemPublicKey), keccak256(keys.x25519PublicKey)]);
  const ap = await approve(id, registry, KeyRegistryAbi, ACTIONS.keys.register, args);
  return write(id, {
    address: registry,
    abi: KeyRegistryAbi,
    functionName: "register",
    args: [bytesToHex(keys.mlkemPublicKey), bytesToHex(keys.x25519PublicKey), ap.deadline, ap.signature],
    gas: 3_000_000n,
  });
}

/** Read an account's keys from the EVM KeyRegistry. */
export async function evmKeysOf(address: string) {
  const evm = address.startsWith("qor1") ? toEvmAddress(address) : (address as Hex);
  const [kemPk, x25519Pk, version, updatedAt, active] = (await publicClient().readContract({
    address: contractAddress("KeyRegistry"),
    abi: KeyRegistryAbi,
    functionName: "kemOf",
    args: [evm],
  })) as [Hex, Hex, bigint, bigint, boolean];
  return { kemPk, x25519Pk, version, updatedAt, active };
}

/** Every KeyRegistered / KeyRevoked event of an account in the EVM KeyRegistry, oldest first. */
export async function evmKeyHistory(address: string) {
  const evm = address.startsWith("qor1") ? toEvmAddress(address) : (address as Hex);
  const registry = contractAddress("KeyRegistry");
  const pub = publicClient();
  const from = BigInt(deployment("KeyRegistry").block || 0);
  const [reg, rev] = await Promise.all([
    getLogsChunked((a, b) => pub.getContractEvents({ address: registry, abi: KeyRegistryAbi, eventName: "KeyRegistered", args: { account: evm }, fromBlock: a, toBlock: b }), from),
    getLogsChunked((a, b) => pub.getContractEvents({ address: registry, abi: KeyRegistryAbi, eventName: "KeyRevoked", args: { account: evm }, fromBlock: a, toBlock: b }), from),
  ]);
  return [
    ...reg.map((l) => ({ kind: "registered" as const, version: l.args.version as bigint, kemHash: l.args.kemHash as Hex, block: l.blockNumber, tx: l.transactionHash })),
    ...rev.map((l) => ({ kind: "revoked" as const, version: l.args.version as bigint, kemHash: undefined, block: l.blockNumber, tx: l.transactionHash })),
  ].sort((a, b) => (a.block < b.block ? -1 : a.block > b.block ? 1 : 0));
}

// ------------------------------------------------------- key rotation

const envName = (name: string) => `PHYLAX_SEAL_INDEX_${name.toUpperCase().replace(/[^A-Z0-9]/g, "_")}`;

function envIndex(name: string): number | undefined {
  const p = (globalThis as { process?: { env?: Record<string, string | undefined> } }).process;
  const v = p?.env?.[envName(name)]?.trim();
  if (!v) return undefined;
  if (!/^\d{1,4}$/.test(v)) throw new PhylaxError("KEM_KEY_MISMATCH", `${envName(name)} must be a key index like 0, 1, 2 (got "${v}")`);
  return Number(v);
}

/**
 * The sealing-key index currently in use by `id`: `PHYLAX_SEAL_INDEX_<NAME>`
 * when set; otherwise the index whose ML-KEM-1024 key equals the key registered
 * on chain (probing 0..maxProbe); 0 when nothing is registered yet. Throws
 * KEM_KEY_MISMATCH when the registered key is none of ours (registered from
 * another mnemonic or beyond maxProbe).
 */
export async function currentSealIndex(id: Identity, maxProbe = 8, opts: { fetch?: RestFetch; ignoreEnv?: boolean } = {}): Promise<number> {
  const env = opts.ignoreEnv ? undefined : envIndex(id.name);
  if (env !== undefined) return env;
  const kem = await kemStatus(id.cosmos, { fetch: opts.fetch });
  if (!kem.registered || !kem.publicKey) return 0;
  for (let i = 0; i <= maxProbe; i++) if (equalBytes(sealKeys(id, i).mlkemPublicKey, kem.publicKey)) return i;
  throw new PhylaxError("KEM_KEY_MISMATCH", `the ML-KEM-1024 key registered for ${id.cosmos} is not one of ${id.name}'s key indexes 0..${maxProbe}`, {
    hint: `set ${envName(id.name)} if you rotated beyond ${maxProbe}, or re-register with npm run seal -- rotate ${id.name}`,
  });
}

export interface RotationResult {
  index: number;
  kem: NativeResult | "already";
  card: WriteResult;
  keyRegistry?: WriteResult;
}

/**
 * Rotate the sealing keys to `nextIndex`: register the new ML-KEM-1024 key in
 * the native registry (hybrid-signed), publish a new card binding it, and
 * update the EVM KeyRegistry when deployed. The window is checked FIRST, so a
 * rotation never stops half-way with the native key changed but no card
 * (senders would then refuse the stale card, which is safe, but unhelpful).
 * Envelopes sealed to older keys still open: tryOpen walks back through the
 * indexes, all derived from the same mnemonic.
 */
export async function rotateSealKeys(id: Identity, nextIndex: number, opts: { onStep?: (msg: string) => void } = {}): Promise<RotationResult> {
  if (!Number.isInteger(nextIndex) || nextIndex < 0) throw new PhylaxError("KEM_KEY_MISMATCH", `key index must be a non-negative integer (got ${nextIndex})`);
  const hasRegistry = Boolean(deployment("KeyRegistry").address);
  const targets = [mailbox(), ...(hasRegistry ? [contractAddress("KeyRegistry")] : [])];
  const needs = { needTxs: targets.length, targets };
  await ensureWindow(id, needs);
  const keys = sealKeys(id, nextIndex);
  const kem = await registerKemKey(id, keys.mlkemPublicKey);
  if (kem !== "already" && kem.code !== 0) throw new PhylaxError("KEM_KEY_MISSING", `the chain refused the ML-KEM-1024 key: ${kem.rawLog}`);
  opts.onStep?.(`ML-KEM-1024 key #${nextIndex} registered natively`);
  // The native tx advanced the unified account's nonce: wait for the EVM lane to see it.
  if (kem !== "already") await waitForWindowNonce(id, needs);
  const card = await publishCard(id, makeCard(id, keys));
  opts.onStep?.("new recipient card published");
  const keyRegistry = hasRegistry ? await registerEvmKeys(id, keys) : undefined;
  if (keyRegistry) opts.onStep?.("KeyRegistry updated");
  return { index: nextIndex, kem, card, keyRegistry };
}

/**
 * Revoke the account's recipient card on the mailbox (PhylaxMailbox.revokeCard,
 * when the deployed ABI has it). Senders then refuse to seal to the account
 * until it publishes a new card.
 */
export async function revokeCard(id: Identity): Promise<WriteResult> {
  const fn = mailboxItem<AbiFunction>("function", "revokeCard");
  if (!fn) throw new PhylaxError("UNSUPPORTED", "this PhylaxMailbox has no revokeCard()", { hint: "regenerate the ABI (npm run abi) after deploying a mailbox with card revocation" });
  if (fn.inputs.length !== 0) throw new PhylaxError("UNSUPPORTED", `revokeCard(${fn.inputs.map((i) => i.type).join(",")}) has an unexpected signature`);
  return write(id, { address: mailbox(), abi: PhylaxMailboxAbi as Abi, functionName: "revokeCard", args: [], gas: 200_000n });
}

/** Acknowledge receipt of envelope `messageId` on the mailbox (PhylaxMailbox.acknowledge, when present). */
export async function acknowledge(id: Identity, messageId: bigint): Promise<WriteResult> {
  const fn = mailboxItem<AbiFunction>("function", "acknowledge");
  if (!fn) throw new PhylaxError("UNSUPPORTED", "this PhylaxMailbox has no acknowledge()", { hint: "regenerate the ABI (npm run abi) after deploying a mailbox with acknowledgements" });
  if (fn.inputs.length !== 1 || !/^uint/.test(fn.inputs[0].type)) throw new PhylaxError("UNSUPPORTED", `acknowledge(${fn.inputs.map((i) => i.type).join(",")}) has an unexpected signature`);
  return write(id, { address: mailbox(), abi: PhylaxMailboxAbi as Abi, functionName: "acknowledge", args: [messageId], gas: 200_000n });
}
