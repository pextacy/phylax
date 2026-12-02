/**
 * Phylax Seal: post-quantum end-to-end encrypted dead-drop for QoreChain addresses.
 *
 *   npm run seal -- setup <name>                       register ML-DSA-87 + ML-KEM-1024 keys, publish the signed recipient card
 *   npm run seal -- lookup <name|qor1…|0x…>            what any sender sees: keys on chain, card verified against them
 *   npm run seal -- whois <name|qor1…|0x…>             every registry: PQC key, KEM key, card (revoked?), KeyRegistry history
 *   npm run seal -- send <from> <to[,to2…]> "text" [--anonymous]   seal a message client-side, post the ciphertext
 *   npm run seal -- send-file <from> <to[,to2…]> <path> [--anonymous]   a file; large files go as ordered ≤ 48 KB chunks + manifest
 *   npm run seal -- inbox <name> [--save dir] [--json] open envelopes addressed to <name>; chunked files reassembled + SHA-256 checked
 *   npm run seal -- ack <name> <id>                    acknowledge envelope <id> on chain (signed read receipt)
 *   npm run seal -- rotate <name> [--to N]             move to the next sealing-key index (native KEM key, card, KeyRegistry)
 *   npm run seal -- revoke <name>                      revoke the recipient card (senders refuse to seal to it)
 *   npm run seal -- observe                            what an observer with full chain access sees: ciphertext only
 *   npm run seal -- tamper <name>                      flip one bit of the latest envelope and try to open it
 */
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { basename, join } from "node:path";
import { bytesToHex } from "viem";
import {
  MAX_SEAL_ENVELOPE,
  PURPOSE,
  TOPIC,
  acknowledge,
  cardRevoked,
  contractAddress,
  currentSealIndex,
  decodeDoc,
  deployment,
  encodeDoc,
  ensureWindow,
  evmKeyHistory,
  evmKeysOf,
  explain,
  inbox,
  kemStatus,
  latestCard,
  mailboxHas,
  makeCard,
  observe,
  parseEnvelope,
  post,
  pqStatus,
  publishCard,
  reassembleFiles,
  registerEvmKeys,
  registerKemKey,
  registerPqKey,
  resolveRecipient,
  revokeCard,
  rotateSealKeys,
  sealKeys,
  sealAad,
  sealTo,
  splitFileForSeal,
  toQorAddress,
  tryOpen,
  txLink,
  waitForWindowNonce,
  type MailItem,
  type OpenedDoc,
  type ResolvedRecipient,
  type SealedDoc,
} from "@phylax/core";
import { c, fail, flags, hasIdentity, loadIdentity, resolveAddress } from "@phylax/core/node";

const ok = c.g("✓");
const no = c.r("✗");

/** Pull boolean switches (e.g. --anonymous) out of the arguments so they do not swallow the next word. */
function switches(args: string[], names: string[]): { rest: string[]; on: Set<string> } {
  const on = new Set<string>();
  const rest = args.filter((a) => {
    const n = a.startsWith("--") ? a.slice(2) : "";
    if (names.includes(n)) {
      on.add(n);
      return false;
    }
    return true;
  });
  return { rest, on };
}

async function resolveAll(toList: string): Promise<ResolvedRecipient[]> {
  const out: ResolvedRecipient[] = [];
  const seen = new Set<string>();
  for (const t of toList.split(",").map((x) => x.trim()).filter(Boolean)) {
    const r = await resolveRecipient(await resolveAddress(t, "qor1"));
    if (seen.has(r.address)) continue;
    seen.add(r.address);
    console.log(`  ${r.address}: ML-KEM-1024 key on chain (block ${r.kemRegisteredHeight}), card ${c.g("verified")} against its ML-DSA-87 key`);
    out.push(r);
  }
  if (!out.length) throw new Error("no recipients");
  if (out.length > 16) throw new Error("at most 16 recipients per envelope (mailbox limit)");
  return out;
}

/** Seal each doc to the recipients and post them in order. Checks the window once for the whole batch. */
async function sendDocs(fromName: string, toList: string, docs: SealedDoc[], anonymous: boolean) {
  const from = await loadIdentity(fromName);
  const recipients = await resolveAll(toList);
  const topicOf = (d: SealedDoc) => (d.kind === "message" ? TOPIC.sealMessage : TOPIC.sealFile);
  const envelopes = docs.map((d) => sealTo(recipients.map((r) => r.recipient), encodeDoc(d), PURPOSE.seal, sealAad(from.evm, topicOf(d)), { anonymous }));
  const total = envelopes.reduce((n, e) => n + e.length, 0);
  console.log(
    `  sealed in this process: ${docs.length} envelope${docs.length === 1 ? "" : "s"}, ${total} bytes of ciphertext (hybrid ML-KEM-1024 + X25519, AES-256-GCM${anonymous ? ", anonymous: no recipient hints" : ""})`,
  );
  await ensureWindow(from, { needTxs: envelopes.length, targets: [contractAddress("PhylaxMailbox")] });
  for (let i = 0; i < envelopes.length; i++) {
    const res = await post(from, recipients.map((r) => r.evm), topicOf(docs[i]), envelopes[i]);
    const label = docs.length > 1 ? `${docs[i].kind === "file-manifest" ? "manifest" : `chunk ${docs[i].file!.index! + 1}/${docs[i].file!.total}`} ` : "";
    console.log(`${c.g("posted")} ${label}(${envelopes[i].length} bytes) to the PhylaxMailbox  ${txLink(res.hash)}`);
  }
  if (anonymous) console.log(c.d("  note: the envelope carries no recipient hints; the mailbox's Delivered events still name the addresses it was delivered to"));
}

interface Opened {
  item: MailItem;
  doc?: SealedDoc;
  keyIndex?: number;
}

async function openInbox(name: string): Promise<{ id: Awaited<ReturnType<typeof loadIdentity>>; opened: Opened[] }> {
  const id = await loadIdentity(name);
  const maxIndex = await currentSealIndex(id).catch(() => 8);
  const items = (await inbox(id.cosmos)).filter((i) => i.topic === TOPIC.sealMessage || i.topic === TOPIC.sealFile);
  const opened = items.map((item): Opened => {
    const o = tryOpen(id, item.envelope, PURPOSE.seal, maxIndex, sealAad(item.from, item.topic));
    return o ? { item, doc: decodeDoc(o.plaintext) ?? undefined, keyIndex: o.keyIndex } : { item };
  });
  return { id, opened };
}

/** Sender-controlled text for the terminal: no control characters (ANSI/OSC escapes could fake output). */
const safe = (v: unknown) => String(v ?? "").replace(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f]/g, "?");

/** A file name chosen by the sender, made safe to write: no path, no dot-files, prefixed by the file id. */
const safeFileName = (fileId: string, name: string) => {
  const base = basename(name || "file").replace(/[^A-Za-z0-9._-]/g, "_").replace(/^\.+/, "") || "file";
  return `${fileId.replace(/[^A-Za-z0-9_-]/g, "").slice(0, 16) || "file"}-${base}`.slice(0, 120);
};

const json = (v: unknown) => JSON.stringify(v, (_k, x) => (typeof x === "bigint" ? x.toString() : x instanceof Uint8Array ? undefined : x), 2);

const cmds: Record<string, (args: string[]) => Promise<void>> = {
  async setup([name]) {
    const id = await loadIdentity(name ?? "owner");
    const pq = await registerPqKey(id);
    if (pq !== "already" && pq.code !== 0) throw new Error(`ML-DSA-87 key registration refused: ${pq.rawLog}  ${txLink(pq.hash)}`);
    console.log(pq === "already" ? "1/4 ML-DSA-87 signing key: already registered" : `1/4 ML-DSA-87 signing key registered (with proof of possession)  ${txLink(pq.hash)}`);
    const index = await currentSealIndex(id);
    const keys = sealKeys(id, index);
    const hasRegistry = Boolean(deployment("KeyRegistry").address);
    const targets = [contractAddress("PhylaxMailbox"), ...(hasRegistry ? [contractAddress("KeyRegistry")] : [])];
    await ensureWindow(id, { needTxs: targets.length, targets });
    const kem = await registerKemKey(id, keys.mlkemPublicKey);
    if (kem !== "already" && kem.code !== 0) throw new Error(`ML-KEM-1024 key registration refused: ${kem.rawLog}  ${txLink(kem.hash)}`);
    console.log(
      kem === "already"
        ? `2/4 ML-KEM-1024 key #${index}: already registered`
        : `2/4 ML-KEM-1024 key #${index} registered in the chain's KEM registry (${keys.mlkemPublicKey.length} bytes, hybrid-signed)  ${txLink(kem.hash)}`,
    );
    // Native txs (PQ / KEM registration) advance the unified nonce: let the EVM lane catch up before posting.
    if (pq !== "already" || kem !== "already") await waitForWindowNonce(id, { needTxs: targets.length, targets });
    const r = await publishCard(id, makeCard(id, keys));
    console.log(`3/4 recipient card (binds ML-KEM + X25519 keys; signed secp256k1 + ML-DSA-87) published  ${txLink(r.hash)}`);
    if (hasRegistry) {
      const k = await registerEvmKeys(id, keys);
      console.log(`4/4 keys bound in the EVM KeyRegistry (ML-DSA-87 approval checked by pqcVerify)  ${txLink(k.hash)}`);
    }
  },

  async lookup([who]) {
    const addr = await resolveAddress(who ?? "bob", "qor1");
    const r = await resolveRecipient(addr);
    console.log(`${c.b(r.address)}  (${r.evm})`);
    console.log(`  ML-KEM-1024  ${r.recipient.mlkemPublicKey.length} bytes, registered at block ${r.kemRegisteredHeight}  ${bytesToHex(r.recipient.mlkemPublicKey).slice(0, 34)}…`);
    console.log(`  X25519       ${bytesToHex(r.recipient.x25519PublicKey!)}`);
    console.log(`  card         ${c.g("valid")}: issued ${r.card.issuedAt}, signature ${r.card.signature.signatureType}`);
    if (deployment("KeyRegistry").address) {
      const e = await evmKeysOf(r.address);
      const same = e.active && e.kemPk.toLowerCase() === bytesToHex(r.recipient.mlkemPublicKey).toLowerCase();
      console.log(`  KeyRegistry  ${e.active ? `v${e.version}, ${same ? c.g("matches the native registry") : c.r("DIFFERENT key")}` : "not registered"}`);
    }
  },

  async whois([who]) {
    const addr = await resolveAddress(need(who, "whois <name|qor1…|0x…>"), "qor1");
    const evm = await resolveAddress(addr, "0x");
    console.log(`${c.b(addr)}  (${evm})${who && hasIdentityName(who) ? `  local identity "${who}"` : ""}`);
    const [pq, kem] = await Promise.all([pqStatus(addr), kemStatus(addr)]);
    console.log(`  ML-DSA-87     ${pq.registered ? `${ok} registered${pq.possessionProven ? ", possession proven" : c.y(", possession NOT proven")}` : `${no} not registered`}`);
    console.log(`  ML-KEM-1024   ${kem.registered && kem.publicKey ? `${ok} registered at block ${kem.registeredHeight}, sha3 ${sha3(kem.publicKey).slice(0, 16)}…` : `${no} not registered`}`);
    if (who && hasIdentityName(who) && kem.registered) {
      const idx = await currentSealIndex(await loadIdentity(who)).catch((e) => explain(e));
      console.log(`  key index     ${typeof idx === "number" ? `#${idx} (derived from ${who}'s mnemonic)` : c.r(String(idx))}`);
    }
    if (deployment("PhylaxMailbox").address) {
      const [card, revoked] = await Promise.all([latestCard(addr), cardRevoked(addr)]);
      if (!card) console.log(`  card          ${no} ${revoked ? "REVOKED" : "none published"}`);
      else {
        const matches = kem.publicKey ? card.mlkemKeySha3.toLowerCase() === sha3(kem.publicKey) : false;
        let verdict = c.g("verifies against the keys on chain");
        try {
          await resolveRecipient(addr);
        } catch (e) {
          verdict = c.r(explain(e));
        }
        console.log(`  card          ${matches ? ok : no} issued ${card.issuedAt}, binds KEM sha3 ${card.mlkemKeySha3.slice(0, 16)}…: ${verdict}`);
      }
    }
    if (deployment("KeyRegistry").address) {
      const e = await evmKeysOf(addr);
      const same = kem.publicKey && e.active && e.kemPk.toLowerCase() === bytesToHex(kem.publicKey).toLowerCase();
      console.log(`  KeyRegistry   ${e.active ? `${same ? ok : no} v${e.version}${same ? ", matches the native registry" : c.r(", DIFFERENT from the native registry")}` : `${no} no active key`}`);
      const history = await evmKeyHistory(addr);
      for (const h of history) console.log(c.d(`    ${h.kind.padEnd(10)} v${h.version}  block ${h.block}${h.kemHash ? `  kem ${h.kemHash.slice(0, 18)}…` : ""}  ${txLink(h.tx)}`));
    }
  },

  async send(raw) {
    const { rest, on } = switches(raw, ["anonymous"]);
    const [from, to, ...words] = rest;
    if (!from || !to || !words.length) throw new Error('usage: seal send <from> <to[,to2…]> "text" [--anonymous]');
    await sendDocs(from, to, [{ kind: "message", text: words.join(" "), sentAt: new Date().toISOString() }], on.has("anonymous"));
  },

  async "send-file"(raw) {
    const { rest, on } = switches(raw, ["anonymous"]);
    const [from, to, path] = rest;
    if (!from || !to || !path) throw new Error("usage: seal send-file <from> <to[,to2…]> <path> [--anonymous]");
    const data = new Uint8Array(readFileSync(path));
    const recipients = to.split(",").filter(Boolean).length;
    const docs = splitFileForSeal(data, { name: basename(path), recipients });
    if (docs.length > 1) console.log(`  ${data.length} bytes: ${docs.length - 1} ordered chunks of ≤ ${MAX_SEAL_ENVELOPE / 1024} KB sealed, plus a manifest with the SHA-256 of each chunk and of the whole file`);
    await sendDocs(from, to, docs, on.has("anonymous"));
  },

  async inbox(raw) {
    const { rest, on } = switches(raw, ["json"]);
    const [name, ...more] = rest;
    const f = flags(more);
    const { opened } = await openInbox(name ?? "bob");
    const files = reassembleFiles(
      opened.filter((o) => o.doc && o.doc.kind !== "message").map((o): OpenedDoc => ({ doc: o.doc!, from: toQorAddress(o.item.from), id: o.item.id })),
    );
    if (f.save) mkdirSync(f.save, { recursive: true });
    const saved = new Map<string, string>();
    for (const file of files) {
      if (!f.save || !file.ok || !file.data) continue;
      const out = join(f.save, safeFileName(file.fileId, file.name));
      try {
        writeFileSync(out, file.data, { flag: "wx" }); // never overwrite an existing file
        saved.set(file.fileId, out);
      } catch (e) {
        console.log(c.y(`  not saved: ${out} already exists or cannot be written (${(e as Error).message.split(":")[0]})`));
      }
    }
    if (on.has("json")) {
      const messages = opened
        .filter((o) => !o.doc || o.doc.kind === "message")
        .map((o) => ({
          id: o.item.id,
          from: toQorAddress(o.item.from),
          block: o.item.blockNumber,
          tx: o.item.txHash,
          opened: Boolean(o.doc),
          keyIndex: o.keyIndex,
          text: o.doc?.text,
          sentAt: o.doc?.sentAt,
        }));
      const fileOut = files.map(({ data: _d, ...rest }) => ({ ...rest, savedTo: saved.get(rest.fileId) }));
      console.log(json({ messages, files: fileOut }));
      return;
    }
    if (!opened.length) return console.log("inbox empty");
    for (const o of opened) {
      const head = `#${o.item.id} from ${toQorAddress(o.item.from)}  block ${o.item.blockNumber}`;
      if (!o.doc) console.log(`${c.r("CANNOT OPEN")} ${head}`);
      else if (o.doc.kind === "message") console.log(`${c.g("OPENED")} ${head}${o.keyIndex ? c.d(` (key #${o.keyIndex})`) : ""}\n  "${safe(o.doc.text)}"`);
    }
    for (const file of files) {
      const parts = file.total > 1 ? `, ${file.total} chunks` : "";
      if (file.ok) {
        console.log(`${c.g("FILE")} ${safe(file.name)} (${file.size} bytes${parts}) from ${file.from}  SHA-256 ${c.g("verified")} ${file.sha256.slice(0, 16)}…  ids ${file.ids.map(String).join(",")}`);
        const where = saved.get(file.fileId);
        if (where) console.log(c.d(`  saved to ${where}`));
      } else console.log(`${c.r("FILE INCOMPLETE")} ${safe(file.name)} from ${file.from}: ${file.error}${file.missing.length ? ` (missing ${file.missing.join(",")})` : ""}`);
    }
  },

  async ack([name, idArg]) {
    if (!name || !idArg || !/^\d+$/.test(idArg)) throw new Error("usage: seal ack <name> <id>");
    if (!mailboxHas("function", "acknowledge")) throw new Error("this PhylaxMailbox has no acknowledge(): redeploy it and run npm run abi");
    const id = await loadIdentity(name);
    const r = await acknowledge(id, BigInt(idArg));
    console.log(`${c.g("acknowledged")} envelope #${idArg} as ${id.cosmos}  ${txLink(r.hash)}`);
  },

  async rotate([name, ...rest]) {
    const id = await loadIdentity(need(name, "rotate <name> [--to N]"));
    const f = flags(rest);
    const current = await currentSealIndex(id);
    const next = f.to ? Number(f.to) : current + 1;
    if (next === current) throw new Error(`already at key #${current}`);
    console.log(`rotating ${name}'s sealing keys: #${current} -> #${next}`);
    const r = await rotateSealKeys(id, next, { onStep: (m) => console.log(`  ${ok} ${m}`) });
    if (r.kem !== "already") console.log(c.d(`  native KEM tx ${txLink(r.kem.hash)}`));
    console.log(c.d(`  card ${txLink(r.card.hash)}${r.keyRegistry ? `\n  KeyRegistry ${txLink(r.keyRegistry.hash)}` : ""}`));
    console.log(`new envelopes are sealed to key #${next}; older ones still open (keys #0..#${next} derive from the same mnemonic).`);
  },

  async revoke([name]) {
    const id = await loadIdentity(need(name, "revoke <name>"));
    if (!mailboxHas("function", "revokeCard")) throw new Error("this PhylaxMailbox has no revokeCard(): redeploy it and run npm run abi");
    await ensureWindow(id, { needTxs: 1, targets: [contractAddress("PhylaxMailbox")] });
    const r = await revokeCard(id);
    console.log(`${c.g("card revoked")}: senders now refuse to seal to ${id.cosmos} until a new card is published  ${txLink(r.hash)}`);
  },

  async observe() {
    const items = await observe(10);
    if (!items.length) return console.log("nothing posted yet");
    for (const it of items) {
      const p = parseEnvelope(it.envelope);
      console.log(`${c.b(`#${it.id}`)}  ${toQorAddress(it.from)} -> ${it.to.map((t) => toQorAddress(t)).join(", ")}  ${txLink(it.txHash)}`);
      console.log(`  envelope v${p.version} ${p.mode}${p.anonymous ? " anonymous" : ""}, ${p.entries.length} recipient entr${p.entries.length === 1 ? "y" : "ies"}, ${it.envelope.length} bytes`);
      console.log(c.d(`  ciphertext ${bytesToHex(p.ciphertext).slice(0, 96)}…`));
    }
  },

  async tamper([name]) {
    const id = await loadIdentity(name ?? "bob");
    const items = (await inbox(id.cosmos)).filter((i) => i.topic === TOPIC.sealMessage || i.topic === TOPIC.sealFile);
    const last = items.at(-1);
    if (!last) throw new Error("inbox empty");
    const maxIndex = await currentSealIndex(id).catch(() => 8);
    const env = Uint8Array.from(last.envelope);
    env[env.length - 20] ^= 0x01;
    const aad = sealAad(last.from, last.topic);
    console.log(tryOpen(id, env, PURPOSE.seal, maxIndex, aad) ? c.r("opened a tampered envelope (should never happen)") : `one bit flipped: ${c.g("REFUSED")} (AES-256-GCM authentication failed)`);
    const eve = await loadIdentity("eve");
    console.log(tryOpen(id, last.envelope, PURPOSE.seal, maxIndex, sealAad(eve.evm, last.topic)) ? c.r("a re-posted copy opened (should never happen)") : `the same envelope re-posted by eve: ${c.g("CANNOT OPEN")} (bound to its poster)`);
    console.log(tryOpen(eve, last.envelope, PURPOSE.seal, 8, aad) ? c.r("eve opened it (should never happen)") : `eve (not a recipient) tries the original: ${c.g("CANNOT OPEN")}`);
  },
};

function hasIdentityName(s: string): boolean {
  return /^[a-z][a-z0-9-]{0,23}$/.test(s) && hasIdentity(s);
}

function sha3(b: Uint8Array): string {
  return createHash("sha3-256").update(b).digest("hex");
}

function need(v: string | undefined, usage: string): string {
  if (!v) throw new Error(`usage: seal ${usage}`);
  return v;
}

const [cmd, ...args] = process.argv.slice(2);
if (!cmd || !cmds[cmd]) {
  console.log(readFileSync(new URL(import.meta.url), "utf8").split("\n").slice(1, 14).map((l) => l.replace(/^ \* ?/, "")).join("\n"));
  process.exit(cmd ? 1 : 0);
}
cmds[cmd](args).catch((e) => fail(explain(e)));
