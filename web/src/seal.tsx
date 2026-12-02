import { StrictMode, useCallback, useEffect, useMemo, useState } from "react";
import { createRoot } from "react-dom/client";
import { bytesToHex, isAddress, type Hex } from "viem";
import { envelopeSize } from "@qorechain/qoreseal";
import {
  NETWORK,
  PURPOSE,
  PhylaxMailboxAbi,
  TOPIC,
  deployment,
  evmKeysOf,
  explain,
  inbox,
  kemStatus,
  latestCard,
  makeCard,
  observe,
  parseEnvelope,
  post,
  pqStatus,
  publicClient,
  publishCard,
  registerEvmKeys,
  registerKemKey,
  resolveRecipient,
  currentSealIndex,
  sealAad,
  sealKeys,
  sealTo,
  toQorAddress,
  tryOpen,
  txLink,
  write,
  type Identity,
  type MailItem,
} from "@phylax/core";
import {
  Chip,
  CopyButton,
  Empty,
  ErrorNote,
  HowItWorks,
  IdentityCard,
  Layout,
  Loading,
  Log,
  TxButton,
  short,
  useAction,
  useIdentity,
  useLog,
  type ChipState,
  FilePicker, PageHero,
} from "./shared.tsx";
import { b64, fingerprint, fmtBytes, hexdump, sha3Hex, unb64 } from "./lib/bytes.ts";

interface SealedDoc {
  /** file-manifest / file-chunk: parts of a large file sent with the CLI (send-file). */
  kind: "message" | "file" | "file-manifest" | "file-chunk";
  name?: string;
  mime?: string;
  text?: string;
  dataB64?: string;
  sentAt: string;
}

const MAX_FILE = 48 * 1024;
const TOPIC_LABEL: Record<string, string> = {
  [TOPIC.sealMessage]: "message",
  [TOPIC.sealFile]: "file",
  [TOPIC.wardenCommand]: "warden command",
  [TOPIC.wardenReport]: "warden report",
};

/**
 * `acknowledge(uint256 id)` is being added to PhylaxMailbox by another change.
 * Decide at runtime from the generated ABI so this page works before and after.
 */
const HAS_ACK = (PhylaxMailboxAbi as readonly { name?: string }[]).some((x) => x.name === "acknowledge");

interface RecipCheck {
  input: string;
  qor?: string;
  error?: string;
  kem: ChipState;
  pq: ChipState;
  card: ChipState;
  cardWhy?: string;
  registry: ChipState;
  registryWhy?: string;
}

const splitAddrs = (s: string) => [...new Set(s.split(/[\s,;]+/).map((x) => x.trim()).filter(Boolean))];

/** Check one recipient piece by piece, so the sender sees exactly which binding is missing. */
async function checkRecipient(input: string, mailboxReady: boolean, registryReady: boolean): Promise<RecipCheck> {
  const base: RecipCheck = { input, kem: "wait", pq: "wait", card: "wait", registry: "wait" };
  let qor: string;
  try {
    if (/^qor1[02-9ac-hj-np-z]{38,58}$/.test(input)) qor = input;
    else if (isAddress(input)) qor = toQorAddress(input);
    else throw new Error("not a qor1… or 0x… address");
  } catch (e) {
    return { ...base, error: explain(e), kem: "na", pq: "na", card: "na", registry: "na" };
  }
  const [kem, pq] = await Promise.all([kemStatus(qor).catch(() => null), pqStatus(qor).catch(() => null)]);
  const out: RecipCheck = { ...base, qor, kem: kem ? (kem.registered ? "ok" : "bad") : "na", pq: pq ? (pq.registered ? "ok" : "bad") : "na" };
  if (!mailboxReady) {
    out.card = "na";
    out.cardWhy = "mailbox not deployed";
  } else {
    try {
      await resolveRecipient(qor);
      out.card = "ok";
    } catch (e) {
      out.card = "bad";
      out.cardWhy = explain(e);
    }
  }
  if (!registryReady) {
    out.registry = "na";
    out.registryWhy = "KeyRegistry not deployed";
  } else {
    try {
      const k = await evmKeysOf(qor);
      const same = kem?.publicKey && k.kemPk.toLowerCase() === bytesToHex(kem.publicKey).toLowerCase();
      out.registry = k.active && same ? "ok" : k.active ? "bad" : "na";
      out.registryWhy = k.active ? (same ? `version ${k.version}` : "KeyRegistry key differs from the native KEM registry") : "not mirrored in KeyRegistry (optional)";
    } catch (e) {
      out.registry = "na";
      out.registryWhy = explain(e);
    }
  }
  return out;
}

function SealApp() {
  const log = useLog();
  const ident = useIdentity("seal-user");
  const { busy, run } = useAction(log.add);
  const [setup, setSetup] = useState<{ kem: boolean; card: boolean; cardSha3?: string; registry?: { active: boolean; version: bigint } | null } | null>(null);
  const [to, setTo] = useState("");
  const [checks, setChecks] = useState<Record<string, RecipCheck>>({});
  const [text, setText] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [mail, setMail] = useState<{ item: MailItem; doc?: SealedDoc; ok: boolean; time?: number; url?: string }[] | null>(null);
  const [acked, setAcked] = useState<Set<string>>(new Set());
  const [obs, setObs] = useState<MailItem[] | null>(null);
  const [inspect, setInspect] = useState<MailItem | null>(null);
  const [maxEnvelope, setMaxEnvelope] = useState<number | null>(null);
  const me = ident.id;
  const mailboxReady = Boolean(deployment("PhylaxMailbox").address);
  const registryReady = Boolean(deployment("KeyRegistry").address);

  const keys = useMemo(() => (me ? sealKeys(me) : null), [me]);
  const card = useMemo(() => (me && keys ? makeCard(me, keys) : null), [me, keys]);
  const myFp = keys ? fingerprint(keys.mlkemPublicKey) : "";

  const refreshSetup = useCallback(() => {
    if (!me) return;
    Promise.all([
      kemStatus(me.cosmos),
      mailboxReady ? latestCard(me.cosmos).catch(() => null) : Promise.resolve(null),
      registryReady ? evmKeysOf(me.evm).catch(() => null) : Promise.resolve(null),
    ])
      .then(([k, c, reg]) => setSetup({ kem: k.registered, card: Boolean(c), cardSha3: c?.mlkemKeySha3, registry: reg ? { active: reg.active, version: reg.version } : null }))
      .catch(() => setSetup(null));
  }, [me, mailboxReady, registryReady]);
  useEffect(refreshSetup, [refreshSetup]);

  useEffect(() => {
    if (!mailboxReady) return;
    publicClient()
      .readContract({ address: deployment("PhylaxMailbox").address as Hex, abi: PhylaxMailboxAbi, functionName: "MAX_ENVELOPE" })
      .then((v) => setMaxEnvelope(Number(v)))
      .catch(() => undefined);
  }, [mailboxReady]);

  // Live recipient validation, debounced.
  const addrs = useMemo(() => splitAddrs(to), [to]);
  useEffect(() => {
    const pending = addrs.filter((a) => !checks[a]);
    if (!pending.length) return;
    const t = setTimeout(() => {
      setChecks((c) => ({ ...c, ...Object.fromEntries(pending.map((a) => [a, { input: a, kem: "wait", pq: "wait", card: "wait", registry: "wait" } as RecipCheck])) }));
      for (const a of pending)
        checkRecipient(a, mailboxReady, registryReady).then((r) => setChecks((c) => ({ ...c, [a]: r })));
    }, 600);
    return () => clearTimeout(t);
  }, [addrs, checks, mailboxReady, registryReady]);
  const allGood = addrs.length > 0 && addrs.every((a) => checks[a]?.card === "ok");

  // Size estimate before sending.
  const plainLen = useMemo(() => {
    const sentAt = new Date().toISOString();
    if (file) {
      const meta = JSON.stringify({ kind: "file", name: file.name, mime: file.type, dataB64: "", sentAt }).length;
      return meta + Math.ceil(file.size / 3) * 4;
    }
    return new TextEncoder().encode(JSON.stringify({ kind: "message", text, sentAt })).length;
  }, [file, text]);
  const estSize = envelopeSize({ mode: "hybrid", recipients: Math.max(1, addrs.length), plaintextLength: plainLen });
  const estGas = 300_000 + estSize * 40 + Math.max(1, addrs.length) * 10_000;
  const estFee = (estGas * NETWORK.baseFeeGwei) / 1e9;
  const tooBig = (maxEnvelope != null && estSize > maxEnvelope) || (file != null && file.size > MAX_FILE);

  const need = (fn: (me: Identity) => Promise<void>) => () =>
    run(async () => {
      if (!me) throw new Error("load an identity first");
      await fn(me);
    });

  const loadInbox = async (me: Identity) => {
    const items = (await inbox(me.cosmos)).filter((i) => i.topic === TOPIC.sealMessage || i.topic === TOPIC.sealFile);
    // senders seal to our newest key after a rotation: try every index up to the current one
    const maxIndex = await currentSealIndex(me).catch(() => 8);
    const pub = publicClient();
    const times = new Map<bigint, number>();
    await Promise.all(
      [...new Set(items.map((i) => i.blockNumber))].map((n) =>
        pub
          .getBlock({ blockNumber: n })
          .then((b) => times.set(n, Number(b.timestamp)))
          .catch(() => undefined),
      ),
    );
    setMail(
      items.reverse().map((item) => {
        const o = tryOpen(me, item.envelope, PURPOSE.seal, maxIndex, sealAad(item.from, item.topic));
        if (!o) return { item, ok: false, time: times.get(item.blockNumber) };
        // Everything inside is chosen by the sender: validate it, and never let one item break the inbox.
        try {
          const raw = JSON.parse(new TextDecoder().decode(o.plaintext)) as Partial<SealedDoc> | null;
          const KINDS = ["message", "file", "file-manifest", "file-chunk"] as const;
          if (!raw || !KINDS.includes(raw.kind as (typeof KINDS)[number])) throw new Error("unknown document");
          const doc: SealedDoc = {
            kind: raw.kind as SealedDoc["kind"],
            text: typeof raw.text === "string" ? raw.text : undefined,
            name: typeof raw.name === "string" ? raw.name.slice(0, 200) : undefined,
            sentAt: typeof raw.sentAt === "string" ? raw.sentAt : undefined,
            dataB64: typeof raw.dataB64 === "string" ? raw.dataB64 : undefined,
          } as SealedDoc;
          // Always application/octet-stream: a sender-chosen text/html blob opened in a new
          // tab would run script in this origin, next to the identities in session storage.
          const url = doc.kind === "file" ? URL.createObjectURL(new Blob([unb64(doc.dataB64 ?? "") as BlobPart], { type: "application/octet-stream" })) : undefined;
          return { item, ok: true, doc, time: times.get(item.blockNumber), url };
        } catch {
          return { item, ok: false, time: times.get(item.blockNumber) };
        }
      }),
    );
    log.add("ok", `Inbox: ${items.length} envelope(s), opened in this tab`);
  };

  const parsed = useMemo(() => {
    if (!inspect) return null;
    try {
      return parseEnvelope(inspect.envelope);
    } catch {
      return null;
    }
  }, [inspect]);

  return (
    <Layout page="seal">
      <PageHero
        seed="seal"
        eyebrow="Encrypted apps · Seal"
        title="Mail only its recipient can open"
        lede={
          <>
            Messages and files are sealed in your browser to the recipient's <b>ML-KEM-1024</b> key. The chain only ever stores ciphertext.
          </>
        }
      />

      <div className="grid">
        <HowItWorks
          steps={[
            { title: "Recipient card", sub: "ML-DSA-87 + secp256k1", pq: true },
            { title: "Sender verifies", sub: "vs keys on chain" },
            { title: "Encapsulate", sub: "ML-KEM-1024 + X25519", pq: true },
            { title: "AES-256-GCM", sub: "payload, in browser" },
            { title: "PhylaxMailbox", sub: "ciphertext only" },
          ]}
          edges={["fetch", "keys", "key", "post"]}
        >
          The key exchange is post-quantum (ML-KEM-1024, hybrid with X25519 so it is never weaker than today's crypto). The payload cipher is
          AES-256-GCM: symmetric, and 256-bit keys keep a wide margin against Grover's algorithm. The HTTPS transport to the RPC is not ours and not
          post-quantum, which is why only ciphertext ever leaves this tab.
        </HowItWorks>

        <IdentityCard
          role="you"
          title="Your testnet identity"
          hint="Your QoreChain account. The ML-DSA-87, ML-KEM-1024 and X25519 keys all derive from the same secret words, in this tab."
          ident={ident}
          log={log}
          windowTargets={() => {
            const t = [deployment("PhylaxMailbox").address, deployment("KeyRegistry").address].filter(Boolean) as string[];
            if (!t.length) throw new Error("PhylaxMailbox is not deployed yet (config/chains.json)");
            return t;
          }}
          windowTxs={10}
        />

        <div className="card">
          <h2>
            Become a recipient
          </h2>
          <p className="sub">Register your ML-KEM-1024 key on chain, then publish your signed recipient card on the mailbox.</p>
          {!me ? (
            <Empty>Load an identity first.</Empty>
          ) : (
            <>
              <dl className="kv">
                <dt>KEM fingerprint</dt>
                <dd title="first 16 bytes of SHA3-256(ML-KEM-1024 public key)">{myFp}</dd>
                <dt>ML-KEM-1024 key</dt>
                <dd className={setup?.kem ? "ok" : ""}>{setup ? (setup.kem ? "registered on chain ✓" : "not registered") : "…"}</dd>
                <dt>Recipient card</dt>
                <dd className={setup?.card ? (setup.cardSha3 === sha3Hex(keys!.mlkemPublicKey) ? "ok" : "bad") : ""}>
                  {!mailboxReady
                    ? "mailbox not deployed"
                    : setup
                      ? setup.card
                        ? setup.cardSha3 === sha3Hex(keys!.mlkemPublicKey)
                          ? "published ✓ (matches this key)"
                          : "published, but for another key: republish"
                        : "not published"
                      : "…"}
                </dd>
                <dt>KeyRegistry</dt>
                <dd className={setup?.registry?.active ? "ok" : ""}>
                  {!registryReady ? "not deployed" : setup?.registry?.active ? `mirrored ✓ (v${setup.registry.version})` : "not mirrored (optional)"}
                </dd>
              </dl>
              <div className="row">
                <button
                  disabled={busy}
                  onClick={need(async (me) => {
                    log.add("info", `Registering ML-KEM-1024 key (${keys!.mlkemPublicKey.length} bytes), hybrid-signed…`);
                    const r = await registerKemKey(me, keys!.mlkemPublicKey);
                    if (r === "already") log.add("muted", "already registered");
                    else log.add(r.code === 0 ? "ok" : "bad", r.code === 0 ? `KEM key registered${r.hybridVerified ? " · hybrid ML-DSA-87 verified" : ""}` : `refused: ${r.rawLog}`, txLink(r.hash));
                    refreshSetup();
                  })}
                >
                  Register KEM key
                </button>
                <TxButton
                  className="primary"
                  add={log.add}
                  disabled={busy || !setup?.kem || !mailboxReady}
                  onClick={async () => {
                    log.add("info", `Card signed (${card!.signature.signatureType}); publishing…`);
                    const r = await publishCard(me, card!);
                    refreshSetup();
                    return { hash: r.hash, ok: r.ok, note: "Recipient card published" };
                  }}
                >
                  Publish card
                </TxButton>
                <TxButton
                  add={log.add}
                  disabled={busy || !registryReady || !setup?.kem}
                  title="Mirror the keys into the EVM KeyRegistry, bound by an ML-DSA-87 signature checked with pqcVerify"
                  pendingLabel="Signing & registering…"
                  onClick={async () => {
                    const r = await registerEvmKeys(me, keys!);
                    refreshSetup();
                    return { hash: r.hash, ok: r.ok, note: "Keys registered in KeyRegistry (ML-DSA-87 verified on chain)" };
                  }}
                >
                  Register in KeyRegistry too
                </TxButton>
              </div>
              <h3>Your card</h3>
              <pre className="codebox">{JSON.stringify(card, null, 2)}</pre>
              <div className="row">
                <CopyButton text={JSON.stringify(card)} label="Copy card JSON" />
              </div>
              <p className="warn">Publishing the card and the KeyRegistry mirror are EVM transactions: open a scoped window first.</p>
            </>
          )}
        </div>

        <div className="card">
          <h2>
            Seal and send
          </h2>
          <p className="sub">Encryption happens here, before anything is sent. Several recipients: separate with commas or new lines.</p>
          <label htmlFor="s-to">To (qor1… or 0x…)</label>
          <textarea id="s-to" value={to} onChange={(e) => setTo(e.target.value)} placeholder="qor1…, qor1…" spellCheck={false} style={{ minHeight: 52 }} />
          {addrs.length > 0 && (
            <div aria-live="polite" style={{ marginTop: 6 }}>
              {addrs.map((a) => {
                const c = checks[a];
                return (
                  <div key={a} style={{ marginTop: 6 }}>
                    <span className="mono" style={{ fontSize: 12 }}>
                      {a.length > 20 ? short(a) : a}
                    </span>{" "}
                    {!c ? (
                      <Chip state="wait">checking</Chip>
                    ) : c.error ? (
                      <Chip state="bad">{c.error}</Chip>
                    ) : (
                      <>
                        <Chip state={c.kem}>key on chain</Chip>
                        <Chip state={c.pq}>ML-DSA-87</Chip>
                        <Chip state={c.card} title={c.cardWhy}>
                          card verified
                        </Chip>
                        <Chip state={c.registry} title={c.registryWhy}>
                          KeyRegistry
                        </Chip>
                        {c.card === "bad" && c.cardWhy && <div className="mutedc" style={{ fontSize: 12 }}>{c.cardWhy}</div>}
                      </>
                    )}
                  </div>
                );
              })}
            </div>
          )}
          <label htmlFor="s-msg">Message</label>
          <textarea id="s-msg" value={text} onChange={(e) => setText(e.target.value)} placeholder="Contract draft v3: …" disabled={Boolean(file)} />
          <label htmlFor="s-file">…or a file (≤ 48 KB)</label>
          <FilePicker id="s-file" onFile={setFile} />
          {(text || file) && (
            <dl className="kv" style={{ marginTop: 12 }}>
              <dt>Plaintext</dt>
              <dd>{fmtBytes(plainLen)}</dd>
              <dt>Envelope</dt>
              <dd className={tooBig ? "bad" : ""}>
                {fmtBytes(estSize)} for {Math.max(1, addrs.length)} recipient(s)
                {maxEnvelope != null && ` · limit ${fmtBytes(maxEnvelope)}`}
              </dd>
              <dt>Gas (est.)</dt>
              <dd>
                ≤ {estGas.toLocaleString("en-US")} · ~{estFee.toLocaleString("en-US", { maximumFractionDigits: 4 })} QOR at {NETWORK.baseFeeGwei} gwei
              </dd>
            </dl>
          )}
          {file && file.size > MAX_FILE && <ErrorNote>File too large: {fmtBytes(file.size)} (48 KB max).</ErrorNote>}
          <div className="row">
            <TxButton
              className="primary"
              add={log.add}
              disabled={busy || !me || !addrs.length || (!text && !file) || tooBig || !mailboxReady || !allGood}
              title={!allGood ? "every recipient needs a verified card" : undefined}
              pendingLabel="Sealing & posting…"
              onClick={async () => {
                const recips = [];
                for (const a of addrs) {
                  const r = await resolveRecipient(a);
                  log.add("ok", `${short(r.address)}: ML-KEM key on chain, card verified against its ML-DSA-87 key`);
                  recips.push(r);
                }
                let doc: SealedDoc;
                if (file) {
                  if (file.size > MAX_FILE) throw new Error("file too large (48 KB max)");
                  doc = { kind: "file", name: file.name, mime: file.type, dataB64: b64(new Uint8Array(await file.arrayBuffer())), sentAt: new Date().toISOString() };
                } else doc = { kind: "message", text, sentAt: new Date().toISOString() };
                const pt = new TextEncoder().encode(JSON.stringify(doc));
                const topic = doc.kind === "file" ? TOPIC.sealFile : TOPIC.sealMessage;
                const env = sealTo(recips.map((r) => r.recipient), pt, PURPOSE.seal, sealAad(me!.evm, topic));
                log.add("info", `Sealed in the browser: ${pt.length} B plaintext → ${env.length} B envelope, bound to its sender`);
                const r = await post(me!, recips.map((x) => x.evm), topic, env);
                setText("");
                return { hash: r.hash, ok: r.ok, note: "Posted to the mailbox (ciphertext only)" };
              }}
            >
              Seal & post
            </TxButton>
          </div>
          {!mailboxReady && <p className="warn">PhylaxMailbox is not deployed in config/chains.json yet.</p>}
        </div>

        <div className="card wide">
          <h2>
            Inbox
          </h2>
          <p className="sub">Envelopes addressed to you, opened with keys that never leave this tab.</p>
          <div className="row">
            <TxButton add={log.add} disabled={!me || !mailboxReady} onClick={() => loadInbox(me!)} pendingLabel="Reading & opening…">
              Check inbox
            </TxButton>
          </div>
          {!me ? (
            <Empty>Load an identity to read your inbox.</Empty>
          ) : !mail ? null : mail.length === 0 ? (
            <Empty>Empty. Nothing has been sealed to you yet.</Empty>
          ) : (
            <div className="tablewrap">
              <table>
                <thead>
                  <tr>
                    <th>#</th>
                    <th>From</th>
                    <th>Received</th>
                    <th>Topic</th>
                    <th>Content</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {mail.map(({ item, doc, ok, time, url }) => (
                    <tr key={String(item.id)}>
                      <td className="mono">#{String(item.id)}</td>
                      <td className="mono">{short(toQorAddress(item.from))}</td>
                      <td className="mono mutedc">{time ? new Date(time * 1000).toLocaleString() : `block ${item.blockNumber}`}</td>
                      <td>
                        <span className="pill">{TOPIC_LABEL[item.topic] ?? short(item.topic)}</span>
                      </td>
                      <td style={{ whiteSpace: "pre-wrap", wordBreak: "break-word" }}>
                        {!ok && <span className="bad">cannot open (not for this key)</span>}
                        {doc?.kind === "message" && doc.text}
                        {(doc?.kind === "file-manifest" || doc?.kind === "file-chunk") && (
                          <span className="mutedc">
                            part of a large file{doc.name ? ` (${doc.name})` : ""}: reassemble and verify it with <code>npm run seal -- inbox &lt;name&gt; --save &lt;dir&gt;</code>
                          </span>
                        )}
                        {doc?.kind === "file" && url && (
                          <a href={url} download={doc.name}>
                            {doc.name} ↓
                          </a>
                        )}
                      </td>
                      <td>
                        <a href={txLink(item.txHash)} target="_blank" rel="noreferrer">
                          tx ↗
                        </a>
                        {HAS_ACK && ok && (
                          <div style={{ marginTop: 4 }}>
                            <TxButton
                              className="small"
                              add={log.add}
                              disabled={acked.has(String(item.id))}
                              onClick={async () => {
                                const r = await write(me, {
                                  address: deployment("PhylaxMailbox").address as Hex,
                                  abi: PhylaxMailboxAbi,
                                  functionName: "acknowledge",
                                  args: [item.id],
                                  gas: 200_000n,
                                });
                                if (r.ok) setAcked((s) => new Set(s).add(String(item.id)));
                                return { hash: r.hash, ok: r.ok, note: `Acknowledged #${item.id} on chain` };
                              }}
                            >
                              {acked.has(String(item.id)) ? "Acknowledged ✓" : "Acknowledge"}
                            </TxButton>
                          </div>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div className="card wide">
          <h2>
            Observer view
          </h2>
          <p className="sub">Everything anyone with full chain access can read: addresses, sizes, and ciphertext. No keys, no plaintext.</p>
          <div className="row">
            <TxButton add={log.add} disabled={!mailboxReady} onClick={async () => setObs((await observe(8)).reverse())} pendingLabel="Loading…">
              Load latest posts
            </TxButton>
          </div>
          {!mailboxReady && <Empty>PhylaxMailbox is not deployed yet.</Empty>}
          {obs && obs.length === 0 && <Empty>No posts on the mailbox yet.</Empty>}
          {obs && obs.length > 0 && (
            <div className="tablewrap">
              <table>
                <thead>
                  <tr>
                    <th>#</th>
                    <th>from → to</th>
                    <th>envelope</th>
                    <th>ciphertext</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {obs.map((it) => {
                    let p: ReturnType<typeof parseEnvelope> | null = null;
                    try {
                      p = parseEnvelope(it.envelope);
                    } catch {
                      p = null;
                    }
                    return (
                      <tr key={String(it.id)}>
                        <td className="mono">{String(it.id)}</td>
                        <td className="mono">
                          {short(toQorAddress(it.from))} → {it.to.map((t) => short(toQorAddress(t))).join(", ")}
                        </td>
                        <td className="mono">
                          {p ? `v${p.version} ${p.mode}, ${p.entries.length} entr${p.entries.length === 1 ? "y" : "ies"}, ` : "malformed, "}
                          {fmtBytes(it.envelope.length)}
                        </td>
                        <td>{p && <div className="cipher">{bytesToHex(p.ciphertext).slice(0, 160)}…</div>}</td>
                        <td>
                          <button className="small" aria-pressed={inspect?.id === it.id} onClick={() => setInspect(inspect?.id === it.id ? null : it)}>
                            Inspect
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
          {inspect && (
            <div className="split" style={{ marginTop: 16 }}>
              <div>
                <h3>Envelope #{String(inspect.id)} structure</h3>
                {!parsed ? (
                  <ErrorNote>Not a valid QoreSeal envelope.</ErrorNote>
                ) : (
                  <>
                    <dl className="kv">
                      <dt>Version</dt>
                      <dd>{parsed.version}</dd>
                      <dt>Mode</dt>
                      <dd>{parsed.mode === "hybrid" ? "hybrid (ML-KEM-1024 + X25519)" : "ML-KEM-1024 only"}</dd>
                      <dt>Anonymous</dt>
                      <dd>{parsed.anonymous ? "yes" : "no"}</dd>
                      <dt>Salt</dt>
                      <dd>{parsed.salt.length} B</dd>
                      <dt>Header</dt>
                      <dd>{parsed.header.length} B (bound as AAD)</dd>
                      <dt>Nonce</dt>
                      <dd>{parsed.nonce.length} B</dd>
                      <dt>Payload</dt>
                      <dd>{fmtBytes(parsed.ciphertext.length)} AES-256-GCM ciphertext + tag</dd>
                    </dl>
                    <div className="tablewrap">
                      <table>
                        <thead>
                          <tr>
                            <th>Entry</th>
                            <th>Hint</th>
                            <th>ML-KEM ct</th>
                            <th>X25519</th>
                            <th>Wrapped key</th>
                          </tr>
                        </thead>
                        <tbody>
                          {parsed.entries.map((e, i) => (
                            <tr key={i}>
                              <td className="mono">{i}</td>
                              <td className="mono" title={bytesToHex(e.hint)}>
                                {e.hint.length} B · {bytesToHex(e.hint).slice(2, 10)}…
                              </td>
                              <td className="mono">{e.mlkemCiphertext.length} B</td>
                              <td className="mono">{e.x25519Ciphertext ? `${e.x25519Ciphertext.length} B` : "—"}</td>
                              <td className="mono">{e.wrappedKey.length} B</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </>
                )}
              </div>
              <div>
                <h3>Raw bytes (first 512 of {fmtBytes(inspect.envelope.length)})</h3>
                <pre className="hexdump" aria-label="hexdump">
                  {hexdump(inspect.envelope, 512)}
                </pre>
              </div>
            </div>
          )}
        </div>
      </div>
      <Log lines={log.lines} onClear={log.clear} />
    </Layout>
  );
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <SealApp />
  </StrictMode>,
);
