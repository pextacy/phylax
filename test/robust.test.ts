/**
 * Robustness tests for @phylax/core (offline: every network call is an injected fake).
 * Window awareness, typed errors and explain(), chunked files, key-rotation
 * discovery, anonymous envelopes, envelope sizes, card revocation, native-lane retries.
 */
import { spawnSync } from "node:child_process";
import { test } from "node:test";
import assert from "node:assert/strict";
import { BaseError, ContractFunctionRevertedError, encodeErrorResult, toHex, type Hex } from "viem";
import { parseEnvelope, verifyRecipientCard } from "@qorechain/qoreseal";
import type { EvmWindow } from "@qorechain/evm/window";
import {
  MAX_SEAL_ENVELOPE,
  NETWORK,
  PURPOSE,
  PhylaxError,
  PhylaxVaultAbi,
  RevertError,
  WindowError,
  checkWindow,
  classifyFailure,
  currentSealIndex,
  decodeDoc,
  decodeRevert,
  encodeDoc,
  ensureWindow,
  explain,
  fromBase64,
  identityFromMnemonic,
  isPhylaxError,
  makeCard,
  minWindowCostUqor,
  newMnemonic,
  pickLatestCard,
  predictEnvelopeSize,
  reassembleFiles,
  restFetch,
  sealKeys,
  sealTo,
  sequenceMismatch,
  sha256Hex,
  splitFileForSeal,
  toBase64,
  toQorAddress,
  tryOpen,
  waitForWindowNonce,
  windowErrorFromRejection,
  type CardLog,
  type Identity,
  type OpenedDoc,
  type RestFetch,
  type SealedDoc,
} from "../core/src/index.ts";

const CHAIN = "qorechain-diana";
const alice = await identityFromMnemonic("alice", newMnemonic());
const bob = await identityFromMnemonic("bob", newMnemonic());
const eve = await identityFromMnemonic("eve", newMnemonic());
const MAILBOX = "0x1111111111111111111111111111111111111111";
const VAULT = "0x2222222222222222222222222222222222222222";

const recipientOf = (id: Identity, index = 0) => {
  const k = sealKeys(id, index);
  return verifyRecipientCard({ card: makeCard(id, k), chainId: CHAIN, address: id.cosmos, mlkemPublicKey: k.mlkemPublicKey, pqPublicKey: id.pq.publicKey });
};

function win(p: Partial<EvmWindow> = {}): EvmWindow {
  return {
    found: true,
    live: true,
    openedHeight: 100n,
    expiryHeight: 1300n,
    maxTxs: 5n,
    usedTxs: 0n,
    maxValue: 10_000_000n,
    usedValue: 0n,
    remainingBlocks: 1200n,
    remainingTxs: 5n,
    remainingValue: 10_000_000n,
    nativeOnly: false,
    allowedTargets: [],
    ...p,
  };
}

/** A fake REST/JSON-RPC endpoint: routes by URL substring; records calls. */
function fakeFetch(routes: Record<string, (url: string, body?: string) => { status?: number; body: unknown }>) {
  const calls: string[] = [];
  const f: RestFetch = async (url, init) => {
    calls.push(url);
    const key = Object.keys(routes).find((k) => url.includes(k));
    if (!key) return { ok: false, status: 404, json: async () => ({}) };
    const r = routes[key](url, init?.body);
    const status = r.status ?? 200;
    return { ok: status >= 200 && status < 300, status, json: async () => r.body };
  };
  return { f, calls };
}

const windowBody = (w: Partial<Record<string, unknown>>) => ({
  found: true,
  live: true,
  opened_height: "100",
  expiry_height: "1300",
  max_txs: "5",
  used_txs: "0",
  max_value: "10000000",
  used_value: "0",
  remaining_blocks: "1200",
  remaining_txs: "5",
  remaining_value: "10000000",
  native_only: false,
  allowed_targets: [],
  ...w,
});

// ------------------------------------------------------------- window

test("checkWindow: a live window covering the batch passes", () => {
  assert.equal(checkWindow(win(), { needTxs: 3, targets: [MAILBOX] }), null);
  assert.equal(checkWindow(win({ allowedTargets: [MAILBOX.toUpperCase().replace("0X", "0x")] }), { targets: [MAILBOX] }), null, "targets compare case-insensitively");
});

test("checkWindow names each problem with an actionable fix", () => {
  const cases: [Partial<EvmWindow>, Parameters<typeof checkWindow>[1], string, RegExp][] = [
    [{ found: false, live: false }, {}, "no-window", /window owner/],
    [{ remainingBlocks: 0n, live: false }, {}, "expired", /expired at block 1300/],
    [{ remainingTxs: 1n }, { needTxs: 3 }, "exhausted-txs", /1 transaction left, 3 needed/],
    [{ remainingValue: 10n }, { valueUqor: 200_000n }, "exhausted-value", /--qor/],
    [{ allowedTargets: [VAULT] }, { targets: [MAILBOX] }, "target-not-allowed", new RegExp(`${MAILBOX}.*not in the window's allowedTargets`)],
    [{ allowedTargets: [VAULT] }, { create: true }, "creation-with-targets", /unscoped window/],
    [{ nativeOnly: true }, { targets: [MAILBOX] }, "native-only", /plain QOR transfers/],
    [{ live: false }, {}, "not-live", /not usable/],
  ];
  for (const [w, needs, problem, msg] of cases) {
    const e = checkWindow(win(w), needs, alice.cosmos, "owner");
    assert.ok(e instanceof WindowError, problem);
    assert.equal(e.problem, problem);
    assert.equal(e.code, "WINDOW");
    assert.match(e.message, msg);
    assert.match(e.message, /npm run phylax -- window/);
  }
});

test("ensureWindow reads the window over REST (injected fetch) and throws before sending", async () => {
  const none = fakeFetch({ "/evm_window/": () => ({ body: windowBody({ found: false, live: false }) }) });
  await assert.rejects(ensureWindow(alice, { needTxs: 1 }, { fetch: none.f }), (e: unknown) => e instanceof WindowError && e.problem === "no-window");
  assert.ok(none.calls[0].includes(`/qorechain/pqc/v1/evm_window/${alice.cosmos}`));

  const scoped = fakeFetch({ "/evm_window/": () => ({ body: windowBody({ allowed_targets: [VAULT] }) }) });
  await assert.rejects(ensureWindow(alice, { targets: [MAILBOX] }, { fetch: scoped.f }), (e: unknown) => e instanceof WindowError && e.problem === "target-not-allowed");
  const w = await ensureWindow(alice.evm, { targets: [VAULT] }, { fetch: scoped.f });
  assert.deepEqual(w.allowedTargets, [VAULT]);
});

test("chain refusals are classified (SDK classifier) into WindowErrors; others are not", () => {
  assert.equal(windowErrorFromRejection(new Error("no open EVM authorisation window for qor1…"))?.problem, "no-window");
  assert.equal(windowErrorFromRejection({ message: "rpc", cause: { details: "EVM authorisation window exhausted" } })?.problem, "exhausted-txs");
  const pq = windowErrorFromRejection("sender has no registered post-quantum key");
  assert.equal(pq?.problem, "no-pqc-key");
  assert.equal(pq?.code, "PQ_KEY_MISSING");
  assert.equal(windowErrorFromRejection({ codespace: "pqc", code: 26, rawLog: "" })?.problem, "no-window");
  assert.equal(windowErrorFromRejection(new Error("execution reverted")), undefined);
});

test("minWindowCostUqor is a lower bound: gas × base fee + value, rounded up to uqor", () => {
  // 2,000,000 gas × 100 gwei = 0.2 QOR = 200,000 uqor; +1 wei rounds up.
  assert.equal(minWindowCostUqor(2_000_000n), 200_000n);
  assert.equal(minWindowCostUqor(2_000_000n, 1n), 200_001n);
});

test("waitForWindowNonce waits for the EVM nonce to catch up with the native sequence", async () => {
  let polls = 0;
  const { f } = fakeFetch({
    "/evm_window/": () => ({ body: windowBody({}) }),
    "/cosmos/auth/v1beta1/accounts/": () => ({ body: { account: { account_number: "7", sequence: "12" } } }),
    [NETWORK.evmRpc]: (_u, body) => {
      assert.match(body ?? "", /eth_getTransactionCount/);
      polls++;
      return { body: { jsonrpc: "2.0", id: 1, result: toHex(polls < 3 ? 11 : 12) } };
    },
  });
  const seen: string[] = [];
  const r = await waitForWindowNonce(alice, { fetch: f, intervalMs: 5, timeoutMs: 2_000, onPoll: (m) => seen.push(m) });
  assert.equal(r.sequence, 12n);
  assert.equal(r.evmNonce, 12n);
  assert.equal(polls, 3);
  assert.match(seen[0], /has not caught up/);
});

test("waitForWindowNonce times out with the window problem when no window ever opens", async () => {
  const { f } = fakeFetch({
    "/evm_window/": () => ({ body: windowBody({ found: false, live: false }) }),
    "/cosmos/auth/v1beta1/accounts/": () => ({ body: { account: { sequence: "1" } } }),
    [NETWORK.evmRpc]: () => ({ body: { result: "0x1" } }),
  });
  await assert.rejects(waitForWindowNonce(alice, { fetch: f, intervalMs: 5, timeoutMs: 40 }), (e: unknown) => e instanceof WindowError && e.problem === "no-window");
});

// ------------------------------------------------------- errors / explain

const badPq = encodeErrorResult({ abi: PhylaxVaultAbi, errorName: "BadPqSignature" });

test("explain maps custom errors to plain-language hints (and keeps the exact name)", () => {
  const e = new ContractFunctionRevertedError({ abi: PhylaxVaultAbi, data: badPq, functionName: "withdrawPq" });
  const s = explain(e, PhylaxVaultAbi);
  assert.match(s, /^BadPqSignature\(\): the ML-DSA-87 signature does not match the signer's registered key/);
  assert.match(s, /wrong key, tampered, replayed or already used/);
  assert.equal(explain(e, PhylaxVaultAbi, { hints: false }), "BadPqSignature()");
});

test("explain decodes raw revert data buried in an RPC error's cause chain, with arguments", () => {
  const raw = encodeErrorResult({ abi: PhylaxVaultAbi, errorName: "PqApprovalRequired", args: [5n, 1n] });
  const rpc = Object.assign(new Error("execution reverted"), { data: raw });
  const e = new BaseError("call failed", { cause: rpc });
  assert.match(explain(e, PhylaxVaultAbi), /^PqApprovalRequired\(5, 1\): this amount is above the threshold/);
});

test("decodeRevert: known selector with hint, unknown selector is null", () => {
  const d = decodeRevert(badPq, PhylaxVaultAbi);
  assert.equal(d?.name, "BadPqSignature");
  assert.ok(d?.hint);
  assert.equal(decodeRevert("0xdeadbeef", PhylaxVaultAbi), null);
});

test("explain: window refusals, funds and network failures get actionable text", () => {
  assert.match(explain(new Error("rpc error: no open EVM authorisation window")), /open one with: npm run phylax -- window/);
  assert.match(explain(new Error("insufficient funds for gas * price + value")), /fund it/);
  assert.equal(classifyFailure(new Error("fetch failed")), "NETWORK");
  assert.equal(classifyFailure({ message: "x", cause: { message: "HTTP 429 Too Many Requests" } }), "NETWORK");
  assert.equal(classifyFailure(new Error("execution reverted")), undefined);
  const w = new WindowError("expired", "the EVM window expired", { hint: "open a new one" });
  assert.equal(explain(w), "the EVM window expired. open a new one");
});

test("typed errors: codes, instanceof, RevertError stays backward compatible", () => {
  const r = new RevertError("BadPqSignature()", new Error("inner"));
  assert.ok(r instanceof Error && r instanceof PhylaxError);
  assert.equal(r.code, "REVERT");
  assert.equal(r.reason, "BadPqSignature()");
  assert.equal((r.cause as Error).message, "inner");
  assert.equal(explain(r), "BadPqSignature()");
  assert.ok(isPhylaxError(new WindowError("no-pqc-key", "x"), "PQ_KEY_MISSING"));
  assert.ok(!isPhylaxError(new Error("x")));
});

test("sequenceMismatch parses the expected sequence; other failures are undefined", () => {
  assert.equal(sequenceMismatch("account sequence mismatch, expected 7, got 6: incorrect account sequence"), 7n);
  assert.equal(sequenceMismatch("incorrect account sequence"), null);
  assert.equal(sequenceMismatch("insufficient fees"), undefined);
  assert.equal(sequenceMismatch(undefined), undefined);
});

test("restFetch backs off on HTTP 429 and then succeeds", async () => {
  const real = globalThis.fetch;
  let n = 0;
  globalThis.fetch = (async () => {
    n++;
    return n === 1 ? new Response("slow down", { status: 429, headers: { "retry-after": "0" } }) : new Response(JSON.stringify({ ok: 1 }), { status: 200 });
  }) as typeof fetch;
  try {
    const r = await restFetch("https://example.invalid/x");
    assert.equal(r.status, 200);
    assert.deepEqual(await r.json(), { ok: 1 });
    assert.equal(n, 2);
  } finally {
    globalThis.fetch = real;
  }
});

// ------------------------------------------------------ chunked files

const bytes = (n: number, seed = 1) => {
  const b = new Uint8Array(n);
  let x = seed;
  for (let i = 0; i < n; i++) b[i] = (x = (x * 1103515245 + 12345) >>> 0) >>> 24;
  return b;
};

test("a small file is one backward-compatible `file` doc with its SHA-256", () => {
  const data = bytes(1000);
  const docs = splitFileForSeal(data, { name: "a.txt", recipients: 1 });
  assert.equal(docs.length, 1);
  assert.equal(docs[0].kind, "file");
  assert.equal(docs[0].file?.sha256, sha256Hex(data));
  const [f] = reassembleFiles([{ doc: docs[0], from: alice.cosmos, id: 1n }]);
  assert.ok(f.ok);
  assert.deepEqual(f.data, data);
});

test("a large file splits into a manifest + ordered chunks, each sealed envelope ≤ 48 KB", () => {
  const data = bytes(150_000, 7);
  for (const recipients of [1, 3]) {
    const docs = splitFileForSeal(data, { name: "big.bin", recipients });
    assert.equal(docs[0].kind, "file-manifest");
    const chunks = docs.slice(1);
    assert.ok(chunks.length >= 4, `${chunks.length} chunks`);
    chunks.forEach((d, i) => assert.equal(d.file?.index, i));
    const rs = [bob, alice, eve].slice(0, recipients).map((id) => recipientOf(id));
    for (const d of docs) {
      const env = sealTo(rs, encodeDoc(d), PURPOSE.seal);
      assert.ok(env.length <= MAX_SEAL_ENVELOPE, `${env.length} bytes`);
      assert.equal(env.length, predictEnvelopeSize(recipients, encodeDoc(d).length));
    }
  }
});

test("chunked files reassemble in any order and verify the whole-file SHA-256", () => {
  const data = bytes(120_000, 3);
  const docs = splitFileForSeal(data, { name: "big.bin", recipients: 1 });
  const items: OpenedDoc[] = docs.map((doc, i) => ({ doc, from: alice.cosmos, id: BigInt(i + 1) })).reverse();
  const [f] = reassembleFiles([...items, items[1]]); // shuffled, with a duplicate
  assert.ok(f.ok, f.error);
  assert.deepEqual(f.data, data);
  assert.equal(f.sha256, sha256Hex(data));
  assert.equal(f.total, docs.length - 1);
});

test("missing, substituted or injected chunks never produce a file", () => {
  const data = bytes(120_000, 5);
  const docs = splitFileForSeal(data, { name: "big.bin", recipients: 1, fileId: "f".repeat(32) });
  const opened = (d: SealedDoc[], from = alice.cosmos) => d.map((doc, i): OpenedDoc => ({ doc, from, id: BigInt(i) }));

  // a chunk missing
  const [missing] = reassembleFiles(opened(docs.filter((_, i) => i !== 2)));
  assert.equal(missing.ok, false);
  assert.deepEqual(missing.missing, [1]);
  assert.equal(missing.data, undefined);

  // a chunk substituted by the same sender (consistent own hash, but not the manifest's)
  const evil = structuredClone(docs) as SealedDoc[];
  const fake = bytes(fromBase64(evil[2].dataB64!).length, 99);
  evil[2].dataB64 = toBase64(fake);
  evil[2].file!.sha256 = sha256Hex(fake);
  assert.equal(reassembleFiles(opened(evil))[0].ok, false);

  // another poster (e.g. a co-recipient) injects a chunk with the same file id: kept apart, ignored
  const injected: OpenedDoc = { doc: evil[2], from: eve.cosmos, id: 99n };
  const all = reassembleFiles([...opened(docs.filter((_, i) => i !== 2)), injected]);
  const mine = all.find((f) => f.from === alice.cosmos)!;
  assert.equal(mine.ok, false);
  assert.deepEqual(mine.missing, [1]);

  // a manifest whose whole-file hash is wrong
  const lying = structuredClone(docs) as SealedDoc[];
  lying[0].file!.sha256 = "00".repeat(32);
  const [l] = reassembleFiles(opened(lying));
  assert.equal(l.ok, false);
  assert.match(l.error ?? "", /SHA-256/);

  // chunks without their manifest
  assert.match(reassembleFiles(opened(docs.slice(1)))[0].error ?? "", /manifest/);
});

test("decodeDoc refuses non-JSON and accepts round-tripped docs", () => {
  const d: SealedDoc = { kind: "message", text: "hi", sentAt: "2026-12-01T00:00:00Z" };
  assert.deepEqual(decodeDoc(encodeDoc(d)), d);
  assert.equal(decodeDoc(new TextEncoder().encode("not json")), null);
});

// ------------------------------------------------- envelopes / anonymity

test("envelope size predictions match real envelopes (1–3 recipients, anonymous or not)", () => {
  const rs = [bob, alice, eve].map((id) => recipientOf(id));
  for (const n of [1, 2, 3])
    for (const len of [0, 1, 1000, 30_000])
      for (const anonymous of [false, true]) {
        const env = sealTo(rs.slice(0, n), bytes(len), PURPOSE.seal, undefined, { anonymous });
        assert.equal(env.length, predictEnvelopeSize(n, len), `n=${n} len=${len} anon=${anonymous}`);
      }
});

test("anonymous envelopes carry no recipient hints and open only for the recipients", () => {
  const env = sealTo([recipientOf(bob), recipientOf(alice)], new TextEncoder().encode("board memo"), PURPOSE.seal, undefined, { anonymous: true });
  const p = parseEnvelope(env);
  assert.equal(p.anonymous, true);
  assert.ok(p.entries.every((e) => e.hint.every((b) => b === 0)), "hints are zero");
  assert.equal(new TextDecoder().decode(tryOpen(bob, env, PURPOSE.seal)!.plaintext), "board memo");
  assert.equal(new TextDecoder().decode(tryOpen(alice, env, PURPOSE.seal)!.plaintext), "board memo");
  assert.equal(tryOpen(eve, env, PURPOSE.seal, 3), null);
  const named = parseEnvelope(sealTo([recipientOf(bob)], new Uint8Array(1), PURPOSE.seal));
  assert.equal(named.anonymous, false);
  assert.ok(named.entries[0].hint.some((b) => b !== 0));
});

// ------------------------------------------------------- key rotation

const kemBody = (pk: Uint8Array) => ({
  found: true,
  key: { address: bob.cosmos, algorithm_id: 2, algorithm_name: "ML-KEM-1024", public_key: toBase64(pk), registered_height: "4242" },
});

test("currentSealIndex discovers the registered key's index (offline, injected fetch)", async () => {
  const at3 = fakeFetch({ "/qorechain/pqc/v1/kem/": () => ({ body: kemBody(sealKeys(bob, 3).mlkemPublicKey) }) });
  assert.equal(await currentSealIndex(bob, 8, { fetch: at3.f, ignoreEnv: true }), 3);
  assert.ok(at3.calls[0].includes(`/qorechain/pqc/v1/kem/${bob.cosmos}`));

  const none = fakeFetch({ "/qorechain/pqc/v1/kem/": () => ({ body: { found: false } }) });
  assert.equal(await currentSealIndex(bob, 8, { fetch: none.f, ignoreEnv: true }), 0);

  // someone else's key (or beyond maxProbe) is refused, not silently treated as ours
  const foreign = fakeFetch({ "/qorechain/pqc/v1/kem/": () => ({ body: kemBody(sealKeys(eve, 0).mlkemPublicKey) }) });
  await assert.rejects(currentSealIndex(bob, 4, { fetch: foreign.f, ignoreEnv: true }), (e: unknown) => isPhylaxError(e, "KEM_KEY_MISMATCH"));
  const far = fakeFetch({ "/qorechain/pqc/v1/kem/": () => ({ body: kemBody(sealKeys(bob, 6).mlkemPublicKey) }) });
  await assert.rejects(currentSealIndex(bob, 4, { fetch: far.f, ignoreEnv: true }));
});

test("PHYLAX_SEAL_INDEX_<NAME> overrides discovery (no network) and is validated", async () => {
  const neverCalled: RestFetch = async () => assert.fail("network used despite the env override");
  process.env.PHYLAX_SEAL_INDEX_BOB = "5";
  try {
    assert.equal(await currentSealIndex(bob, 8, { fetch: neverCalled }), 5);
    process.env.PHYLAX_SEAL_INDEX_BOB = "five";
    await assert.rejects(currentSealIndex(bob, 8, { fetch: neverCalled }));
  } finally {
    delete process.env.PHYLAX_SEAL_INDEX_BOB;
  }
});

test("after rotation, new envelopes need the new key and old ones still open", () => {
  const before = sealTo([recipientOf(bob, 0)], new TextEncoder().encode("old"), PURPOSE.seal);
  const after = sealTo([recipientOf(bob, 2)], new TextEncoder().encode("new"), PURPOSE.seal);
  assert.equal(tryOpen(bob, after, PURPOSE.seal, 2)?.keyIndex, 2);
  assert.equal(tryOpen(bob, after, PURPOSE.seal, 1), null, "not openable without the new index");
  assert.equal(tryOpen(bob, before, PURPOSE.seal, 2)?.keyIndex, 0);
});

// ---------------------------------------------------- card revocation

const cardLog = (id: Identity, block: bigint, logIndex = 0, index = 0): CardLog => ({
  blockNumber: block,
  logIndex,
  card: toHex(JSON.stringify(makeCard(id, sealKeys(id, index)))) as Hex,
});

test("pickLatestCard: newest card wins; a later revocation hides it; re-publishing restores", () => {
  const a = cardLog(bob, 10n, 0, 0);
  const b = cardLog(bob, 20n, 0, 1);
  assert.equal(pickLatestCard([a, b], [], bob.cosmos)?.mlkemKeySha3, JSON.parse(Buffer.from(b.card!.slice(2), "hex").toString()).mlkemKeySha3);
  assert.equal(pickLatestCard([a, b], [{ blockNumber: 25n, logIndex: 0 }], bob.cosmos), null, "revoked after the newest card");
  assert.ok(pickLatestCard([a, b], [{ blockNumber: 15n, logIndex: 0 }], bob.cosmos), "revocation before the newest card does not hide it");
  // same block: log order decides
  assert.equal(pickLatestCard([cardLog(bob, 30n, 1)], [{ blockNumber: 30n, logIndex: 2 }], bob.cosmos), null);
  assert.ok(pickLatestCard([cardLog(bob, 30n, 3)], [{ blockNumber: 30n, logIndex: 2 }], bob.cosmos));
  // by 0x address too
  assert.ok(pickLatestCard([a], [], bob.evm));
});

test("pickLatestCard ignores malformed logs and cards for another address", () => {
  const junk: CardLog = { blockNumber: 50n, logIndex: 0, card: toHex("not json") };
  const eves: CardLog = { ...cardLog(eve, 60n), blockNumber: 60n };
  const good = cardLog(bob, 40n);
  const card = pickLatestCard([good, junk, eves], [], bob.cosmos);
  assert.equal(card?.address, bob.cosmos);
  assert.equal(pickLatestCard([junk, eves], [], toQorAddress(bob.evm)), null);
});

test("approve() never signs bytes a lying RPC supplies", () => {
  const r = spawnSync(process.execPath, ["--import", "tsx", new URL("./fixtures/lying-rpc.ts", import.meta.url).pathname], { encoding: "utf8", timeout: 60_000 });
  assert.equal(r.stdout.trim(), "REFUSED MISMATCH", r.stderr);
});

test("hostile envelopes cannot crash file reassembly (bad base64, bogus manifest sizes)", () => {
  const data = bytes(60_000, 9);
  const docs = splitFileForSeal(data, { name: "f.bin", recipients: 1, fileId: "e".repeat(32) });
  const opened = (d: SealedDoc[]) => d.map((doc, i): OpenedDoc => ({ doc, from: alice.cosmos, id: BigInt(i) }));
  const junk: OpenedDoc = { doc: { v: 1, kind: "file", name: "x", dataB64: "!!!not base64!!!" } as unknown as SealedDoc, from: eve.cosmos, id: 99n };
  for (const size of [-1, 2 ** 53, 1.5, data.length + 1]) {
    const m = { ...docs[0], file: { ...docs[0].file!, size } } as SealedDoc;
    const out = reassembleFiles([...opened([m, ...docs.slice(1)]), junk]);
    const file = out.find((f) => f.fileId === "e".repeat(32))!;
    assert.equal(file.ok, false, `size ${size}`);
    assert.equal(file.data, undefined);
    const bad = out.find((f) => f.from === eve.cosmos)!;
    assert.equal(bad.ok, false);
    assert.match(bad.error!, /base64/);
  }
  // the honest file next to the junk still reassembles
  const ok = reassembleFiles([...opened(docs), junk]).find((f) => f.fileId === "e".repeat(32))!;
  assert.ok(ok.ok, ok.error);
  assert.deepEqual(ok.data, data);
});

test("an envelope is bound to its poster and topic: a re-posted copy does not open", async () => {
  const { sealAad, sealTo: seal, tryOpen: open, TOPIC: T } = await import("../core/src/index.ts");
  const env = seal([recipientOf(bob)], new TextEncoder().encode("pay 1 QOR to acme"), PURPOSE.seal, sealAad(alice.evm, T.sealMessage));
  assert.ok(open(bob, env, PURPOSE.seal, 0, sealAad(alice.evm, T.sealMessage)), "opens as posted by alice");
  assert.ok(open(bob, env, PURPOSE.seal, 0, sealAad(alice.cosmos, T.sealMessage)), "qor1 and 0x forms of the poster agree");
  assert.equal(open(bob, env, PURPOSE.seal, 0, sealAad(eve.evm, T.sealMessage)), null, "re-posted by eve");
  assert.equal(open(bob, env, PURPOSE.seal, 0, sealAad(alice.evm, T.sealFile)), null, "moved to another topic");
});

test("pickLatestCard: an older card re-posted later (with a stolen classical key) does not win", () => {
  const withDate = (log: CardLog, iso: string): CardLog => {
    const c = JSON.parse(Buffer.from(log.card!.slice(2), "hex").toString());
    return { ...log, card: toHex(JSON.stringify({ ...c, issuedAt: iso })) as Hex };
  };
  const old = withDate(cardLog(bob, 10n, 0, 0), "2026-11-01T00:00:00.000Z");
  const fresh = withDate(cardLog(bob, 20n, 0, 1), "2026-11-30T00:00:00.000Z");
  const reposted = { ...old, blockNumber: 30n };
  const picked = pickLatestCard([old, fresh, reposted], [], bob.cosmos);
  assert.equal(picked?.issuedAt, "2026-11-30T00:00:00.000Z");
});

test("a revert whose call arguments mention 'rate limit' or 'time out' is still a revert", async () => {
  const { ContractFunctionExecutionError, ContractFunctionRevertedError, HttpRequestError, parseAbi } = await import("viem");
  const { classifyFailure } = await import("../core/src/errors.ts");
  const abi = parseAbi(["function execute(address target, uint256 value, bytes data, string memo)", "error OverPerTxCap(uint256 value, uint256 cap)"]);
  const data = encodeErrorResult({ abi, errorName: "OverPerTxCap", args: [5n, 1n] });
  for (const memo of ["INV-9 RateLimit Labs", "INV-9 Lifetime Outfitters", "INV-9 exceeds balance co"]) {
    const e = new ContractFunctionExecutionError(new ContractFunctionRevertedError({ abi, data, functionName: "execute" }), {
      abi, functionName: "execute", args: ["0x000000000000000000000000000000000000dEaD", 5n, "0x", memo],
      contractAddress: "0x1111111111111111111111111111111111111111", sender: "0x2222222222222222222222222222222222222222",
    });
    assert.equal(classifyFailure(e), undefined, memo);
  }
  // a real network failure is still NETWORK
  assert.equal(classifyFailure(new HttpRequestError({ url: "https://rpc.example", status: 429, details: "Too Many Requests" })), "NETWORK");
  assert.equal(classifyFailure(new Error("fetch failed")), "NETWORK");
});
