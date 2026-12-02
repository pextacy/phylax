/**
 * Offline tests for tools/src (phylax-ext). Run: node --import tsx --test test/ext-*.test.ts
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createHash } from "node:crypto";
import { custom, encodeAbiParameters, encodeErrorResult, encodeEventTopics, keccak256, toHex, type Hex } from "viem";
import { newMnemonic } from "../core/src/identity.ts";
import { pqMessageLocal } from "../core/src/pq.ts";
import { BACKUP_PREFIX, BackupError, exportBackup, importBackup, inspectBackup } from "../tools/src/backup.ts";
import { argsMatch, assertPqSize, classifyPqBytes, decodePqMessage, describePqMessage, PQ_MESSAGE_LENGTH } from "../tools/src/pqmsg.ts";
import { attestationUid, docHash, escrowNextSteps, escrowSplit, EXT_ACTIONS, EXT_ARGS, recoveryStatus, recoveryTally, streamRate, timelockState, vested, withdrawable } from "../tools/src/ext.ts";
import { lintSession } from "../tools/src/lint.ts";
import { decodeRevert, decodeTimeline } from "../tools/src/decode.ts";
import { doctor, formatChecks } from "../tools/src/doctor.ts";
import { PqStreamAbi, PqEscrowAbi } from "../core/src/abi.ts";
import { main, parseFlags } from "../tools/src/cli.ts";

const FAST = { N: 2 ** 10, r: 8, p: 1 };
const PASS = "correct horse battery staple";

// ------------------------------------------------------------- 42/43 backups

test("backup: export → import round trip re-derives the same account", async () => {
  const m = newMnemonic();
  const line = await exportBackup("owner", m, PASS, FAST);
  assert.ok(line.startsWith(BACKUP_PREFIX));
  assert.ok(!line.includes(m.split(" ")[0] + " "), "words never appear in clear");
  const id = await importBackup(line, PASS);
  assert.equal(id.mnemonic, m);
  assert.equal(inspectBackup(line).evm, id.evm);
  assert.equal(inspectBackup(line).name, "owner");
});

test("backup: wrong passphrase, tampering, short passphrase and garbage are refused", async () => {
  const line = await exportBackup("bob", newMnemonic(), PASS, FAST);
  await assert.rejects(importBackup(line, PASS + "!"), BackupError);
  // swap the recorded address: AES-GCM associated data no longer matches
  const body = JSON.parse(Buffer.from(line.slice(BACKUP_PREFIX.length), "base64url").toString());
  body.evm = "0x000000000000000000000000000000000000dEaD";
  const forged = BACKUP_PREFIX + Buffer.from(JSON.stringify(body)).toString("base64url");
  await assert.rejects(importBackup(forged, PASS), /wrong passphrase|altered/);
  await assert.rejects(exportBackup("x", newMnemonic(), "short", FAST), /at least 12/);
  assert.throws(() => inspectBackup("hello"), /prefix/);
  assert.throws(() => inspectBackup(BACKUP_PREFIX + "%%%"), BackupError);
  body.N = 3;
  assert.throws(() => inspectBackup(BACKUP_PREFIX + Buffer.from(JSON.stringify(body)).toString("base64url")), /KDF/);
});

// ---------------------------------------------------------- 44/45 PQ message

const signer = "0x1111111111111111111111111111111111111111" as Hex;
const contract = "0x2222222222222222222222222222222222222222" as Hex;

test("decode-pq: a PqGuard message decodes field by field and names the action", () => {
  const args = EXT_ARGS.streamId(7n);
  const msg = pqMessageLocal({ chainId: 9800, contract, action: EXT_ACTIONS.stream.cancel, signer, nonce: 3n, deadline: 2_000_000_000n, args });
  const d = decodePqMessage(msg);
  assert.equal(d.chainId, 9800n);
  assert.equal(d.contract.toLowerCase(), contract);
  assert.equal(d.signer.toLowerCase(), signer);
  assert.equal(d.nonce, 3n);
  assert.equal(d.actionName, "stream.cancel");
  assert.ok(argsMatch(d, args));
  assert.ok(!argsMatch(d, EXT_ARGS.streamId(8n)));
  assert.match(describePqMessage(d, 1_999_999_000), /valid for 1000s/);
  assert.match(describePqMessage(d, 2_000_000_100), /EXPIRED/);
  assert.throws(() => decodePqMessage("0x1234"), /212 bytes/);
  const bad = ("0x" + "00".repeat(PQ_MESSAGE_LENGTH)) as Hex;
  assert.throws(() => decodePqMessage(bad), /unknown domain/);
});

test("PQ sizes: ML-DSA-87 key/signature and ML-KEM-1024 key are checked and classified", () => {
  assertPqSize("mldsa87-public-key", new Uint8Array(2592));
  assertPqSize("mldsa87-signature", new Uint8Array(4627));
  assertPqSize("mlkem1024-public-key", new Uint8Array(1568));
  assert.throws(() => assertPqSize("mldsa87-signature", new Uint8Array(4626)), /4627 bytes, got 4626/);
  assert.equal(classifyPqBytes(new Uint8Array(2592)), "mldsa87-public-key");
  assert.equal(classifyPqBytes(new Uint8Array(212)), "pq-message");
  assert.equal(classifyPqBytes("0x00"), "unknown");
});

// --------------------------------------------------------- 46–51 ext helpers

test("action ids are keccak256 of their names", () => {
  assert.equal(EXT_ACTIONS.timelock.schedule, keccak256(toHex("timelock.schedule")));
  assert.equal(EXT_ACTIONS.notary.cosign, keccak256(toHex("notary.cosign")));
});

test("timelock state machine", () => {
  assert.equal(timelockState(0n, 5n), "Unset");
  assert.equal(timelockState(1n, 5n), "Done");
  assert.equal(timelockState(100n, 99n), "Pending");
  assert.equal(timelockState(100n, 100n), "Ready");
  assert.equal(timelockState(100n, 100n + 14n * 86400n), "Ready");
  assert.equal(timelockState(100n, 101n + 14n * 86400n), "Expired");
});

test("stream vesting: cliff, linear, end, pause, cancel, top-up base", () => {
  const s = { deposit: 1000n, withdrawn: 100n, baseVested: 0n, start: 0n, cliff: 200n, end: 1000n, pausedAt: 0n, cancelled: false };
  assert.equal(vested(s, 199n), 0n);
  assert.equal(vested(s, 200n), 200n);
  assert.equal(vested(s, 500n), 500n);
  assert.equal(vested(s, 5000n), 1000n);
  assert.equal(withdrawable(s, 500n), 400n);
  assert.equal(vested({ ...s, pausedAt: 300n }, 900n), 300n);
  // cancel() cuts the deposit down to what had vested
  assert.equal(vested({ ...s, deposit: 300n, cancelled: true }, 900n), 300n);
  assert.equal(streamRate(s), 1n);
  // after a top-up at t=500 (500 vested, +1000 deposit), the rest vests over the remaining time
  const topped = { ...s, deposit: 2000n, baseVested: 500n, start: 500n, cliff: 500n };
  assert.equal(vested(topped, 500n), 500n);
  assert.equal(vested(topped, 750n), 500n + (1500n * 250n) / 500n);
  assert.equal(vested(topped, 1000n), 2000n);
});

test("escrow next steps and split", () => {
  const D = 100n;
  assert.deepEqual(escrowNextSteps("Open", D, 50n, 0n), { steps: ["seller: deliver", "buyer: release (PQ)", "buyer|seller: dispute"], opensAt: 101n });
  // after the deadline: no late delivery, no dispute; anyone refunds
  assert.deepEqual(escrowNextSteps("Open", D, 101n, 0n).steps, ["buyer: release (PQ)", "anyone: refund"]);
  assert.ok(!escrowNextSteps("Delivered", D, 101n, 0n).steps.includes("anyone: claim for seller"));
  assert.ok(escrowNextSteps("Delivered", D, 101n + 3n * 86400n, 0n).steps.includes("anyone: claim for seller"));
  assert.deepEqual(escrowNextSteps("Disputed", 0n, 10n, 5n), { steps: ["arbiter: resolve (PQ)"], opensAt: 5n + 14n * 86400n + 1n });
  assert.deepEqual(escrowNextSteps("Disputed", 0n, 6n + 14n * 86400n, 5n).steps, ["arbiter: resolve (PQ)", "anyone: settle (full refund if nothing was delivered, else 50/50)"]);
  assert.deepEqual(escrowNextSteps("Released", 0n, 0n, 0n).steps, []);
  assert.deepEqual(escrowSplit(1000n, 7000), { toSeller: 700n, toBuyer: 300n });
  assert.throws(() => escrowSplit(1n, 10_001), RangeError);
});

test("notary docHash is sha256 and uids differ per counter", () => {
  assert.equal(docHash("abc"), `0x${createHash("sha256").update("abc").digest("hex")}`);
  const s = keccak256(toHex("schema"));
  assert.notEqual(attestationUid(signer, docHash("a"), s, 0n), attestationUid(signer, docHash("a"), s, 1n));
});

test("recovery status phases and per-candidate tally", () => {
  const Z = "0x0000000000000000000000000000000000000000" as Hex;
  const A = "0x00000000000000000000000000000000000000aa" as Hex;
  const B = "0x00000000000000000000000000000000000000bb" as Hex;
  const base = {
    owner: signer, epoch: 0n, threshold: 2, delay: 100n,
    guardians: ["0xa", "0xb", "0xc"] as Hex[], choices: [] as { guardian: Hex; candidate: Hex }[],
    pending: { newOwner: Z, startedAt: 0n, thresholdReachedAt: 0n, votes: 0 },
  };
  assert.equal(recoveryStatus(base, 0n).phase, "idle");
  // a rogue vote for B and an honest vote for A: nobody is armed, A and B both have one vote
  const split = { ...base, choices: [{ guardian: "0xa" as Hex, candidate: B }, { guardian: "0xb" as Hex, candidate: A }], pending: { newOwner: Z, startedAt: 1n, thresholdReachedAt: 0n, votes: 2 } };
  const c = recoveryStatus(split, 2n);
  assert.equal(c.phase, "collecting");
  assert.match(c.message, /2 vote\(s\) cast.*1\/2.*not yet voted: 0xc/);
  assert.deepEqual(recoveryTally(split).map((t) => t.votes), [1, 1]);
  assert.equal(recoveryStatus({ ...split, pending: { newOwner: A, startedAt: 1n, thresholdReachedAt: 10n, votes: 3 } }, 50n).phase, "armed");
  assert.equal(recoveryStatus({ ...split, pending: { newOwner: Z, startedAt: 1n, thresholdReachedAt: 0n, votes: 2 } }, 2n + 7n * 86400n).phase, "stale");
  assert.equal(recoveryStatus({ ...split, pending: { newOwner: A, startedAt: 1n, thresholdReachedAt: 10n, votes: 3 } }, 110n).phase, "ready");
});

// ----------------------------------------------------------------- 52 lint

test("session linter: on-chain invalid limits are errors, risky ones warnings, worst case computed", () => {
  const now = 1_000_000n;
  const perm = [{ target: contract, selector: "0x00000000" as Hex }];
  const good = { perTxCap: 5n, periodCap: 15n, period: 86400n, expiry: now + 2n * 86400n, maxTxs: 20 };
  const r = lintSession(good, perm, now);
  assert.ok(r.ok);
  assert.equal(r.worstCase, 30n); // 2 periods × 15 < 20 txs × 5
  const bad = lintSession({ perTxCap: 0n, periodCap: 0n, period: 0n, expiry: now, maxTxs: 0 }, [], now);
  assert.equal(bad.ok, false);
  assert.equal(bad.errors.length, 5);
  const risky = lintSession({ ...good, periodCap: 500n, expiry: now + 60n * 86400n, maxTxs: 5000 }, [...perm, ...perm], now, { treasury: 10n });
  assert.ok(risky.ok);
  assert.ok(risky.warnings.some((w) => /days/.test(w)));
  assert.ok(risky.warnings.some((w) => /20×/.test(w)));
  assert.ok(risky.warnings.some((w) => /duplicate/.test(w)));
  assert.ok(risky.warnings.some((w) => /treasury/.test(w)));
  assert.ok(lintSession(good, [{ target: "0xnope" as Hex, selector: "0x12" as Hex }], now).errors.length >= 2);
});

// ------------------------------------------------------------ 53/54 decode

test("revert decoder names the contract, the error, its args and a hint", () => {
  const data = encodeErrorResult({ abi: PqStreamAbi, errorName: "Overdraw", args: [4n * 10n ** 18n, 3n * 10n ** 18n] });
  const r = decodeRevert(data)!;
  assert.equal(r.contract, "PqStream");
  assert.equal(r.error, "Overdraw");
  assert.match(r.text, /amount=4000000000000000000 \(4 QOR\)/);
  assert.ok(r.hint);
  const pq = encodeErrorResult({ abi: PqEscrowAbi, errorName: "BadPqSignature" });
  assert.match(decodeRevert(pq, "PqEscrow")!.hint!, /re-sign/);
  assert.equal(decodeRevert("0xdeadbeef"), undefined);
});

test("event timeline decodes known contracts, skips others, sorts by block", () => {
  const stream = "0x3333333333333333333333333333333333333333" as Hex;
  const topics = encodeEventTopics({ abi: PqStreamAbi, eventName: "Withdrawn", args: { id: 1n, recipient: signer } }) as [Hex, ...Hex[]];
  const data = encodeAbiParameters([{ type: "uint256" }], [5n]);
  const tl = decodeTimeline(
    [
      { address: stream, topics, data, blockNumber: 9n },
      { address: contract, topics, data, blockNumber: 1n },
      { address: stream, topics: [keccak256("0x01")], data: "0x", blockNumber: 2n },
    ],
    { PqStream: stream },
  );
  assert.equal(tl.length, 2);
  assert.equal(tl[0].event, "unknown");
  assert.match(tl[1].text, /PqStream\.Withdrawn id=1 .*amount=5/);
});

// ----------------------------------------------------------------- 56 doctor

test("doctor reports chain id, blocks, precompiles and missing code from a fake node", async () => {
  const now = Math.floor(Date.now() / 1000);
  const transport = custom({
    async request({ method, params }: { method: string; params?: unknown[] }) {
      if (method === "eth_chainId") return "0x2648"; // 9800
      if (method === "eth_getBlockByNumber")
        return { number: "0x10", timestamp: toHex(now - 3), baseFeePerGas: toHex(100n * 10n ** 9n), hash: `0x${"ab".repeat(32)}`, transactions: [] };
      if (method === "eth_call") {
        const to = ((params as { to: string }[])[0].to ?? "").toLowerCase();
        if (to.endsWith("0a01")) return encodeAbiParameters([{ type: "bool" }], [false]);
        if (to.endsWith("0a02"))
          return encodeAbiParameters([{ type: "bool" }, { type: "uint8" }, { type: "bytes" }, { type: "bool" }], [false, 0, "0x", false]);
        throw new Error("no such precompile");
      }
      if (method === "eth_getCode") return (params as string[])[0].endsWith("aa") ? "0x6000" : "0x";
      throw new Error(`unexpected ${method}`);
    },
  });
  const checks = await doctor(
    { evmChainId: 9800, baseFeeGwei: 100, contracts: { Good: "0x00000000000000000000000000000000000000aa", Empty: "0x00000000000000000000000000000000000000bb", Missing: "" } },
    transport,
  );
  const by = Object.fromEntries(checks.map((c) => [c.name, c]));
  assert.ok(by["chain id"].ok);
  assert.ok(by["block production"].ok);
  assert.ok(by["base fee"].ok);
  assert.ok(by["precompile pqcVerify"].ok);
  assert.ok(by["precompile pqcKeyStatus"].ok);
  assert.ok(by["contract Good"].ok);
  assert.equal(by["contract Empty"].ok, false);
  assert.equal(by["contract Missing"].ok, false);
  assert.match(formatChecks(checks), /2 problem\(s\)/);
  const wrong = await doctor({ evmChainId: 1, contracts: {} }, transport);
  assert.equal(wrong[0].ok, false);
});

// -------------------------------------------------------------------- 55 CLI

test("CLI: flags, offline commands and exit codes", async () => {
  assert.deepEqual(parseFlags(["a", "--x", "1", "--y"]), { pos: ["a"], f: { x: "1", y: "true" } });
  const dir = mkdtempSync(join(tmpdir(), "phylax-ext-"));
  try {
    const out: string[] = [];
    const log = (s: string) => out.push(s);
    writeFileSync(join(dir, "doc.txt"), "abc");
    assert.equal(await main(["hash-file", join(dir, "doc.txt")], log), 0);
    assert.equal(out.pop(), docHash("abc"));
    assert.equal(await main(["vest", "--deposit", "1000", "--start", "0", "--end", "1000", "--now", "250"], log), 0);
    assert.match(out.pop()!, /vested 250 wei/);
    out.length = 0;
    assert.equal(await main(["escrow-steps", "--status", "Disputed", "--deadline", "5", "--now", "1"], log), 0);
    assert.match(out.join("\n"), /arbiter: resolve[\s\S]*opens at 1209601/);
    out.length = 0;
    writeFileSync(join(dir, "calls.json"), JSON.stringify([{ target: contract, value: 0, data: "0x" }]));
    assert.equal(await main(["op-hash", join(dir, "calls.json")], log), 0);
    assert.match(out.pop()!, /^0x[0-9a-f]{64}$/);
    writeFileSync(join(dir, "bad.json"), JSON.stringify({ perTxCap: 0, periodCap: 0, period: 0, expiry: 0, maxTxs: 0 }));
    assert.equal(await main(["lint-session", join(dir, "bad.json")], log), 2);
    assert.equal(await main(["classify", "0x00"], log), 0);
    assert.equal(out.pop(), "unknown");
    assert.equal(await main(["decode-revert", "0xdeadbeef"], log), 2);
    await assert.rejects(main(["decode-pq", "nothex"], log), /hex/);
    process.env.PHYLAX_BACKUP_PASSPHRASE = PASS;
    const line = await exportBackup("eve", newMnemonic(), PASS, FAST);
    assert.equal(await main(["backup", "verify", line], log), 0);
    assert.match(out.pop()!, /^ok: backup of "eve"/);
    assert.equal(await main(["backup", "inspect", line], log), 0);
    assert.equal(await main([], log), 0);
    assert.equal(await main(["nope"], log), 1);
  } finally {
    delete process.env.PHYLAX_BACKUP_PASSPHRASE;
    rmSync(dir, { recursive: true, force: true });
  }
});

test("decode-pq knows every PqGuard action the contracts define", async () => {
  const { readdirSync, readFileSync: read } = await import("node:fs");
  const { KNOWN_ACTIONS } = await import("../tools/src/pqmsg.ts");
  const dir = new URL("../contracts/src/", import.meta.url);
  const names = new Set<string>();
  for (const f of readdirSync(dir).filter((x) => x.endsWith(".sol"))) {
    for (const m of read(new URL(f, dir), "utf8").matchAll(/keccak256\("([a-z]+\.[A-Za-z]+)"\)/g)) if (m[1] !== "seal.file") names.add(m[1]);
  }
  const known = new Set(Object.values(KNOWN_ACTIONS));
  assert.deepEqual([...names].filter((n) => !known.has(n)), [], "actions missing from KNOWN_ACTIONS");
  assert.ok(names.size >= 40);
});

test("backup: malformed fields are a BackupError, never a TypeError", () => {
  const enc = (o: unknown) => BACKUP_PREFIX + Buffer.from(JSON.stringify(o)).toString("base64url");
  const base = { v: 1, kdf: "scrypt", N: 1024, r: 8, p: 1, salt: "AA", nonce: "AA", ct: "AA", evm: `0x${"11".repeat(20)}`, name: "owner" };
  for (const bad of [null, { ...base, salt: 5 }, { ...base, ct: undefined }, { ...base, evm: "0x12" }, { ...base, name: "../x" }])
    assert.throws(() => inspectBackup(enc(bad)), BackupError, JSON.stringify(bad));
  assert.equal(inspectBackup(enc(base)).name, "owner");
});
