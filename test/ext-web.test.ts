/**
 * The Pro web page (web/src/pro.tsx) and its pure helpers (web/src/lib/ext-web.ts).
 *
 * 1. Unit tests: every rule the page applies before it signs or sends.
 * 2. tools/src/ext.ts is browser-safe (no Node built-ins) and its sha256 equals Node's.
 * 3. On a local anvil (skipped without anvil): the page's helpers against the
 *    real bytecode, i.e. what the page offers is what the contract accepts,
 *    and the return shapes the page reads are the ones viem decodes.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { spawn, type ChildProcess } from "node:child_process";
import { createPublicClient, createTestClient, createWalletClient, http, isAddress, parseEther, type Abi, type Hex } from "viem";
import { deployment } from "../core/src/config.ts";
import { privateKeyToAccount } from "viem/accounts";
import { foundry } from "viem/chains";
import {
  PqEscrowAbi, PqEscrowBytecode, PqNotaryAbi, PqNotaryBytecode, PqRecoveryAbi, PqRecoveryBytecode,
  PqStreamAbi, PqStreamBytecode, PqTimelockAbi, PqTimelockBytecode,
} from "../core/src/abi.ts";
import { ESCROW_STATUS, docHash, escrowSplit, hashOperation, recoveryStatus, schemaId, vested, withdrawable, type EscrowStatus } from "../tools/src/ext.ts";
import {
  EXT_NAMES, NOTARY_STATUS, TIMELOCK_STATE, ZERO_ADDR, ZERO_B32, addrKey, bindingFor, callsValue, checkGuardianSet, escrowActionsFor, escrowRoles,
  expiryFromDays, parseAddressList, parseCalls, parseQor, planStream, randomSalt, requireAddress, requireBytes32, sameAddress, streamPhase, streamProgress,
} from "../web/src/lib/ext-web.ts";

const A = "0x1111111111111111111111111111111111111111" as Hex;
const B = "0x2222222222222222222222222222222222222222" as Hex;
const C = "0x3333333333333333333333333333333333333333" as Hex;

// ------------------------------------------------------------------ parsing

test("pro: parseQor accepts amounts and rejects junk", () => {
  assert.equal(parseQor("1"), 10n ** 18n);
  assert.equal(parseQor(" 0.5 "), 5n * 10n ** 17n);
  assert.equal(parseQor("0.000000000000000001"), 1n);
  for (const bad of ["", "-1", "1e3", "abc", "1.0000000000000000001", "1,5"]) assert.throws(() => parseQor(bad), /not a QOR amount/, bad);
});

test("pro: address, bytes32 and address-list validation", () => {
  assert.equal(requireAddress(` ${A} `, "x"), A);
  assert.throws(() => requireAddress("0x12", "seller"), /seller must be a 0x address/);
  assert.equal(requireBytes32(`0x${"AB".repeat(32)}`, "h"), `0x${"ab".repeat(32)}`);
  assert.throws(() => requireBytes32("0x1234", "doc"), /doc must be 32 bytes/);
  assert.deepEqual(parseAddressList(`${A}, ${B}\n${C}`), [A, B, C]);
  assert.deepEqual(parseAddressList("  "), []);
  assert.throws(() => parseAddressList(`${A},${A.toUpperCase().replace("0X", "0x")}`), /appears twice/);
  assert.throws(() => parseAddressList(`${A},nope`, "guardians"), /guardians: "nope"/);
  assert.ok(sameAddress(A, A.toUpperCase().replace("0X", "0x")));
  assert.ok(!sameAddress(A, undefined));
});

// ------------------------------------------------------------------- stream

test("pro: planStream mirrors PqStream.create's schedule rules", () => {
  const p = planStream(1000, 0, 10, 60);
  assert.deepEqual(p, { start: 1000n, cliff: 1600n, end: 4600n });
  assert.ok(p.start <= p.cliff && p.cliff <= p.end && p.start < p.end);
  assert.deepEqual(planStream(1000.9, 1, 0, 1), { start: 1060n, cliff: 1060n, end: 1120n });
  assert.throws(() => planStream(0, 0, 0, 0), /at least one minute/);
  assert.throws(() => planStream(0, 0, 61, 60), /cliff cannot be after the end/);
  assert.throws(() => planStream(0, -1, 0, 5), /zero or positive/);
  assert.throws(() => planStream(0, Number.NaN, 0, 5), /zero or positive/);
});

test("pro: stream phase and progress follow the vesting curve", () => {
  const s = { deposit: 100n, withdrawn: 0n, baseVested: 0n, start: 100n, cliff: 150n, end: 200n, pausedAt: 0n, cancelled: false };
  assert.equal(streamPhase(s, 50n), "not started");
  assert.equal(streamPhase(s, 120n), "before cliff");
  assert.equal(vested(s, 120n), 0n);
  assert.equal(streamPhase(s, 160n), "streaming");
  assert.equal(vested(s, 160n), 60n);
  assert.equal(streamProgress(s, 160n), 0.6);
  assert.equal(streamPhase(s, 250n), "fully vested");
  assert.equal(streamPhase({ ...s, withdrawn: 100n }, 250n), "settled");
  assert.equal(streamProgress(s, 999n), 1);
  assert.equal(streamProgress(s, 0n), 0);
  const paused = { ...s, pausedAt: 170n };
  assert.equal(streamPhase(paused, 190n), "paused");
  assert.equal(streamProgress(paused, 190n), 0.7);
  assert.equal(withdrawable(paused, 190n), 70n);
  assert.equal(streamPhase({ ...s, cancelled: true }, 160n), "cancelled");
});

// ------------------------------------------------------------------- escrow

test("pro: escrow roles", () => {
  const e = { buyer: A, seller: B, arbiter: C };
  assert.deepEqual(escrowRoles(e, A), ["buyer"]);
  assert.deepEqual(escrowRoles(e, B.toUpperCase().replace("0X", "0x")), ["seller"]);
  assert.deepEqual(escrowRoles(e, C), ["arbiter"]);
  assert.deepEqual(escrowRoles(e, "0x4444444444444444444444444444444444444444"), ["other"]);
  assert.deepEqual(escrowRoles(e), ["other"]);
  assert.deepEqual(escrowRoles({ buyer: A, seller: B, arbiter: A }, A), ["buyer", "arbiter"]);
});

test("pro: escrow actions per role, status and time", () => {
  const dl = 1000n;
  // Open, before the deadline
  assert.deepEqual(escrowActionsFor("Open", dl, 500n, ["seller"], 0n), ["deliver", "dispute"]);
  assert.deepEqual(escrowActionsFor("Open", dl, 500n, ["buyer"], 0n), ["release", "dispute"]);
  assert.deepEqual(escrowActionsFor("Open", dl, 500n, ["arbiter"], 0n), []);
  assert.deepEqual(escrowActionsFor("Open", dl, 500n, ["other"], 0n), []);
  // Open, after the deadline: refund for anyone, no dispute
  assert.deepEqual(escrowActionsFor("Open", dl, 1001n, ["other"], 0n), ["refund"]);
  assert.deepEqual(escrowActionsFor("Open", dl, 1001n, ["seller"], 0n), ["refund"]); // no late delivery
  // Delivered: review period of 3 days after the deadline
  assert.deepEqual(escrowActionsFor("Delivered", dl, 500n, ["buyer"], 0n), ["release", "dispute"]);
  assert.deepEqual(escrowActionsFor("Delivered", dl, 500n, ["seller"], 0n), ["dispute"]);
  assert.deepEqual(escrowActionsFor("Delivered", dl, dl + 3n * 86400n + 1n, ["other"], 0n), ["claim"]);
  // Disputed: only the arbiter
  assert.deepEqual(escrowActionsFor("Disputed", dl, 500n, ["arbiter"], 0n), ["resolve"]);
  assert.deepEqual(escrowActionsFor("Disputed", dl, 500n, ["buyer", "seller"], 0n), []);
  // Settled
  for (const s of ["Released", "Refunded", "Resolved", "None"] as EscrowStatus[]) assert.deepEqual(escrowActionsFor(s, dl, 500n, ["buyer", "seller", "arbiter"], 0n), []);
});

test("pro: arbiter split always adds up", () => {
  for (const bps of [0, 1, 3333, 5000, 9999, 10000]) {
    const { toSeller, toBuyer } = escrowSplit(10n ** 18n + 7n, bps);
    assert.equal(toSeller + toBuyer, 10n ** 18n + 7n);
  }
  assert.throws(() => escrowSplit(1n, 10001));
});

// ------------------------------------------------------------------- notary

test("pro: notary expiry and status names", () => {
  assert.equal(expiryFromDays(1000, 0), 0n);
  assert.equal(expiryFromDays(1000.5, 1), 87400n);
  assert.throws(() => expiryFromDays(0, -1), /never/);
  assert.deepEqual([...NOTARY_STATUS], ["Unknown", "Valid", "Revoked", "Expired"]);
  assert.deepEqual([...TIMELOCK_STATE], ["Unset", "Pending", "Ready", "Done", "Expired"]);
});

// ----------------------------------------------------------------- timelock

test("pro: parseCalls builds the batch the timelock hashes", () => {
  const one = parseCalls(`{"target":"${A}","value":"1.5","data":"0xabcd"}`);
  assert.deepEqual(one, [{ target: A, value: parseEther("1.5"), data: "0xabcd" }]);
  const many = parseCalls(`[{"target":"${A}"},{"target":"${B}","value":2,"data":""}]`);
  assert.deepEqual(many, [
    { target: A, value: 0n, data: "0x" },
    { target: B, value: 2n * 10n ** 18n, data: "0x" },
  ]);
  assert.equal(callsValue(many), 2n * 10n ** 18n);
  assert.throws(() => parseCalls("not json"), /must be JSON/);
  assert.throws(() => parseCalls("[]"), /at least one call/);
  assert.throws(() => parseCalls(`[{"target":"0x1"}]`), /call 0 target/);
  assert.throws(() => parseCalls(`[{"target":"${A}","data":"0xabc"}]`), /even-length hex/);
  assert.throws(() => parseCalls(`[1]`), /not an object/);
});

test("pro: random salts are 32 bytes and distinct", () => {
  const s = new Set(Array.from({ length: 50 }, randomSalt));
  assert.equal(s.size, 50);
  for (const x of s) assert.match(x, /^0x[0-9a-f]{64}$/);
});

// ----------------------------------------------------------------- recovery

test("pro: guardian set rules match PqRecovery", () => {
  checkGuardianSet([A, B, C], 2, 3600);
  assert.throws(() => checkGuardianSet([], 1, 3600), /at least one guardian/);
  assert.throws(() => checkGuardianSet([A], 2, 3600), /threshold must be 1..1/);
  assert.throws(() => checkGuardianSet([A], 0, 3600), /threshold/);
  assert.throws(() => checkGuardianSet([A], 1, 3599), /at least 3600/);
  assert.throws(() => checkGuardianSet([ZERO_ADDR], 1, 3600), /zero address/);
  const seventeen = Array.from({ length: 17 }, (_, i) => `0x${(i + 1).toString(16).padStart(40, "0")}` as Hex);
  assert.throws(() => checkGuardianSet(seventeen, 1, 3600), /at most 16/);
});

test("pro: tabs start on the testnet deployment unless the user chose another address", () => {
  for (const n of EXT_NAMES) {
    const d = deployment(n);
    assert.ok(isAddress(d.address), `${n} is in config/chains.json`);
    assert.deepEqual(bindingFor(n, () => ""), { raw: d.address, block: BigInt(d.block) });
    const saved: Record<string, string> = { [addrKey(n)]: A, [`${addrKey(n)}:block`]: "42" };
    assert.deepEqual(bindingFor(n, (k) => saved[k] ?? ""), { raw: A, block: 42n });
    assert.deepEqual(bindingFor(n, (k) => (k === addrKey(n) ? B : "")), { raw: B, block: 0n });
  }
});

test("pro: contract list and storage keys", () => {
  assert.deepEqual(EXT_NAMES, ["PqStream", "PqEscrow", "PqNotary", "PqTimelock", "PqRecovery"]);
  assert.equal(addrKey("PqNotary"), "phylax:ext:PqNotary");
  assert.equal(ZERO_B32.length, 66);
});

// --------------------------------------------------------- browser safety

test("pro: tools/src/ext.ts has no Node built-ins and its sha256 equals Node's", () => {
  const src = readFileSync(new URL("../tools/src/ext.ts", import.meta.url), "utf8");
  assert.doesNotMatch(src, /from "node:/);
  for (const input of ["", "abc", "héllo wörld ✓", "x".repeat(100_000)]) {
    assert.equal(docHash(input), `0x${createHash("sha256").update(input).digest("hex")}`);
  }
  const bytes = Uint8Array.from({ length: 4096 }, (_, i) => (i * 31) & 0xff);
  assert.equal(docHash(bytes), `0x${createHash("sha256").update(bytes).digest("hex")}`);
});

test("pro: the page wires every PQ action of every contract", () => {
  const page = readFileSync(new URL("../web/src/pro.tsx", import.meta.url), "utf8");
  for (const a of [
    "stream[kind]", "stream.transfer", "escrow.release", "escrow.resolve", "notary.attest", "notary.cosign", "notary.revoke",
    "timelock.schedule", "timelock.cancel", "recovery.vote", "recovery.veto", "recovery.setGuardians",
  ])
    assert.ok(page.includes(`EXT_ACTIONS.${a}`), a);
  for (const fn of ["create", "topUp", "withdraw", "open", "deliver", "dispute", "refund", "claim", "registerSchema", "execute", "finalize", "expire"])
    assert.ok(page.includes(`"${fn}"`), fn);
  const vite = readFileSync(new URL("../web/vite.config.ts", import.meta.url), "utf8");
  assert.match(vite, /pro: resolve\(__dirname, "pro\.html"\)/);
  const shared = readFileSync(new URL("../web/src/shared.tsx", import.meta.url), "utf8");
  assert.match(shared, /\["pro", "Pro"\]/);
});

// ------------------------------------------------------- anvil integration

const PORT = 8551;
const RPC = `http://127.0.0.1:${PORT}`;

async function startAnvil(): Promise<ChildProcess | null> {
  const p = spawn("anvil", ["--port", String(PORT), "--silent"], { stdio: "ignore" });
  const spawned = await new Promise<boolean>((res) => {
    p.on("error", () => res(false));
    p.on("spawn", () => res(true));
  });
  if (!spawned) return null;
  const pub = createPublicClient({ transport: http(RPC) });
  for (let i = 0; i < 50; i++) {
    try {
      await pub.getChainId();
      return p;
    } catch {
      await new Promise((r) => setTimeout(r, 100));
    }
  }
  p.kill();
  return null;
}

const KEYS = [
  "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80",
  "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d",
  "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a",
  "0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6",
] as const;

test("pro: what the page offers is what the bytecode accepts (anvil)", async (t) => {
  const anvil = await startAnvil();
  if (!anvil) return t.skip("anvil not installed");
  try {
    const transport = http(RPC);
    const pub = createPublicClient({ chain: foundry, transport });
    const tc = createTestClient({ chain: foundry, mode: "anvil", transport });
    const [buyer, seller, arbiter, other] = KEYS.map((k) => createWalletClient({ account: privateKeyToAccount(k), chain: foundry, transport }));
    const addr = (w: typeof buyer) => w.account.address;
    // QoreChain's PQ precompiles do not exist on anvil: install the Foundry test mock at
    // their addresses (a key is "registered" once setState(account, 2) is called).
    const mock = JSON.parse(readFileSync(new URL("../contracts/out/MockPqc.sol/MockPqc.json", import.meta.url), "utf8"));
    for (const a of ["0x0000000000000000000000000000000000000a01", "0x0000000000000000000000000000000000000a02"] as const)
      await tc.setCode({ address: a, bytecode: mock.deployedBytecode.object });
    const MOCK_ABI = mock.abi as Abi;
    await pub.waitForTransactionReceipt({
      hash: await buyer.writeContract({ address: "0x0000000000000000000000000000000000000a02", abi: MOCK_ABI, functionName: "setState", args: [addr(arbiter), 2] } as never),
    });
    const deploy = async (abi: Abi, bytecode: string, args: unknown[] = []) => {
      const hash = await buyer.deployContract({ abi, bytecode: bytecode as Hex, args });
      return (await pub.waitForTransactionReceipt({ hash })).contractAddress!;
    };
    const read = <T,>(address: Hex, abi: Abi, functionName: string, args: unknown[] = []) => pub.readContract({ address, abi, functionName, args }) as Promise<T>;
    const send = async (w: typeof buyer, address: Hex, abi: Abi, functionName: string, args: unknown[] = [], value?: bigint) => {
      await pub.simulateContract({ address, abi, functionName, args, value, account: w.account });
      const hash = await w.writeContract({ address, abi, functionName, args, value } as never);
      const r = await pub.waitForTransactionReceipt({ hash });
      assert.equal(r.status, "success", functionName);
    };
    const refuses = async (w: typeof buyer, address: Hex, abi: Abi, functionName: string, args: unknown[] = []) => {
      await assert.rejects(pub.simulateContract({ address, abi, functionName, args, account: w.account }), Error, `${functionName} should revert`);
    };
    const now = async () => (await pub.getBlock()).timestamp;
    const warp = async (s: bigint) => {
      await tc.increaseTime({ seconds: Number(s) });
      await tc.mine({ blocks: 1 });
    };

    // ---------------- stream: planStream is accepted; local vested == vestedOf
    const SA = PqStreamAbi as Abi;
    const stream = await deploy(SA, PqStreamBytecode);
    const p = planStream(Number(await now()), 0, 1, 10);
    await send(buyer, stream, SA, "create", [addr(seller), p.start, p.cliff, p.end], parseEther("6"));
    const sids = await read<readonly bigint[]>(stream, SA, "streamsOf", [addr(seller)]);
    assert.deepEqual(sids, [0n]);
    await warp(300n);
    const s = await read<{ sender: Hex; recipient: Hex; deposit: bigint; withdrawn: bigint; baseVested: bigint; start: bigint; cliff: bigint; end: bigint; pausedAt: bigint; cancelled: boolean }>(stream, SA, "getStream", [0n]);
    assert.ok(sameAddress(s.sender, addr(buyer)) && sameAddress(s.recipient, addr(seller)), "getStream decodes to the named object the page reads");
    const t1 = await now();
    assert.equal(vested(s, t1), await read<bigint>(stream, SA, "vestedOf", [0n]));
    assert.equal(streamPhase(s, t1), "streaming");
    const w = withdrawable(s, t1);
    await send(seller, stream, SA, "withdraw", [0n, w]);
    await send(other, stream, SA, "topUp", [0n], parseEther("1"));
    await refuses(other, stream, SA, "withdraw", [0n, 1n]); // only the recipient
    // a schedule the helper would refuse is also refused by the contract
    await refuses(buyer, stream, SA, "create", [addr(seller), 100n, 50n, 200n]);

    // ---------------- escrow: escrowActionsFor == what the contract allows
    const EA = PqEscrowAbi as Abi;
    const escrow = await deploy(EA, PqEscrowBytecode);
    const dl = (await now()) + 3600n;
    await send(buyer, escrow, EA, "open", [addr(seller), addr(arbiter), dl], parseEther("2"));
    await send(buyer, escrow, EA, "open", [addr(seller), addr(arbiter), dl], parseEther("1"));
    const e0 = await read<{ buyer: Hex; seller: Hex; arbiter: Hex; amount: bigint; deadline: bigint; status: number; disputedAt: bigint; deliveryHash: Hex; deliveryUri: string }>(escrow, EA, "getEscrow", [0n]);
    // an arbiter without a registered PQ key, or one of the parties, is refused at open
    await refuses(buyer, escrow, EA, "open", [addr(seller), addr(other), dl]);
    await refuses(buyer, escrow, EA, "open", [addr(seller), addr(seller), dl]);
    assert.equal(ESCROW_STATUS[e0.status], "Open");
    assert.equal(e0.deliveryHash, ZERO_B32);
    assert.deepEqual(escrowRoles(e0, addr(arbiter)), ["arbiter"]);
    assert.deepEqual((await read<readonly bigint[]>(escrow, EA, "escrowsOf", [addr(arbiter)])).length, 2, "the arbiter sees the escrows on the page");
    // 'other' gets no actions, and the contract refuses its dispute / deliver
    assert.deepEqual(escrowActionsFor("Open", dl, await now(), escrowRoles(e0, addr(other)), 0n), []);
    await refuses(other, escrow, EA, "dispute", [0n]);
    await refuses(other, escrow, EA, "deliver", [0n, `0x${"11".repeat(32)}`, "x"]);
    // the seller is offered deliver and it works, with the browser docHash
    const h = docHash("the delivered file");
    assert.ok(escrowActionsFor("Open", dl, await now(), ["seller"], 0n).includes("deliver"));
    await send(seller, escrow, EA, "deliver", [0n, h, "file.txt"]);
    const e0d = await read<typeof e0>(escrow, EA, "getEscrow", [0n]);
    assert.equal(ESCROW_STATUS[e0d.status], "Delivered");
    assert.equal(e0d.deliveryHash, h);
    // the buyer disputes (offered and accepted), then only the arbiter may act
    assert.ok(escrowActionsFor("Delivered", dl, await now(), ["buyer"], 0n).includes("dispute"));
    await send(buyer, escrow, EA, "dispute", [0n]);
    assert.equal(ESCROW_STATUS[(await read<typeof e0>(escrow, EA, "getEscrow", [0n])).status], "Disputed");
    const disputedAt0 = (await read<typeof e0>(escrow, EA, "getEscrow", [0n])).disputedAt;
    assert.deepEqual(escrowActionsFor("Disputed", dl, await now(), ["buyer", "seller"], disputedAt0), []);
    await refuses(seller, escrow, EA, "claim", [0n]);
    // escrow #1 is never delivered: after the deadline the page offers refund to anyone, and it works
    await refuses(other, escrow, EA, "refund", [1n]);
    await warp(3601n);
    assert.deepEqual(escrowActionsFor("Open", dl, await now(), ["other"], 0n), ["refund"]);
    // no late delivery: not offered, and refused (it would block the buyer's refund)
    assert.ok(!escrowActionsFor("Open", dl, await now(), ["seller"], 0n).includes("deliver"));
    await refuses(seller, escrow, EA, "deliver", [1n, h, "late"]);
    await refuses(buyer, escrow, EA, "dispute", [1n]); // dispute no longer offered, and refused
    const before = await pub.getBalance({ address: addr(buyer) });
    await send(other, escrow, EA, "refund", [1n]);
    assert.equal((await pub.getBalance({ address: addr(buyer) })) - before, parseEther("1"));
    // a delivered escrow after the review window: claim for anyone
    const dl2 = (await now()) + 600n;
    await send(buyer, escrow, EA, "open", [addr(seller), addr(arbiter), dl2], parseEther("1"));
    await send(seller, escrow, EA, "deliver", [2n, h, ""]);
    await refuses(other, escrow, EA, "claim", [2n]);
    await warp(600n + 3n * 86400n + 2n);
    assert.deepEqual(escrowActionsFor("Delivered", dl2, await now(), ["other"], 0n), ["claim"]);
    await send(other, escrow, EA, "claim", [2n]);
    assert.equal(ESCROW_STATUS[(await read<typeof e0>(escrow, EA, "getEscrow", [2n])).status], "Released");
    // escrow #0 has been disputed with no ruling: after 14 days anyone settles it 50/50
    const disputed = await read<typeof e0>(escrow, EA, "getEscrow", [0n]);
    assert.ok(!escrowActionsFor("Disputed", disputed.deadline, await now(), ["other"], disputed.disputedAt).includes("settle"));
    await refuses(other, escrow, EA, "settleStale", [0n]);
    await warp(14n * 86400n);
    assert.deepEqual(escrowActionsFor("Disputed", disputed.deadline, await now(), ["other"], disputed.disputedAt), ["settle"]);
    const sellerBefore = await pub.getBalance({ address: addr(seller) });
    await send(other, escrow, EA, "settleStale", [0n]);
    assert.equal((await pub.getBalance({ address: addr(seller) })) - sellerBefore, parseEther("1"));

    // ---------------- notary: schema ids and empty lookups
    const NA = PqNotaryAbi as Abi;
    const notary = await deploy(NA, PqNotaryBytecode);
    await send(buyer, notary, NA, "registerSchema", ["phylax/document"]);
    const sid = schemaId(addr(buyer), "phylax/document");
    const sc = await read<readonly [Hex, string]>(notary, NA, "schemas", [sid]);
    assert.ok(sameAddress(sc[0], addr(buyer)) && sc[1] === "phylax/document", "schemas() decodes to [creator, name]");
    assert.deepEqual(await read<readonly Hex[]>(notary, NA, "attestationsOf", [docHash("nothing")]), []);
    assert.equal(NOTARY_STATUS[await read<number>(notary, NA, "statusOf", [ZERO_B32])], "Unknown");
    await refuses(other, notary, NA, "registerSchema", [""]);
    // attesting needs a PQ signature: without the precompile the contract refuses it
    await refuses(other, notary, NA, "attest", [addr(other), h, sid, 0n, (await now()) + 60n, "0x01"]);

    // ---------------- timelock: parseCalls → hashOperation == on chain
    const TA = PqTimelockAbi as Abi;
    const timelock = await deploy(TA, PqTimelockBytecode, [60n, [addr(buyer)]]);
    const calls = parseCalls(`[{"target":"${addr(seller)}","value":"0.1"},{"target":"${timelock}","data":"0x64d62353000000000000000000000000000000000000000000000000000000000000003c"}]`);
    const salt = randomSalt();
    assert.equal(await read<Hex>(timelock, TA, "hashOperation", [calls, ZERO_B32, salt]), hashOperation(calls, ZERO_B32, salt));
    assert.equal(TIMELOCK_STATE[await read<number>(timelock, TA, "stateOf", [hashOperation(calls, ZERO_B32, salt)])], "Unset");
    assert.equal(await read<boolean>(timelock, TA, "isProposer", [addr(buyer)]), true);
    await refuses(other, timelock, TA, "execute", [calls, ZERO_B32, salt]); // not scheduled
    await refuses(other, timelock, TA, "setProposer", [addr(other), true]); // only through itself

    // ---------------- recovery: checkGuardianSet == constructor rules; pending() shape
    const RA = PqRecoveryAbi as Abi;
    const gs = [addr(seller), addr(arbiter), addr(other)];
    checkGuardianSet(gs, 2, 3600);
    const recovery = await deploy(RA, PqRecoveryBytecode, [addr(buyer), gs, 2, 3600n]);
    const pending = await read<readonly [Hex, bigint, bigint, number]>(recovery, RA, "pending");
    assert.equal(pending.length, 4);
    assert.ok(sameAddress(pending[0], ZERO_ADDR));
    const view = {
      owner: await read<Hex>(recovery, RA, "owner"),
      epoch: await read<bigint>(recovery, RA, "epoch"),
      threshold: Number(await read<number>(recovery, RA, "threshold")),
      delay: await read<bigint>(recovery, RA, "delay"),
      guardians: [...(await read<readonly Hex[]>(recovery, RA, "guardians"))],
      pending: { newOwner: pending[0], startedAt: pending[1], thresholdReachedAt: pending[2], votes: Number(pending[3]) },
      choices: [] as { guardian: Hex; candidate: Hex }[],
    };
    assert.equal(recoveryStatus(view, await now()).phase, "idle");
    assert.equal(view.threshold, 2);
    for (const [bad, t2, d] of [
      [gs, 4, 3600n],
      [gs, 0, 3600n],
      [gs, 2, 3599n],
      [[addr(seller), addr(seller)], 1, 3600n],
    ] as [Hex[], number, bigint][]) {
      assert.throws(() => checkGuardianSet(parseAddressList(bad.join(",")), t2, Number(d)));
      await assert.rejects(buyer.deployContract({ abi: RA, bytecode: PqRecoveryBytecode as Hex, args: [addr(buyer), bad, t2, d] }).then((hash) => pub.waitForTransactionReceipt({ hash })).then((r) => assert.equal(r.status, "success")));
    }
    await refuses(other, recovery, RA, "finalize");
    await refuses(other, recovery, RA, "expire");
  } finally {
    anvil.kill();
  }
});
