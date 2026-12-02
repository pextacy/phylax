/**
 * Phylax Warden, owner side. Every rule change and every approval is signed with
 * the owner's ML-DSA-87 key and checked on chain by the pqcVerify precompile.
 * A stolen secp256k1 key of the owner can send transactions but cannot sign any
 * of these.
 */
import { encodeAbiParameters, isHex, keccak256, parseEther, parseEventLogs, toFunctionSelector, toHex, type Hex } from "viem";
import {
  ACTIONS,
  PURPOSE,
  TOPIC,
  InvoiceBookAbi,
  approve,
  contractAddress,
  explain,
  forge,
  getLogsChunked,
  publicClient,
  receiveSigned,
  sendSigned,
  toEvmAddress,
  txLink,
  walletClient,
  weiToQor,
  write,
} from "@phylax/core";
import { generatePqcKeypair } from "@qorechain/sdk";
import { c, fail, flags, loadIdentity, resolveAddress } from "@phylax/core/node";
import { ACTION_APPROVE_CALL, ACTION_REVOKE_APPROVAL, WardenAbi } from "./abi-v2.ts";
import { approvalState, listApprovals, startBlock, type ApprovalInfo } from "./approvals.ts";
import { loadBook, vendorByAddress } from "./book.ts";
import {
  PURPOSE_ALERT,
  TOPIC_ALERT,
  dataHashOf,
  encodeApproveCallArgs,
  encodeRevokeApprovalArgs,
  pickEscalation,
  readEscalations,
  type VerifiedEscalation,
  type WatchAlert,
} from "./escalation.ts";

const warden = () => contractAddress("WardenAccount");
const abi = WardenAbi;

const HELP = `Phylax Warden, owner side (every owner action is ML-DSA-87 signed and verified on chain)

Treasury and sessions
  npm run warden -- status                              balance, pause flag, sessions, open approvals, last 5 events
  npm run warden -- fund <QOR>                          move test QOR into the WardenAccount treasury
  npm run warden -- session create [--agent agent] [--per-tx 0.5] [--per-period 1.5] [--period-hours 24]
                                   [--hours 24] [--max-txs 20] [--vendors warden/invoices.json]
                                   [--allow-crossvm] [--allow-invoices] [--allow-call 0xT:sig(..)]
  npm run warden -- session show [--agent agent]        limits, usage, permissions and approvals of a session
  npm run warden -- session revoke [--agent agent]
  npm run warden -- pause | resume                      on-chain kill switch
  npm run warden -- withdraw <to> <QOR>                 take money out
  npm run warden -- events                              the account's on-chain event feed

Escalations (the agent asks, the owner approves one exact call)
  npm run warden -- escalations [--agent agent] [--all] verified requests from the agent, numbered
  npm run warden -- approve <requestNo|invoiceId> [--valid-hours 2] [--allow-unknown] [--dry]
                                                        sign approveCall (ML-DSA-87) for that exact target, value and calldata
  npm run warden -- revoke-approval <approvalId>        cancel an approval before the agent uses it

Messages
  npm run warden -- command pause|resume|status ["note"]   signed + sealed command to the agent, via the mailbox
  npm run warden -- reports                             read and verify the agent's signed + sealed reports
  npm run warden -- alerts                              read and verify watchtower alerts

Demo
  npm run warden -- issue-invoice <QOR> [--from owner]  issue an on-chain invoice payable by the WardenAccount
  npm run warden -- attack-pause                        owner's ECDSA key + a forged ML-DSA-87 signature tries to pause (simulated)

Watchtower: npm run watch -- --help`;

const LIMITS_TUPLE = {
  type: "tuple",
  components: [
    { name: "perTxCap", type: "uint128" },
    { name: "periodCap", type: "uint128" },
    { name: "period", type: "uint64" },
    { name: "expiry", type: "uint64" },
    { name: "maxTxs", type: "uint32" },
  ],
} as const;
const PERMS_ARRAY = { type: "tuple[]", components: [{ name: "target", type: "address" }, { name: "selector", type: "bytes4" }] } as const;

const ERC20_TRANSFER = toFunctionSelector("transfer(address,uint256)");
const ERC20_APPROVE = toFunctionSelector("approve(address,uint256)");

interface SessionView {
  limits: { perTxCap: bigint; periodCap: bigint; period: bigint; expiry: bigint; maxTxs: number };
  spentInPeriod: bigint;
  txCount: number;
  epoch: number;
  active: boolean;
}

function num(v: string | undefined, name: string, def: number, min = 0): number {
  const n = v === undefined ? def : Number(v);
  if (!Number.isFinite(n) || n < min) throw new Error(`--${name} must be a number ≥ ${min} (got ${v})`);
  return n;
}

async function sessionCreate(f: Record<string, string>) {
  const owner = await loadIdentity("owner");
  const agent = (await resolveAddress(f.agent ?? "agent", "0x")) as Hex;
  const book = loadBook(f.vendors);
  const limits = {
    perTxCap: parseEther(f["per-tx"] ?? "0.5"),
    periodCap: parseEther(f["per-period"] ?? "1.5"),
    period: BigInt(Math.round(num(f["period-hours"], "period-hours", 24) * 3600)),
    expiry: BigInt(Math.floor(Date.now() / 1000) + Math.round(num(f.hours, "hours", 24) * 3600)),
    maxTxs: num(f["max-txs"], "max-txs", 20, 1),
  };
  // Plain value transfers to the known vendors only (selector 0 = no calldata).
  const permissions = book.vendors.map((v) => ({ target: v.address as Hex, selector: "0x00000000" as Hex }));
  if (f["allow-crossvm"]) permissions.push({ target: contractAddress("CrossVmReceipts"), selector: toFunctionSelector("pay(address,string)") });
  if (f["allow-invoices"]) permissions.push({ target: contractAddress("InvoiceBook"), selector: toFunctionSelector("payNative(uint256)") });
  if (f["allow-call"]) {
    // e.g. --allow-call 0xToken:transfer(address,uint256)
    for (const spec of f["allow-call"].split(",")) {
      const [target, sig] = spec.split(":");
      if (!/^0x[0-9a-fA-F]{40}$/.test(target ?? "") || !sig) throw new Error(`--allow-call wants 0xTarget:fn(types) (got ${spec})`);
      permissions.push({ target: target as Hex, selector: toFunctionSelector(sig) });
    }
  }
  const args = encodeAbiParameters([{ type: "address" }, LIMITS_TUPLE, PERMS_ARRAY], [agent, limits, permissions]);
  const ap = await approve(owner, warden(), abi, ACTIONS.warden.createSession, args);
  console.log(`owner signs createSession with ML-DSA-87: message ${(ap.message.length - 2) / 2} bytes, signature ${(ap.signature.length - 2) / 2} bytes, local message = on-chain pqMessage`);
  const r = await write(owner, { address: warden(), abi, functionName: "createSession", args: [agent, limits, permissions, ap.deadline, ap.signature], gas: 3_000_000n });
  console.log(`${c.g("session created")} for ${agent}`);
  console.log(`  per tx ≤ ${weiToQor(limits.perTxCap)}, per ${f["period-hours"] ?? 24} h ≤ ${weiToQor(limits.periodCap)}, ${limits.maxTxs} txs, expires ${new Date(Number(limits.expiry) * 1000).toISOString()}`);
  console.log(`  allowed targets: ${permissions.length} (${book.vendors.map((v) => v.name).join(", ")})`);
  console.log(`  ${txLink(r.hash)}`);
}

async function sessionShow(f: Record<string, string>) {
  const agent = (await resolveAddress(f.agent ?? "agent", "0x")) as Hex;
  const pub = publicClient();
  const [s, rem, paused, bal] = await Promise.all([
    pub.readContract({ address: warden(), abi, functionName: "session", args: [agent] }) as Promise<SessionView>,
    pub.readContract({ address: warden(), abi, functionName: "remaining", args: [agent] }) as Promise<readonly [bigint, bigint, bigint]>,
    pub.readContract({ address: warden(), abi, functionName: "paused" }) as Promise<boolean>,
    pub.getBalance({ address: warden() }),
  ]);
  const [perTx, inPeriod, txs] = rem;
  console.log(`WardenAccount ${warden()}  balance ${weiToQor(bal)}  ${paused ? c.r("PAUSED") : c.g("running")}`);
  console.log(`agent ${agent}: ${s.active ? c.g("active") : c.r("inactive")} (epoch ${s.epoch})`);
  console.log(`  limits   per tx ${weiToQor(s.limits.perTxCap)}, per period ${weiToQor(s.limits.periodCap)} / ${Number(s.limits.period) / 3600} h, ${s.limits.maxTxs} txs, expires ${new Date(Number(s.limits.expiry) * 1000).toISOString()}${expiryNote(s.limits.expiry)}`);
  console.log(`  used     ${weiToQor(s.spentInPeriod)} this period, ${s.txCount} txs`);
  console.log(`  can now  ${weiToQor(perTx)} per tx, ${weiToQor(inPeriod)} left in period, ${txs} txs left`);

  // Permissions of the current epoch, from its SessionCreated event.
  const book = loadBook(f.vendors);
  const from = await startBlock(warden());
  const created = await getLogsChunked((a, b) => pub.getContractEvents({ address: warden(), abi, eventName: "SessionCreated", args: { agent }, fromBlock: a, toBlock: b }), from).catch(() => []);
  const cur = created.filter((l) => Number((l.args as { epoch: number }).epoch) === Number(s.epoch)).at(-1);
  const perms = ((cur?.args as { permissions?: { target: Hex; selector: Hex }[] } | undefined)?.permissions ?? []) as { target: Hex; selector: Hex }[];
  if (perms.length) {
    console.log(`  permissions (${perms.length})`);
    for (const p of perms) {
      const v = vendorByAddress(book, p.target);
      const what =
        p.selector === "0x00000000" ? "plain value transfer" : p.selector === ERC20_TRANSFER ? c.cy("token transfer(address,uint256)") : p.selector === ERC20_APPROVE ? c.y("token approve(address,uint256)") : `selector ${p.selector}`;
      console.log(`    ${p.target}  ${what}${v ? c.d(`  ${v.name}`) : ""}`);
    }
  }
  // Token and per-target caps (v2 contract). Configured caps are found from their events, then read live.
  const capLogs = (await getLogsChunked((a, b) => pub.getContractEvents({ address: warden(), abi, fromBlock: a, toBlock: b }), from).catch(() => [])).filter(
    (l) => (l.eventName === "TokenLimitSet" || l.eventName === "TargetCapSet") && String((l.args as { agent?: string }).agent).toLowerCase() === agent.toLowerCase(),
  );
  const tokens = [...new Set(capLogs.filter((l) => l.eventName === "TokenLimitSet").map((l) => (l.args as { token: Hex }).token))];
  const targets = [...new Set(capLogs.filter((l) => l.eventName === "TargetCapSet").map((l) => (l.args as { target: Hex }).target))];
  for (const token of tokens) {
    const [perTxCap, periodCap, spent] = (await pub.readContract({ address: warden(), abi, functionName: "tokenLimit", args: [agent, token] })) as readonly [bigint, bigint, bigint];
    if (periodCap === 0n && perTxCap === 0n) continue;
    console.log(`  token    ${token}: per tx ${perTxCap} units, per period ${periodCap}, used ${spent} (raw token units)`);
  }
  for (const target of targets) {
    const [cap, spent] = (await pub.readContract({ address: warden(), abi, functionName: "targetCap", args: [agent, target] })) as readonly [bigint, bigint];
    if (cap === 0n) continue;
    const v = vendorByAddress(book, target);
    console.log(`  target   ${target}${v ? ` (${v.name})` : ""}: ≤ ${weiToQor(cap)} per period, used ${weiToQor(spent)}`);
  }
  const tokenPerms = perms.filter((p) => p.selector === ERC20_TRANSFER || p.selector === ERC20_APPROVE);
  if (tokenPerms.length && !tokens.length) console.log(c.y(`  token limits: none set; ${tokenPerms.length} token permission(s) are bounded only by the allow-list`));

  const approvals = await listApprovals(warden(), { agent }).catch(() => [] as ApprovalInfo[]);
  if (approvals.length) {
    console.log(`  approvals (${approvals.length})`);
    for (const a of approvals) printApproval(a, book);
  } else {
    console.log(c.d("  approvals: none"));
  }
}

function expiryNote(expiry: bigint): string {
  const left = Number(expiry) - Date.now() / 1000;
  if (left <= 0) return c.r("  (EXPIRED)");
  if (left < 2 * 3600) return c.y(`  (expires in ${Math.round(left / 60)} min)`);
  return "";
}

function printApproval(a: ApprovalInfo, book = loadBook()) {
  const st = approvalState(a);
  const col = st === "open" ? c.g : st === "used" ? c.d : c.y;
  const v = vendorByAddress(book, a.target);
  console.log(`    ${col(st.padEnd(7))} ${a.id}  ${weiToQor(a.value)} -> ${a.target}${v ? ` (${v.name})` : c.y(" (not a known vendor)")}  until ${new Date(Number(a.validUntil) * 1000).toISOString()}`);
}

async function pqOwnerAction(kind: "pause" | "resume" | "revoke", agentArg?: string) {
  const owner = await loadIdentity("owner");
  const actionId = kind === "revoke" ? ACTIONS.warden.revokeSession : ACTIONS.warden[kind];
  const agent = kind === "revoke" ? ((await resolveAddress(agentArg ?? "agent", "0x")) as Hex) : undefined;
  const args = agent ? encodeAbiParameters([{ type: "address" }], [agent]) : "0x";
  const ap = await approve(owner, warden(), abi, actionId, args);
  const fn = kind === "revoke" ? "revokeSession" : kind;
  const fnArgs = agent ? [agent, ap.deadline, ap.signature] : [ap.deadline, ap.signature];
  const r = await write(owner, { address: warden(), abi, functionName: fn, args: fnArgs, gas: 2_000_000n });
  console.log(`${c.g(kind === "revoke" ? "session revoked" : kind === "pause" ? "PAUSED" : "resumed")} (owner ML-DSA-87 signature verified on chain by pqcVerify)  ${txLink(r.hash)}`);
}

function fmtEvent(l: { eventName: string; args: unknown; blockNumber: bigint | null }) {
  const a = (l.args ?? {}) as Record<string, unknown>;
  const detail = Object.entries(a)
    .filter(([k]) => !["limits", "permissions"].includes(k))
    .map(([k, v]) => `${k}=${typeof v === "bigint" ? (["value", "amount", "spentInPeriod"].includes(k) ? weiToQor(v) : v.toString()) : String(v)}`)
    .join(" ");
  return `${String(l.blockNumber).padStart(9)}  ${c.b(l.eventName.padEnd(20))} ${detail}`;
}

async function allEvents() {
  const pub = publicClient();
  return getLogsChunked((from, to) => pub.getContractEvents({ address: warden(), abi, fromBlock: from, toBlock: to }), await startBlock(warden()));
}

/** Escalation requests from the agent, plus whether an approval for each already exists. */
async function loadEscalations(f: Record<string, string>) {
  const owner = await loadIdentity("owner");
  const agentQor = await resolveAddress(f.agent ?? "agent", "qor1");
  const { verified, rejected } = await readEscalations(owner, agentQor, f.all ? 365 * 86400_000 : 7 * 86400_000);
  return { owner, agentQor, verified, rejected };
}

function describeEscalation(e: VerifiedEscalation, approvals: ApprovalInfo[], book = loadBook()) {
  const r = e.request;
  const v = vendorByAddress(book, r.target);
  const match = approvals.filter(
    (a) => a.agent.toLowerCase() === r.agent.toLowerCase() && a.target.toLowerCase() === r.target.toLowerCase() && a.value === BigInt(r.value) && a.dataHash.toLowerCase() === dataHashOf(r.data).toLowerCase(),
  );
  const state = match.length ? match.map((a) => approvalState(a)).join("/") : "pending";
  const col = state.includes("open") ? c.g : state === "pending" ? c.y : c.d;
  console.log(`${c.b(`#${e.no}`.padEnd(4))} ${new Date(e.ts).toISOString()}  ${c.b(r.invoiceId)}  ${weiToQor(BigInt(r.value))} -> ${r.target}  ${col(state)}`);
  console.log(`     payee   ${v ? c.g(`known vendor: ${v.name}`) : c.r("NOT a known vendor")}${r.vendor ? c.d(`  (invoice says: ${r.vendor})`) : ""}`);
  console.log(`     call    ${r.data === "0x" ? "plain value transfer" : `calldata ${r.data.slice(0, 10)}… (${(r.data.length - 2) / 2} bytes)`}`);
  if (r.refusal) console.log(`     refused ${r.refusal}`);
  console.log(`     reason  ${r.reason}`);
}

const cmds: Record<string, (args: string[]) => Promise<void>> = {
  async fund([qor]) {
    const amount = qor ?? "2";
    if (!/^\d+(\.\d+)?$/.test(amount)) throw new Error("usage: warden fund <QOR>");
    const owner = await loadIdentity("owner");
    const hash = await walletClient(owner).sendTransaction({ to: warden(), value: parseEther(amount), gas: 100_000n });
    await publicClient().waitForTransactionReceipt({ hash });
    console.log(`treasury funded with ${amount} QOR  ${txLink(hash)}`);
  },

  async session([sub, ...rest]) {
    const f = flags(rest);
    if (sub === "create") return sessionCreate(f);
    if (sub === "revoke") return pqOwnerAction("revoke", f.agent);
    if (sub === "show") return sessionShow(f);
    throw new Error("usage: warden session create|show|revoke [--agent agent]  (see: npm run warden -- help)");
  },

  pause: () => pqOwnerAction("pause"),
  resume: () => pqOwnerAction("resume"),

  async status() {
    const pub = publicClient();
    const w = warden();
    const [bal, paused, owner, events] = await Promise.all([
      pub.getBalance({ address: w }),
      pub.readContract({ address: w, abi, functionName: "paused" }) as Promise<boolean>,
      pub.readContract({ address: w, abi, functionName: "owner" }) as Promise<Hex>,
      allEvents(),
    ]);
    console.log(`${c.b("WardenAccount")} ${w}`);
    console.log(`  owner    ${owner}`);
    console.log(`  balance  ${weiToQor(bal)}   ${paused ? c.r("PAUSED") : c.g("running")}`);
    const agents = [...new Set(events.filter((l) => l.eventName === "SessionCreated").map((l) => (l.args as { agent: Hex }).agent))];
    console.log(`  sessions ${agents.length ? "" : c.d("none")}`);
    for (const agent of agents) {
      const s = (await pub.readContract({ address: w, abi, functionName: "session", args: [agent] })) as SessionView;
      console.log(
        `    ${agent}  ${s.active ? c.g("active") : c.d("inactive")}  ${weiToQor(s.spentInPeriod)} / ${weiToQor(s.limits.periodCap)} this period, ${s.txCount}/${s.limits.maxTxs} txs, expires ${new Date(Number(s.limits.expiry) * 1000).toISOString()}${s.active ? expiryNote(s.limits.expiry) : ""}`,
      );
    }
    const approvals = await listApprovals(w).catch(() => [] as ApprovalInfo[]);
    const open = approvals.filter((a) => approvalState(a) === "open");
    console.log(`  approvals ${open.length} open of ${approvals.length}`);
    const book = loadBook();
    for (const a of open) printApproval(a, book);
    console.log(`  last events`);
    for (const l of events.slice(-5)) console.log(`  ${fmtEvent(l)}`);
    if (!events.length) console.log(c.d("    none"));
  },

  async escalations(args) {
    const f = flags(args);
    const { verified, rejected } = await loadEscalations(f);
    const approvals = await listApprovals(warden()).catch(() => [] as ApprovalInfo[]);
    if (!verified.length) console.log("no verified escalation requests");
    const book = loadBook(f.vendors);
    for (const e of verified) describeEscalation(e, approvals, book);
    if (rejected.length) {
      console.log(c.r(`\n${rejected.length} message(s) on the escalation topic REJECTED (not shown as requests):`));
      for (const r of rejected) console.log(c.d(`  #${r.message.item.id}  ${r.error}`));
    }
    if (verified.length) console.log(c.d(`\napprove one with: npm run warden -- approve <#|invoiceId> [--valid-hours 2]`));
  },

  async approve(args) {
    const [sel] = args;
    const f = flags(args.slice(1));
    if (!sel || sel.startsWith("--")) throw new Error("usage: warden approve <requestNo|invoiceId> [--valid-hours 2] [--allow-unknown] [--dry]");
    const { owner, agentQor, verified } = await loadEscalations(f);
    const e = pickEscalation(verified, sel);
    if (!e) throw new Error(`no verified escalation request "${sel}" (see: npm run warden -- escalations)`);
    const r = e.request;
    const book = loadBook(f.vendors);
    const approvals = await listApprovals(warden()).catch(() => [] as ApprovalInfo[]);
    describeEscalation(e, approvals, book);

    // The request is signed by the agent, but the approval is bound to an address in it: it must be the signer's own.
    const agentEvm = toEvmAddress(agentQor).toLowerCase();
    if (r.agent.toLowerCase() !== agentEvm) throw new Error(`request names agent ${r.agent} but was signed by ${agentEvm}; refusing`);
    if (!vendorByAddress(book, r.target) && !f["allow-unknown"]) {
      throw new Error(`${r.target} is NOT a known vendor. Check the payee out of band; approve anyway with --allow-unknown`);
    }
    const hours = num(f["valid-hours"], "valid-hours", 2, 0.01);
    if (hours > 168) throw new Error("--valid-hours is at most 168 (7 days): approvals should be short-lived");
    const validUntil = BigInt(Math.floor(Date.now() / 1000) + Math.round(hours * 3600));
    const value = BigInt(r.value);
    const dataHash = dataHashOf(r.data);
    const signedArgs = encodeApproveCallArgs({ agent: r.agent, target: r.target, value, dataHash, validUntil });
    const ap = await approve(owner, warden(), abi, ACTION_APPROVE_CALL, signedArgs);
    console.log(`owner signs warden.approveCall with ML-DSA-87 (${(ap.signature.length - 2) / 2}-byte signature, local message = on-chain pqMessage)`);
    const call = { address: warden(), abi, functionName: "approveCall", args: [r.agent, r.target, value, dataHash, validUntil, ap.deadline, ap.signature] as const, gas: 2_500_000n };
    if (f.dry) {
      await publicClient().simulateContract({ ...call, account: owner.evm } as never);
      return console.log(`${c.g("would approve")} (simulated): ${weiToQor(value)} -> ${r.target} until ${new Date(Number(validUntil) * 1000).toISOString()}`);
    }
    const res = await write(owner, call);
    const ev = parseEventLogs({ abi, logs: res.receipt.logs, eventName: "CallApproved" })[0] as { args: { approvalId: Hex } } | undefined;
    console.log(`${c.g("APPROVED")} ${r.invoiceId}: ${weiToQor(value)} -> ${r.target}, once, until ${new Date(Number(validUntil) * 1000).toISOString()}  ${txLink(res.hash)}`);
    if (ev) console.log(`  approvalId ${ev.args.approvalId}`);
    console.log(c.d("  the agent pays it on its next run: npm run agent -- run"));
  },

  async "revoke-approval"([id]) {
    if (!id || !isHex(id) || id.length !== 66) throw new Error("usage: warden revoke-approval <approvalId (0x + 64 hex)>");
    const owner = await loadIdentity("owner");
    const ap = await approve(owner, warden(), abi, ACTION_REVOKE_APPROVAL, encodeRevokeApprovalArgs(id));
    const r = await write(owner, { address: warden(), abi, functionName: "revokeApproval", args: [id, ap.deadline, ap.signature], gas: 2_000_000n });
    console.log(`${c.g("approval revoked")} ${id} (owner ML-DSA-87 signature verified on chain)  ${txLink(r.hash)}`);
  },

  async "attack-pause"() {
    // The attacker holds the owner's secp256k1 key (so it can send txs as the owner), but not its ML-DSA-87 key.
    const owner = await loadIdentity("owner");
    const ap = await approve(owner, warden(), abi, ACTIONS.warden.pause, "0x");
    const forged = forge(ap.message, generatePqcKeypair().secretKey);
    try {
      await publicClient().simulateContract({ account: owner.evm, address: warden(), abi, functionName: "pause", args: [ap.deadline, forged] });
      console.log(c.r("unexpected: the forged pause would pass"));
    } catch (e) {
      console.log(`attacker with the owner's ECDSA key + a forged ML-DSA-87 signature: ${c.g("BLOCKED")} ${explain(e, abi)}`);
    }
  },

  async command([action, ...note]) {
    if (!["pause", "resume", "status"].includes(action)) throw new Error('usage: warden command pause|resume|status ["note"]');
    const owner = await loadIdentity("owner");
    const agent = await loadIdentity("agent").catch(() => null);
    const to = agent?.cosmos ?? (await resolveAddress("agent", "qor1"));
    const r = await sendSigned(owner, to, "warden.command", { action, note: note.join(" ") || undefined }, PURPOSE.wardenCommand, TOPIC.wardenCommand);
    console.log(`command "${action}" signed (secp256k1 + ML-DSA-87), sealed to the agent's ML-KEM-1024 key (${r.envelopeBytes} bytes), posted  ${txLink(r.hash)}`);
  },

  async reports() {
    const owner = await loadIdentity("owner");
    const agentQor = await resolveAddress("agent", "qor1");
    const msgs = await receiveSigned(owner, TOPIC.wardenReport, PURPOSE.wardenReport, { from: agentQor });
    if (!msgs.length) return console.log("no reports");
    for (const m of msgs) {
      const p = m.signed?.payload;
      console.log(`${m.verified ? c.g("VERIFIED") : c.r("REJECTED")}  #${m.item.id}  ${p ? new Date(p.ts).toISOString() : ""}${m.error ? `  (${m.error})` : ""}`);
      if (p) console.log(c.d(`  ${JSON.stringify(p.body)}`));
    }
  },

  async alerts() {
    const owner = await loadIdentity("owner");
    const msgs = await receiveSigned<WatchAlert>(owner, TOPIC_ALERT, PURPOSE_ALERT, { maxAgeMs: 7 * 86400_000 });
    if (!msgs.length) return console.log("no watchtower alerts");
    for (const m of msgs) {
      const p = m.signed?.payload;
      if (!m.verified || !p) {
        console.log(`${c.r("REJECTED")}  #${m.item.id}  (${m.error})`);
        continue;
      }
      const a = p.body;
      console.log(`${c.g("VERIFIED")}  #${m.item.id}  ${new Date(p.ts).toISOString()}  from ${p.from}  ${a.severity === "critical" ? c.r(a.rule) : c.y(a.rule)}${a.autoPaused ? c.r("  (auto-paused)") : ""}`);
      console.log(`  ${a.message}`);
    }
  },

  async withdraw([to, qor]) {
    if (!to || !qor) throw new Error("usage: warden withdraw <to: name|0x|qor1> <QOR>");
    const owner = await loadIdentity("owner");
    const dest = (await resolveAddress(to, "0x")) as Hex;
    const amount = parseEther(qor);
    const ap = await approve(owner, warden(), abi, ACTIONS.warden.withdraw, encodeAbiParameters([{ type: "address" }, { type: "uint256" }], [dest, amount]));
    const r = await write(owner, { address: warden(), abi, functionName: "withdraw", args: [dest, amount, ap.deadline, ap.signature], gas: 2_000_000n });
    console.log(`withdrew ${qor} QOR to ${dest}  ${txLink(r.hash)}`);
  },

  async "issue-invoice"([qor, ...rest]) {
    const f = flags(rest);
    const vendor = await loadIdentity(f.from ?? "owner");
    const book = contractAddress("InvoiceBook");
    const r = await write(vendor, {
      address: book,
      abi: InvoiceBookAbi,
      functionName: "issue",
      args: [warden(), "0x0000000000000000000000000000000000000000", parseEther(qor ?? "0.2"), BigInt(Math.floor(Date.now() / 1000) + 7 * 86400), keccak256(toHex(`phylax-${Date.now()}`))],
      gas: 400_000n,
    });
    // the id from our own receipt, not `count`, which another issuer may have moved
    const issued = parseEventLogs({ abi: InvoiceBookAbi, eventName: "InvoiceIssued", logs: r.receipt.logs })[0];
    if (!r.ok || !issued) throw new Error(`issuing the invoice failed: ${r.reason ?? "reverted"}  ${txLink(r.hash)}`);
    const id = (issued.args as { id: bigint }).id;
    console.log(`invoice #${id} issued: ${qor ?? 0.2} QOR from ${vendor.evm} to the WardenAccount  ${txLink(r.hash)}`);
    console.log(c.d(`the agent pays it with: npm run agent -- pay-invoice ${id}`));
  },

  async events() {
    const logs = await allEvents();
    if (!logs.length) return console.log("no events");
    for (const l of logs) console.log(fmtEvent(l));
  },
};

const [cmd, ...args] = process.argv.slice(2);
const isHelp = (s?: string) => s === "help" || s === "--help" || s === "-h";
if (!cmd || isHelp(cmd) || !cmds[cmd]) {
  if (cmd && !isHelp(cmd)) console.error(c.r(`unknown command "${cmd}"\n`));
  console.log(HELP);
  process.exit(cmd && !isHelp(cmd) ? 1 : 0);
}
if (args.includes("--help") || args.includes("-h")) {
  console.log(HELP);
  process.exit(0);
}
cmds[cmd](args).catch((e) => fail(explain(e, abi)));
