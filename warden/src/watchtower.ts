/**
 * Phylax Warden watchtower: watches a WardenAccount and its agents, and raises
 * signed + sealed alerts to the owner (optionally pausing the account).
 *
 * It reads only public chain data: WardenAccount events (payments, approvals,
 * sessions) and the agents' FAILED transactions to the account (a refused
 * payment reverts, so it leaves no event; the watchtower finds it by scanning
 * recent blocks for status-0 transactions from an agent to the account).
 *
 * Holding no key, it can only alert. With --auto-pause AND the owner identity,
 * it submits the owner's ML-DSA-87 signed on-chain pause on a critical rule hit;
 * the chain verifies that signature with pqcVerify like any other owner action.
 */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import type { Hex } from "viem";
import { ACTIONS, approve, contractAddress, explain, publicClient, sendSigned, toQorAddress, txLink, write, type Identity } from "@phylax/core";
import { c, fail, flags, loadIdentity, resolveAddress } from "@phylax/core/node";
import { WardenAbi } from "./abi-v2.ts";
import { startBlock } from "./approvals.ts";
import { loadBook } from "./book.ts";
import { KIND_ALERT, PURPOSE_ALERT, TOPIC_ALERT, type WatchAlert } from "./escalation.ts";
import { DEFAULT_WATCH_CONFIG, dedupe, evaluateRules, type ObservedPayment, type ObservedRefusal, type RuleHit, type SessionSnapshot, type WatchConfig } from "./watch-rules.ts";

const HELP = `Phylax Warden watchtower: alerts the owner about suspicious agent activity

  npm run watch -- [options]
      --once                     one scan, then exit (default: poll forever)
      --interval <sec>           poll interval (default 20)
      --agent <names|0x,...>     agents to watch (default: "agent" plus every agent with a SessionCreated event)
      --identity <name>          who signs the alerts (default owner). Alerts are sealed to the owner.
      --auto-pause               on a critical rule hit, submit the owner's PQ-signed pause (needs --identity owner)
      --refusals <n>             refusal-burst: n refusals ... (default ${DEFAULT_WATCH_CONFIG.refusalCount})
      --refusal-minutes <m>      ... within m minutes (default ${DEFAULT_WATCH_CONFIG.refusalMinutes})
      --velocity-pct <x>         velocity: spending above x% of the period cap ... (default ${DEFAULT_WATCH_CONFIG.velocityPercent})
      --velocity-minutes <y>     ... within y minutes (default ${DEFAULT_WATCH_CONFIG.velocityMinutes})
      --expiry-hours <h>         session-expiry: warn h hours before expiry (default ${DEFAULT_WATCH_CONFIG.expiryHours})
      --lookback <blocks>        blocks to scan on a fresh start (default 600)
      --max-scan <blocks>        max blocks scanned for failed agent txs per poll (default 300)
      --cooldown <min>           repeat a rule's alert at most this often (default 30)
      --vendors <file>           known vendors (default warden/invoices.json); paying them is never "new"
      --dry                      print alerts only: no messages, no pause
      --no-state                 do not read/write warden/.runs/watch-state.json`;

const STATE_FILE = new URL("../.runs/watch-state.json", import.meta.url);
const DAY = 86400;

interface State {
  warden: Hex;
  lastBlock: string;
  seenTargets: string[];
  alerted: Record<string, number>;
  payments: (Omit<ObservedPayment, "value" | "block"> & { value: string; block: string })[];
  refusals: (Omit<ObservedRefusal, "block"> & { block: string })[];
  agents: Hex[];
}

function loadState(warden: Hex, enabled: boolean): State | undefined {
  if (!enabled || !existsSync(STATE_FILE)) return undefined;
  try {
    const s = JSON.parse(readFileSync(STATE_FILE, "utf8")) as State;
    return s.warden?.toLowerCase() === warden.toLowerCase() ? s : undefined;
  } catch {
    return undefined;
  }
}

function saveState(s: State) {
  mkdirSync(new URL("./", STATE_FILE), { recursive: true });
  writeFileSync(STATE_FILE, JSON.stringify(s, null, 2));
}

function positive(v: string | undefined, name: string, def: number): number {
  const n = v === undefined ? def : Number(v);
  if (!Number.isFinite(n) || n <= 0) throw new Error(`--${name} must be a positive number (got ${v})`);
  return n;
}

class Watchtower {
  private readonly pub = publicClient();
  private readonly blockTs = new Map<bigint, number>();
  private payments: ObservedPayment[] = [];
  private refusals: ObservedRefusal[] = [];
  private seenTargets = new Set<string>();
  private alerted: Record<string, number> = {};
  private agents = new Set<string>();
  private lastBlock: bigint | undefined;
  private signer: Identity | undefined;
  private owner: Hex | undefined;

  constructor(
    readonly warden: Hex,
    readonly cfg: WatchConfig,
    readonly o: { identity: string; autoPause: boolean; dry: boolean; lookback: bigint; maxScan: bigint; cooldownSec: number; persist: boolean; vendors: string[] },
  ) {
    for (const v of o.vendors) this.seenTargets.add(v.toLowerCase());
    const s = loadState(warden, o.persist);
    if (s) {
      this.lastBlock = BigInt(s.lastBlock);
      for (const t of s.seenTargets) this.seenTargets.add(t);
      this.alerted = s.alerted ?? {};
      this.payments = s.payments.map((p) => ({ ...p, value: BigInt(p.value), block: BigInt(p.block) }));
      this.refusals = s.refusals.map((r) => ({ ...r, block: BigInt(r.block) }));
      for (const a of s.agents ?? []) this.agents.add(a.toLowerCase());
    }
  }

  addAgent(a: string) {
    this.agents.add(a.toLowerCase());
  }

  private async ts(block: bigint): Promise<number> {
    const hit = this.blockTs.get(block);
    if (hit !== undefined) return hit;
    const b = await this.pub.getBlock({ blockNumber: block });
    const t = Number(b.timestamp);
    this.blockTs.set(block, t);
    return t;
  }

  /** One scan: new events, failed agent txs, sessions, rules, alerts. */
  async poll(): Promise<RuleHit[]> {
    const latest = await this.pub.getBlockNumber();
    let from = this.lastBlock !== undefined ? this.lastBlock + 1n : latest > this.o.lookback ? latest - this.o.lookback : 0n;
    if (this.lastBlock === undefined) {
      // Seed "seen targets" with every target paid since deployment, so only genuinely new ones alert.
      await this.seedHistory(from).catch((e) => console.log(c.d(`  (history seed skipped: ${explain(e)})`)));
    }
    if (from > latest) return [];
    const newPayments: ObservedPayment[] = [];

    // 1. Events, in ≤ 10,000-block chunks.
    for (let a = from; a <= latest; a += 10_000n) {
      const b = a + 9_999n > latest ? latest : a + 9_999n;
      const logs = await this.pub.getContractEvents({ address: this.warden, abi: WardenAbi, fromBlock: a, toBlock: b });
      for (const l of logs) {
        const args = l.args as Record<string, unknown>;
        if (l.eventName === "SessionCreated") this.addAgent(args.agent as string);
        if (l.eventName === "Executed" || l.eventName === "ApprovedCallExecuted") {
          const p: ObservedPayment = {
            agent: args.agent as Hex,
            target: args.target as Hex,
            value: args.value as bigint,
            ts: await this.ts(l.blockNumber!),
            block: l.blockNumber!,
            tx: l.transactionHash!,
            logIndex: l.logIndex ?? undefined,
            via: l.eventName === "Executed" ? "session" : "approval",
          };
          // One event per paid call (executeBatch emits several in one tx): dedupe by (tx, logIndex),
          // so a batch cannot hide all but its first payment from the rules.
          const same = (x: ObservedPayment) => x.tx === p.tx && x.logIndex === p.logIndex;
          if (this.payments.some(same) || newPayments.some(same)) continue;
          newPayments.push(p);
          console.log(`${c.d(String(l.blockNumber).padStart(9))}  ${c.g("payment")}  ${(Number(p.value) / 1e18).toString()} QOR -> ${p.target}  by ${p.agent}${p.via === "approval" ? c.cy("  (owner-approved)") : ""}`);
        } else if (["CallApproved", "ApprovalRevoked", "Paused", "Resumed", "SessionRevoked", "SessionCreated", "OwnerWithdrawal"].includes(l.eventName)) {
          console.log(`${c.d(String(l.blockNumber).padStart(9))}  ${c.cy(l.eventName)}`);
        }
      }
    }

    // 2. Failed transactions from agents to the account (bounded scan of the newest blocks).
    const scanFrom = latest - from + 1n > this.o.maxScan ? latest - this.o.maxScan + 1n : from;
    if (scanFrom > from) console.log(c.d(`  (failed-tx scan limited to blocks ${scanFrom}..${latest})`));
    await this.scanFailures(scanFrom, latest);

    // 3. Sessions.
    const sessions: SessionSnapshot[] = [];
    for (const agent of this.agents) {
      try {
        const s = (await this.pub.readContract({ address: this.warden, abi: WardenAbi, functionName: "session", args: [agent as Hex] })) as { limits: { periodCap: bigint; expiry: bigint }; active: boolean };
        sessions.push({ agent: agent as Hex, active: s.active, periodCap: s.limits.periodCap, expiry: BigInt(s.limits.expiry) });
      } catch (e) {
        console.log(c.d(`  (session of ${agent} unreadable: ${explain(e)})`));
      }
    }

    // 4. Rules.
    const now = Math.floor(Date.now() / 1000);
    const hits = evaluateRules(this.cfg, { now, payments: [...this.payments, ...newPayments], newPayments, refusals: this.refusals, sessions, seenTargets: this.seenTargets });
    this.payments.push(...newPayments);
    for (const p of newPayments) this.seenTargets.add(p.target.toLowerCase());
    this.payments = this.payments.filter((p) => p.ts > now - DAY);
    this.refusals = this.refusals.filter((r) => r.ts > now - DAY);
    this.lastBlock = latest;
    const fresh = dedupe(hits, this.alerted, now, this.o.cooldownSec);
    for (const h of fresh) await this.raise(h);
    if (this.o.persist) this.persist();
    return fresh;
  }

  private async seedHistory(until: bigint) {
    const start = await startBlock(this.warden);
    for (let a = start; a < until; a += 10_000n) {
      const b = a + 9_999n >= until ? until - 1n : a + 9_999n;
      const logs = await this.pub.getContractEvents({ address: this.warden, abi: WardenAbi, fromBlock: a, toBlock: b });
      for (const l of logs) {
        const args = l.args as Record<string, unknown>;
        if (l.eventName === "SessionCreated") this.addAgent(args.agent as string);
        if ((l.eventName === "Executed" || l.eventName === "ApprovedCallExecuted") && typeof args.target === "string") this.seenTargets.add(args.target.toLowerCase());
      }
    }
  }

  private async scanFailures(from: bigint, to: bigint) {
    if (from > to) return;
    const warden = this.warden.toLowerCase();
    const numbers: bigint[] = [];
    for (let n = from; n <= to; n++) numbers.push(n);
    for (let i = 0; i < numbers.length; i += 10) {
      const blocks = await Promise.all(numbers.slice(i, i + 10).map((n) => this.pub.getBlock({ blockNumber: n, includeTransactions: true })));
      for (const blk of blocks) {
        this.blockTs.set(blk.number!, Number(blk.timestamp));
        for (const tx of blk.transactions) {
          if (typeof tx === "string" || tx.to?.toLowerCase() !== warden) continue;
          const sender = tx.from.toLowerCase();
          // Known agents; with none known yet, anyone but the owner.
          if (this.agents.size ? !this.agents.has(sender) : sender === this.owner?.toLowerCase()) continue;
          if (this.refusals.some((r) => r.tx === tx.hash)) continue;
          const rc = await this.pub.getTransactionReceipt({ hash: tx.hash });
          if (rc.status !== "reverted") continue;
          let reason: string | undefined;
          try {
            await this.pub.call({ account: tx.from, to: tx.to!, data: tx.input, value: tx.value, blockNumber: blk.number! - 1n });
          } catch (e) {
            reason = explain(e, WardenAbi);
          }
          this.refusals.push({ agent: tx.from, ts: Number(blk.timestamp), block: blk.number!, tx: tx.hash, reason });
          console.log(`${c.d(String(blk.number).padStart(9))}  ${c.r("refused")}  ${tx.from}  ${reason ?? "reverted"}`);
        }
      }
    }
  }

  private async raise(h: RuleHit) {
    const head = h.severity === "critical" ? c.r(`ALERT ${h.rule}`) : c.y(`WARN  ${h.rule}`);
    console.log(`${head}  ${h.message}`);
    if (this.o.dry) return;
    const alert: WatchAlert = { rule: h.rule, severity: h.severity, message: h.message, warden: this.warden, agent: h.agent, detail: h.detail };

    if (this.o.autoPause && h.severity === "critical") alert.autoPaused = await this.autoPause();

    try {
      const signer = await this.loadSigner();
      const r = await sendSigned(signer, toQorAddress(await this.ownerAddress()), KIND_ALERT, alert, PURPOSE_ALERT, TOPIC_ALERT);
      console.log(c.d(`  alert signed (ML-DSA-87) by ${signer.name}, sealed to the owner (ML-KEM-1024)  ${txLink(r.hash)}`));
    } catch (e) {
      console.log(c.y(`  alert not delivered: ${explain(e)}`));
    }
  }

  private async autoPause(): Promise<boolean> {
    try {
      const signer = await this.loadSigner();
      const owner = await this.ownerAddress();
      if (signer.evm.toLowerCase() !== owner.toLowerCase()) {
        console.log(c.y(`  auto-pause skipped: running as "${signer.name}", not the owner (only the owner's ML-DSA-87 key can pause)`));
        return false;
      }
      if ((await this.pub.readContract({ address: this.warden, abi: WardenAbi, functionName: "paused" })) as boolean) {
        console.log(c.d("  account already paused"));
        return false;
      }
      const ap = await approve(signer, this.warden, WardenAbi, ACTIONS.warden.pause, "0x");
      const r = await write(signer, { address: this.warden, abi: WardenAbi, functionName: "pause", args: [ap.deadline, ap.signature], gas: 2_000_000n });
      console.log(`  ${c.r("AUTO-PAUSED")} the WardenAccount (owner ML-DSA-87 signature verified on chain)  ${txLink(r.hash)}`);
      return true;
    } catch (e) {
      console.log(c.y(`  auto-pause failed: ${explain(e, WardenAbi)}`));
      return false;
    }
  }

  async ownerAddress(): Promise<Hex> {
    this.owner ??= (await this.pub.readContract({ address: this.warden, abi: WardenAbi, functionName: "owner" })) as Hex;
    return this.owner;
  }

  private async loadSigner(): Promise<Identity> {
    this.signer ??= await loadIdentity(this.o.identity);
    return this.signer;
  }

  private persist() {
    saveState({
      warden: this.warden,
      lastBlock: String(this.lastBlock ?? 0n),
      seenTargets: [...this.seenTargets],
      alerted: this.alerted,
      payments: this.payments.map((p) => ({ ...p, value: p.value.toString(), block: p.block.toString() })),
      refusals: this.refusals.map((r) => ({ ...r, block: r.block.toString() })),
      agents: [...this.agents] as Hex[],
    });
  }
}

async function main(argv: string[]) {
  if (argv.includes("--help") || argv.includes("-h") || argv[0] === "help") return console.log(HELP);
  const unknown = argv.filter((a) => !a.startsWith("--") && !argv[argv.indexOf(a) - 1]?.startsWith("--"));
  if (unknown.length) throw new Error(`unexpected argument(s): ${unknown.join(" ")} (see: npm run watch -- --help)`);
  const f = flags(argv);
  const cfg: WatchConfig = {
    refusalCount: positive(f.refusals, "refusals", DEFAULT_WATCH_CONFIG.refusalCount),
    refusalMinutes: positive(f["refusal-minutes"], "refusal-minutes", DEFAULT_WATCH_CONFIG.refusalMinutes),
    velocityPercent: positive(f["velocity-pct"], "velocity-pct", DEFAULT_WATCH_CONFIG.velocityPercent),
    velocityMinutes: positive(f["velocity-minutes"], "velocity-minutes", DEFAULT_WATCH_CONFIG.velocityMinutes),
    expiryHours: positive(f["expiry-hours"], "expiry-hours", DEFAULT_WATCH_CONFIG.expiryHours),
  };
  const warden = contractAddress("WardenAccount");
  const tower = new Watchtower(warden, cfg, {
    identity: f.identity ?? "owner",
    autoPause: Boolean(f["auto-pause"]),
    dry: Boolean(f.dry),
    lookback: BigInt(Math.round(positive(f.lookback, "lookback", 600))),
    maxScan: BigInt(Math.round(positive(f["max-scan"], "max-scan", 300))),
    cooldownSec: positive(f.cooldown, "cooldown", 30) * 60,
    persist: !f["no-state"],
    vendors: loadBook(f.vendors).vendors.map((v) => v.address),
  });
  for (const a of (f.agent ?? "agent").split(",")) {
    try {
      tower.addAgent(await resolveAddress(a.trim(), "0x"));
    } catch (e) {
      if (f.agent) throw e; // explicitly asked for: a bad name is an error; the default "agent" may simply not exist here
    }
  }
  await tower.ownerAddress().catch((e) => {
    throw new Error(`cannot read the WardenAccount at ${warden} (${explain(e, WardenAbi)}); is it deployed on this network?`);
  });
  console.log(c.b(`Phylax watchtower  ${warden}`));
  console.log(
    c.d(
      `  rules: ${cfg.refusalCount} refusals/${cfg.refusalMinutes} min, new targets, >${cfg.velocityPercent}% of period cap in ${cfg.velocityMinutes} min, session expiry < ${cfg.expiryHours} h` +
        `${f["auto-pause"] ? "  | auto-pause ON" : ""}${f.dry ? "  | dry (print only)" : ""}`,
    ),
  );
  const interval = positive(f.interval, "interval", 20) * 1000;
  for (;;) {
    try {
      const hits = await tower.poll();
      if (f.once) {
        console.log(c.d(`scan done: ${hits.length} new alert(s)`));
        return;
      }
    } catch (e) {
      if (f.once) throw e;
      console.log(c.y(`poll failed (will retry): ${explain(e, WardenAbi)}`));
    }
    await new Promise((r) => setTimeout(r, interval));
  }
}

main(process.argv.slice(2)).catch((e) => fail(explain(e, WardenAbi)));
