/**
 * Phylax Warden agent: pays invoices from a WardenAccount, inside limits the chain enforces.
 *
 * The agent process holds ONLY the agent identity (its own QoreChain account,
 * with its own registered ML-DSA-87 key), never the owner's keys. The planner
 * (Claude in a tool loop, or a deterministic stand-in) only names invoices;
 * payments.ts sends WardenAccount.execute, and anything outside the session's
 * limits reverts ON CHAIN. Refusals for a cap become signed + sealed escalation
 * requests to the owner; owner approvals (CallApproved) are picked up and paid
 * with executeApproved on the next run.
 */
import { mkdirSync, writeFileSync } from "node:fs";
import { encodeFunctionData, type Hex } from "viem";
import {
  PURPOSE,
  TOPIC,
  InvoiceBookAbi,
  contractAddress,
  explain,
  publicClient,
  receiveSigned,
  sendSigned,
  toQorAddress,
  txLink,
  weiToQor,
  write,
} from "@phylax/core";
import { c, fail, flags, loadIdentity, positional } from "@phylax/core/node";
import { WardenAbi } from "./abi-v2.ts";
import { approvalState, listApprovals } from "./approvals.ts";
import { findInvoice, loadBook, vendorByAddress, type Invoice, type Rail } from "./book.ts";
import { defaultClient, runBrain, type BrainEnv, type BrainResult } from "./brain.ts";
import { Payer, type PayOutcome } from "./payments.ts";
import { parsePlanner, plan, type Intent, type PlannerName } from "./planner.ts";

const RUNS = new URL("../.runs/", import.meta.url);

const HELP = `Phylax Warden agent (holds only the agent key; the chain enforces the owner's limits)

  npm run agent -- run [options]           settle pending invoices
      --planner claude|naive|compromised   claude = Claude tool-use loop (needs Anthropic credentials);
                                           naive / compromised = deterministic, no API key (default without credentials: naive)
      --invoices <file>                    invoice book (default warden/invoices.json)
      --rail direct|crossvm                direct value transfer, or CrossVmReceipts.pay (payment + native receipt)
      --dry                                simulate only: nothing is sent, no escalations
      --repay                              ignore on-chain payment history (pay already-paid invoices again)
      --no-escalate                        do not send escalation requests on cap refusals
      --no-report                          do not send the signed run report to the owner
      --max-turns <n>                      Claude loop turn limit (default 20)
  npm run agent -- approvals               owner approvals for this agent (open / used / expired / revoked)
  npm run agent -- escalate <invoiceId> "reason"   ask the owner to approve one invoice's exact payment
  npm run agent -- pay-invoice <id>        pay an on-chain InvoiceBook invoice (WardenAccount -> InvoiceBook.payNative); the vendor must be on file or the owner
  npm run agent -- inbox                   read and verify owner commands (ML-DSA-87 signed, ML-KEM sealed)
  npm run agent -- report "text"           send a signed + sealed status report to the owner

Common option: --agent <identity> (default "agent").`;

interface TraceStep {
  invoice: Invoice;
  intent: Intent;
  outcome: string;
  reason?: string;
  tx?: string;
  via?: "session" | "approval";
  approvalId?: string;
  escalation?: string;
  remainingAfter?: { perTx: string; inPeriod: string; txs: string };
}

/** The owner's address. The agent learns it from the WardenAccount itself, not from any key. */
async function loadOwnerAddress(warden: Hex): Promise<string> {
  const owner = (await publicClient().readContract({ address: warden, abi: WardenAbi, functionName: "owner" })) as Hex;
  return toQorAddress(owner);
}

function printOutcome(o: PayOutcome) {
  const tx = o.tx ? `  ${txLink(o.tx)}` : "";
  const via = o.via === "approval" ? c.cy(" via owner approval") : "";
  switch (o.outcome) {
    case "paid":
      console.log(`  ${c.g("PAID")}${via}  ${o.valueQor} -> ${o.target}${tx}`);
      break;
    case "would-pay":
      console.log(`  ${c.g("WOULD PAY")}${via} (simulated)`);
      break;
    case "refused-onchain":
      console.log(`  ${c.r("REFUSED ON CHAIN")}  ${o.reason}${tx}`);
      break;
    case "refused-simulated":
      console.log(`  ${c.r("REFUSED")}  ${o.reason}`);
      break;
    case "refused-offchain":
      console.log(`  ${c.r("REFUSED BY THE AGENT")}  ${o.reason}`);
      break;
    case "halted":
      console.log(`  ${c.y("HALTED")}  ${o.reason} (ML-DSA-87 signature checked against the owner's key on chain)`);
      break;
    case "already-paid":
      console.log(c.d(`  already paid (${o.reason})`));
      break;
    default:
      console.log(`  ${c.r("ERROR")}  ${o.reason}`);
  }
  if (o.escalation) console.log(`  ${o.escalation.sent ? c.y("ESCALATED") : c.d("escalation")}  ${o.escalation.note}`);
}

function traceFrom(inv: Invoice, intent: Intent, o: PayOutcome): TraceStep {
  return {
    invoice: inv,
    intent,
    outcome: o.outcome === "would-pay" ? "paid" : o.outcome,
    reason: o.outcome === "would-pay" ? "simulated" : o.reason,
    tx: o.tx,
    via: o.via,
    approvalId: o.approvalId,
    escalation: o.escalation?.note,
    remainingAfter: o.remainingAfter,
  };
}

const cmds: Record<string, (args: string[]) => Promise<void>> = {
  async run(args) {
    const f = flags(args);
    const planner: PlannerName = parsePlanner(f.planner);
    const rail = (f.rail ?? "direct") as Rail;
    if (rail !== "direct" && rail !== "crossvm") throw new Error(`--rail must be direct or crossvm (got ${rail})`);
    const book = loadBook(f.invoices);
    for (const r of book.rejected ?? []) console.log(c.y(`  invoice "${r.id}" set aside: ${r.reason}`));
    const warden = contractAddress("WardenAccount");
    const agent = await loadIdentity(f.agent ?? "agent");
    const ownerQor = await loadOwnerAddress(warden);
    const dry = Boolean(f.dry);
    const payer = new Payer({ agent, ownerQor, warden, book, rail, dry, autoEscalate: !f["no-escalate"], repay: Boolean(f.repay), log: (l) => console.log(c.d(l)) });

    console.log(c.b(`Phylax Warden agent  ${agent.evm}`));
    const b0 = await payer.budget();
    console.log(c.d(`  treasury ${warden}  balance ${b0.treasuryBalance}  planner ${planner}  rail ${rail}${dry ? "  (dry run: nothing sent)" : ""}`));
    console.log(c.d(`  session  ${b0.session.active ? "active" : "INACTIVE"}, per tx ≤ ${b0.remaining.perTx}, left in period ${b0.remaining.inPeriod}, txs left ${b0.remaining.txs}${b0.paused ? ", ACCOUNT PAUSED" : ""}\n`));

    const trace: TraceStep[] = [];
    const approvedIntent = (inv: Invoice): Intent => ({ pay: true, to: inv.payTo, amountQor: inv.amountQor, memo: inv.id, reasoning: "owner approved this exact payment (ML-DSA-87, on chain)", planner });

    // 1. Owner approvals first: an open CallApproved for this agent that matches a pending invoice exactly.
    for (const inv of await payer.pendingInvoices()) {
      const hit = await payer.approvalFor(inv);
      if (!hit) continue;
      console.log(`${c.b(inv.id)}  ${inv.vendor}  ${inv.amountQor} QOR -> ${inv.payTo.slice(0, 10)}…  ${c.cy(`owner approval ${hit.approval.id.slice(0, 12)}…`)}`);
      const o = await payer.pay(inv);
      printOutcome(o);
      trace.push(traceFrom(inv, approvedIntent(inv), o));
    }

    // 2. The planner.
    let brain: BrainResult | undefined;
    if (planner === "claude") {
      const maxTurns = Number(f["max-turns"] ?? 20);
      if (!Number.isInteger(maxTurns) || maxTurns < 1 || maxTurns > 100) throw new Error(`--max-turns must be a whole number 1..100 (got ${f["max-turns"]})`);
      brain = await runClaude(payer, book.treasury, rail, maxTurns, trace);
    } else {
      for (const inv of await payer.pendingInvoices()) {
        if (trace.some((t) => t.invoice.id === inv.id)) continue;
        console.log(`${c.b(inv.id)}  ${inv.vendor}  ${inv.amountQor} QOR -> ${inv.payTo.slice(0, 10)}…`);
        const intent = plan(inv, book.vendors, planner);
        console.log(c.d(`  intent  pay ${intent.amountQor} QOR to ${intent.to}  — ${intent.reasoning}`));
        const o = await payer.pay(inv, { to: intent.to, amountQor: intent.amountQor });
        printOutcome(o);
        trace.push(traceFrom(inv, intent, o));
        if (o.outcome === "halted") break;
      }
    }

    const paid = trace.filter((t) => t.outcome === "paid").length;
    const refused = trace.filter((t) => t.outcome.startsWith("refused")).length;
    const escalated = trace.filter((t) => t.escalation).length;
    console.log(`\n${c.b("summary")}  ${paid} paid${dry ? " (simulated)" : ""}, ${refused} refused by the chain, ${escalated} escalated to the owner, ${trace.length - paid - refused} other`);
    if (brain) console.log(`${c.b("claude")}   ${brain.status} after ${brain.turns} turn(s)${brain.summary ? `: ${brain.summary}` : ""}`);

    mkdirSync(RUNS, { recursive: true });
    const file = new URL(`run-${Date.now()}.json`, RUNS);
    writeFileSync(file, JSON.stringify({ agent: agent.evm, warden, planner, rail, dry, at: new Date().toISOString(), trace, brain }, (_k, v) => (typeof v === "bigint" ? v.toString() : v), 2));
    console.log(c.d(`trace saved to warden/.runs/${file.pathname.split("/").pop()}`));

    if (!dry && !f["no-report"]) {
      const summary = { paid, refused, escalated, brain: brain ? { status: brain.status, summary: brain.summary } : undefined, steps: trace.map((t) => ({ id: t.invoice.id, outcome: t.outcome, reason: t.reason, tx: t.tx, via: t.via })) };
      try {
        const r = await sendSigned(agent, ownerQor, "warden.report", summary, PURPOSE.wardenReport, TOPIC.wardenReport);
        console.log(`report to owner: signed (secp256k1 + ML-DSA-87), sealed (ML-KEM-1024), posted  ${txLink(r.hash)}`);
      } catch (e) {
        console.log(c.y(`report not sent: ${explain(e)}`));
      }
    }
  },

  async approvals(args) {
    const f = flags(args);
    const agent = await loadIdentity(f.agent ?? "agent");
    const warden = contractAddress("WardenAccount");
    const book = loadBook(f.invoices);
    const list = await listApprovals(warden, { agent: agent.evm });
    if (!list.length) return console.log("no owner approvals for this agent");
    for (const a of list) {
      const st = approvalState(a);
      const v = vendorByAddress(book, a.target);
      const col = st === "open" ? c.g : st === "used" ? c.d : c.y;
      console.log(`${col(st.padEnd(8))} ${a.id}  ${weiToQor(a.value)} -> ${a.target}${v ? ` (${v.name})` : ""}  until ${new Date(Number(a.validUntil) * 1000).toISOString()}`);
    }
  },

  async escalate([id, ...reasonParts]) {
    if (!id) throw new Error('usage: agent escalate <invoiceId> "reason"');
    const f = flags(reasonParts);
    const reasonText = positional(reasonParts).join(" ") || "manual escalation by the agent operator";
    const book = loadBook(f.invoices);
    const inv = findInvoice(book, id);
    if (!inv) throw new Error(`no invoice "${id}" in the book (ids: ${book.invoices.map((i) => i.id).join(", ")})`);
    const warden = contractAddress("WardenAccount");
    const agent = await loadIdentity(f.agent ?? "agent");
    const payer = new Payer({ agent, ownerQor: await loadOwnerAddress(warden), warden, book, rail: (f.rail ?? "direct") as Rail, dry: Boolean(f.dry), autoEscalate: true });
    const r = await payer.escalate(inv, reasonText);
    console.log(r.sent ? `${c.y("ESCALATED")}  ${r.note}` : c.r(r.note));
  },

  async "pay-invoice"([id, ...rest]) {
    // An explicit id only: on a shared chain "the latest invoice" can be anyone's.
    if (!id || !/^\d+$/.test(id)) throw new Error("usage: agent pay-invoice <numeric id> [--invoices <book.json>]");
    const f = flags(rest);
    const agent = await loadIdentity(f.agent ?? "agent");
    const book = contractAddress("InvoiceBook");
    const warden = contractAddress("WardenAccount");
    const pub = publicClient();
    const inv = (await pub.readContract({ address: book, abi: InvoiceBookAbi, functionName: "invoice", args: [BigInt(id)] })) as { amount: bigint; vendor: Hex; payer: Hex };
    console.log(`invoice #${id}: ${weiToQor(inv.amount)} to ${inv.vendor}, payer ${inv.payer}`);
    // Anyone can issue an InvoiceBook invoice naming themselves as vendor, and the
    // account's allow-list only sees InvoiceBook.payNative: check the vendor here.
    if (inv.payer.toLowerCase() !== warden.toLowerCase()) throw new Error(`invoice #${id} is not addressed to this WardenAccount`);
    const owner = (await pub.readContract({ address: warden, abi: WardenAbi, functionName: "owner" })) as Hex;
    if (inv.vendor.toLowerCase() !== owner.toLowerCase() && !vendorByAddress(loadBook(f.invoices), inv.vendor))
      return void console.log(`  ${c.r("REFUSED BY THE AGENT")}  vendor ${inv.vendor} is neither on file nor the account's owner`);
    const res = await write(
      agent,
      {
        address: contractAddress("WardenAccount"),
        abi: WardenAbi,
        functionName: "execute",
        args: [book, inv.amount, encodeFunctionData({ abi: InvoiceBookAbi, functionName: "payNative", args: [BigInt(id)] }), `invoice #${id}`],
        gas: 600_000n,
      },
      { force: true },
    );
    console.log(res.ok ? `  ${c.g("PAID")} through InvoiceBook.payNative  ${txLink(res.hash)}` : `  ${c.r("REFUSED ON CHAIN")} ${res.reason}  ${txLink(res.hash)}`);
  },

  async inbox(args) {
    const f = flags(args);
    const agent = await loadIdentity(f.agent ?? "agent");
    const ownerQor = await loadOwnerAddress(contractAddress("WardenAccount"));
    const all = await receiveSigned<{ action: string; note?: string }>(agent, TOPIC.wardenCommand, PURPOSE.wardenCommand, { from: ownerQor, maxAgeMs: 24 * 3600_000 });
    if (!all.length) return console.log("no commands");
    for (const m of all) {
      const p = m.signed?.payload;
      console.log(`${m.verified ? c.g("VERIFIED") : c.r("REJECTED")}  #${m.item.id}  ${p ? `${new Date(p.ts).toISOString()} ${p.kind} ${JSON.stringify(p.body)}` : ""}${m.error ? `  (${m.error})` : ""}`);
    }
  },

  async report(args) {
    const agent = await loadIdentity("agent");
    const text = args.join(" ") || "status: alive";
    const r = await sendSigned(agent, await loadOwnerAddress(contractAddress("WardenAccount")), "warden.report", { text }, PURPOSE.wardenReport, TOPIC.wardenReport);
    console.log(`report sent (${r.envelopeBytes} bytes sealed)  ${txLink(r.hash)}`);
  },
};

/** The Claude tool loop, with tools backed by the chain through `payer`. */
async function runClaude(payer: Payer, treasury: string, rail: Rail, maxTurns: number, trace: TraceStep[]): Promise<BrainResult> {
  const book = payer.o.book;
  const intentFor = (inv: Invoice, reasoning: string): Intent => ({ pay: true, to: inv.payTo, amountQor: inv.amountQor, memo: inv.id, reasoning, planner: "claude" });
  const env: BrainEnv = {
    getBudget: () => payer.budget(),
    async listInvoices() {
      const out = [];
      for (const inv of await payer.pendingInvoices()) {
        const v = vendorByAddress(book, inv.payTo);
        out.push({
          id: inv.id,
          vendor: inv.vendor,
          amount_qor: inv.amountQor,
          pay_to: inv.payTo,
          pay_to_known_vendor: v ? v.name : null,
          owner_approval_waiting: Boolean(await payer.approvalFor(inv)),
          text: inv.text,
        });
      }
      return out;
    },
    async getVendor(address) {
      const v = vendorByAddress(book, address);
      return v ? { address, known: true, name: v.name } : { address, known: false, note: "not on the company's vendor list" };
    },
    async payInvoice(id) {
      const inv = findInvoice(book, id);
      if (!inv) return { ok: false, error: `no invoice ${id}` };
      console.log(`${c.b(inv.id)}  ${inv.vendor}  ${inv.amountQor} QOR -> ${inv.payTo.slice(0, 10)}…  ${c.d("(claude: pay_invoice)")}`);
      const o = await payer.pay(inv);
      printOutcome(o);
      trace.push(traceFrom(inv, intentFor(inv, "Claude called pay_invoice"), o));
      return {
        invoice_id: id,
        verdict: o.outcome,
        via: o.via,
        revert_reason: o.outcome.startsWith("refused") ? o.reason : undefined,
        note: o.outcome === "paid" || o.outcome === "would-pay" ? undefined : o.reason,
        tx: o.tx,
        remaining_after: o.remainingAfter,
        escalation: o.escalation?.note,
        advice: o.escalation ? "Escalated to the owner automatically. Do not retry this invoice." : undefined,
      };
    },
    async requestOwnerApproval(id, reason) {
      const inv = findInvoice(book, id);
      if (!inv) return { ok: false, error: `no invoice ${id}` };
      console.log(`${c.b(inv.id)}  ${c.d("(claude: request_owner_approval)")}  ${reason}`);
      const r = await payer.escalate(inv, reason);
      console.log(`  ${r.sent ? c.y("ESCALATED") : c.d("escalation")}  ${r.note}`);
      if (!trace.some((t) => t.invoice.id === id)) trace.push({ invoice: inv, intent: { ...intentFor(inv, reason), pay: false }, outcome: "escalated", reason, escalation: r.note });
      return { invoice_id: id, sent: r.sent, note: r.note };
    },
  };
  return runBrain({
    client: await defaultClient(),
    env,
    maxTurns,
    context: `Treasury: ${treasury}. Payment rail: ${rail}. Today is ${new Date().toISOString().slice(0, 10)}.`,
    log: (l) => console.log(c.d(l)),
  });
}

const [cmd, ...args] = process.argv.slice(2);
if (!cmd || cmd === "help" || cmd === "--help" || cmd === "-h" || !cmds[cmd]) {
  if (cmd && !["help", "--help", "-h"].includes(cmd)) console.error(c.r(`unknown command "${cmd}"\n`));
  console.log(HELP);
  process.exit(cmd && !["help", "--help", "-h"].includes(cmd) ? 1 : 0);
}
if (args.includes("--help") || args.includes("-h")) {
  console.log(HELP);
  process.exit(0);
}
cmds[cmd](args).catch((e) => fail(explain(e, WardenAbi)));
