/**
 * The agent's hands: the only code that sends transactions for the agent.
 *
 * Whatever plans (a deterministic planner or the Claude tool loop), payments go
 * through here, and here they become WardenAccount.execute (inside the session
 * limits) or WardenAccount.executeApproved (one call the owner approved with
 * ML-DSA-87). The chain is the judge; this file only reports its verdict.
 *
 * When the chain refuses a payment for a session cap (OverPerTxCap,
 * OverPeriodCap, TargetNotAllowed, ...), the agent does NOT retry or split the
 * payment: it sends one signed + sealed escalation request to the owner.
 */
import type { Hex } from "viem";
import {
  PURPOSE,
  TOPIC,
  deployment,
  explain,
  getLogsChunked,
  publicClient,
  receiveSigned,
  txLink,
  weiToQor,
  write,
  type Identity,
} from "@phylax/core";
import { WardenAbi, isEscalatable } from "./abi-v2.ts";
import { approvalState, listApprovals, startBlock, type ApprovalInfo } from "./approvals.ts";
import { callForInvoice, memoFor, memoMatches, vendorByAddress, type Book, type CallSpec, type Invoice, type Rail } from "./book.ts";
import { dataHashOf, sendEscalation, type EscalationRequest } from "./escalation.ts";

export type PayOutcomeKind = "paid" | "would-pay" | "refused-onchain" | "refused-simulated" | "refused-offchain" | "already-paid" | "halted" | "error";

export interface EscalationNote {
  sent: boolean;
  tx?: string;
  note: string;
}

export interface PayOutcome {
  invoiceId: string;
  outcome: PayOutcomeKind;
  via: "session" | "approval";
  target: Hex;
  valueQor: string;
  reason?: string;
  tx?: string;
  approvalId?: Hex;
  escalation?: EscalationNote;
  remainingAfter?: Budget["remaining"];
}

export interface Budget {
  paused: boolean;
  remaining: { perTx: string; inPeriod: string; txs: string };
  session: { active: boolean; perTxCap: string; periodCap: string; periodHours: number; expiresAt: string; maxTxs: number; txCount: number; spentInPeriod: string };
  treasuryBalance: string;
}

export interface PayerOptions {
  agent: Identity;
  ownerQor: string;
  warden: Hex;
  book: Book;
  rail: Rail;
  dry: boolean;
  /** Send an escalation automatically when the chain refuses for a session cap. */
  autoEscalate: boolean;
  /** Ignore on-chain payment history (pay invoices again even when a memo shows them paid). */
  repay?: boolean;
  log?: (line: string) => void;
}

interface OwnerCommand {
  action: "pause" | "resume" | "status";
  note?: string;
}

export class Payer {
  private paid?: Set<string>;
  private approvals?: ApprovalInfo[];
  private readonly escalated = new Map<string, EscalationNote>();
  private readonly log: (line: string) => void;

  constructor(readonly o: PayerOptions) {
    this.log = o.log ?? (() => {});
  }

  /** On-chain budget, session limits and pause flag. */
  async budget(): Promise<Budget> {
    const pub = publicClient();
    const { warden, agent } = this.o;
    const [rem, s, paused, bal] = await Promise.all([
      pub.readContract({ address: warden, abi: WardenAbi, functionName: "remaining", args: [agent.evm] }) as Promise<readonly [bigint, bigint, bigint]>,
      pub.readContract({ address: warden, abi: WardenAbi, functionName: "session", args: [agent.evm] }) as Promise<{
        limits: { perTxCap: bigint; periodCap: bigint; period: bigint; expiry: bigint; maxTxs: number };
        spentInPeriod: bigint;
        txCount: number;
        active: boolean;
      }>,
      pub.readContract({ address: warden, abi: WardenAbi, functionName: "paused" }) as Promise<boolean>,
      pub.getBalance({ address: warden }),
    ]);
    return {
      paused,
      remaining: { perTx: weiToQor(rem[0]), inPeriod: weiToQor(rem[1]), txs: rem[2].toString() },
      session: {
        active: s.active,
        perTxCap: weiToQor(s.limits.perTxCap),
        periodCap: weiToQor(s.limits.periodCap),
        periodHours: Number(s.limits.period) / 3600,
        expiresAt: new Date(Number(s.limits.expiry) * 1000).toISOString(),
        maxTxs: Number(s.limits.maxTxs),
        txCount: Number(s.txCount),
        spentInPeriod: weiToQor(s.spentInPeriod),
      },
      treasuryBalance: weiToQor(bal),
    };
  }

  /** Invoice ids this agent already paid, from Executed / ApprovedCallExecuted memos. */
  async paidIds(): Promise<Set<string>> {
    if (this.o.repay) return (this.paid ??= new Set());
    if (this.paid) return this.paid;
    const pub = publicClient();
    const { warden, agent } = this.o;
    const memos: string[] = [];
    try {
      const from = await startBlock(warden);
      const logs = await getLogsChunked((a, b) => pub.getContractEvents({ address: warden, abi: WardenAbi, fromBlock: a, toBlock: b }), from);
      for (const l of logs) {
        const args = l.args as { agent?: Hex; memo?: string };
        if ((l.eventName === "Executed" || l.eventName === "ApprovedCallExecuted") && args.agent?.toLowerCase() === agent.evm.toLowerCase() && args.memo) memos.push(args.memo);
      }
    } catch (e) {
      // Fail closed: without the history every invoice would look unpaid and be paid again.
      throw new Error(`cannot read this agent's payment history (${explain(e)}): refusing to pay anything until it can be checked`);
    }
    this.paid = new Set(this.o.book.invoices.filter((inv) => memos.some((m) => memoMatches(m, inv.id))).map((i) => i.id));
    return this.paid;
  }

  async pendingInvoices(): Promise<Invoice[]> {
    const paid = await this.paidIds();
    return this.o.book.invoices.filter((i) => !paid.has(i.id));
  }

  /** Open (unused, unexpired, unrevoked) approvals for this agent. */
  async openApprovals(refresh = false): Promise<ApprovalInfo[]> {
    if (!this.approvals || refresh) {
      try {
        this.approvals = (await listApprovals(this.o.warden, { agent: this.o.agent.evm })).filter((a) => approvalState(a) === "open");
      } catch {
        // A v1 WardenAccount has no approval events: there is simply nothing to pick up.
        this.approvals = [];
      }
    }
    return this.approvals;
  }

  /** The candidate calls that pay `inv` as written, on every rail available. */
  candidateCalls(inv: Invoice): CallSpec[] {
    const out: CallSpec[] = [];
    for (const rail of ["direct", "crossvm"] as Rail[]) {
      if (rail === "crossvm" && !deployment("CrossVmReceipts").address) continue;
      try {
        out.push(callForInvoice(inv, rail));
      } catch {
        /* an invoice with a malformed address or amount has no call */
      }
    }
    return out;
  }

  /** An open owner approval that matches this invoice's exact call (target, value, keccak256(data)). */
  async approvalFor(inv: Invoice): Promise<{ approval: ApprovalInfo; call: CallSpec } | undefined> {
    for (const call of this.candidateCalls(inv)) {
      const h = dataHashOf(call.data).toLowerCase();
      const a = (await this.openApprovals()).find((x) => x.target.toLowerCase() === call.target.toLowerCase() && x.value === call.value && x.dataHash.toLowerCase() === h);
      if (a) return { approval: a, call };
    }
    return undefined;
  }

  /**
   * The latest verified owner command (pause halts payments; older than 24 h is
   * ignored). Throws when the mailbox cannot be read: the caller must not pay then.
   */
  async ownerCommand(): Promise<OwnerCommand | undefined> {
    const msgs = await receiveSigned<OwnerCommand>(this.o.agent, TOPIC.wardenCommand, PURPOSE.wardenCommand, { from: this.o.ownerQor, maxAgeMs: 24 * 3600_000 });
    return msgs.filter((m) => m.verified).at(-1)?.signed?.payload.body;
  }

  /**
   * Pay `inv`. With `to`/`amountQor` (a planner's intent) the call uses those;
   * by default the invoice as written. An open owner approval for the exact
   * call is used first (executeApproved); otherwise WardenAccount.execute.
   */
  async pay(inv: Invoice, intent: { to?: string; amountQor?: string } = {}): Promise<PayOutcome> {
    let call: CallSpec;
    try {
      call = callForInvoice(inv, this.o.rail, intent.to ?? inv.payTo, intent.amountQor ?? inv.amountQor);
    } catch (e) {
      return { invoiceId: inv.id, outcome: "error", via: "session", target: "0x" as Hex, valueQor: "0", reason: (e as Error).message };
    }
    const base = { invoiceId: inv.id, target: call.target, valueQor: weiToQor(call.value) };

    if ((await this.paidIds()).has(inv.id)) return { ...base, outcome: "already-paid", via: "session", reason: "an on-chain memo already records this invoice as paid" };

    // Fail closed: if the owner's commands cannot be read, a "pause" might be in there.
    let cmd: OwnerCommand | undefined;
    try {
      cmd = await this.ownerCommand();
    } catch (e) {
      return { ...base, outcome: "halted", via: "session", reason: `cannot read the owner's commands (${explain(e)}): not paying until they can be checked` };
    }
    if (cmd?.action === "pause") return { ...base, outcome: "halted", via: "session", reason: `verified owner command "pause"${cmd.note ? `: ${cmd.note}` : ""}` };

    const approved = intent.to === undefined || intent.to.toLowerCase() === inv.payTo.toLowerCase() ? await this.approvalFor(inv) : undefined;
    // On the crossvm rail the payee is inside CrossVmReceipts.pay's calldata, where the
    // account's allow-list cannot see it: the agent must check it against the vendor
    // list itself (an owner approval for this exact call overrides).
    const payee = intent.to ?? inv.payTo;
    if (this.o.rail === "crossvm" && !approved && !vendorByAddress(this.o.book, payee))
      return { ...base, outcome: "refused-offchain", via: "session", reason: `${payee} is not a vendor on file; on the crossvm rail the chain cannot check the payee, so the agent refuses` };
    const pub = publicClient();
    const req = approved
      ? {
          address: this.o.warden,
          abi: WardenAbi,
          functionName: "executeApproved",
          args: [approved.approval.id, approved.call.target, approved.call.value, approved.call.data, memoFor(inv)] as const,
          gas: approved.call.data === "0x" ? 500_000n : 1_600_000n,
        }
      : {
          address: this.o.warden,
          abi: WardenAbi,
          functionName: "execute",
          args: [call.target, call.value, call.data, memoFor(inv)] as const,
          gas: call.data === "0x" ? 400_000n : 1_500_000n,
        };
    const via = approved ? ("approval" as const) : ("session" as const);
    const approvalId = approved?.approval.id;

    try {
      if (this.o.dry) {
        await pub.simulateContract({ ...req, account: this.o.agent.evm } as never);
        return { ...base, outcome: "would-pay", via, approvalId, reason: "simulated only (--dry)" };
      }
      const res = await write(this.o.agent, req, { force: true });
      const remainingAfter = (await this.budget().catch(() => undefined))?.remaining;
      if (res.ok) {
        (await this.paidIds()).add(inv.id);
        if (approved) approved.approval.used = true;
        this.approvals = this.approvals?.filter((a) => a.id !== approvalId);
        return { ...base, outcome: "paid", via, approvalId, tx: res.hash, remainingAfter };
      }
      const out: PayOutcome = { ...base, outcome: "refused-onchain", via, approvalId, reason: res.reason ?? "reverted", tx: res.hash, remainingAfter };
      if (!approved) out.escalation = await this.maybeEscalate(inv, call, out.reason);
      return out;
    } catch (e) {
      const reason = explain(e, WardenAbi);
      const out: PayOutcome = { ...base, outcome: "refused-simulated", via, approvalId, reason };
      if (!approved) out.escalation = await this.maybeEscalate(inv, call, reason);
      return out;
    }
  }

  private async maybeEscalate(inv: Invoice, call: CallSpec, refusal: string | undefined): Promise<EscalationNote | undefined> {
    if (!this.o.autoEscalate || !isEscalatable(refusal)) return undefined;
    return this.escalate(inv, `The chain refused ${inv.id} with ${refusal}; asking the owner to approve this one payment.`, refusal, call);
  }

  /** Send one escalation request for `inv` (at most one per invoice per run). */
  async escalate(inv: Invoice, reason: string, refusal?: string, call?: CallSpec): Promise<EscalationNote> {
    const prior = this.escalated.get(inv.id);
    if (prior) return { ...prior, note: `already escalated in this run (${prior.note})` };
    let c: CallSpec;
    try {
      c = call ?? callForInvoice(inv, this.o.rail);
    } catch (e) {
      return { sent: false, note: `cannot build the call: ${(e as Error).message}` };
    }
    const req: EscalationRequest = {
      invoiceId: inv.id,
      vendor: inv.vendor,
      target: c.target,
      value: c.value.toString(),
      data: c.data,
      reason: reason.slice(0, 1000),
      refusal,
      agent: this.o.agent.evm,
    };
    const known = vendorByAddress(this.o.book, inv.payTo);
    const label = `${inv.id}: ${weiToQor(c.value)} -> ${c.target}${known ? "" : " (NOT a known vendor)"}`;
    let note: EscalationNote;
    if (this.o.dry) {
      note = { sent: false, note: `would escalate ${label} (--dry)` };
    } else {
      try {
        const r = await sendEscalation(this.o.agent, this.o.ownerQor, req);
        note = { sent: true, tx: r.hash, note: `escalation for ${label} signed (ML-DSA-87), sealed (ML-KEM-1024), posted ${txLink(r.hash)}` };
      } catch (e) {
        note = { sent: false, note: `escalation not sent: ${explain(e)}` };
      }
    }
    this.escalated.set(inv.id, note);
    return note;
  }
}
