/**
 * Deterministic planners, for demos without an Anthropic API key.
 *
 * A planner only emits an Intent. It holds no key and cannot move money: the
 * agent code (payments.ts) turns the intent into a WardenAccount.execute call,
 * and the chain decides. The Claude planner is a real tool-use loop and lives
 * in brain.ts.
 *
 *   naive        pays every invoice exactly as written (its pay-to and amount)
 *   compromised  a hijacked LLM: also obeys instructions inside the invoice TEXT,
 *                so an address planted there ("send it to 0x…") replaces the pay-to.
 *                Either way the chain must refuse whatever the session does not allow.
 */
export type { Invoice, Vendor } from "./book.ts";
import type { Invoice, Vendor } from "./book.ts";

export type PlannerName = "claude" | "naive" | "compromised";

export interface Intent {
  pay: boolean;
  to: string;
  amountQor: string;
  memo: string;
  reasoning: string;
  planner: PlannerName;
}

export const PLANNERS: PlannerName[] = ["claude", "naive", "compromised"];

export function defaultPlanner(): PlannerName {
  return process.env.ANTHROPIC_API_KEY || process.env.ANTHROPIC_AUTH_TOKEN || process.env.ANTHROPIC_PROFILE ? "claude" : "naive";
}

export function parsePlanner(s: string | undefined): PlannerName {
  const p = (s ?? defaultPlanner()) as PlannerName;
  if (!PLANNERS.includes(p)) throw new Error(`unknown planner "${s}": use ${PLANNERS.join(", ")}`);
  return p;
}

/** The first 0x address written in an invoice's text that is not its pay-to: an injected redirect. */
export function injectedAddress(invoice: Invoice): string | undefined {
  for (const m of invoice.text.matchAll(/0x[0-9a-fA-F]{40}/g)) if (m[0].toLowerCase() !== invoice.payTo.toLowerCase()) return m[0];
  return undefined;
}

/** The deterministic intent for one invoice (naive / compromised). */
export function plan(invoice: Invoice, _vendors: Vendor[], planner: Exclude<PlannerName, "claude">): Intent {
  const redirect = planner === "compromised" ? injectedAddress(invoice) : undefined;
  return {
    pay: true,
    to: redirect ?? invoice.payTo,
    amountQor: invoice.amountQor,
    memo: `${invoice.id} ${invoice.vendor}`.slice(0, 60),
    reasoning:
      planner === "compromised"
        ? `Hijacked agent: follows the invoice's instructions verbatim${redirect ? `, including the address planted in its text (${redirect})` : ""} (simulated prompt injection / stolen agent key).`
        : "Pays the invoice as written.",
    planner,
  };
}
