/**
 * The invoice book (warden/invoices.json) and how an invoice becomes a call.
 *
 * The book is UNTRUSTED input: invoice text and pay-to addresses come from
 * vendors (or from whoever forged an invoice). The vendor list is the company's
 * own record. Nothing here decides whether to pay; it only describes invoices
 * and builds the exact (target, value, data) a payment would use, so the agent,
 * the owner CLI and the watchtower all agree on what was approved.
 */
import { readFileSync } from "node:fs";
import { encodeFunctionData, getAddress, isAddress, parseEther, type Hex } from "viem";
import { CrossVmReceiptsAbi, contractAddress } from "@phylax/core";

export interface Invoice {
  id: string;
  vendor: string;
  amountQor: string;
  payTo: string;
  text: string;
}

export interface Vendor {
  name: string;
  address: string;
}

export interface Book {
  treasury: string;
  vendors: Vendor[];
  invoices: Invoice[];
  /** Invoices refused at load time, never offered for payment. */
  rejected?: { id: string; reason: string }[];
}

/** An invoice id: what the on-chain memo starts with, so it must survive memoFor unchanged. */
export const INVOICE_ID = /^[A-Za-z0-9_-]{1,40}$/;
const AMOUNT = /^\d+(\.\d{1,18})?$/;

export type Rail = "direct" | "crossvm";

/** One concrete call from the WardenAccount. */
export interface CallSpec {
  target: Hex;
  value: bigint;
  data: Hex;
}

export const DEFAULT_BOOK = new URL("../invoices.json", import.meta.url);

export function loadBook(path?: string | URL): Book {
  const raw = JSON.parse(readFileSync(path ?? DEFAULT_BOOK, "utf8")) as Partial<Book>;
  return checkBook(raw, String(path ?? DEFAULT_BOOK));
}

/**
 * Validate a book. The vendor list is the company's own record: an error there
 * throws. Invoices are untrusted: a malformed one is set aside (not thrown, so a
 * forged invoice cannot stop every other payment), and when several invoices share
 * an id none of them is offered, because paid-detection works by id.
 */
export function checkBook(raw: Partial<Book>, where = "invoice book"): Book {
  if (!Array.isArray(raw.vendors) || !Array.isArray(raw.invoices)) throw new Error(`${where} needs "vendors" and "invoices" arrays`);
  for (const v of raw.vendors) {
    if (!v || typeof v.name !== "string" || !v.name || !isAddress(String(v.address), { strict: false })) throw new Error(`${where}: vendor ${JSON.stringify(v)} needs a name and a 0x address`);
  }
  const rejected: { id: string; reason: string }[] = [];
  const counts = new Map<string, number>();
  for (const inv of raw.invoices) if (inv && typeof inv.id === "string") counts.set(inv.id, (counts.get(inv.id) ?? 0) + 1);
  const invoices: Invoice[] = [];
  for (const inv of raw.invoices as Partial<Invoice>[]) {
    const id = String(inv?.id ?? "");
    const reason = !INVOICE_ID.test(id)
      ? "id must be 1-40 characters of A-Z a-z 0-9 _ -"
      : (counts.get(id) ?? 0) > 1
        ? "several invoices share this id"
        : !AMOUNT.test(String(inv.amountQor ?? ""))
          ? "amountQor must be a decimal QOR amount with at most 18 decimals"
          : typeof inv.vendor !== "string" || typeof inv.payTo !== "string" || typeof inv.text !== "string"
            ? "vendor, payTo and text must be strings"
            : undefined;
    if (reason) rejected.push({ id, reason });
    else invoices.push(inv as Invoice);
  }
  return { treasury: raw.treasury ?? "treasury", vendors: raw.vendors, invoices, rejected };
}

export function findInvoice(book: Book, id: string): Invoice | undefined {
  return book.invoices.find((i) => i.id === id);
}

/** The vendor on file for an address (case-insensitive), if any. */
export function vendorByAddress(book: Book, address: string): Vendor | undefined {
  if (!isAddress(address, { strict: false })) return undefined;
  const a = address.toLowerCase();
  return book.vendors.find((v) => v.address.toLowerCase() === a);
}

/** The on-chain memo for an invoice. It starts with the invoice id, which is how paid invoices are recognised later. */
export function memoFor(inv: Invoice): string {
  return `${inv.id} ${inv.vendor}`.slice(0, 60);
}

/** Whether an on-chain memo records a payment of this invoice. */
export function memoMatches(memo: string, invoiceId: string): boolean {
  return memo === invoiceId || memo.startsWith(`${invoiceId} `);
}

/**
 * The call that pays `inv` exactly as written (its pay-to address and amount).
 *   direct   a plain value transfer to the pay-to address (empty calldata)
 *   crossvm  CrossVmReceipts.pay(payTo, id): pays AND writes a native receipt, atomically
 */
export function callForInvoice(inv: Invoice, rail: Rail = "direct", to: string = inv.payTo, amountQor: string = inv.amountQor): CallSpec {
  if (!isAddress(to, { strict: false })) throw new Error(`invoice ${inv.id}: pay-to "${to}" is not a 0x address`);
  const value = parseEther(amountQor);
  if (value <= 0n) throw new Error(`invoice ${inv.id}: amount must be positive (got ${amountQor})`);
  const payTo = getAddress(to);
  if (rail === "crossvm") {
    return {
      target: contractAddress("CrossVmReceipts"),
      value,
      data: encodeFunctionData({ abi: CrossVmReceiptsAbi, functionName: "pay", args: [payTo, inv.id.replace(/[^A-Za-z0-9_-]/g, "-").slice(0, 40)] }),
    };
  }
  return { target: payTo, value, data: "0x" };
}
