/**
 * Typed errors for Phylax and plain-language hints for the contracts' custom errors.
 *
 * Every failure a user can act on carries a stable `code` (for programs) and a
 * message that says what to do next (for people). Contract reverts keep their
 * exact custom-error name and arguments, so nothing is hidden by the hint: the
 * hint is appended, never substituted.
 */
import { decodeErrorResult, type Abi, type Hex } from "viem";

export type PhylaxErrorCode =
  /** The EVM lane refused (or would refuse) because of the scoped authorisation window. */
  | "WINDOW"
  /** The account has no ML-DSA-87 key registered on chain. */
  | "PQ_KEY_MISSING"
  /** The ML-DSA-87 key is registered without a proof of possession. */
  | "PQ_KEY_NOT_PROVEN"
  /** The account has no ML-KEM-1024 key in the chain's KEM registry. */
  | "KEM_KEY_MISSING"
  /** The registered ML-KEM-1024 key is not one this identity can derive. */
  | "KEM_KEY_MISMATCH"
  /** A recipient card is missing, revoked, or does not verify against the keys on chain. */
  | "CARD_INVALID"
  /** A contract call reverted (simulation or on chain). */
  | "REVERT"
  /** An endpoint could not be reached, timed out or rate-limited us. */
  | "NETWORK"
  /** The account cannot pay for value + fees. */
  | "INSUFFICIENT_FUNDS"
  /** The deployed contract does not offer this feature (older ABI). */
  | "UNSUPPORTED"
  /** Bytes the chain asked us to sign differ from the ones we built locally: nothing was signed. */
  | "MISMATCH";

export class PhylaxError extends Error {
  readonly code: PhylaxErrorCode;
  /** What to do about it, in one sentence. */
  readonly hint?: string;
  constructor(code: PhylaxErrorCode, message: string, opts: { hint?: string; cause?: unknown } = {}) {
    super(opts.hint ? `${message}. ${opts.hint}` : message, opts.cause === undefined ? undefined : { cause: opts.cause });
    this.name = "PhylaxError";
    this.code = code;
    this.hint = opts.hint;
  }
}

export function isPhylaxError(e: unknown, code?: PhylaxErrorCode): e is PhylaxError {
  return e instanceof PhylaxError && (code === undefined || e.code === code);
}

/** Why a scoped EVM window does not (or would not) admit a transaction. */
export type WindowProblem =
  | "no-window"
  | "expired"
  | "exhausted-txs"
  | "exhausted-value"
  | "target-not-allowed"
  | "creation-with-targets"
  | "native-only"
  | "not-live"
  | "no-pqc-key"
  | "invalid";

/**
 * The EVM lane's scoped authorisation window is missing or does not cover the
 * transaction. Raised BEFORE a transaction is sent whenever we can tell, so the
 * user never sees the chain's opaque "invalid parameters".
 */
export class WindowError extends PhylaxError {
  readonly problem: WindowProblem;
  constructor(problem: WindowProblem, message: string, opts: { hint?: string; cause?: unknown } = {}) {
    super(problem === "no-pqc-key" ? "PQ_KEY_MISSING" : "WINDOW", message, opts);
    this.name = "WindowError";
    this.problem = problem;
  }
}

// ------------------------------------------------------------ revert hints

/**
 * Plain-language hints for the custom errors of the Phylax contracts. Keyed by
 * error name (the same name may exist in several contracts with one meaning).
 */
export const ERROR_HINTS: Readonly<Record<string, string>> = {
  DisputeWindowClosed: "too late to dispute: the refund/claim timeout now decides",
  RoundStillOpen: "a recovery round can only be expired after its 7-day vote window",
  NotReady: "the timelock operation is not executable yet, or has expired",
  PredecessorNotDone: "execute the predecessor operation first",
  StillLocked: "the recovery is armed but its veto delay has not passed",
  Overdraw: "withdraw at most withdrawableOf(id), or pass 0 to take everything vested",
  BadPqSignature:
    "the ML-DSA-87 signature does not match the signer's registered key (wrong key, tampered, replayed or already used)",
  PqApprovalExpired: "the ML-DSA-87 approval's deadline has passed: sign a fresh approval",
  PqApprovalRequired: "this amount is above the threshold, so it needs the guardian's ML-DSA-87 approval (use the -pq command)",
  PqKeyNotRegistered: "the signer has no ML-DSA-87 key on chain: run `npm run phylax -- register <name>` first",
  PqKeyNotProven: "the signer's ML-DSA-87 key was registered without a proof of possession: re-register it with proof",
  BadSignature: "one of the multisig ML-DSA-87 signatures does not verify against that guardian's registered key",
  SignersNotSorted: "multisig signers must be strictly ascending by address (no duplicates)",
  BelowThreshold: "not enough guardian approvals for this multisig call",
  LengthMismatch: "the number of signers and signatures differ",
  NotGuardian: "that address is not a guardian of this multisig",
  DuplicateGuardian: "a guardian is listed twice",
  InvalidThreshold: "the threshold must be between 1 and the number of guardians",
  TooManyGuardians: "too many guardians for one multisig",
  NotOwner: "only the owner may do this",
  OnlySelf: "this function is only callable by the contract itself (through a PQ-approved call)",
  AccountPaused: "the Warden account is paused by its owner (ML-DSA-87 signed): resume it first",
  NoActiveSession: "the agent has no active session: the owner must create one (ML-DSA-87 signed)",
  SessionExpired: "the agent's session has expired: the owner must create a new one",
  OverPerTxCap: "the payment is above the session's per-transaction limit",
  OverPeriodCap: "the payment would exceed the session's spending limit for this period",
  TxBudgetExhausted: "the session's transaction budget is used up",
  TargetNotAllowed: "the session does not allow paying this address (vendor allow-list)",
  SelectorNotAllowed: "the session does not allow calling this function on that contract",
  TimelockActive: "the guardian change is still time-locked: wait until the ETA",
  TimelockTooLong: "the time lock is longer than the contract allows",
  NoPendingGuardian: "there is no pending guardian change",
  InsufficientBalance: "the contract (or account) does not hold enough funds for this",
  InsufficientAllowance: "approve the spender first (token allowance too low)",
  OverFaucetCap: "the token faucet gives at most the cap per call",
  TransferFailed: "the native transfer failed (the recipient rejected it)",
  CallFailed: "the inner call reverted",
  Reentrancy: "re-entrant call refused",
  Expired: "the deadline has passed",
  EmptyEnvelope: "the sealed envelope is empty",
  EnvelopeTooLarge: "the envelope is above the mailbox limit (64 KB): send it as a chunked file",
  CardTooLarge: "the recipient card is empty or above 4 KB",
  BadRecipients: "an envelope needs 1 to 16 recipients",
  NoActiveKey: "the account has no active key in the KeyRegistry",
  BadKemKeyLength: "an ML-KEM-1024 public key is exactly 1568 bytes",
  BadX25519KeyLength: "an X25519 public key is exactly 32 bytes",
  ZeroAccount: "the zero address is not an account",
  ZeroAddress: "the zero address is not allowed here",
  ZeroAmount: "the amount must be above zero",
  ZeroValue: "the value must be above zero",
  ZeroOwner: "the owner cannot be the zero address",
  ZeroVendor: "the vendor cannot be the zero address",
  AccountAlreadyExists: "this owner already has a Warden account from the factory",
  InvalidLimits: "the session limits are inconsistent (per-tx above per-period, or zero)",
  NotPayer: "only the invoice's payer may pay it",
  NotVendor: "only the invoice's vendor may do this",
  UnknownInvoice: "there is no invoice with that id",
  BadInvoiceId: "there is no invoice with that id",
  AlreadySettled: "the invoice is already paid or cancelled",
  WrongAmount: "send exactly the invoice amount",
  WrongCurrency: "the invoice is in a different currency",
  NoteTooLong: "the note is too long",
  BadCalldata: "the calldata is malformed",
  BridgeNotActive: "the cross-VM bridge is not active on this network",
  BridgeCallFailed: "the cross-VM bridge refused the call",
  BadReceiptsContract: "the native receipts contract address is invalid",
  // PhylaxMailbox (acknowledgements)
  AlreadyAcknowledged: "this envelope was already acknowledged by this account",
  NotRecipient: "only an addressee of the envelope can acknowledge it",
  // PhylaxVault (limits, freeze, queue)
  ClassicalDailyLimit: "the classical (ECDSA-only) daily limit is used up: use the guardian's ML-DSA-87 approval or wait for the next day",
  VaultFrozen: "the vault is frozen: the guardian must unfreeze it (ML-DSA-87 signed)",
  AlreadyFrozen: "the vault is already frozen",
  NotFrozen: "the vault is not frozen",
  MustQueue: "this amount must go through the time-locked withdrawal queue",
  UnknownQueued: "there is no queued withdrawal with that id",
  QueuedNotPending: "that queued withdrawal is already executed or cancelled",
  InvalidOwner: "the new owner address is invalid",
  NoPendingOwner: "there is no pending owner change",
  OwnerTimelockActive: "the owner change is still time-locked: wait until the ETA",
  NotAContract: "that token address has no code",
  TokenTransferFailed: "the token transfer failed",
  EmptyBatch: "the batch is empty",
  // WardenAccount (owner approvals, token and per-target caps)
  UnknownApproval: "there is no owner approval with that id",
  ApprovalUsed: "the owner's approval was already used (approvals are single-use)",
  ApprovalExpired: "the owner's approval expired: ask the owner for a new ML-DSA-87 approval",
  ApprovalMismatch: "the payment differs from what the owner approved (recipient, amount or data)",
  NotApprovedAgent: "this approval was issued for a different agent",
  ApprovalSessionChanged: "the agent's session changed after the approval was issued: ask for a new approval",
  OverTokenPerTxCap: "the token payment is above the session's per-transaction token limit",
  OverTokenPeriodCap: "the token payment would exceed the session's token limit for this period",
  OverTargetCap: "the payment would exceed the session's limit for this recipient",
};

export function hintForError(name: string): string | undefined {
  return ERROR_HINTS[name];
}

export interface DecodedRevert {
  name: string;
  args: readonly unknown[];
  hint?: string;
}

/** Decode revert data against an ABI; null when the selector is unknown. */
export function decodeRevert(raw: Hex, abi: Abi): DecodedRevert | null {
  try {
    const d = decodeErrorResult({ abi, data: raw });
    return { name: d.errorName, args: (d.args ?? []) as readonly unknown[], hint: hintForError(d.errorName) };
  } catch {
    return null;
  }
}

export function formatRevert(d: DecodedRevert, withHint = true): string {
  const head = `${d.name}(${d.args.map(fmtArg).join(", ")})`;
  return withHint && d.hint ? `${head}: ${d.hint}` : head;
}

export function fmtArg(a: unknown): string {
  if (typeof a === "bigint") return a.toString();
  if (typeof a === "string") return a.length > 42 ? `${a.slice(0, 18)}…` : a;
  return JSON.stringify(a, (_k, v) => (typeof v === "bigint" ? v.toString() : v));
}

// ------------------------------------------------- generic classification

/** Every text in an error chain (message, shortMessage, details, rawLog, causes). */
export function errorTexts(x: unknown, depth = 0): string[] {
  if (x === null || x === undefined || depth > 8) return [];
  if (typeof x === "string") return [x];
  if (typeof x !== "object") return [];
  const o = x as Record<string, unknown>;
  const own = [o.shortMessage, o.message, o.details, o.rawLog, o.log].filter((t): t is string => typeof t === "string");
  return [...own, ...errorTexts(o.cause, depth + 1)];
}

/** Whether a revert (a contract refusal) is anywhere in the error chain. */
function hasRevert(e: unknown, depth = 0): boolean {
  if (!e || typeof e !== "object" || depth > 8) return false;
  const o = e as { name?: unknown; cause?: unknown };
  if (o.name === "ContractFunctionRevertedError" || o.name === "ExecutionRevertedError") return true;
  return hasRevert(o.cause, depth + 1);
}

/**
 * The texts that describe WHAT failed. A viem error's full `message` also lists the
 * call's arguments (memos, names from untrusted invoices…), so only its short
 * message and details are used: "RateLimit Labs" in a memo is not a network error.
 */
function failureTexts(e: unknown, depth = 0): string[] {
  if (depth > 8 || e == null) return [];
  if (typeof e !== "object") return [String(e)];
  const o = e as Record<string, unknown>;
  const own = (typeof o.shortMessage === "string" ? [o.shortMessage, o.details] : [o.message, o.details, o.rawLog, o.log]).filter(
    (t): t is string => typeof t === "string",
  );
  return [...own, ...failureTexts(o.cause, depth + 1)];
}

/** Recognise failures that are not contract reverts: funds and network. */
export function classifyFailure(e: unknown): "INSUFFICIENT_FUNDS" | "NETWORK" | undefined {
  if (hasRevert(e)) return undefined;
  const t = failureTexts(e).join("\n");
  if (/insufficient funds|insufficient balance for|exceeds balance|spendable balance .* is smaller/i.test(t)) return "INSUFFICIENT_FUNDS";
  if (/fetch failed|ECONNREFUSED|ECONNRESET|ENOTFOUND|ETIMEDOUT|EAI_AGAIN|socket hang up|timed? ?out|HTTP (429|5\d\d)|status(?: code)?:? (429|5\d\d)|Too Many Requests|rate.?limit/i.test(t))
    return "NETWORK";
  return undefined;
}

export const FAILURE_HINTS = {
  INSUFFICIENT_FUNDS: "the account cannot pay value + fees: fund it (npm run phylax -- fund owner <name> <QOR>) or use the faucet",
  NETWORK: "the QoreChain endpoint did not answer (down, slow or rate-limiting): retry in a moment, or set QORE_REST / QORE_EVM_RPC / QORE_RPC",
} as const;
