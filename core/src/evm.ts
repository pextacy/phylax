/**
 * The EVM lane: viem clients for the QoreChain testnet, contract writes that
 * surface on-chain revert reasons, and chunked log reads.
 */
import {
  BaseError,
  ContractFunctionRevertedError,
  createPublicClient,
  createWalletClient,
  defineChain,
  encodeDeployData,
  http,
  type Abi,
  type Hex,
  type PublicClient,
  type TransactionReceipt,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { NETWORK } from "./config.ts";
import { FAILURE_HINTS, PhylaxError, classifyFailure, decodeRevert, formatRevert, hintForError } from "./errors.ts";
import type { Identity } from "./identity.ts";
import { minWindowCostUqor, preflightWindow, windowCheckDisabled, windowErrorFromRejection } from "./window.ts";

export const qoreTestnet = defineChain({
  id: NETWORK.evmChainId,
  name: NETWORK.name,
  nativeCurrency: { name: "QOR", symbol: "QOR", decimals: 18 },
  rpcUrls: { default: { http: [NETWORK.evmRpc] } },
  blockExplorers: { default: { name: "QoreChain Explorer", url: NETWORK.explorerTx.replace(/\/tx\/$/, "") } },
});

let _pub: PublicClient | undefined;
export function publicClient(): PublicClient {
  _pub ??= createPublicClient({ chain: qoreTestnet, transport: http(NETWORK.evmRpc, { retryCount: 3, retryDelay: 800 }) }) as PublicClient;
  return _pub;
}

export function walletClient(id: Identity) {
  return createWalletClient({
    account: privateKeyToAccount(id.account.privateKey as Hex),
    chain: qoreTestnet,
    transport: http(NETWORK.evmRpc, { retryCount: 2 }),
  });
}

/**
 * A readable reason for a failed call: the custom error name and its arguments
 * when we know the ABI, followed by a plain-language hint for known errors
 * (`{ hints: false }` for the bare name). Window refusals, missing funds and
 * network failures are explained too, instead of viem's generic text.
 */
export function explain(e: unknown, abi?: Abi, opts: { hints?: boolean } = {}): string {
  const hints = opts.hints !== false;
  if (e instanceof PhylaxError && !(e instanceof RevertError)) return e.message;
  if (e instanceof RevertError) return e.reason;
  if (e instanceof BaseError) {
    const r = e.walk((x) => x instanceof ContractFunctionRevertedError);
    if (r instanceof ContractFunctionRevertedError) {
      if (r.data?.errorName) return formatRevert({ name: r.data.errorName, args: r.data.args ?? [], hint: hintForError(r.data.errorName) }, hints);
      if (r.reason) return r.reason;
      if (abi && r.raw) return decodeRaw(r.raw, abi, hints);
      return r.shortMessage;
    }
    const raw = findRevertData(e);
    if (raw && abi) return decodeRaw(raw, abi, hints);
  }
  const w = windowErrorFromRejection(e);
  if (w) return w.message;
  const f = classifyFailure(e);
  if (f) return `${e instanceof BaseError ? e.shortMessage : e instanceof Error ? e.message : String(e)}${hints ? ` (${FAILURE_HINTS[f]})` : ""}`;
  if (e instanceof BaseError) return e.shortMessage;
  return e instanceof Error ? e.message : String(e);
}

function findRevertData(e: unknown): Hex | undefined {
  let cur: unknown = e;
  for (let i = 0; i < 8 && cur; i++) {
    const d = (cur as { data?: unknown }).data;
    if (typeof d === "string" && d.startsWith("0x") && d.length >= 10) return d as Hex;
    cur = (cur as { cause?: unknown }).cause;
  }
  return undefined;
}

function decodeRaw(raw: Hex, abi: Abi, hints = true): string {
  const d = decodeRevert(raw, abi);
  return d ? formatRevert(d, hints) : `revert ${raw.slice(0, 10)}`;
}


/** Options shared by write() and deploy(). */
export interface SendOptions {
  /** Do not read the EVM window before sending (the chain still enforces it). */
  skipWindowCheck?: boolean;
}

/**
 * After a send failed: if the chain refused for want of a window (or gave its
 * opaque "invalid parameters"), re-read the window and return a WindowError
 * that says which bound was hit. Otherwise undefined.
 */
async function windowFailure(id: Identity, e: unknown, needs: Parameters<typeof preflightWindow>[1]): Promise<Error | undefined> {
  const classified = windowErrorFromRejection(e, id.cosmos, id.name);
  const opaque = /invalid parameters/i.test(String((e as Error)?.message ?? ""));
  if (!classified && !opaque) return undefined;
  try {
    await preflightWindow(id, needs);
  } catch (w) {
    return w as Error;
  }
  if (classified) return classified;
  // Window looks fine yet the node said "invalid parameters": almost always a stale nonce right after opening it.
  return new PhylaxError("WINDOW", `the chain refused the transaction ("invalid parameters") although the window looks usable`, {
    hint: `the EVM nonce may lag the window you just opened: run npm run phylax -- wait-window ${id.name}, then retry`,
    cause: e,
  });
}

export interface WriteResult {
  hash: Hex;
  receipt: TransactionReceipt;
  ok: boolean;
  /** Revert reason (from a simulation) when the transaction failed on chain. */
  reason?: string;
}

/**
 * Send a contract call from `id`. The call is simulated first, so a revert is
 * caught before anything is sent; a transaction that still reverts on chain
 * throws a RevertError too. With `force`, the tx is sent with a fixed gas limit
 * even when it will revert, so the refusal is recorded on chain, and the result
 * comes back with `ok: false` (and the simulation's reason) instead of throwing.
 *
 * Before sending, the account's EVM window is read: a missing, expired or
 * exhausted window, or a target outside its allowedTargets, throws a
 * WindowError with the command that fixes it (opt out with skipWindowCheck or
 * PHYLAX_SKIP_WINDOW_CHECK=1).
 */
export async function write(
  id: Identity,
  args: { address: Hex; abi: Abi; functionName: string; args?: readonly unknown[]; value?: bigint; gas?: bigint },
  opts: { force?: boolean } & SendOptions = {},
): Promise<WriteResult> {
  const pub = publicClient();
  const wallet = walletClient(id);
  let reason: string | undefined;
  try {
    await pub.simulateContract({ ...args, account: wallet.account } as never);
  } catch (e) {
    reason = explain(e, args.abi);
    // Only a real revert is a RevertError: a network failure or missing funds keeps its own code.
    const kind = classifyFailure(e);
    if (kind) throw new PhylaxError(kind, reason, { cause: e });
    if (!opts.force) throw new RevertError(reason, e);
  }
  const gas = args.gas ?? 2_000_000n;
  const needs = { needTxs: 1, targets: [args.address], valueUqor: minWindowCostUqor(gas, args.value ?? 0n) };
  if (!opts.skipWindowCheck && !windowCheckDisabled()) await preflightWindow(id, needs);
  let hash: Hex;
  try {
    hash = await wallet.writeContract({ ...args, gas } as never);
  } catch (e) {
    throw (await windowFailure(id, e, needs)) ?? e;
  }
  const receipt = await pub.waitForTransactionReceipt({ hash, timeout: 90_000 });
  const ok = receipt.status === "success";
  if (!ok && !opts.force) throw new RevertError(`${reason ?? "the transaction reverted on chain"} (tx ${hash})`, undefined);
  return { hash, receipt, ok, reason };
}

export class RevertError extends PhylaxError {
  constructor(
    readonly reason: string,
    override readonly cause: unknown,
  ) {
    super("REVERT", reason, { cause });
    this.name = "RevertError";
  }
}

/**
 * Deploy a contract from its bytecode with constructor args. Contract creation
 * needs an UNSCOPED window (one without allowedTargets): checked before sending.
 */
export async function deploy(id: Identity, abi: Abi, bytecode: Hex, args: readonly unknown[], value = 0n, opts: SendOptions = {}) {
  const wallet = walletClient(id);
  let gas = 6_000_000n;
  try {
    const data = encodeDeployData({ abi, bytecode, args } as never);
    gas = ((await publicClient().estimateGas({ account: wallet.account, data, value })) * 13n) / 10n;
  } catch {
    /* keep the generous default */
  }
  const needs = { needTxs: 1, create: true, valueUqor: minWindowCostUqor(gas, value) };
  if (!opts.skipWindowCheck && !windowCheckDisabled()) await preflightWindow(id, needs);
  let hash: Hex;
  try {
    hash = await wallet.deployContract({ abi, bytecode, args, value, gas } as never);
  } catch (e) {
    throw (await windowFailure(id, e, needs)) ?? e;
  }
  const receipt = await publicClient().waitForTransactionReceipt({ hash, timeout: 90_000 });
  if (receipt.status !== "success" || !receipt.contractAddress) throw new PhylaxError("REVERT", `deploy reverted: ${hash}`);
  return { address: receipt.contractAddress, hash, block: Number(receipt.blockNumber) };
}

/** eth_getLogs in chunks (the public RPC allows at most 10,000 blocks per query). */
export async function getLogsChunked<T>(
  fetchRange: (from: bigint, to: bigint) => Promise<T[]>,
  fromBlock: bigint,
  chunk = BigInt(NETWORK.logRange),
): Promise<T[]> {
  const latest = await publicClient().getBlockNumber();
  const out: T[] = [];
  for (let from = fromBlock; from <= latest; from += chunk + 1n) {
    const to = from + chunk > latest ? latest : from + chunk;
    out.push(...(await fetchRange(from, to)));
  }
  return out;
}

export const weiToQor = (wei: bigint) => {
  const s = (Number(wei) / 1e18).toLocaleString("en-US", { maximumFractionDigits: 6 });
  return `${s} QOR`;
};
