/**
 * The native (Cosmos) lane of QoreChain: hybrid-signed transactions
 * (secp256k1 + ML-DSA-87), PQC key registration, ML-KEM key registration and
 * the scoped EVM authorisation window. Built on the official @qorechain/sdk.
 */
import { StargateClient } from "@cosmjs/stargate";
import {
  EthNativeSigner,
  buildRegisterPqcKeyMsg,
  fetchPqcStatus,
  isRegisteredPqcKey,
  openEvmWindowMsg,
  signProofOfPossession,
  REGISTER_KEM_KEY_TYPE_URL,
  type PqcStatus,
} from "@qorechain/sdk";
import { evmWindowCost, evmWindowStatus, type EvmWindow } from "@qorechain/evm/window";
import { fetchKemKey, type KemKeyStatus } from "@qorechain/qoreseal/network";
import { hasExactSimulation, simulateTx } from "@qorechain/qoresign/network";
import { NETWORK } from "./config.ts";
import { PhylaxError } from "./errors.ts";
import type { Identity } from "./identity.ts";

export type NativeMessage = { typeUrl: string; value: unknown };

export interface NativeResult {
  hash: string;
  code: number;
  rawLog?: string;
  /** Whether the chain reported the hybrid ML-DSA-87 signature as verified. */
  hybridVerified?: boolean;
}

/** The `fetch` shape the REST helpers take (compatible with the QoreChain SDKs' FetchLike). */
export type RestFetch = (
  url: string,
  init?: { method?: string; headers?: Record<string, string>; body?: string },
) => Promise<{ ok: boolean; status: number; json(): Promise<unknown> }>;

const RETRY_STATUS = new Set([429, 502, 503, 504]);

/**
 * `fetch` with polite retries: HTTP 429 / 502 / 503 / 504 and transport errors
 * back off exponentially (honouring Retry-After), up to `tries` attempts. Used
 * for every REST read so a rate-limited public endpoint slows us down instead
 * of failing a demo halfway.
 */
export async function restFetch(
  url: string,
  init?: { method?: string; headers?: Record<string, string>; body?: string },
  tries = 5,
): Promise<{ ok: boolean; status: number; json(): Promise<unknown> }> {
  let delay = 600;
  for (let attempt = 1; ; attempt++) {
    let r: Response | undefined;
    try {
      r = await fetch(url, init);
    } catch (e) {
      if (attempt >= tries) throw new PhylaxError("NETWORK", `cannot reach ${new URL(url).host}: ${(e as Error).message}`, { cause: e });
    }
    if (r && (!RETRY_STATUS.has(r.status) || attempt >= tries)) return r;
    const retryAfter = Number(r?.headers.get("retry-after"));
    await sleep(Number.isFinite(retryAfter) && retryAfter > 0 ? Math.min(retryAfter * 1000, 15_000) : delay);
    delay = Math.min(delay * 2, 8_000);
  }
}

export async function getJson<T = unknown>(path: string, opts: { fetch?: RestFetch } = {}): Promise<T | null> {
  const r = await (opts.fetch ?? restFetch)(`${NETWORK.rest}${path}`);
  if (r.status === 404) return null;
  if (r.status === 429) throw new PhylaxError("NETWORK", `REST ${path}: rate limited (HTTP 429)`, { hint: "wait a minute and retry" });
  if (!r.ok) throw new PhylaxError("NETWORK", `REST ${path}: HTTP ${r.status}`);
  return (await r.json()) as T;
}

/** Balance in uqor (1 QOR = 10^6 uqor on the native lane = 10^18 wei on the EVM lane). */
export async function balanceUqor(address: string, opts: { fetch?: RestFetch } = {}): Promise<bigint> {
  const b = await getJson<{ balance?: { amount?: string } }>(`/cosmos/bank/v1beta1/balances/${address}/by_denom?denom=uqor`, opts);
  return BigInt(b?.balance?.amount ?? "0");
}

export const formatQor = (uqor: bigint) =>
  `${(Number(uqor) / 1e6).toLocaleString("en-US", { maximumFractionDigits: 6 })} QOR`;

export function qorToUqor(qor: string | number): bigint {
  const s = String(qor);
  if (!/^\d+(\.\d{1,6})?$/.test(s)) throw new Error(`amount in QOR, e.g. 1 or 0.5 (got "${s}")`);
  const [i, f = ""] = s.split(".");
  return BigInt(i) * 1_000_000n + BigInt((f + "000000").slice(0, 6));
}

export async function accountSequence(address: string, opts: { fetch?: RestFetch } = {}): Promise<{ accountNumber: bigint; sequence: bigint }> {
  const body = await getJson<{ account?: Record<string, unknown> }>(`/cosmos/auth/v1beta1/accounts/${address}`, opts);
  if (!body)
    throw new PhylaxError("INSUFFICIENT_FUNDS", `${address} does not exist on chain yet`, { hint: `send it some QOR first (faucet: ${NETWORK.faucet})` });
  const acc = (body.account?.base_account ?? body.account ?? {}) as Record<string, string>;
  return { accountNumber: BigInt(acc.account_number ?? "0"), sequence: BigInt(acc.sequence ?? "0") };
}

/** Wait until a native tx is in a block; returns its code, log and the chain's hybrid verdict. */
export async function waitNative(hash: string, tries = 40): Promise<NativeResult> {
  for (let i = 0; i < tries; i++) {
    const t = await getJson<{ tx_response: { code: number; raw_log: string; events: { type: string; attributes: { key: string; value: string }[] }[] } }>(
      `/cosmos/tx/v1beta1/txs/${hash}`,
    ).catch(() => null);
    if (t) {
      const hybridVerified = t.tx_response.events
        .filter((e) => e.type === "pqc_hybrid_verify")
        .some((e) => e.attributes.some((a) => a.key === "status" && a.value === "verified"));
      return { hash, code: t.tx_response.code, rawLog: t.tx_response.raw_log, hybridVerified };
    }
    await sleep(1500);
  }
  throw new Error(`native tx ${hash} was not found in a block`);
}

/** Default gas when the simulation cannot be asked (generous: a hybrid tx carries a 4627-byte ML-DSA-87 signature). */
export const DEFAULT_NATIVE_GAS = 1_000_000;
/** uqor per gas unit the CLIs pay on the native lane. */
const GAS_PRICE_UQOR = 0.15;

const feeFor = (gas: number) => ({ amount: [{ denom: "uqor", amount: String(Math.ceil(gas * GAS_PRICE_UQOR)) }], gas: String(gas) });

/** "account sequence mismatch, expected 7, got 6" → 7n (or null when it is another failure). */
export function sequenceMismatch(log: string | undefined): bigint | null | undefined {
  if (!log || !/account sequence mismatch|incorrect account sequence/i.test(log)) return undefined;
  const m = /expected (\d+)/i.exec(log);
  return m ? BigInt(m[1]) : null;
}

const isRateLimited = (e: unknown) => /\b429\b|too many requests|rate.?limit/i.test(String((e as Error)?.message ?? e));

/**
 * Sign (hybrid by default: secp256k1 + ML-DSA-87) and broadcast native messages,
 * then wait for the block. `classical` is only for the one-time PQC key registration.
 *
 * Robustness:
 * - gas: when `gas` is not given, the signed tx is simulated over REST
 *   (`/cosmos/tx/v1beta1/simulate`) and the SDK's rule sizes the limit (exact on
 *   chain ≥ v3.2.5); when simulation is unavailable the generous default stays.
 * - sequence: a "sequence mismatch" (a concurrent tx, a stale REST node) is
 *   retried with the expected sequence, up to 3 attempts.
 * - rate limiting: HTTP 429 from the RPC backs off and retries.
 */
export async function broadcastNative(
  id: Identity,
  messages: NativeMessage[],
  opts: { mode?: "hybrid" | "classical"; memo?: string; gas?: number; simulate?: boolean } = {},
): Promise<NativeResult> {
  const signer = new EthNativeSigner(id.account, { signMode: opts.mode ?? "hybrid", rest: NETWORK.rest });
  const signBytesVersion = await signer.resolveSignBytesVersion(NETWORK.cosmosChainId).catch(() => undefined);
  let { accountNumber, sequence } = await accountSequence(id.cosmos);
  // signBytesVersion is passed to the simulation only: signAndBroadcast resolves it itself and
  // keeps its automatic retry with the other sign-bytes form when the network refuses one.
  const base = { chainId: NETWORK.cosmosChainId, accountNumber, memo: opts.memo ?? "", messages: messages as never };
  let gas = opts.gas ?? DEFAULT_NATIVE_GAS;
  if (opts.gas === undefined && opts.simulate !== false) {
    gas = (await simulateNativeGas(signer, { ...base, sequence, ...(signBytesVersion && opts.mode !== "classical" ? { signBytesVersion } : {}) })) ?? DEFAULT_NATIVE_GAS;
  }
  const transport = await StargateClient.connect(NETWORK.rpc);
  try {
    let backoff = 1_000;
    for (let attempt = 1; ; attempt++) {
      let res: { transactionHash: string; code: number; rawLog?: string };
      try {
        res = await signer.signAndBroadcast(transport, { ...base, sequence, fee: feeFor(gas) });
      } catch (e) {
        const expected = sequenceMismatch(`${(e as Error)?.message ?? ""} ${(e as { rawLog?: string })?.rawLog ?? ""}`);
        if (expected !== undefined && attempt < 3) {
          sequence = expected ?? (await accountSequence(id.cosmos)).sequence;
          continue;
        }
        if (isRateLimited(e) && attempt < 4) {
          await sleep(backoff);
          backoff *= 2;
          continue;
        }
        throw e;
      }
      if (res.code !== 0) {
        const expected = sequenceMismatch(res.rawLog);
        if (expected !== undefined && attempt < 3) {
          sequence = expected ?? (await accountSequence(id.cosmos)).sequence;
          continue;
        }
        return { hash: res.transactionHash, code: res.code, rawLog: res.rawLog };
      }
      return await waitNative(res.transactionHash);
    }
  } finally {
    transport.disconnect();
  }
}

/**
 * Simulate the signed tx over REST and return the gas limit to sign with, or
 * undefined when the node cannot simulate it (old node, unknown response type,
 * transport error). A refusal in simulation also yields undefined: the
 * broadcast then reports the chain's own refusal, with its code and log.
 */
async function simulateNativeGas(
  signer: EthNativeSigner,
  params: Omit<Parameters<EthNativeSigner["sign"]>[0], "fee">,
): Promise<number | undefined> {
  try {
    const signed = signer.sign({ ...params, fee: feeFor(DEFAULT_NATIVE_GAS) } as never);
    const exactSimulation = await hasExactSimulation({ rest: NETWORK.rest, fetch: restFetch }).catch(() => false);
    const sim = await simulateTx({ rest: NETWORK.rest, fetch: restFetch, txBytes: signed.txRawBytes, exactSimulation });
    const g = Number(sim.suggestedGasLimit);
    return Number.isFinite(g) && g > 0 ? Math.max(g, 100_000) : undefined;
  } catch {
    return undefined;
  }
}

// ------------------------------------------------------------------ PQC keys

export async function pqStatus(address: string, opts: { fetch?: RestFetch } = {}): Promise<PqcStatus> {
  return fetchPqcStatus({ rest: NETWORK.rest, address, fetch: (opts.fetch ?? restFetch) as never });
}

/** Register the identity's ML-DSA-87 key with a proof of possession (once per account). */
export async function registerPqKey(id: Identity): Promise<NativeResult | "already"> {
  const st = await pqStatus(id.cosmos);
  if (st.registered) {
    if (isRegisteredPqcKey(st, id.pq.publicKey) === false) {
      throw new Error(`${id.cosmos} already has a DIFFERENT ML-DSA-87 key registered`);
    }
    return "already";
  }
  const proofOfPossession = signProofOfPossession({ chainId: NETWORK.cosmosChainId, account: id.cosmos, keypair: id.account.pqc });
  const msg = buildRegisterPqcKeyMsg(id.cosmos, { pqcKeypair: id.account.pqc, proofOfPossession });
  // The only message the chain accepts signed classically: it does not know the PQ key yet.
  return broadcastNative(id, [msg as NativeMessage], { mode: "classical", memo: "phylax: register ML-DSA-87 key" });
}

// ------------------------------------------------------------------ KEM keys

export async function kemStatus(address: string, opts: { fetch?: RestFetch } = {}): Promise<KemKeyStatus> {
  return fetchKemKey({ rest: NETWORK.rest, address, fetch: opts.fetch ?? restFetch });
}

/** Publish an ML-KEM-1024 public key in the chain's native KEM registry (hybrid-signed). */
export async function registerKemKey(id: Identity, mlkemPublicKey: Uint8Array): Promise<NativeResult | "already"> {
  const cur = await kemStatus(id.cosmos);
  if (cur.registered && cur.publicKey && equalBytes(cur.publicKey, mlkemPublicKey)) return "already";
  const msg = { typeUrl: REGISTER_KEM_KEY_TYPE_URL, value: { sender: id.cosmos, algorithmId: 2, publicKey: mlkemPublicKey } };
  return broadcastNative(id, [msg], { memo: "phylax: register ML-KEM-1024 key" });
}

// ----------------------------------------------------------- EVM window

export interface WindowScope {
  /** Blocks the window stays open (≈ 1.5 s each on diana). */
  blocks: number;
  /** EVM transactions it admits. */
  maxTxs: number;
  /** Value plus max fees it may spend, in uqor. Defaults to maxTxs × (gasPerTx at 250 gwei). */
  maxValueUqor?: bigint;
  /** Gas limit used to size maxValue when it is not given. */
  gasPerTx?: bigint;
  /** Only these contracts may be called (≤ 16). The scoped window. */
  allowedTargets?: string[];
  /** Extra value (wei) carried by the window's transactions, added to the budget. */
  valueWei?: bigint;
}

/** Open a scoped EVM authorisation window: a hybrid-signed native message. */
export async function openWindow(id: Identity, scope: WindowScope): Promise<NativeResult & { maxValueUqor: bigint }> {
  const perTx = evmWindowCost({ gas: scope.gasPerTx ?? 3_000_000n, maxFeePerGas: 250_000_000_000n });
  const valueUqor = scope.valueWei ? (scope.valueWei + 999_999_999_999n) / 1_000_000_000_000n : 0n;
  const maxValueUqor = scope.maxValueUqor ?? perTx * BigInt(scope.maxTxs) + valueUqor;
  const msg = openEvmWindowMsg({
    sender: id.cosmos,
    blocks: BigInt(scope.blocks),
    maxTxs: BigInt(scope.maxTxs),
    maxValue: maxValueUqor,
    ...(scope.allowedTargets?.length ? { allowedTargets: scope.allowedTargets } : {}),
  } as never);
  const res = await broadcastNative(id, [msg as NativeMessage], { memo: "phylax: open scoped EVM window" });
  return { ...res, maxValueUqor };
}

export async function windowStatus(address: string, opts: { fetch?: RestFetch } = {}): Promise<EvmWindow> {
  return evmWindowStatus({ rest: NETWORK.rest, address, fetch: opts.fetch ?? restFetch });
}

/** Hybrid-signed bank transfer on the native lane. */
export async function sendQor(id: Identity, to: string, uqor: bigint): Promise<NativeResult> {
  const msg = {
    typeUrl: "/cosmos.bank.v1beta1.MsgSend",
    value: { fromAddress: id.cosmos, toAddress: to, amount: [{ denom: "uqor", amount: uqor.toString() }] },
  };
  return broadcastNative(id, [msg], { memo: "phylax: transfer" });
}

export const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

export function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}
