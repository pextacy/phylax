/**
 * Find agent transactions the WardenAccount refused on chain and recover why.
 *
 * A reverted transaction keeps its calldata but not its revert reason, so we
 * scan a bounded range of recent blocks for transactions to the account whose
 * receipt status is 0, then re-run the same call with eth_call at that block
 * and decode the custom error with the account's ABI. The re-simulation runs
 * against the state at the end of that block: it is the chain's own logic
 * re-executed, but if another transaction in the same block changed the state
 * the reason may differ, and a pruned node cannot answer at all (we say so).
 */
import { WardenAccountAbi, explain, publicClient } from "@phylax/core";
import { decodeFunctionData, type Hex } from "viem";

export interface RefusedTx {
  hash: Hex;
  block: bigint;
  from: Hex;
  fn: string;
  detail: string;
  reason: string;
}

export interface ScanProgress {
  done: number;
  total: number;
}

/**
 * Scan the last `blocks` blocks (bounded, fetched `concurrency` at a time).
 * `signal` stops the scan early; whatever was found is still returned.
 */
export async function scanRefused(
  warden: Hex,
  blocks: number,
  onProgress: (p: ScanProgress, found: RefusedTx[]) => void,
  signal?: AbortSignal,
  concurrency = 8,
): Promise<RefusedTx[]> {
  const pub = publicClient();
  const latest = await pub.getBlockNumber();
  const start = latest - BigInt(Math.max(1, Math.min(blocks, 5000))) + 1n;
  const found: RefusedTx[] = [];
  const target = warden.toLowerCase();
  let done = 0;
  const total = Number(latest - start + 1n);
  for (let b = latest; b >= start; b -= BigInt(concurrency)) {
    if (signal?.aborted) break;
    const nums: bigint[] = [];
    for (let i = 0n; i < BigInt(concurrency) && b - i >= start; i++) nums.push(b - i);
    const got = await Promise.all(nums.map((n) => pub.getBlock({ blockNumber: n, includeTransactions: true }).catch(() => null)));
    for (const blk of got) {
      if (!blk) continue;
      for (const tx of blk.transactions) {
        if (typeof tx === "string" || tx.to?.toLowerCase() !== target) continue;
        const receipt = await pub.getTransactionReceipt({ hash: tx.hash }).catch(() => null);
        if (!receipt || receipt.status !== "reverted") continue;
        found.push(await diagnose(warden, tx.hash, tx.from, tx.input, tx.value, blk.number!));
      }
    }
    done += nums.length;
    onProgress({ done, total }, [...found]);
  }
  return found;
}

async function diagnose(warden: Hex, hash: Hex, from: Hex, input: Hex, value: bigint, block: bigint): Promise<RefusedTx> {
  let fn = input.slice(0, 10);
  let detail = "";
  try {
    const d = decodeFunctionData({ abi: WardenAccountAbi, data: input });
    fn = d.functionName;
    if (d.functionName === "execute" && d.args) {
      const [target, v, , memo] = d.args as readonly [Hex, bigint, Hex, string];
      detail = `${(Number(v) / 1e18).toLocaleString("en-US", { maximumFractionDigits: 6 })} QOR → ${target.slice(0, 10)}… · "${memo}"`;
    }
  } catch {
    /* unknown selector: show it raw */
  }
  let reason: string;
  try {
    // replay on the state just before the tx's block, as the watchtower does
    await publicClient().call({ account: from, to: warden, data: input, value, blockNumber: block - 1n });
    reason = "re-simulation succeeded (state changed within the block, or out of gas)";
  } catch (e) {
    const r = explain(e, WardenAccountAbi);
    reason = /missing trie node|state.*not available|pruned|header not found/i.test(r) ? "reason unavailable: the node no longer keeps state for that block" : r;
  }
  return { hash, block, from, fn, detail, reason };
}
