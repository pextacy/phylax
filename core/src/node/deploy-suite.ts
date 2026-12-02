/**
 * Deploy the Pro contracts (PqStream, PqEscrow, PqNotary, PqTimelock, PqRecovery):
 * everything `npm run phylax -- deploy` does not already cover.
 *
 *   npm run deploy:suite -- [--check] [--only Name,Name] [--force]
 *
 *   --check   estimate gas for every pending deployment and stop (sends nothing)
 *   --only    deploy just these contracts
 *   --force   redeploy even if config/chains.json already has an address
 *
 * The deployer is the "owner" identity. PqRecovery uses bob and agent as guardians
 * (both hold registered, proven ML-DSA-87 keys).
 * Needs an open, UNSCOPED EVM window (contract creation is refused in a scoped window):
 *   npm run phylax -- window owner --txs 8 --blocks 1200 --qor 10
 * Addresses are written to config/chains.json as they land, so a rerun resumes.
 */
import { readFileSync, writeFileSync } from "node:fs";
import { encodeDeployData, type Abi, type Hex } from "viem";
import * as abis from "../abi.ts";
import { NETWORK, txLink, type ContractName } from "../config.ts";
import { deploy, explain, publicClient, walletClient } from "../evm.ts";
import type { Identity } from "../identity.ts";
import { c, fail, flags, loadIdentity } from "./index.ts";

const CONFIG = new URL("../../../config/chains.json", import.meta.url);

type Ctor = (ctx: Ctx) => unknown[];
interface Ctx {
  owner: Identity;
  trio: Hex[]; // owner, bob, agent sorted ascending
}

/** Constructor arguments per contract, in dependency order. */
const PLAN: [ContractName, Ctor][] = [
  ["PqStream", () => []],
  ["PqEscrow", () => []],
  ["PqNotary", () => []],
  ["PqTimelock", (x) => [120n, [x.owner.evm]]],
  ["PqRecovery", (x) => [x.owner.evm, x.trio.filter((a) => a.toLowerCase() !== x.owner.evm.toLowerCase()), 2, 2n * 86_400n]],
];

async function main() {
  const f = flags(process.argv.slice(2));
  const only = f.only ? new Set(f.only.split(",")) : null;
  const owner = await loadIdentity("owner");
  const others = await Promise.all(["bob", "agent"].map((n) => loadIdentity(n)));
  const trio = [owner, ...others].map((i) => i.evm.toLowerCase() as Hex).sort((a, b) => (BigInt(a) < BigInt(b) ? -1 : 1));
  const cfg = JSON.parse(readFileSync(CONFIG, "utf8"));
  const ctx: Ctx = { owner, trio };
  const pending = PLAN.filter(([n]) => (!only || only.has(n)) && (f.force || !cfg.contracts[n]?.address));
  console.log(c.b(`${pending.length} contracts to deploy`) + c.d(` (${PLAN.length - pending.length} already in config/chains.json)`));

  if (f.check) {
    const account = walletClient(owner).account;
    let total = 0n;
    for (const [n, ctor] of pending) {
      const a = abis as unknown as Record<string, Abi | Hex>;
      try {
        const data = encodeDeployData({ abi: a[`${n}Abi`] as Abi, bytecode: a[`${n}Bytecode`] as Hex, args: ctor(ctx) as never });
        const gas = await publicClient().estimateGas({ account, data });
        total += gas;
        console.log(`  ${n.padEnd(26)} ${gas.toString().padStart(9)} gas`);
      } catch (e) {
        console.log(`  ${n.padEnd(26)} ${c.r("would fail")}: ${explain(e, a[`${n}Abi`] as Abi)}`);
      }
    }
    console.log(c.d(`total ≈ ${total} gas ≈ ${((Number(total) * NETWORK.baseFeeGwei) / 1e9).toFixed(2)} QOR at ${NETWORK.baseFeeGwei} gwei`));
    return;
  }

  for (const [n, ctor] of pending) {
    const a = abis as unknown as Record<string, Abi | Hex>;
    const d = await deploy(owner, a[`${n}Abi`] as Abi, a[`${n}Bytecode`] as Hex, ctor(ctx));
    cfg.contracts[n] = { address: d.address, block: d.block };
    writeFileSync(CONFIG, JSON.stringify(cfg, null, 2) + "\n");
    console.log(`${c.b(n.padEnd(26))} ${d.address}  block ${d.block}  ${txLink(d.hash)}`);
  }
  console.log(c.d("addresses saved to config/chains.json"));
}

main().catch((e) => fail(explain(e)));
