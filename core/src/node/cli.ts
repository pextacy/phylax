/**
 * phylax: identities, keys and deployment on the QoreChain testnet.
 *
 *   npm run phylax -- keys new <name>              create a testnet identity (mnemonic -> macOS keychain)
 *   npm run phylax -- whoami [names…]              addresses (0x and qor1) of identities
 *   npm run phylax -- status <name>                balance, ML-DSA-87 key, ML-KEM key, EVM window
 *   npm run phylax -- register <name>              register the ML-DSA-87 key (with proof) and the ML-KEM-1024 key
 *   npm run phylax -- card <name>                  publish the signed recipient card on the mailbox (EVM, needs a window)
 *   npm run phylax -- fund <from> <to> <QOR>       hybrid-signed transfer (to: name, qor1… or 0x…)
 *   npm run phylax -- window <name> [--txs N] [--blocks N] [--qor X] [--targets warden,vault,mailbox,0x…]
 *   npm run phylax -- wait-window <name> [--txs N] [--targets …] [--timeout S]   wait until the window is usable (EVM nonce caught up)
 *   npm run phylax -- doctor [names…]               read-only health check: RPCs, identities, keys, windows, contracts
 *   npm run phylax -- deploy [--only mailbox,keys,token,invoices,crossvm,factory,warden,vault,multisig] [--warden-fund QOR] [--vault-fund QOR]
 *        [--vault-threshold QOR] [--msig-threshold N] [--guardians a,b,c] [--force]   (--force redeploys contracts already in config)
 */
import { readFileSync, writeFileSync } from "node:fs";
import { parseEther, type Abi, type Hex } from "viem";
import {
  NETWORK,
  PhylaxMailboxAbi,
  PhylaxMailboxBytecode,
  KeyRegistryAbi,
  KeyRegistryBytecode,
  PhylaxTokenAbi,
  PhylaxTokenBytecode,
  InvoiceBookAbi,
  InvoiceBookBytecode,
  CrossVmReceiptsAbi,
  CrossVmReceiptsBytecode,
  WardenFactoryAbi,
  WardenFactoryBytecode,
  PqMultisigAbi,
  PqMultisigBytecode,
  NATIVE_RECEIPTS,
  PhylaxVaultAbi,
  PhylaxVaultBytecode,
  WardenAccountAbi,
  WardenAccountBytecode,
  balanceUqor,
  checkWindow,
  currentSealIndex,
  deploy,
  explain,
  publicClient,
  restFetch,
  waitForWindowNonce,
  deployment,
  formatQor,
  kemStatus,
  makeCard,
  openWindow,
  pqStatus,
  publishCard,
  qorToUqor,
  registerKemKey,
  registerPqKey,
  sealKeys,
  sendQor,
  toEvmAddress,
  toQorAddress,
  txLink,
  windowStatus,
  type ContractName,
} from "../index.ts";
import { createIdentity, hasIdentity, loadIdentity } from "./keychain.ts";
import { c, flags, fail, resolveAddress } from "./util.ts";

const CONFIG = new URL("../../../config/chains.json", import.meta.url);

const cmds: Record<string, (args: string[]) => Promise<void>> = {
  async keys([sub, name]) {
    if (sub !== "new" || !name) throw new Error("usage: phylax keys new <name>");
    const id = await createIdentity(name);
    console.log(`${c.b(name)} created  ${id.evm}  ${id.cosmos}`);
    console.log(c.d(`secret words stored in the macOS keychain (service "phylax", account "${name}"); never printed`));
    console.log(c.d(`testnet only. Fund it: ${NETWORK.faucet}`));
  },

  async whoami(names) {
    const list = names.length ? names : ["owner", "agent", "bob", "eve"];
    for (const n of list) {
      if (!hasIdentity(n)) continue;
      const id = await loadIdentity(n);
      console.log(`${c.b(n.padEnd(6))} ${id.evm}  ${id.cosmos}  ${formatQor(await balanceUqor(id.cosmos))}`);
    }
  },

  async status([name]) {
    const id = await loadIdentity(need(name, "status <name>"));
    const [bal, pq, kem, w] = await Promise.all([balanceUqor(id.cosmos), pqStatus(id.cosmos), kemStatus(id.cosmos), windowStatus(id.cosmos)]);
    console.log(`${c.b(name)}  ${id.evm}  ${id.cosmos}`);
    console.log(`  balance      ${formatQor(bal)}`);
    console.log(`  ML-DSA-87    ${pq.registered ? c.g("registered") + (pq.possessionProven ? " (possession proven)" : " (NOT proven)") : c.r("not registered")}`);
    console.log(`  ML-KEM-1024  ${kem.registered ? c.g("registered") + ` at block ${kem.registeredHeight}` : "not registered"}`);
    console.log(
      `  EVM window   ${!w.found ? "none" : `${w.live ? c.g("live") : c.r("not usable")}: ${w.remainingBlocks} blocks, ${w.remainingTxs} txs, ${formatQor(w.remainingValue)} left` + (w.allowedTargets.length ? `, targets ${w.allowedTargets.join(",")}` : "")}`,
    );
  },

  async register([name]) {
    const id = await loadIdentity(need(name, "register <name>"));
    const pq = await registerPqKey(id);
    console.log(pq === "already" ? "1/2 ML-DSA-87 key: already registered" : `1/2 ML-DSA-87 key registered (classical bootstrap tx, with proof of possession)  ${resultLine(pq)}`);
    if (pq !== "already" && pq.code !== 0) return fail(`refused: ${pq.rawLog}`);
    // Keep the sealing-key index in use (after a rotation, re-registering #0 would undo it).
    const keys = sealKeys(id, await currentSealIndex(id));
    const kem = await registerKemKey(id, keys.mlkemPublicKey);
    console.log(kem === "already" ? "2/2 ML-KEM-1024 key: already registered" : `2/2 ML-KEM-1024 key registered (${keys.mlkemPublicKey.length} bytes, hybrid-signed)  ${resultLine(kem)}`);
    if (kem !== "already" && kem.code !== 0) return fail(`refused: ${kem.rawLog}`);
  },

  async card([name]) {
    const id = await loadIdentity(need(name, "card <name>"));
    const card = makeCard(id, sealKeys(id, await currentSealIndex(id)));
    const r = await publishCard(id, card);
    console.log(`recipient card published on the mailbox (signed secp256k1 + ML-DSA-87)  ${txLink(r.hash)}`);
  },

  async fund([from, to, qor]) {
    if (!from || !to || !qor) throw new Error("usage: phylax fund <from> <to> <QOR>");
    const id = await loadIdentity(from);
    const dest = await resolveAddress(to, "qor1");
    const r = await sendQor(id, dest, qorToUqor(qor));
    if (r.code !== 0) return fail(`refused: ${r.rawLog}`);
    console.log(`sent ${qor} QOR ${from} -> ${dest}  ${resultLine(r)}`);
  },

  async window(args) {
    const [name, ...rest] = args;
    const id = await loadIdentity(need(name, "window <name> [--txs N] [--blocks N] [--qor X] [--targets …]"));
    const f = flags(rest);
    const targets = f.targets ? f.targets.split(",").map((t) => namedContract(t)) : undefined;
    const r = await openWindow(id, {
      blocks: Number(f.blocks ?? 1200),
      maxTxs: Number(f.txs ?? 5),
      maxValueUqor: f.qor ? qorToUqor(f.qor) : undefined,
      allowedTargets: targets,
    });
    if (r.code !== 0) return fail(`refused: ${r.rawLog}`);
    console.log(`scoped EVM window opened for ${name}: ${f.blocks ?? 1200} blocks, ${f.txs ?? 5} txs, ${formatQor(r.maxValueUqor)}${targets ? `, only ${targets.join(", ")}` : ""}`);
    console.log(`  ${resultLine(r)}`);
  },

  async deploy(args) {
    const f = flags(args);
    const owner = await loadIdentity("owner");
    const only = f.only as string | undefined;
    const cfg = JSON.parse(readFileSync(CONFIG, "utf8"));
    const save = (n: ContractName, address: string, block: number) => {
      cfg.contracts[n] = { address, block };
      writeFileSync(CONFIG, JSON.stringify(cfg, null, 2) + "\n");
    };
    const go = async (n: ContractName, abi: Abi, bytecode: Hex, ctorArgs: unknown[], value = 0n) => {
      const d = await deploy(owner, abi, bytecode, ctorArgs, value);
      save(n, d.address, d.block);
      console.log(`${c.b(n.padEnd(16))} ${d.address}  block ${d.block}  ${txLink(d.hash)}`);
    };
    const want = (k: string) => !only || only.split(",").includes(k);
    const skipDone = !f.force;
    // already in config/chains.json: skipped unless --force (also with --only, which only picks which ones)
    const done = (n: ContractName) => skipDone && Boolean(cfg.contracts[n]?.address);
    if (want("mailbox") && !done("PhylaxMailbox")) await go("PhylaxMailbox", PhylaxMailboxAbi, PhylaxMailboxBytecode, []);
    if (want("keys") && !done("KeyRegistry")) await go("KeyRegistry", KeyRegistryAbi, KeyRegistryBytecode, []);
    if (want("token") && !done("PhylaxToken")) await go("PhylaxToken", PhylaxTokenAbi, PhylaxTokenBytecode, []);
    if (want("invoices") && !done("InvoiceBook")) await go("InvoiceBook", InvoiceBookAbi, InvoiceBookBytecode, []);
    if (want("crossvm") && !done("CrossVmReceipts")) await go("CrossVmReceipts", CrossVmReceiptsAbi, CrossVmReceiptsBytecode, [NATIVE_RECEIPTS]);
    if (want("factory") && !done("WardenFactory")) await go("WardenFactory", WardenFactoryAbi, WardenFactoryBytecode, []);
    if (want("warden") && !done("WardenAccount")) await go("WardenAccount", WardenAccountAbi, WardenAccountBytecode, [owner.evm], parseEther(f["warden-fund"] ?? "0"));
    if (want("vault") && !done("PhylaxVault")) {
      const guardian = f.guardian ? ((await resolveAddress(f.guardian, "0x")) as Hex) : owner.evm;
      await go("PhylaxVault", PhylaxVaultAbi, PhylaxVaultBytecode, [owner.evm, guardian, parseEther(f["vault-threshold"] ?? "0.1"), BigInt(f.timelock ?? 120)], parseEther(f["vault-fund"] ?? "0"));
    }
    // The multisig needs every guardian's ML-DSA-87 key registered first, so it is deployed on request only.
    if (only?.split(",").includes("multisig") && !done("PqMultisig")) {
      const names = (f.guardians ?? "owner,bob,agent").split(",");
      const addrs = (await Promise.all(names.map((n) => resolveAddress(n, "0x")))).map((a) => a.toLowerCase() as Hex).sort();
      await go("PqMultisig", PqMultisigAbi, PqMultisigBytecode, [addrs, BigInt(f["msig-threshold"] ?? 2)], parseEther(f["multisig-fund"] ?? "0"));
    }
    console.log(c.d("addresses saved to config/chains.json"));
  },

  async "wait-window"(args) {
    const [name, ...rest] = args;
    const id = await loadIdentity(need(name, "wait-window <name> [--txs N] [--targets …] [--timeout S]"));
    const f = flags(rest);
    const targets = f.targets ? f.targets.split(",").map((t) => namedContract(t)) : undefined;
    let last = "";
    const r = await waitForWindowNonce(id, {
      needTxs: Number(f.txs ?? 1),
      targets,
      timeoutMs: Number(f.timeout ?? 90) * 1000,
      onPoll: (m) => {
        if (m !== last) console.log(c.d(`  waiting: ${m}`));
        last = m;
      },
    });
    console.log(
      `${c.g("window ready")} for ${name}: ${r.window.remainingTxs} txs, ${r.window.remainingBlocks} blocks, ${formatQor(r.window.remainingValue)} left; EVM nonce ${r.evmNonce} (waited ${(r.waitedMs / 1000).toFixed(1)} s)`,
    );
  },

  async doctor(names) {
    await doctor(names.length ? names : ["owner", "agent", "bob", "eve"]);
  },

  async addr([a]) {
    const s = need(a, "addr <0x…|qor1…>");
    console.log(s.startsWith("qor1") ? toEvmAddress(s) : toQorAddress(s));
  },
};

// ------------------------------------------------------------------ doctor

const OK = c.g("✓");
const BAD = c.r("✗");
const WARN = c.y("!");

/** Read-only health check. Every ✗ comes with the command that fixes it. Never sends a transaction. */
async function doctor(names: string[]) {
  let problems = 0;
  const line = (mark: string, what: string, fix?: string) => {
    if (mark === BAD) problems++;
    console.log(`  ${mark} ${what}${fix ? c.d(`  -> ${fix}`) : ""}`);
  };
  const probe = async <T>(fn: () => Promise<T>): Promise<{ v?: T; e?: string; ms: number }> => {
    const t = Date.now();
    try {
      return { v: await fn(), ms: Date.now() - t };
    } catch (e) {
      return { e: explain(e), ms: Date.now() - t };
    }
  };

  console.log(c.b(`endpoints (${NETWORK.name})`));
  const rest = await probe(async () => {
    const r = await restFetch(`${NETWORK.rest}/cosmos/base/tendermint/v1beta1/node_info`);
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    return ((await r.json()) as { default_node_info?: { network?: string } }).default_node_info?.network;
  });
  line(rest.e ? BAD : rest.v === NETWORK.cosmosChainId ? OK : WARN, `REST ${NETWORK.rest}: ${rest.e ?? `chain ${rest.v} (${rest.ms} ms)`}`, rest.e ? "check connectivity or set QORE_REST" : undefined);
  const evm = await probe(() => publicClient().getChainId());
  line(evm.e ? BAD : evm.v === NETWORK.evmChainId ? OK : BAD, `EVM RPC ${NETWORK.evmRpc}: ${evm.e ?? `chain id ${evm.v} (${evm.ms} ms)`}`, evm.e ? "check connectivity or set QORE_EVM_RPC" : evm.v !== NETWORK.evmChainId ? `expected chain id ${NETWORK.evmChainId}` : undefined);
  const rpc = await probe(async () => {
    const r = await restFetch(`${NETWORK.rpc}/status`);
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    return ((await r.json()) as { result?: { sync_info?: { latest_block_height?: string; catching_up?: boolean } } }).result?.sync_info;
  });
  line(rpc.e ? BAD : OK, `CometBFT RPC ${NETWORK.rpc}: ${rpc.e ?? `height ${rpc.v?.latest_block_height}${rpc.v?.catching_up ? " (catching up)" : ""} (${rpc.ms} ms)`}`, rpc.e ? "native txs need it: set QORE_RPC" : undefined);

  console.log(c.b("\ncontracts"));
  const contractNames: ContractName[] = ["PhylaxMailbox", "KeyRegistry", "WardenAccount", "WardenFactory", "PhylaxVault", "PqMultisig", "InvoiceBook", "CrossVmReceipts", "PhylaxToken"];
  for (const n of contractNames) {
    const d = deployment(n);
    if (!d.address) {
      line(WARN, `${n.padEnd(16)} not deployed`, n === "PqMultisig" ? "npm run phylax -- deploy --only multisig" : "npm run phylax -- deploy");
      continue;
    }
    if (evm.e) {
      line(WARN, `${n.padEnd(16)} ${d.address} (EVM RPC down, code not checked)`);
      continue;
    }
    const code = await probe(() => publicClient().getCode({ address: d.address as Hex }));
    const has = Boolean(code.v && code.v !== "0x");
    line(has ? OK : BAD, `${n.padEnd(16)} ${d.address}: ${code.e ?? (has ? `${(code.v!.length - 2) / 2} bytes of code` : "NO CODE at this address")}`, has || code.e ? undefined : `redeploy: npm run phylax -- deploy --only ${shortName(n)} --force`);
  }

  for (const n of names) {
    console.log(c.b(`\nidentity ${n}`));
    if (!hasIdentity(n)) {
      line(BAD, "not found in the keychain (or PHYLAX_MNEMONIC_<NAME>)", `npm run phylax -- keys new ${n}`);
      continue;
    }
    const id = await loadIdentity(n);
    line(OK, `${id.evm}  ${id.cosmos}`);
    if (rest.e) {
      line(WARN, "REST down: chain state not checked");
      continue;
    }
    const [bal, pq, kem, w] = await Promise.all([
      probe(() => balanceUqor(id.cosmos)),
      probe(() => pqStatus(id.cosmos)),
      probe(() => kemStatus(id.cosmos)),
      probe(() => windowStatus(id.cosmos)),
    ]);
    const funded = (bal.v ?? 0n) > 0n;
    line(bal.e ? BAD : funded ? OK : BAD, `balance ${bal.e ?? formatQor(bal.v!)}`, funded || bal.e ? undefined : n === "owner" ? `faucet: ${NETWORK.faucet}` : `npm run phylax -- fund owner ${n} 5`);
    if (pq.e) line(BAD, `ML-DSA-87: ${pq.e}`);
    else if (!pq.v!.registered) line(BAD, "ML-DSA-87 key not registered", funded ? `npm run phylax -- register ${n}` : "fund it first, then: npm run phylax -- register " + n);
    else if (pq.v!.possessionProven === false) line(BAD, "ML-DSA-87 key registered WITHOUT proof of possession (PqGuard contracts refuse it)", "rotate/migrate the key with a proof");
    else line(OK, `ML-DSA-87 key registered${pq.v!.possessionProven ? ", possession proven" : ""}`);
    if (kem.e) line(BAD, `ML-KEM-1024: ${kem.e}`);
    else if (!kem.v!.registered) line(BAD, "ML-KEM-1024 key not registered", `npm run phylax -- register ${n}`);
    else {
      const idx = await probe(() => currentSealIndex(id));
      line(idx.e ? BAD : OK, `ML-KEM-1024 key registered at block ${kem.v!.registeredHeight}${idx.e ? `: ${idx.e}` : `, key index #${idx.v}`}`);
    }
    if (w.e) line(BAD, `EVM window: ${w.e}`);
    else {
      const problem = checkWindow(w.v!, { needTxs: 1 }, id.cosmos, n);
      const scope = w.v!.allowedTargets.length ? `, targets ${w.v!.allowedTargets.map(contractLabel).join(",")}` : ", unscoped";
      if (!problem) line(OK, `EVM window live: ${w.v!.remainingTxs} txs, ${w.v!.remainingBlocks} blocks, ${formatQor(w.v!.remainingValue)}${scope}`);
      else line(WARN, `EVM window: ${problem.message.replace(/\. open .*$/, "")}`, `only needed for EVM txs: npm run phylax -- window ${n} --txs 5 [--targets …]`);
    }
  }
  console.log(problems ? `\n${c.r(`${problems} problem${problems === 1 ? "" : "s"}`)} (✗ above, with fixes)` : `\n${c.g("all checks passed")}`);
  if (problems) process.exitCode = 1;
}

function shortName(n: ContractName): string {
  const m: Partial<Record<ContractName, string>> = { PhylaxMailbox: "mailbox", KeyRegistry: "keys", PhylaxToken: "token", InvoiceBook: "invoices", CrossVmReceipts: "crossvm", WardenFactory: "factory", WardenAccount: "warden", PhylaxVault: "vault", PqMultisig: "multisig" };
  return m[n] ?? n;
}

function contractLabel(addr: string): string {
  const names: ContractName[] = ["PhylaxMailbox", "KeyRegistry", "WardenAccount", "WardenFactory", "PhylaxVault", "PqMultisig", "InvoiceBook", "CrossVmReceipts", "PhylaxToken"];
  const hit = names.find((n) => deployment(n).address.toLowerCase() === addr.toLowerCase());
  return hit ? shortName(hit) : addr;
}

function namedContract(t: string): string {
  const map: Record<string, ContractName> = { warden: "WardenAccount", vault: "PhylaxVault", mailbox: "PhylaxMailbox", keys: "KeyRegistry", invoices: "InvoiceBook", crossvm: "CrossVmReceipts", token: "PhylaxToken", factory: "WardenFactory", multisig: "PqMultisig",
    stream: "PqStream", escrow: "PqEscrow", notary: "PqNotary", timelock: "PqTimelock", recovery: "PqRecovery" };
  if (map[t]) {
    const d = deployment(map[t]);
    if (!d.address) throw new Error(`${map[t]} is not deployed yet`);
    return d.address;
  }
  if (!/^0x[0-9a-fA-F]{40}$/.test(t)) throw new Error(`target must be a contract name (${Object.keys(map).join(", ")}) or a 0x address (got ${t})`);
  return t;
}

function resultLine(r: { hash: string; hybridVerified?: boolean }) {
  return `${r.hybridVerified ? c.g("hybrid ML-DSA-87 verified ") : ""}${txLink(r.hash)}`;
}

function need(v: string | undefined, usage: string): string {
  if (!v) throw new Error(`usage: phylax ${usage}`);
  return v;
}

const [cmd, ...args] = process.argv.slice(2);
if (!cmd || !cmds[cmd]) {
  console.log(readFileSync(new URL(import.meta.url), "utf8").split("\n").slice(1, 13).map((l) => l.replace(/^ \* ?/, "")).join("\n"));
  process.exit(cmd ? 1 : 0);
}
cmds[cmd](args).catch((e) => fail(explain(e)));
