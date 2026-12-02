/**
 * Phylax Vault: an EVM vault where every sensitive action needs an ML-DSA-87 approval.
 *
 *   npm run vault -- status
 *   npm run vault -- deposit <QOR> [--from owner]
 *   npm run vault -- withdraw <to> <QOR>              classical ECDSA withdrawal by the owner (only up to the threshold)
 *   npm run vault -- withdraw-pq <to> <QOR>           guardian's ML-DSA-87 approval, verified on chain by pqcVerify (then shows a replay is refused)
 *   npm run vault -- attack <to> <QOR>                attacker with the owner's ECDSA key, forged ML-DSA-87 approval (simulated)
 *   npm run vault -- tamper <to> <QOR>                a genuine approval with one bit flipped (simulated)
 *   npm run vault -- propose-guardian <name|0x…>      start a time-locked guardian rotation (PQ-approved)
 *   npm run vault -- cancel-guardian                  cancel it (PQ-approved)
 *   npm run vault -- activate-guardian                finalise it after the timelock (anyone)
 *   npm run vault -- set-params <thresholdQOR> <timelockSeconds>
 *   npm run vault -- events
 *
 * v2 (classical daily limit, emergency freeze, time-locked queue, ERC-20, owner rotation):
 *   npm run vault -- owner-freeze                     owner freezes the classical paths INSTANTLY with ECDSA (safe: it only removes power)
 *   npm run vault -- freeze                           guardian freezes (ML-DSA-87 approved)
 *   npm run vault -- unfreeze                         guardian re-opens the classical paths (always ML-DSA-87 approved)
 *   npm run vault -- set-classical-limit <QOR>        classical daily cap for the owner (PQ-approved)
 *   npm run vault -- set-instant-limit <QOR>          largest instant PQ withdrawal; above it, use the queue (PQ-approved)
 *   npm run vault -- queue <to> <QOR>                 queue a large withdrawal, executable by anyone after the timelock (PQ-approved)
 *   npm run vault -- execute-queued <id>              pay a queued withdrawal once its timelock passed (anyone)
 *   npm run vault -- cancel-queued <id>               cancel a pending queued withdrawal (PQ-approved)
 *   npm run vault -- list-queued
 *   npm run vault -- token-deposit <amount> [--token 0x…] [--from owner]   approve + depositToken (default token: PhylaxToken)
 *   npm run vault -- token-withdraw <to> <amount> [--token 0x…]            classical, owner, ≤ per-token threshold
 *   npm run vault -- token-withdraw-pq <to> <amount> [--token 0x…]         PQ-approved; queued above the token's instant limit
 *   npm run vault -- set-token-instant-limit <amount|unlimited> [--token 0x…] PQ: largest instant token withdrawal (default 0)
 *   npm run vault -- set-token-threshold <amount> [--token 0x…]            classical per-tx threshold of a token (PQ-approved)
 *   npm run vault -- set-owner <name|0x…>             guardian replaces a compromised ECDSA owner (PQ-approved)
 */
import { readFileSync } from "node:fs";
import { encodeAbiParameters, formatEther, formatUnits, parseEther, parseUnits, type Hex } from "viem";
import { generatePqcKeypair } from "@qorechain/sdk";
import {
  ACTIONS,
  PhylaxTokenAbi as erc20,
  PhylaxVaultAbi as abi,
  action,
  approve,
  contractAddress,
  deployment,
  explain,
  forge,
  getLogsChunked,
  publicClient,
  tamper,
  txLink,
  weiToQor,
  write,
} from "@phylax/core";
import { c, fail, flags, loadIdentity, resolveAddress } from "@phylax/core/node";

const vault = () => contractAddress("PhylaxVault");
const read = <T>(functionName: string, args: unknown[] = []) => publicClient().readContract({ address: vault(), abi, functionName, args } as never) as Promise<T>;

async function guardianIdentityFor(addr: Hex) {
  for (const n of ["owner", "bob", "agent", "eve"]) {
    try {
      const id = await loadIdentity(n);
      if (id.evm.toLowerCase() === addr.toLowerCase()) return id;
    } catch {
      /* not present */
    }
  }
  throw new Error(`no local identity holds the guardian key ${addr}`);
}

const withdrawArgs = (to: Hex, amount: bigint) => encodeAbiParameters([{ type: "address" }, { type: "uint256" }], [to, amount]);

/** v2 action ids ("vault.<name>"), computed locally: core's ACTIONS only lists the v1 ones. */
const V2 = {
  setClassicalLimit: action("vault.setClassicalLimit"),
  freeze: action("vault.freeze"),
  unfreeze: action("vault.unfreeze"),
  queueWithdrawal: action("vault.queueWithdrawal"),
  cancelQueued: action("vault.cancelQueued"),
  setInstantPqLimit: action("vault.setInstantPqLimit"),
  withdrawToken: action("vault.withdrawToken"),
  setTokenThreshold: action("vault.setTokenThreshold"),
  setOwner: action("vault.setOwner"),
  queueTokenWithdrawal: action("vault.queueTokenWithdrawal"),
  setTokenInstantPqLimit: action("vault.setTokenInstantPqLimit"),
} as const;

const enc = (types: string[], values: unknown[]) => encodeAbiParameters(types.map((type) => ({ type })), values as never) as Hex;
const MAX = 2n ** 256n - 1n;
const STATUS = ["none", "pending", "executed", "cancelled"] as const;
const fmtLimit = (v: bigint, f: (x: bigint) => string) => (v === MAX ? "unlimited" : f(v));

/**
 * Have the current guardian approve `actionId` over `args` with ML-DSA-87, then
 * submit `functionName(...fnArgs, deadline, signature)` from the owner's account
 * (anyone may submit; the approval is what authorises it).
 */
async function guardianCall(actionId: Hex, args: Hex, functionName: string, fnArgs: unknown[]) {
  const owner = await loadIdentity("owner");
  const guardian = await guardianIdentityFor(await read<Hex>("guardian"));
  const ap = await approve(guardian, vault(), abi, actionId, args);
  console.log(c.d(`guardian ${guardian.name} signed with ML-DSA-87 (nonce ${ap.nonce}, local message = on-chain pqMessage)`));
  return write(owner, { address: vault(), abi, functionName, args: [...fnArgs, ap.deadline, ap.signature], gas: 2_000_000n });
}

/** The ERC-20 to use: --token, else the deployed PhylaxToken. */
async function tokenInfo(f: Record<string, string>) {
  const address = (f.token ?? contractAddress("PhylaxToken")) as Hex;
  const pub = publicClient();
  const [decimals, symbol] = await Promise.all([
    pub.readContract({ address, abi: erc20, functionName: "decimals" }).catch(() => 18) as Promise<number>,
    pub.readContract({ address, abi: erc20, functionName: "symbol" }).catch(() => "TOKEN") as Promise<string>,
  ]);
  return { address, decimals: Number(decimals), symbol, fmt: (v: bigint) => `${formatUnits(v, Number(decimals))} ${symbol}` };
}

async function v2State() {
  try {
    const [usage, frozen, instant, count] = await Promise.all([
      read<readonly [bigint, bigint, bigint]>("classicalUsage"),
      read<boolean>("frozen"),
      read<bigint>("instantPqLimit"),
      read<bigint>("queuedCount"),
    ]);
    return { spent: usage[0], dailyLimit: usage[1], windowEnds: usage[2], frozen, instant, count };
  } catch {
    return null; // a v1 vault
  }
}

async function queuedList(count: bigint) {
  const out: { id: bigint; to: Hex; amount: bigint; eta: bigint; status: number }[] = [];
  for (let id = 1n; id <= count; id++) {
    const [to, amount, eta, status] = await read<readonly [Hex, bigint, bigint, number]>("queued", [id]);
    out.push({ id, to, amount, eta, status });
  }
  return out;
}

async function simulate(label: string, fnArgs: unknown[]) {
  const owner = await loadIdentity("owner");
  try {
    await publicClient().simulateContract({ account: owner.evm, address: vault(), abi, functionName: "withdrawPq", args: fnArgs as never });
    console.log(c.r(`${label}: unexpected — the vault would pay`));
    process.exitCode = 1;
  } catch (e) {
    console.log(`${label}: ${c.g("BLOCKED")} ${explain(e, abi)}`);
  }
}

const cmds: Record<string, (args: string[]) => Promise<void>> = {
  async status() {
    const [bal, owner, guardian, threshold, timelock, pending, eta] = await Promise.all([
      publicClient().getBalance({ address: vault() }),
      read<Hex>("owner"),
      read<Hex>("guardian"),
      read<bigint>("threshold"),
      read<bigint>("timelock"),
      read<Hex>("pendingGuardian"),
      read<bigint>("pendingGuardianEta"),
    ]);
    const n = await read<bigint>("pqNonce", [guardian]);
    console.log(`PhylaxVault ${vault()}  ${weiToQor(bal)}`);
    console.log(`  owner      ${owner}  (ECDSA: may withdraw ≤ ${weiToQor(threshold)} alone)`);
    console.log(`  guardian   ${guardian}  (ML-DSA-87: approves everything else; ${n} approvals used)`);
    console.log(`  timelock   ${timelock} s for guardian rotation`);
    if (pending !== "0x0000000000000000000000000000000000000000") console.log(`  pending    ${pending}, active from ${new Date(Number(eta) * 1000).toISOString()}`);
    const v2 = await v2State();
    if (!v2) {
      console.log(c.d("  (v1 vault: no daily limit, freeze, queue or token support)"));
      return;
    }
    console.log(`  frozen     ${v2.frozen ? c.r("YES: classical paths closed, PQ paths open") : c.g("no")}`);
    const ends = v2.windowEnds ? `, window ends ${new Date(Number(v2.windowEnds) * 1000).toISOString()}` : "";
    console.log(`  classical  ${weiToQor(v2.spent)} of ${fmtLimit(v2.dailyLimit, weiToQor)} used today${ends}`);
    console.log(`  instant PQ ${fmtLimit(v2.instant, weiToQor)} max; above it, queue (timelock ${timelock} s)`);
    const pendingQ = (await queuedList(v2.count)).filter((q) => q.status === 1);
    console.log(`  queue      ${v2.count} queued, ${pendingQ.length} pending`);
    for (const q of pendingQ) console.log(`    #${q.id} ${weiToQor(q.amount)} → ${q.to}, executable ${new Date(Number(q.eta) * 1000).toISOString()}`);
    try {
      const t = await tokenInfo({});
      const [bal, thr, usage] = await Promise.all([
        publicClient().readContract({ address: t.address, abi: erc20, functionName: "balanceOf", args: [vault()] }) as Promise<bigint>,
        read<bigint>("tokenThreshold", [t.address]),
        read<readonly [bigint, bigint, bigint]>("tokenUsage", [t.address]),
      ]);
      console.log(`  ${t.symbol.padEnd(10)} ${t.fmt(bal)}  (classical ≤ ${t.fmt(thr)}/tx, ${t.fmt(usage[0])} of ${t.fmt(usage[1])} used today)`);
    } catch {
      /* PhylaxToken not deployed */
    }
  },

  async deposit([qor, ...rest]) {
    const f = flags(rest);
    const from = await loadIdentity(f.from ?? "owner");
    const r = await write(from, { address: vault(), abi, functionName: "deposit", args: [], value: parseEther(qor ?? "1"), gas: 100_000n });
    console.log(`deposited ${qor ?? 1} QOR  ${txLink(r.hash)}`);
  },

  async withdraw([to, qor]) {
    const owner = await loadIdentity("owner");
    const dest = (await resolveAddress(to ?? "bob", "0x")) as Hex;
    const amount = parseEther(qor ?? "0.05");
    try {
      const r = await write(owner, { address: vault(), abi, functionName: "withdraw", args: [dest, amount], gas: 200_000n });
      console.log(`${c.g("WITHDRAWN")} ${formatEther(amount)} QOR with the owner's ECDSA key alone (≤ threshold)  ${txLink(r.hash)}`);
    } catch (e) {
      console.log(`classical ECDSA-only withdrawal of ${formatEther(amount)} QOR: ${c.r("REFUSED")} ${explain(e, abi)}`);
      process.exitCode = 1;
    }
  },

  async "withdraw-pq"([to, qor]) {
    const owner = await loadIdentity("owner");
    const guardian = await guardianIdentityFor(await read<Hex>("guardian"));
    const dest = (await resolveAddress(to ?? "bob", "0x")) as Hex;
    const amount = parseEther(qor ?? "0.5");
    const ap = await approve(guardian, vault(), abi, ACTIONS.vault.withdraw, withdrawArgs(dest, amount));
    console.log(`guardian ${guardian.name} signs: message ${(ap.message.length - 2) / 2} bytes, ML-DSA-87 signature ${(ap.signature.length - 2) / 2} bytes, nonce ${ap.nonce}, local message = on-chain pqMessage`);
    const r = await write(owner, { address: vault(), abi, functionName: "withdrawPq", args: [dest, amount, ap.deadline, ap.signature], gas: 2_000_000n });
    console.log(`${c.g("WITHDRAWN")} ${formatEther(amount)} QOR to ${dest} (pqcVerify: valid)  gas ${r.receipt.gasUsed}  ${txLink(r.hash)}`);
    // Show the same approval cannot be reused.
    await simulate("replaying the same approval", [dest, amount, ap.deadline, ap.signature]);
  },

  async attack([to, qor]) {
    const guardian = await guardianIdentityFor(await read<Hex>("guardian"));
    const dest = (await resolveAddress(to ?? "eve", "0x")) as Hex;
    const amount = parseEther(qor ?? "0.5");
    const ap = await approve(guardian, vault(), abi, ACTIONS.vault.withdraw, withdrawArgs(dest, amount));
    const forged = forge(ap.message, generatePqcKeypair().secretKey);
    console.log(`attacker has the owner's ECDSA key and signs the exact message with its own ML-DSA-87 key`);
    await simulate("forged approval", [dest, amount, ap.deadline, forged]);
  },

  async tamper([to, qor]) {
    const guardian = await guardianIdentityFor(await read<Hex>("guardian"));
    const dest = (await resolveAddress(to ?? "bob", "0x")) as Hex;
    const amount = parseEther(qor ?? "0.5");
    const ap = await approve(guardian, vault(), abi, ACTIONS.vault.withdraw, withdrawArgs(dest, amount));
    await simulate("genuine approval, one bit flipped", [dest, amount, ap.deadline, tamper(ap.signature)]);
    await simulate("genuine approval, recipient swapped to eve", [(await resolveAddress("eve", "0x")) as Hex, amount, ap.deadline, ap.signature]);
    await simulate("genuine approval, amount raised ×10", [dest, amount * 10n, ap.deadline, ap.signature]);
  },

  async "propose-guardian"([who]) {
    const owner = await loadIdentity("owner");
    const guardian = await guardianIdentityFor(await read<Hex>("guardian"));
    const next = (await resolveAddress(who ?? "bob", "0x")) as Hex;
    const ap = await approve(guardian, vault(), abi, ACTIONS.vault.proposeGuardian, encodeAbiParameters([{ type: "address" }], [next]));
    const r = await write(owner, { address: vault(), abi, functionName: "proposeGuardian", args: [next, ap.deadline, ap.signature], gas: 2_000_000n });
    console.log(`guardian rotation to ${next} proposed (PQ-approved), active after the timelock  ${txLink(r.hash)}`);
  },

  async "cancel-guardian"() {
    const owner = await loadIdentity("owner");
    const guardian = await guardianIdentityFor(await read<Hex>("guardian"));
    const pending = await read<Hex>("pendingGuardian");
    const ap = await approve(guardian, vault(), abi, ACTIONS.vault.cancelGuardian, encodeAbiParameters([{ type: "address" }], [pending]));
    const r = await write(owner, { address: vault(), abi, functionName: "cancelGuardian", args: [ap.deadline, ap.signature], gas: 2_000_000n });
    console.log(`rotation cancelled  ${txLink(r.hash)}`);
  },

  async "activate-guardian"() {
    const owner = await loadIdentity("owner");
    try {
      const r = await write(owner, { address: vault(), abi, functionName: "activateGuardian", args: [], gas: 200_000n });
      console.log(`${c.g("new guardian active")}  ${txLink(r.hash)}`);
    } catch (e) {
      console.log(`${c.r("not yet")}: ${explain(e, abi)}`);
    }
  },

  async "set-params"([thr, tl]) {
    const owner = await loadIdentity("owner");
    const guardian = await guardianIdentityFor(await read<Hex>("guardian"));
    const threshold = parseEther(thr ?? "0.1");
    const timelock = BigInt(tl ?? 120);
    const ap = await approve(guardian, vault(), abi, ACTIONS.vault.setParams, encodeAbiParameters([{ type: "uint256" }, { type: "uint64" }], [threshold, timelock]));
    const r = await write(owner, { address: vault(), abi, functionName: "setParams", args: [threshold, timelock, ap.deadline, ap.signature], gas: 2_000_000n });
    console.log(`params set: threshold ${weiToQor(threshold)}, timelock ${timelock} s  ${txLink(r.hash)}`);
  },

  // ------------------------------------------------------------------ v2

  async "owner-freeze"() {
    const owner = await loadIdentity("owner");
    const r = await write(owner, { address: vault(), abi, functionName: "ownerFreeze", args: [], gas: 200_000n });
    console.log(`${c.y("FROZEN")} by the owner's ECDSA key: classical withdrawals closed until the guardian unfreezes with ML-DSA-87  ${txLink(r.hash)}`);
  },

  async freeze() {
    const r = await guardianCall(V2.freeze, "0x", "freeze", []);
    console.log(`${c.y("FROZEN")} by the guardian (ML-DSA-87 approved)  ${txLink(r.hash)}`);
  },

  async unfreeze() {
    const r = await guardianCall(V2.unfreeze, "0x", "unfreeze", []);
    console.log(`${c.g("UNFROZEN")} (ML-DSA-87 approved): classical paths open again  ${txLink(r.hash)}`);
  },

  async "set-classical-limit"([qor]) {
    const limit = parseEther(qor ?? "1");
    const r = await guardianCall(V2.setClassicalLimit, enc(["uint256"], [limit]), "setClassicalLimit", [limit]);
    console.log(`classical daily limit set to ${weiToQor(limit)}  ${txLink(r.hash)}`);
  },

  async "set-instant-limit"([qor]) {
    const limit = qor === "max" || qor === undefined ? MAX : parseEther(qor);
    const r = await guardianCall(V2.setInstantPqLimit, enc(["uint256"], [limit]), "setInstantPqLimit", [limit]);
    console.log(`instant PQ limit set to ${fmtLimit(limit, weiToQor)}  ${txLink(r.hash)}`);
  },

  async queue([to, qor]) {
    const dest = (await resolveAddress(to ?? "bob", "0x")) as Hex;
    const amount = parseEther(qor ?? "1");
    const r = await guardianCall(V2.queueWithdrawal, withdrawArgs(dest, amount), "queueWithdrawal", [dest, amount]);
    const tl = await read<bigint>("timelock");
    console.log(`queued #${await read<bigint>("queuedCount")}: ${weiToQor(amount)} → ${dest}, executable in ${tl} s  ${txLink(r.hash)}`);
  },

  async "execute-queued"([id]) {
    const owner = await loadIdentity("owner");
    try {
      const r = await write(owner, { address: vault(), abi, functionName: "executeQueued", args: [BigInt(id ?? 1)], gas: 300_000n });
      console.log(`${c.g("PAID")} queued withdrawal #${id ?? 1}  ${txLink(r.hash)}`);
    } catch (e) {
      console.log(`${c.r("not executable")}: ${explain(e, abi)}`);
      process.exitCode = 1;
    }
  },

  async "cancel-queued"([id]) {
    const qid = BigInt(id ?? 1);
    const r = await guardianCall(V2.cancelQueued, enc(["uint256"], [qid]), "cancelQueued", [qid]);
    console.log(`queued withdrawal #${qid} cancelled (ML-DSA-87 approved)  ${txLink(r.hash)}`);
  },

  async "list-queued"() {
    const now = BigInt(Math.floor(Date.now() / 1000));
    const list = await queuedList(await read<bigint>("queuedCount"));
    if (!list.length) console.log("no queued withdrawals");
    for (const q of list) {
      const st = STATUS[q.status] ?? String(q.status);
      const when = q.status === 1 ? (q.eta <= now ? c.g("ready") : `in ${q.eta - now} s`) : "";
      console.log(`#${String(q.id).padEnd(4)} ${st.padEnd(10)} ${weiToQor(q.amount).padEnd(16)} → ${q.to}  ${when}`);
    }
  },

  async "token-deposit"([amt, ...rest]) {
    const f = flags(rest);
    const from = await loadIdentity(f.from ?? "owner");
    const t = await tokenInfo(f);
    const amount = parseUnits(amt ?? "100", t.decimals);
    const a = await write(from, { address: t.address, abi: erc20, functionName: "approve", args: [vault(), amount], gas: 100_000n });
    console.log(c.d(`approved ${t.fmt(amount)}  ${txLink(a.hash)}`));
    const r = await write(from, { address: vault(), abi, functionName: "depositToken", args: [t.address, amount], gas: 200_000n });
    console.log(`deposited ${t.fmt(amount)} into the vault  ${txLink(r.hash)}`);
  },

  async "token-withdraw"([to, amt, ...rest]) {
    const owner = await loadIdentity("owner");
    const t = await tokenInfo(flags(rest));
    const dest = (await resolveAddress(to ?? "bob", "0x")) as Hex;
    const amount = parseUnits(amt ?? "10", t.decimals);
    try {
      const r = await write(owner, { address: vault(), abi, functionName: "withdrawToken", args: [t.address, dest, amount], gas: 200_000n });
      console.log(`${c.g("WITHDRAWN")} ${t.fmt(amount)} with the owner's ECDSA key alone  ${txLink(r.hash)}`);
    } catch (e) {
      console.log(`classical token withdrawal of ${t.fmt(amount)}: ${c.r("REFUSED")} ${explain(e, abi)}`);
      process.exitCode = 1;
    }
  },

  async "token-withdraw-pq"([to, amt, ...rest]) {
    const t = await tokenInfo(flags(rest));
    const dest = (await resolveAddress(to ?? "bob", "0x")) as Hex;
    const amount = parseUnits(amt ?? "100", t.decimals);
    const args = enc(["address", "address", "uint256"], [t.address, dest, amount]);
    // Above the token's instant limit (0 by default) a PQ withdrawal must wait in the time-locked queue.
    const limit = await read<bigint>("tokenInstantPqLimit", [t.address]);
    if (amount > limit) {
      const r = await guardianCall(V2.queueTokenWithdrawal, args, "queueTokenWithdrawal", [t.address, dest, amount]);
      console.log(`${c.y("QUEUED")} ${t.fmt(amount)} → ${dest} (above the instant limit ${fmtLimit(limit, t.fmt)}); run  npm run vault -- execute-queued <id>  after the timelock  ${txLink(r.hash)}`);
      return;
    }
    const r = await guardianCall(V2.withdrawToken, args, "withdrawTokenPq", [t.address, dest, amount]);
    console.log(`${c.g("WITHDRAWN")} ${t.fmt(amount)} → ${dest} (ML-DSA-87 approved)  ${txLink(r.hash)}`);
  },

  async "set-token-instant-limit"([amt, ...rest]) {
    const t = await tokenInfo(flags(rest));
    const limit = amt === "unlimited" ? MAX : parseUnits(amt ?? "0", t.decimals);
    const r = await guardianCall(V2.setTokenInstantPqLimit, enc(["address", "uint256"], [t.address, limit]), "setTokenInstantPqLimit", [t.address, limit]);
    console.log(`${c.g("SET")} instant PQ limit for ${t.symbol}: ${fmtLimit(limit, t.fmt)}  ${txLink(r.hash)}`);
  },

  async "set-token-threshold"([amt, ...rest]) {
    const t = await tokenInfo(flags(rest));
    const amount = parseUnits(amt ?? "10", t.decimals);
    const r = await guardianCall(V2.setTokenThreshold, enc(["address", "uint256"], [t.address, amount]), "setTokenThreshold", [t.address, amount]);
    console.log(`classical threshold of ${t.symbol} set to ${t.fmt(amount)}/tx (daily cap ×10)  ${txLink(r.hash)}`);
  },

  async "set-owner"([who]) {
    const next = (await resolveAddress(who ?? "bob", "0x")) as Hex;
    const r = await guardianCall(V2.setOwner, enc(["address"], [next]), "setOwner", [next]);
    console.log(`owner replaced by ${next} (ML-DSA-87 approved): the old ECDSA key lost every classical power  ${txLink(r.hash)}`);
  },

  async events() {
    const pub = publicClient();
    const logs = await getLogsChunked((from, to) => pub.getContractEvents({ address: vault(), abi, fromBlock: from, toBlock: to }), BigInt(deployment("PhylaxVault").block));
    for (const l of logs) {
      const a = l.args as Record<string, unknown>;
      const detail = Object.entries(a).map(([k, v]) => `${k}=${typeof v === "bigint" ? (!l.eventName.startsWith("Token") && ["amount", "threshold", "dailyLimit", "limit"].includes(k) ? fmtLimit(v, weiToQor) : v.toString()) : String(v)}`).join(" ");
      console.log(`${String(l.blockNumber).padStart(9)}  ${c.b(l.eventName.padEnd(18))} ${detail}`);
    }
  },
};

const [cmd, ...args] = process.argv.slice(2);
if (!cmd || !cmds[cmd]) {
  const src = readFileSync(new URL(import.meta.url), "utf8").split("\n");
  console.log(src.slice(1, src.indexOf(" */")).map((l) => l.replace(/^ \* ?/, "")).join("\n"));
  process.exit(cmd ? 1 : 0);
}
cmds[cmd](args).catch((e) => fail(explain(e, abi)));
