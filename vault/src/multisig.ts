/**
 * Phylax PqMultisig: an M-of-N treasury, every call approved by M ML-DSA-87 signatures.
 *
 *   npm run multisig -- status
 *   npm run multisig -- pay <to> <QOR> --signers owner,bob      M guardians sign, anyone submits
 *   npm run multisig -- attack <to> <QOR>                       one real signature + one forged (simulated)
 *   npm run multisig -- add-guardian <name|0x…> <newThreshold> --signers owner,bob
 */
import { readFileSync } from "node:fs";
import { encodeFunctionData, formatEther, parseEther, type Hex } from "viem";
import { generatePqcKeypair, pqcSign } from "@qorechain/sdk";
import { PqMultisigAbi as abi, contractAddress, explain, msigApprove, msigExecute, publicClient, txLink, weiToQor } from "@phylax/core";
import { c, fail, flags, loadIdentity, resolveAddress } from "@phylax/core/node";

const wallet = () => contractAddress("PqMultisig");
const read = <T>(functionName: string, args: unknown[] = []) => publicClient().readContract({ address: wallet(), abi, functionName, args } as never) as Promise<T>;
const signersFrom = async (f: Record<string, string>) => Promise.all((f.signers ?? "owner,bob").split(",").map((n) => loadIdentity(n)));

const cmds: Record<string, (args: string[]) => Promise<void>> = {
  async status() {
    const [bal, gs, t, n] = await Promise.all([publicClient().getBalance({ address: wallet() }), read<Hex[]>("guardians"), read<bigint>("threshold"), read<bigint>("nonce")]);
    console.log(`PqMultisig ${wallet()}  ${weiToQor(bal)}  ${t}-of-${gs.length}, ${n} executed`);
    for (const g of gs) console.log(`  guardian ${g}`);
  },
  async pay([to, qor, ...rest]) {
    const f = flags(rest);
    const dest = (await resolveAddress(to ?? "bob", "0x")) as Hex;
    const signers = await signersFrom(f);
    const value = parseEther(qor ?? "0.1");
    const p = await msigApprove(wallet(), { to: dest, value }, signers);
    console.log(`${signers.map((s) => s.name).join(" + ")} sign ${(p.message.length - 2) / 2} bytes with ML-DSA-87 (${p.sigs.length} × ${(p.sigs[0].length - 2) / 2} B)`);
    const r = await msigExecute(signers[0], wallet(), p);
    console.log(`${c.g("EXECUTED")} ${formatEther(value)} QOR to ${dest} (each signature checked by pqcVerify)  ${txLink(r.hash)}`);
  },
  async attack([to, qor]) {
    const dest = (await resolveAddress(to ?? "eve", "0x")) as Hex;
    const owner = await loadIdentity("owner");
    const p = await msigApprove(wallet(), { to: dest, value: parseEther(qor ?? "0.1") }, [owner]);
    const gs = await read<Hex[]>("guardians");
    const other = gs.find((g) => g.toLowerCase() !== owner.evm.toLowerCase())!;
    const forged = pqcSign(generatePqcKeypair().secretKey, Buffer.from(p.message.slice(2), "hex"));
    const pairs = [
      [owner.evm, p.sigs[0]],
      [other, `0x${Buffer.from(forged).toString("hex")}`],
    ].sort((a, b) => (BigInt(a[0]) < BigInt(b[0]) ? -1 : 1)) as [Hex, Hex][];
    try {
      await publicClient().simulateContract({ account: owner.evm, address: wallet(), abi, functionName: "execute", args: [p.to, p.value, p.data, p.deadline, pairs.map((x) => x[0]), pairs.map((x) => x[1])] });
      console.log(c.r("unexpected: would execute"));
    } catch (e) {
      console.log(`one genuine + one forged guardian signature: ${c.g("BLOCKED")} ${explain(e, abi)}`);
    }
  },
  async "add-guardian"([who, newThreshold, ...rest]) {
    const f = flags(rest);
    const g = (await resolveAddress(who, "0x")) as Hex;
    const signers = await signersFrom(f);
    const data = encodeFunctionData({ abi, functionName: "addGuardian", args: [g, BigInt(newThreshold ?? 2)] });
    const p = await msigApprove(wallet(), { to: wallet(), value: 0n, data }, signers);
    const r = await msigExecute(signers[0], wallet(), p);
    console.log(`guardian ${g} added, threshold ${newThreshold}  ${txLink(r.hash)}`);
  },
};

const [cmd, ...args] = process.argv.slice(2);
if (!cmd || !cmds[cmd]) {
  console.log(readFileSync(new URL(import.meta.url), "utf8").split("\n").slice(1, 8).map((l) => l.replace(/^ \* ?/, "")).join("\n"));
  process.exit(cmd ? 1 : 0);
}
cmds[cmd](args).catch((e) => fail(explain(e, abi)));
