/**
 * Cross-VM on the testnet: one EVM transaction pays a vendor AND writes a receipt
 * into the governance-approved QoreChain Native (CosmWasm) contract through the
 * CrossVM bridge precompile 0x…0901. If either side fails, neither happens.
 *
 *   npx tsx scripts/crossvm-demo.ts [vendor 0x… (default: bob)] [QOR (default 0.01)]
 *
 * Needs the "owner" identity with an EVM window that admits CrossVmReceipts
 * (bash scripts/testnet-demo.sh crossvm opens one).
 */
import { parseEther, parseEventLogs, type Hex } from "viem";
import { CrossVmReceiptsAbi, NATIVE_RECEIPTS, contractAddress, explain, publicClient, txLink, weiToQor, write } from "@phylax/core";
import { c, loadIdentity, resolveAddress } from "@phylax/core/node";

async function main() {
  const [vendorArg, qorArg] = process.argv.slice(2);
  const owner = await loadIdentity("owner");
  const vendor = (await resolveAddress(vendorArg ?? "bob", "0x")) as Hex;
  const value = parseEther(qorArg ?? "0.01");
  const router = contractAddress("CrossVmReceipts");
  const invoiceId = `XVM-${Date.now().toString(36).toUpperCase()}`;

  const payload = (await publicClient().readContract({ address: router, abi: CrossVmReceiptsAbi, functionName: "payloadFor", args: [vendor, value, invoiceId] })) as Hex;
  console.log(`EVM contract   ${router}`);
  console.log(`Native target  ${NATIVE_RECEIPTS} (governance-approved CosmWasm contract)`);
  console.log(`Native message ${Buffer.from(payload.slice(2), "hex").toString("utf8")}`);

  const r = await write(owner, { address: router, abi: CrossVmReceiptsAbi, functionName: "pay", args: [vendor, invoiceId], value, gas: 1_500_000n });
  const ev = parseEventLogs({ abi: CrossVmReceiptsAbi, logs: r.receipt.logs });
  console.log(`${c.g("PAID + RECEIPT")} ${weiToQor(value)} to ${vendor}, invoice ${invoiceId}, in one transaction  ${txLink(r.hash)}`);
  for (const e of ev) {
    const a = e.args as { nativeReply?: Hex };
    if (a.nativeReply) console.log(`  Native contract replied: ${Buffer.from(a.nativeReply.slice(2), "hex").toString("utf8")}`);
  }
}

main().catch((e) => {
  console.error(c.r(`error: ${explain(e)}`));
  process.exitCode = 1;
});
