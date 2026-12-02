/**
 * The Pro contracts on the testnet, with real ML-DSA-87 signatures checked by the
 * chain's pqcVerify (the Foundry and anvil tests use a mock precompile).
 *
 *   npx tsx scripts/pro-demo.ts        (run by: bash scripts/testnet-demo.sh pro)
 *
 * Needs the owner, bob and agent identities with registered ML-DSA-87 keys, and
 * EVM windows scoped to the five contracts (the demo script opens them).
 * Every PQ step also tries a forged signature first and shows the refusal.
 */
import { generatePqcKeypair } from "@qorechain/sdk";
import { keccak256, parseEther, parseEventLogs, toHex, type Abi, type Hex } from "viem";
import {
  PqEscrowAbi,
  PqNotaryAbi,
  PqRecoveryAbi,
  PqStreamAbi,
  PqTimelockAbi,
  approve,
  contractAddress,
  explain,
  forge,
  publicClient,
  txLink,
  write,
  type Identity,
} from "@phylax/core";
import { c, loadIdentity } from "@phylax/core/node";
import { EXT_ACTIONS, EXT_ARGS, docHash, hashOperation, schemaId } from "../tools/src/ext.ts";

const pub = publicClient();
const now = async () => (await pub.getBlock()).timestamp;
const step = (s: string) => console.log(`\n${c.b(s)}`);
const done = (what: string, hash: string) => console.log(`  ${c.g("OK")} ${what}  ${txLink(hash)}`);

/** Sign `actionId(args)` as `signer`, show that a forged signature is refused, then submit the real one. */
async function pq(
  submitter: Identity,
  signer: Identity,
  address: Hex,
  abi: Abi,
  actionId: Hex,
  args: Hex,
  functionName: string,
  build: (deadline: bigint, sig: Hex) => readonly unknown[],
  label: string,
) {
  const ap = await approve(signer, address, abi, actionId, args);
  const forged = forge(ap.message, generatePqcKeypair().secretKey);
  try {
    await pub.simulateContract({ address, abi, functionName, args: build(ap.deadline, forged), account: submitter.evm } as never);
    throw new Error(`${label}: a forged ML-DSA-87 signature was accepted`);
  } catch (e) {
    if ((e as Error).message.includes("was accepted")) throw e;
    console.log(`  ${c.d(`forged signature for ${label}: refused (${explain(e, abi).split(":")[0]})`)}`);
  }
  const r = await write(submitter, { address, abi, functionName, args: build(ap.deadline, ap.signature), gas: 3_000_000n });
  done(`${label} (ML-DSA-87 by ${signer.name}, ${(ap.signature.length - 2) / 2} B, verified by pqcVerify)`, r.hash);
  return r;
}

async function main() {
  const [owner, bob, agent] = await Promise.all(["owner", "bob", "agent"].map((n) => loadIdentity(n)));

  // ------------------------------------------------------------- stream
  step("PqStream: owner streams 0.2 QOR to bob over an hour; pause, resume, cancel need the owner's PQ key");
  const stream = contractAddress("PqStream");
  const t = await now();
  const cr = await write(owner, { address: stream, abi: PqStreamAbi, functionName: "create", args: [bob.evm, t, t, t + 3600n], value: parseEther("0.2"), gas: 400_000n });
  // the id from our own receipt (a counter read could see someone else's stream)
  const sid = (parseEventLogs({ abi: PqStreamAbi, eventName: "StreamCreated", logs: cr.receipt.logs })[0].args as { id: bigint }).id;
  done(`stream #${sid} created`, cr.hash);
  const sArgs = EXT_ARGS.streamId(sid);
  await pq(owner, owner, stream, PqStreamAbi, EXT_ACTIONS.stream.pause, sArgs, "pause", (d, s) => [sid, d, s], `pause #${sid}`);
  await pq(owner, owner, stream, PqStreamAbi, EXT_ACTIONS.stream.resume, sArgs, "resume", (d, s) => [sid, d, s], `resume #${sid}`);
  done("bob withdraws what has vested", (await write(bob, { address: stream, abi: PqStreamAbi, functionName: "withdraw", args: [sid, 0n], gas: 200_000n })).hash);
  await pq(owner, owner, stream, PqStreamAbi, EXT_ACTIONS.stream.cancel, sArgs, "cancel", (d, s) => [sid, d, s], `cancel #${sid}`);

  // ------------------------------------------------------------- escrow
  step("PqEscrow: owner buys from bob, agent arbitrates; release is bound to the delivery hash");
  const escrow = contractAddress("PqEscrow");
  const er = await write(owner, { address: escrow, abi: PqEscrowAbi, functionName: "open", args: [bob.evm, agent.evm, (await now()) + 3600n], value: parseEther("0.1"), gas: 400_000n });
  const eid = (parseEventLogs({ abi: PqEscrowAbi, eventName: "EscrowOpened", logs: er.receipt.logs })[0].args as { id: bigint }).id;
  done(`escrow #${eid} opened`, er.hash);
  const h = docHash(`phylax pro demo delivery ${Date.now()}`);
  done("bob delivers (sha256 of the sealed file)", (await write(bob, { address: escrow, abi: PqEscrowAbi, functionName: "deliver", args: [eid, h, "seal://demo"], gas: 300_000n })).hash);
  await pq(owner, owner, escrow, PqEscrowAbi, EXT_ACTIONS.escrow.release, EXT_ARGS.escrowRelease(eid, h), "release", (d, s) => [eid, d, s], `release #${eid}`);

  // ------------------------------------------------------------- notary
  step("PqNotary: owner attests a document hash, bob co-signs, owner revokes");
  const notary = contractAddress("PqNotary");
  const name = `phylax/demo-${Date.now()}`;
  done(`schema "${name}" registered`, (await write(owner, { address: notary, abi: PqNotaryAbi, functionName: "registerSchema", args: [name], gas: 300_000n })).hash);
  const schema = schemaId(owner.evm, name);
  const doc = docHash(`a document notarised at ${new Date().toISOString()}`);
  const ar = await pq(owner, owner, notary, PqNotaryAbi, EXT_ACTIONS.notary.attest, EXT_ARGS.notaryAttest(doc, schema, 0n), "attest", (d, s) => [owner.evm, doc, schema, 0n, d, s], "attest");
  const uid = (parseEventLogs({ abi: PqNotaryAbi, eventName: "Attested", logs: ar.receipt.logs })[0].args as { uid: Hex }).uid;
  await pq(bob, bob, notary, PqNotaryAbi, EXT_ACTIONS.notary.cosign, EXT_ARGS.notaryUid(uid), "cosign", (d, s) => [uid, bob.evm, d, s], "co-sign");
  await pq(owner, owner, notary, PqNotaryAbi, EXT_ACTIONS.notary.revoke, EXT_ARGS.notaryUid(uid), "revoke", (d, s) => [uid, d, s], "revoke");

  // ----------------------------------------------------------- timelock
  step("PqTimelock: owner (a proposer) schedules a batch with ML-DSA-87; it runs after the delay");
  const timelock = contractAddress("PqTimelock");
  const minDelay = (await pub.readContract({ address: timelock, abi: PqTimelockAbi, functionName: "minDelay" })) as bigint;
  const calls = [{ target: bob.evm, value: 0n, data: "0x" as Hex }];
  const salt = keccak256(toHex(`phylax-pro-demo-${Date.now()}`));
  const opId = hashOperation(calls, `0x${"0".repeat(64)}`, salt);
  await pq(owner, owner, timelock, PqTimelockAbi, EXT_ACTIONS.timelock.schedule, EXT_ARGS.timelockSchedule(opId, minDelay), "schedule", (d, s) => [calls, `0x${"0".repeat(64)}`, salt, minDelay, owner.evm, d, s], `schedule (ready in ${minDelay} s)`);
  console.log(c.d(`  waiting ${minDelay + 15n} s for the delay…`));
  await new Promise((r) => setTimeout(r, Number(minDelay + 15n) * 1000));
  done("anyone executes the ready batch", (await write(bob, { address: timelock, abi: PqTimelockAbi, functionName: "execute", args: [calls, `0x${"0".repeat(64)}`, salt], gas: 400_000n })).hash);

  // ----------------------------------------------------------- recovery
  step("PqRecovery: guardian bob votes with ML-DSA-87; the owner vetoes the round with theirs");
  const recovery = contractAddress("PqRecovery");
  const epoch = (await pub.readContract({ address: recovery, abi: PqRecoveryAbi, functionName: "epoch" })) as bigint;
  await pq(bob, bob, recovery, PqRecoveryAbi, EXT_ACTIONS.recovery.vote, EXT_ARGS.recoveryVote(epoch, agent.evm), "vote", (d, s) => [agent.evm, bob.evm, d, s], `bob votes (epoch ${epoch})`);
  await pq(owner, owner, recovery, PqRecoveryAbi, EXT_ACTIONS.recovery.veto, EXT_ARGS.recoveryVeto(epoch), "veto", (d, s) => [d, s], "owner vetoes");
  const after = (await pub.readContract({ address: recovery, abi: PqRecoveryAbi, functionName: "owner" })) as Hex;
  if (after.toLowerCase() !== owner.evm.toLowerCase()) throw new Error("ownership changed unexpectedly");
  console.log(`\n${c.g("all Pro flows passed on the testnet")}`);
}

main().catch((e) => {
  console.error(c.r(`error: ${explain(e)}`));
  process.exitCode = 1;
});
