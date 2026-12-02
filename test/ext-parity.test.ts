/**
 * Parity of tools/src/ext.ts with the deployed extension contracts, on a local
 * anvil (skipped when anvil is not installed). Every local encoding or
 * calculation must equal what the bytecode computes.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import { createPublicClient, createWalletClient, http, parseEther, type Abi, type Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { foundry } from "viem/chains";
import { pqMessageLocal } from "../core/src/pq.ts";
import {
  PqEscrowAbi, PqEscrowBytecode, PqNotaryAbi, PqNotaryBytecode, PqRecoveryAbi, PqRecoveryBytecode,
  PqStreamAbi, PqStreamBytecode, PqTimelockAbi, PqTimelockBytecode,
} from "../core/src/abi.ts";
import { attestationUid, docHash, EXT_ACTIONS, EXT_ARGS, hashOperation, schemaId, timelockState, vested } from "../tools/src/ext.ts";
import { decodePqMessage } from "../tools/src/pqmsg.ts";
import { decodeRevert } from "../tools/src/decode.ts";

const PORT = 8549;
const RPC = `http://127.0.0.1:${PORT}`;

async function startAnvil(): Promise<ChildProcess | null> {
  const p = spawn("anvil", ["--port", String(PORT), "--silent"], { stdio: "ignore" });
  const spawned = await new Promise<boolean>((res) => {
    p.on("error", () => res(false));
    p.on("spawn", () => res(true));
  });
  if (!spawned) return null;
  const pub = createPublicClient({ transport: http(RPC) });
  for (let i = 0; i < 50; i++) {
    try {
      await pub.getChainId();
      return p;
    } catch {
      await new Promise((r) => setTimeout(r, 100));
    }
  }
  p.kill();
  return null;
}

test("extension contracts: local encodings and maths equal the bytecode", async (t) => {
  const anvil = await startAnvil();
  if (!anvil) return t.skip("anvil not installed");
  try {
    const transport = http(RPC);
    const pub = createPublicClient({ chain: foundry, transport });
    const acct = privateKeyToAccount("0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80");
    const wallet = createWalletClient({ account: acct, chain: foundry, transport });
    const me = acct.address;
    const deploy = async (abi: Abi, bytecode: string, args: unknown[] = []) => {
      const hash = await wallet.deployContract({ abi, bytecode: bytecode as Hex, args });
      return (await pub.waitForTransactionReceipt({ hash })).contractAddress!;
    };
    const read = (address: Hex, abi: Abi, functionName: string, args: unknown[] = []) =>
      pub.readContract({ address, abi, functionName, args }) as Promise<unknown>;

    const timelock = await deploy(PqTimelockAbi as Abi, PqTimelockBytecode, [3600n, [me]]);
    const recovery = await deploy(PqRecoveryAbi as Abi, PqRecoveryBytecode, [me, [me], 1, 3600n]);
    const stream = await deploy(PqStreamAbi as Abi, PqStreamBytecode);
    const escrow = await deploy(PqEscrowAbi as Abi, PqEscrowBytecode);
    const notary = await deploy(PqNotaryAbi as Abi, PqNotaryBytecode);

    // action ids
    const ids: [Hex, Abi, string, Hex][] = [
      [timelock, PqTimelockAbi as Abi, "SCHEDULE", EXT_ACTIONS.timelock.schedule],
      [timelock, PqTimelockAbi as Abi, "CANCEL", EXT_ACTIONS.timelock.cancel],
      [recovery, PqRecoveryAbi as Abi, "VOTE", EXT_ACTIONS.recovery.vote],
      [recovery, PqRecoveryAbi as Abi, "VETO", EXT_ACTIONS.recovery.veto],
      [recovery, PqRecoveryAbi as Abi, "SET_GUARDIANS", EXT_ACTIONS.recovery.setGuardians],
      [stream, PqStreamAbi as Abi, "CANCEL", EXT_ACTIONS.stream.cancel],
      [stream, PqStreamAbi as Abi, "PAUSE", EXT_ACTIONS.stream.pause],
      [stream, PqStreamAbi as Abi, "RESUME", EXT_ACTIONS.stream.resume],
      [stream, PqStreamAbi as Abi, "TRANSFER", EXT_ACTIONS.stream.transfer],
      [escrow, PqEscrowAbi as Abi, "RELEASE", EXT_ACTIONS.escrow.release],
      [escrow, PqEscrowAbi as Abi, "RESOLVE", EXT_ACTIONS.escrow.resolve],
      [notary, PqNotaryAbi as Abi, "ATTEST", EXT_ACTIONS.notary.attest],
      [notary, PqNotaryAbi as Abi, "REVOKE", EXT_ACTIONS.notary.revoke],
      [notary, PqNotaryAbi as Abi, "COSIGN", EXT_ACTIONS.notary.cosign],
    ];
    for (const [addr, abi, fn, local] of ids) assert.equal(await read(addr, abi, fn), local, fn);

    // timelock: operation id, schedule args, PQ message (and its decoding)
    const calls = [
      { target: escrow, value: 0n, data: "0x" as Hex },
      { target: me, value: parseEther("1"), data: "0xdeadbeef" as Hex },
    ];
    const pred = `0x${"11".repeat(32)}` as Hex, salt = `0x${"22".repeat(32)}` as Hex;
    const opId = hashOperation(calls, pred, salt);
    assert.equal(await read(timelock, PqTimelockAbi as Abi, "hashOperation", [calls, pred, salt]), opId);
    assert.equal(await read(timelock, PqTimelockAbi as Abi, "scheduleArgs", [opId, 3600n]), EXT_ARGS.timelockSchedule(opId, 3600n));
    const deadline = 1_900_000_000n;
    const args = EXT_ARGS.timelockSchedule(opId, 3600n);
    const onchainMsg = (await read(timelock, PqTimelockAbi as Abi, "pqMessage", [me, EXT_ACTIONS.timelock.schedule, args, deadline])) as Hex;
    assert.equal(onchainMsg, pqMessageLocal({ chainId: foundry.id, contract: timelock, action: EXT_ACTIONS.timelock.schedule, signer: me, nonce: 0n, deadline, args }));
    const dec = decodePqMessage(onchainMsg);
    assert.equal(dec.actionName, "timelock.schedule");
    assert.equal(dec.contract.toLowerCase(), timelock.toLowerCase());
    const now = (await pub.getBlock()).timestamp;
    assert.equal(timelockState(0n, now), "Unset");
    assert.equal(await read(timelock, PqTimelockAbi as Abi, "stateOf", [opId]), 0);

    // recovery: vote args, and the pending struct carries startedAt
    const pend = (await read(recovery, PqRecoveryAbi as Abi, "pending")) as readonly unknown[];
    assert.equal(pend.length, 4);
    assert.equal(await read(recovery, PqRecoveryAbi as Abi, "voteArgs", [escrow]), EXT_ARGS.recoveryVote(0n, escrow));

    // stream: vesting at several times
    const t0 = (await pub.getBlock()).timestamp + 10n;
    let hash = await wallet.writeContract({
      address: stream, abi: PqStreamAbi, functionName: "create", args: [escrow, t0, t0 + 100n, t0 + 1000n], value: 999_999_999n,
    });
    await pub.waitForTransactionReceipt({ hash });
    // a top-up at +400 moves start and keeps what had vested as baseVested
    for (const dt of [50n, 100n, 333n, 400n, 401n, 700n, 999n, 2000n]) {
      await pub.request({ method: "evm_setNextBlockTimestamp" as never, params: [Number(t0 + dt)] as never });
      if (dt === 400n) {
        hash = await wallet.writeContract({ address: stream, abi: PqStreamAbi, functionName: "topUp", args: [0n], value: 123_456_789n });
        await pub.waitForTransactionReceipt({ hash });
      } else await pub.request({ method: "evm_mine" as never, params: [] as never });
      const s = (await read(stream, PqStreamAbi as Abi, "getStream", [0n])) as {
        deposit: bigint; withdrawn: bigint; baseVested: bigint; start: bigint; cliff: bigint; end: bigint; pausedAt: bigint; cancelled: boolean;
      };
      const local = vested(
        { ...s, start: BigInt(s.start), cliff: BigInt(s.cliff), end: BigInt(s.end), pausedAt: BigInt(s.pausedAt) },
        t0 + dt,
      );
      assert.equal(await read(stream, PqStreamAbi as Abi, "vestedOf", [0n]), local, `vested at +${dt}`);
    }

    // notary: schema id and uid
    assert.equal(await read(notary, PqNotaryAbi as Abi, "schemaId", [me, "contract-draft-v1"]), schemaId(me, "contract-draft-v1"));
    const doc = docHash("hello");
    const schema = schemaId(me, "contract-draft-v1");
    assert.equal(await read(notary, PqNotaryAbi as Abi, "uidFor", [me, doc, schema, 7n]), attestationUid(me, doc, schema, 7n));

    // escrow: a real revert decodes into a readable reason
    try {
      await pub.simulateContract({ address: escrow, abi: PqEscrowAbi, functionName: "refund", args: [0n], account: me });
      assert.fail("refund of an unknown escrow must revert");
    } catch (e) {
      const data = findRevertData(e);
      assert.ok(data, "revert data present");
      const r = decodeRevert(data!, "PqEscrow")!;
      assert.equal(r.error, "UnknownEscrow");
    }
  } finally {
    anvil.kill();
  }
});

function findRevertData(e: unknown): Hex | undefined {
  let cur = e as { data?: unknown; cause?: unknown; raw?: unknown } | undefined;
  for (let i = 0; cur && i < 10; i++) {
    if (typeof cur.raw === "string" && cur.raw.startsWith("0x")) return cur.raw as Hex;
    if (typeof cur.data === "string" && cur.data.startsWith("0x")) return cur.data as Hex;
    if (cur.data && typeof (cur.data as { data?: unknown }).data === "string") return (cur.data as { data: Hex }).data;
    cur = cur.cause as typeof cur;
  }
  return undefined;
}
