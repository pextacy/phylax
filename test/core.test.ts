/**
 * TypeScript tests for @phylax/core (run: npm test).
 * Offline crypto round-trips, plus encoding parity with the contracts on a local anvil.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import { createPublicClient, createWalletClient, encodeAbiParameters, http, parseEther, type Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { foundry } from "viem/chains";
import { verifyRecipientCard } from "@qorechain/qoreseal";
import { verifyMessage } from "@qorechain/qoresign";
import { pqcVerify, generatePqcKeypair } from "@qorechain/sdk";
import { hexToBytes } from "viem";
import {
  ACTIONS,
  PURPOSE,
  PhylaxVaultAbi,
  PhylaxVaultBytecode,
  canonical,
  forge,
  identityFromMnemonic,
  makeCard,
  newMnemonic,
  pqMessageLocal,
  sealKeys,
  sealTo,
  signPayload,
  tamper,
  tryOpen,
} from "../core/src/index.ts";

const CHAIN = "qorechain-diana";
const alice = await identityFromMnemonic("alice", newMnemonic());
const bob = await identityFromMnemonic("bob", newMnemonic());
const eve = await identityFromMnemonic("eve", newMnemonic());

test("one mnemonic gives a unified account (0x == qor1) and an ML-DSA-87 key", () => {
  assert.match(alice.evm, /^0x[0-9a-fA-F]{40}$/);
  assert.match(alice.cosmos, /^qor1/);
  assert.equal(alice.pq.publicKey.length, 2592);
});

test("KEM round-trip: recipient opens, non-recipient cannot, tamper is refused", () => {
  const k = sealKeys(bob);
  const r = verifyRecipientCard({ card: makeCard(bob, k), chainId: CHAIN, address: bob.cosmos, mlkemPublicKey: k.mlkemPublicKey, pqPublicKey: bob.pq.publicKey });
  const env = sealTo([r], new TextEncoder().encode("contract draft v3"), PURPOSE.seal);
  assert.equal(new TextDecoder().decode(tryOpen(bob, env, PURPOSE.seal)!.plaintext), "contract draft v3");
  assert.equal(tryOpen(eve, env, PURPOSE.seal), null);
  const bad = Uint8Array.from(env);
  bad[bad.length - 20] ^= 1;
  assert.equal(tryOpen(bob, bad, PURPOSE.seal), null);
  // purpose separation: a Seal envelope does not open as a Warden command
  assert.equal(tryOpen(bob, env, PURPOSE.wardenCommand), null);
});

test("multi-recipient envelope opens for each recipient", () => {
  const rs = [bob, alice].map((id) => {
    const k = sealKeys(id);
    return verifyRecipientCard({ card: makeCard(id, k), chainId: CHAIN, address: id.cosmos, mlkemPublicKey: k.mlkemPublicKey, pqPublicKey: id.pq.publicKey });
  });
  const env = sealTo(rs, new TextEncoder().encode("board memo"), PURPOSE.seal);
  assert.ok(tryOpen(bob, env, PURPOSE.seal));
  assert.ok(tryOpen(alice, env, PURPOSE.seal));
  assert.equal(tryOpen(eve, env, PURPOSE.seal), null);
});

test("key rotation: old envelopes still open with an older key index", () => {
  const old = sealKeys(bob, 0);
  const r0 = verifyRecipientCard({ card: makeCard(bob, old), chainId: CHAIN, address: bob.cosmos, mlkemPublicKey: old.mlkemPublicKey, pqPublicKey: bob.pq.publicKey });
  const env = sealTo([r0], new TextEncoder().encode("before rotation"), PURPOSE.seal);
  const opened = tryOpen(bob, env, PURPOSE.seal, 1);
  assert.equal(opened?.keyIndex, 0);
});

test("a card does not verify against someone else's keys", () => {
  const k = sealKeys(bob);
  const card = makeCard(bob, k);
  assert.throws(() => verifyRecipientCard({ card, chainId: CHAIN, address: bob.cosmos, mlkemPublicKey: sealKeys(eve).mlkemPublicKey, pqPublicKey: bob.pq.publicKey }));
  assert.throws(() => verifyRecipientCard({ card, chainId: CHAIN, address: bob.cosmos, mlkemPublicKey: k.mlkemPublicKey, pqPublicKey: eve.pq.publicKey }));
});

test("signed payloads verify, and fail when the body is changed", () => {
  const sp = signPayload(alice, bob.cosmos, "warden.command", { action: "pause" });
  assert.equal(sp.signature.signatureType, "ml-dsa-87-hybrid");
  verifyMessage({ chainId: CHAIN, signer: alice.cosmos, data: canonical(sp.payload), signature: sp.signature, pqPublicKey: alice.pq.publicKey });
  const changed = { ...sp.payload, body: { action: "resume" } };
  assert.throws(() => verifyMessage({ chainId: CHAIN, signer: alice.cosmos, data: canonical(changed), signature: sp.signature, pqPublicKey: alice.pq.publicKey }));
  assert.throws(() => verifyMessage({ chainId: CHAIN, signer: alice.cosmos, data: canonical(sp.payload), signature: sp.signature, pqPublicKey: eve.pq.publicKey }));
});

test("forged and tampered ML-DSA-87 signatures do not verify", () => {
  const m = pqMessageLocal({ chainId: 9800, contract: "0x1111111111111111111111111111111111111111", action: ACTIONS.vault.withdraw, signer: alice.evm, nonce: 0n, deadline: 1n, args: "0x" });
  const f = forge(m, generatePqcKeypair().secretKey);
  assert.equal(pqcVerify(alice.pq.publicKey, hexToBytes(m), hexToBytes(f)), false);
  const genuine = forge(m, alice.pq.secretKey);
  assert.equal(pqcVerify(alice.pq.publicKey, hexToBytes(m), hexToBytes(genuine)), true);
  assert.equal(pqcVerify(alice.pq.publicKey, hexToBytes(m), hexToBytes(tamper(genuine))), false);
});

// ------------------------------------------------- parity with the contract (anvil)

async function startAnvil(): Promise<ChildProcess | null> {
  const p = spawn("anvil", ["--port", "8547", "--silent"], { stdio: "ignore" });
  const ok = await new Promise<boolean>((res) => {
    p.on("error", () => res(false));
    setTimeout(() => res(true), 1200);
  });
  return ok ? p : null;
}

test("pqMessageLocal matches PqGuard.pqMessage byte for byte", async (t) => {
  const anvil = await startAnvil();
  if (!anvil) return t.skip("anvil not installed");
  try {
    const transport = http("http://127.0.0.1:8547");
    const pub = createPublicClient({ chain: foundry, transport });
    const acct = privateKeyToAccount("0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80");
    const wallet = createWalletClient({ account: acct, chain: foundry, transport });
    const hash = await wallet.deployContract({ abi: PhylaxVaultAbi, bytecode: PhylaxVaultBytecode as Hex, args: [acct.address, alice.evm, parseEther("0.1"), 120n] });
    const vault = (await pub.waitForTransactionReceipt({ hash })).contractAddress!;
    const cases: [Hex, Hex][] = [
      [ACTIONS.vault.withdraw, encodeAbiParameters([{ type: "address" }, { type: "uint256" }], [bob.evm, parseEther("1.5")])],
      [ACTIONS.vault.proposeGuardian, encodeAbiParameters([{ type: "address" }], [bob.evm])],
      [ACTIONS.warden.pause, "0x"],
    ];
    for (const [action, args] of cases) {
      const deadline = 1_900_000_000n;
      const onchain = await pub.readContract({ address: vault, abi: PhylaxVaultAbi, functionName: "pqMessage", args: [alice.evm, action, args, deadline] });
      const local = pqMessageLocal({ chainId: foundry.id, contract: vault, action, signer: alice.evm, nonce: 0n, deadline, args });
      assert.equal(local.toLowerCase(), (onchain as string).toLowerCase());
    }
  } finally {
    anvil.kill();
  }
});

test("multisig message and KeyRegistry args match the contracts byte for byte", async (t) => {
  const { PqMultisigAbi, PqMultisigBytecode, KeyRegistryAbi, KeyRegistryBytecode, msigMessageLocal } = await import("../core/src/index.ts");
  const anvil = await startAnvil();
  if (!anvil) return t.skip("anvil not installed");
  try {
    const transport = http("http://127.0.0.1:8547");
    const pub = createPublicClient({ chain: foundry, transport });
    const acct = privateKeyToAccount("0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80");
    const wallet = createWalletClient({ account: acct, chain: foundry, transport });
    // PqMultisig's constructor checks guardians' PQ keys: install a permissive key-status stub at 0x…0a02.
    // Runtime code: return abi.encode(true, 1, bytes("k"), true) for any call.
    const ret = encodeAbiParameters([{ type: "bool" }, { type: "uint8" }, { type: "bytes" }, { type: "bool" }], [true, 1, "0x6b", true]).slice(2);
    const len = ret.length / 2;
    const code = `0x${ret.match(/.{1,64}/g)!.map((w, i) => `7f${w.padEnd(64, "0")}${(i * 32).toString(16).padStart(2, "0").replace(/^/, "60")}52`).join("")}${len.toString(16).padStart(2, "0").replace(/^/, "60")}6000f3` as Hex;
    await pub.request({ method: "anvil_setCode" as never, params: ["0x0000000000000000000000000000000000000a02", code] as never });
    const g = [bob.evm, alice.evm].map((a) => a.toLowerCase() as Hex).sort();
    let hash = await wallet.deployContract({ abi: PqMultisigAbi, bytecode: PqMultisigBytecode as Hex, args: [g, 2n] });
    const msig = (await pub.waitForTransactionReceipt({ hash })).contractAddress!;
    const to = eve.evm, value = parseEther("0.3"), data = "0xdeadbeef" as Hex, deadline = 1_900_000_000n;
    const onchain = await pub.readContract({ address: msig, abi: PqMultisigAbi, functionName: "txMessage", args: [to, value, data, deadline] });
    assert.equal(msigMessageLocal({ chainId: foundry.id, wallet: msig, nonce: 0n, deadline, to, value, data }).toLowerCase(), (onchain as string).toLowerCase());

    hash = await wallet.deployContract({ abi: KeyRegistryAbi, bytecode: KeyRegistryBytecode as Hex, args: [] });
    const reg = (await pub.waitForTransactionReceipt({ hash })).contractAddress!;
    const k = sealKeys(bob);
    const { bytesToHex, keccak256 } = await import("viem");
    const args = await pub.readContract({ address: reg, abi: KeyRegistryAbi, functionName: "registerArgs", args: [bytesToHex(k.mlkemPublicKey), bytesToHex(k.x25519PublicKey)] });
    const local = encodeAbiParameters([{ type: "bytes32" }, { type: "bytes32" }], [keccak256(k.mlkemPublicKey), keccak256(k.x25519PublicKey)]);
    assert.equal((args as string).toLowerCase(), local.toLowerCase());
  } finally {
    anvil.kill();
  }
});
