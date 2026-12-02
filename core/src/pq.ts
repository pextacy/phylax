/**
 * Post-quantum approvals for Phylax contracts (PqGuard.sol).
 *
 * The signer builds the exact bytes locally (pqMessageLocal, with the chain id
 * from config, never from the RPC), checks that the contract's `pqMessage`
 * agrees, signs them with ML-DSA-87 (FIPS 204, via @qorechain/sdk `pqcSign`),
 * and anyone submits the signature. A lying RPC can make the call fail, but it
 * can never get a different action signed. On chain, the contract fetches the signer's registered key
 * from the `pqcKeyStatus` precompile and checks the signature with `pqcVerify`.
 */
import { pqcSign } from "@qorechain/sdk";
import { bytesToHex, encodePacked, hexToBytes, keccak256, toHex, type Abi, type Hex } from "viem";
import { NETWORK } from "./config.ts";
import { PhylaxError } from "./errors.ts";
import { publicClient } from "./evm.ts";
import type { Identity } from "./identity.ts";

export const action = (name: string): Hex => keccak256(toHex(name));

export const ACTIONS = {
  warden: {
    createSession: action("warden.createSession"),
    revokeSession: action("warden.revokeSession"),
    pause: action("warden.pause"),
    resume: action("warden.resume"),
    withdraw: action("warden.withdraw"),
  },
  keys: {
    register: action("keys.register"),
    revoke: action("keys.revoke"),
  },
  vault: {
    withdraw: action("vault.withdraw"),
    proposeGuardian: action("vault.proposeGuardian"),
    cancelGuardian: action("vault.cancelGuardian"),
    setParams: action("vault.setParams"),
  },
} as const;

const PQ_DOMAIN = toHex("PHYLAX-PQ-v1");

/** The PqGuard message, computed locally (must equal the contract's `pqMessage`). */
export function pqMessageLocal(p: {
  chainId: number | bigint;
  contract: Hex;
  action: Hex;
  signer: Hex;
  nonce: bigint;
  deadline: bigint;
  args: Hex;
}): Hex {
  return encodePacked(
    ["bytes12", "uint256", "address", "bytes32", "address", "uint256", "uint256", "bytes32"],
    [PQ_DOMAIN, BigInt(p.chainId), p.contract, p.action, p.signer, p.nonce, p.deadline, keccak256(p.args)],
  );
}

export interface PqApproval {
  message: Hex;
  signature: Hex;
  deadline: bigint;
  nonce: bigint;
}

/**
 * Produce an ML-DSA-87 approval of `actionId` with ABI-encoded `args` on
 * `contract`, signed by `signer` (whose key must be the one registered on chain).
 */
export async function approve(
  signer: Identity,
  contract: Hex,
  abi: Abi,
  actionId: Hex,
  args: Hex,
  ttlSeconds = 600,
): Promise<PqApproval> {
  const pub = publicClient();
  const deadline = BigInt(Math.floor(Date.now() / 1000) + ttlSeconds);
  const [remote, nonce] = await Promise.all([
    pub.readContract({ address: contract, abi, functionName: "pqMessage", args: [signer.evm, actionId, args, deadline] }) as Promise<Hex>,
    pub.readContract({ address: contract, abi, functionName: "pqNonce", args: [signer.evm] }) as Promise<bigint>,
  ]);
  const message = pqMessageLocal({ chainId: NETWORK.evmChainId, contract, action: actionId, signer: signer.evm, nonce, deadline, args });
  if (remote.toLowerCase() !== message.toLowerCase())
    throw new PhylaxError("MISMATCH", "the contract's pqMessage differs from the locally built message (wrong network or a lying RPC): nothing was signed");
  const signature = bytesToHex(pqcSign(signer.pq.secretKey, hexToBytes(message)));
  return { message, signature, deadline, nonce };
}

/** A signature from a key that is NOT the registered one: what an attacker can produce. */
export function forge(message: Hex, attackerSecretKey: Uint8Array): Hex {
  return bytesToHex(pqcSign(attackerSecretKey, hexToBytes(message)));
}

/** Flip one bit of a signature: what a tampered approval looks like. */
export function tamper(sig: Hex): Hex {
  const b = hexToBytes(sig);
  b[Math.floor(b.length / 2)] ^= 0x01;
  return bytesToHex(b);
}

