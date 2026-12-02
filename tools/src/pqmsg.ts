/**
 * Inspect the bytes behind a PqGuard approval before signing them, and check
 * ML-DSA-87 material has the sizes the QoreChain precompile expects.
 *
 * PqGuard message layout (abi.encodePacked):
 *   bytes12 "PHYLAX-PQ-v1" | uint256 chainId | address contract | bytes32 action
 *   | address signer | uint256 nonce | uint256 deadline | bytes32 keccak256(args)
 */
import { bytesToHex, hexToBytes, hexToString, keccak256, toHex, type Hex } from "viem";

export const PQ_MESSAGE_LENGTH = 12 + 32 + 20 + 32 + 20 + 32 + 32 + 32; // 212
export const MLDSA87_PUBLIC_KEY_BYTES = 2592;
export const MLDSA87_SIGNATURE_BYTES = 4627;
export const MLKEM1024_PUBLIC_KEY_BYTES = 1568;

export interface DecodedPqMessage {
  domain: string;
  chainId: bigint;
  contract: Hex;
  action: Hex;
  actionName?: string;
  signer: Hex;
  nonce: bigint;
  deadline: bigint;
  argsHash: Hex;
}

/** Every action id the Phylax contracts use, for naming decoded messages. */
export const KNOWN_ACTIONS: Record<string, string> = Object.fromEntries(
  [
    "warden.createSession", "warden.revokeSession", "warden.pause", "warden.resume", "warden.withdraw",
    "warden.approveCall", "warden.revokeApproval", "warden.setTokenLimit", "warden.setTargetCap",
    "warden.proposeOwner", "warden.cancelOwner",
    "keys.register", "keys.revoke",
    "vault.withdraw", "vault.proposeGuardian", "vault.cancelGuardian", "vault.setParams",
    "vault.setClassicalLimit", "vault.freeze", "vault.unfreeze", "vault.queueWithdrawal", "vault.cancelQueued",
    "vault.setInstantPqLimit", "vault.withdrawToken", "vault.setTokenThreshold", "vault.setOwner",
    "vault.queueTokenWithdrawal", "vault.setTokenInstantPqLimit",
    "timelock.schedule", "timelock.cancel",
    "recovery.vote", "recovery.veto", "recovery.setGuardians",
    "stream.cancel", "stream.pause", "stream.resume", "stream.transfer",
    "escrow.release", "escrow.resolve",
    "notary.attest", "notary.revoke", "notary.cosign",
  ].map((n) => [keccak256(toHex(n)).toLowerCase(), n]),
);

export class PqMessageError extends Error {}

export function decodePqMessage(message: Hex): DecodedPqMessage {
  const b = hexToBytes(message);
  if (b.length !== PQ_MESSAGE_LENGTH) throw new PqMessageError(`PqGuard messages are ${PQ_MESSAGE_LENGTH} bytes, got ${b.length}`);
  let o = 0;
  const take = (n: number) => {
    const s = b.slice(o, o + n);
    o += n;
    return s;
  };
  const domain = hexToString(bytesToHex(take(12)));
  if (domain !== "PHYLAX-PQ-v1") throw new PqMessageError(`unknown domain "${domain}"`);
  const uint = () => BigInt(bytesToHex(take(32)));
  const chainId = uint();
  const contract = bytesToHex(take(20));
  const action = bytesToHex(take(32));
  const signer = bytesToHex(take(20));
  const nonce = uint();
  const deadline = uint();
  const argsHash = bytesToHex(take(32));
  return { domain, chainId, contract, action, actionName: KNOWN_ACTIONS[action.toLowerCase()], signer, nonce, deadline, argsHash };
}

/** Plain-language summary of what a signer is about to approve. */
export function describePqMessage(m: DecodedPqMessage, nowSec = Math.floor(Date.now() / 1000)): string {
  const left = Number(m.deadline) - nowSec;
  const when = left < 0 ? `EXPIRED ${-left}s ago` : `valid for ${left}s`;
  return [
    `action   ${m.actionName ?? "unknown"} (${m.action})`,
    `contract ${m.contract} on chain ${m.chainId}`,
    `signer   ${m.signer}, nonce ${m.nonce}`,
    `deadline ${m.deadline} (${when})`,
    `args     keccak256 = ${m.argsHash}`,
  ].join("\n");
}

/** Check an args blob is the one a message commits to. */
export function argsMatch(m: DecodedPqMessage, args: Hex): boolean {
  return keccak256(args).toLowerCase() === m.argsHash.toLowerCase();
}

export type PqMaterialKind = "mldsa87-public-key" | "mldsa87-signature" | "mlkem1024-public-key";

const SIZES: Record<PqMaterialKind, number> = {
  "mldsa87-public-key": MLDSA87_PUBLIC_KEY_BYTES,
  "mldsa87-signature": MLDSA87_SIGNATURE_BYTES,
  "mlkem1024-public-key": MLKEM1024_PUBLIC_KEY_BYTES,
};

/** Throws with a clear message when key/signature bytes have the wrong size. */
export function assertPqSize(kind: PqMaterialKind, value: Hex | Uint8Array): void {
  const len = typeof value === "string" ? hexToBytes(value).length : value.length;
  if (len !== SIZES[kind]) throw new PqMessageError(`${kind} must be ${SIZES[kind]} bytes, got ${len}`);
}

/** Guess what a blob is from its length. */
export function classifyPqBytes(value: Hex | Uint8Array): PqMaterialKind | "pq-message" | "unknown" {
  const len = typeof value === "string" ? hexToBytes(value).length : value.length;
  if (len === PQ_MESSAGE_LENGTH) return "pq-message";
  const hit = (Object.keys(SIZES) as PqMaterialKind[]).find((k) => SIZES[k] === len);
  return hit ?? "unknown";
}
