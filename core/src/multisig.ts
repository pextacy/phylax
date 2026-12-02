/**
 * PqMultisig: M-of-N treasury where every call needs ML-DSA-87 approvals from
 * M guardians, each verified on chain with pqcVerify against the guardian's
 * registered key. Every guardian signs the same bytes:
 *   "PHYLAX-MSIG-v1" || chainId || wallet || nonce || deadline || keccak256(abi.encode(to, value, data))
 */
import { pqcSign } from "@qorechain/sdk";
import { bytesToHex, encodeAbiParameters, encodePacked, hexToBytes, keccak256, toHex, type Hex } from "viem";
import { PqMultisigAbi } from "./abi.ts";
import { NETWORK } from "./config.ts";
import { PhylaxError } from "./errors.ts";
import { publicClient, write } from "./evm.ts";
import type { Identity } from "./identity.ts";

export function msigMessageLocal(p: { chainId: number | bigint; wallet: Hex; nonce: bigint; deadline: bigint; to: Hex; value: bigint; data: Hex }): Hex {
  const inner = keccak256(encodeAbiParameters([{ type: "address" }, { type: "uint256" }, { type: "bytes" }], [p.to, p.value, p.data]));
  return encodePacked(
    ["bytes14", "uint256", "address", "uint256", "uint256", "bytes32"],
    [toHex("PHYLAX-MSIG-v1"), BigInt(p.chainId), p.wallet, p.nonce, p.deadline, inner],
  );
}

export interface MsigProposal {
  to: Hex;
  value: bigint;
  data: Hex;
  deadline: bigint;
  message: Hex;
  signers: Hex[];
  sigs: Hex[];
}

/**
 * Build the message for a call locally, check that the wallet's txMessage agrees
 * (refusing to sign otherwise), and have each guardian sign it (in this process).
 * Signers end up sorted.
 */
export async function msigApprove(wallet: Hex, call: { to: Hex; value: bigint; data?: Hex }, guardians: Identity[], ttl = 600): Promise<MsigProposal> {
  const deadline = BigInt(Math.floor(Date.now() / 1000) + ttl);
  const data = call.data ?? "0x";
  const pub = publicClient();
  const [remote, nonce] = await Promise.all([
    pub.readContract({ address: wallet, abi: PqMultisigAbi, functionName: "txMessage", args: [call.to, call.value, data, deadline] }) as Promise<Hex>,
    pub.readContract({ address: wallet, abi: PqMultisigAbi, functionName: "nonce" }) as Promise<bigint>,
  ]);
  const message = msigMessageLocal({ chainId: NETWORK.evmChainId, wallet, nonce, deadline, to: call.to, value: call.value, data });
  if (remote.toLowerCase() !== message.toLowerCase())
    throw new PhylaxError("MISMATCH", "the wallet's txMessage differs from the locally built message (wrong network or a lying RPC): nothing was signed");
  const sorted = [...guardians].sort((a, b) => (BigInt(a.evm) < BigInt(b.evm) ? -1 : 1));
  return {
    to: call.to,
    value: call.value,
    data,
    deadline,
    message,
    signers: sorted.map((g) => g.evm),
    sigs: sorted.map((g) => bytesToHex(pqcSign(g.pq.secretKey, hexToBytes(message)))),
  };
}

export async function msigExecute(submitter: Identity, wallet: Hex, p: MsigProposal) {
  return write(submitter, {
    address: wallet,
    abi: PqMultisigAbi,
    functionName: "execute",
    args: [p.to, p.value, p.data, p.deadline, p.signers, p.sigs],
    gas: 3_000_000n,
  });
}
