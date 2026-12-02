import { deriveUnifiedAccount, generateMnemonic, validateMnemonic, type UnifiedAccount } from "@qorechain/sdk";
import { ALGORITHM_ML_DSA_87, type ClassicalKey, type PqKeyPair } from "@qorechain/qoresign";
import { hexToBytes } from "viem";

/**
 * One QoreChain identity. A single BIP-39 mnemonic gives everything:
 * - the secp256k1 key (eth_secp256k1, m/44'/60'/0'/0/0): the `0x…` and `qor1…` address,
 * - the ML-DSA-87 key (QoreChain canonical derivation, identical in @qorechain/sdk and @qorechain/qoresign),
 * - the QoreSeal ML-KEM-1024 + X25519 keys (derived separately, see seal.ts).
 * Secrets live only in memory. Nothing here writes to disk or logs.
 */
export interface Identity {
  name: string;
  mnemonic: string;
  account: UnifiedAccount;
  evm: `0x${string}`;
  cosmos: string;
  classical: ClassicalKey;
  pq: PqKeyPair;
}

export async function identityFromMnemonic(name: string, mnemonic: string): Promise<Identity> {
  const m = mnemonic.trim().replace(/\s+/g, " ");
  if (!validateMnemonic(m)) throw new Error(`the secret words for "${name}" are not a valid BIP-39 mnemonic`);
  const account = await deriveUnifiedAccount(m, 0);
  return {
    name,
    mnemonic: m,
    account,
    evm: account.evm as `0x${string}`,
    cosmos: account.cosmos,
    classical: {
      type: "eth_secp256k1",
      privateKey: hexToBytes(account.privateKey as `0x${string}`),
      publicKey: hexToBytes(account.publicKey as `0x${string}`),
    },
    pq: { algorithmId: ALGORITHM_ML_DSA_87, publicKey: account.pqc.publicKey, secretKey: account.pqc.secretKey },
  };
}

export function newMnemonic(): string {
  return generateMnemonic(256);
}
