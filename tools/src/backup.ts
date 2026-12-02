/**
 * Passphrase-encrypted backups of a Phylax identity (PLAN §1 keys.ts:
 * "export/import, encrypted with passphrase").
 *
 * The 24 secret words are encrypted with AES-256-GCM under a key stretched from
 * the passphrase with scrypt (audited @noble libraries; no crypto of our own).
 * The result is one printable line, `phylax-backup-v1.<base64url json>`, which the
 * CLI prints to stdout: nothing is written to disk by Phylax, the owner decides
 * where the backup goes (rule 3). The account address is stored in clear so a
 * backup can be matched to its account without the passphrase.
 */
import { gcm } from "@noble/ciphers/aes.js";
import { randomBytes } from "@noble/ciphers/utils.js";
import { scryptAsync } from "@noble/hashes/scrypt.js";
import { identityFromMnemonic } from "../../core/src/identity.ts";

export const BACKUP_PREFIX = "phylax-backup-v1.";
const MIN_PASSPHRASE = 12;

export interface KdfParams {
  N: number;
  r: number;
  p: number;
}

/** Interactive-grade default (≈ 128 MiB). Tests pass a cheaper setting. */
export const DEFAULT_KDF: KdfParams = { N: 2 ** 17, r: 8, p: 1 };

interface BackupBody {
  v: 1;
  kdf: "scrypt";
  N: number;
  r: number;
  p: number;
  salt: string;
  nonce: string;
  ct: string;
  evm: string;
  name: string;
}

const b64u = (b: Uint8Array) => Buffer.from(b).toString("base64url");
const unb64u = (s: string) => new Uint8Array(Buffer.from(s, "base64url"));
const enc = new TextEncoder();

async function deriveKey(passphrase: string, salt: Uint8Array, k: KdfParams) {
  return scryptAsync(enc.encode(passphrase.normalize("NFKC")), salt, { N: k.N, r: k.r, p: k.p, dkLen: 32 });
}

export class BackupError extends Error {}

/** Encrypt a mnemonic; the address is bound into the AES-GCM associated data. */
export async function exportBackup(name: string, mnemonic: string, passphrase: string, kdf: KdfParams = DEFAULT_KDF) {
  if (passphrase.length < MIN_PASSPHRASE) throw new BackupError(`passphrase must be at least ${MIN_PASSPHRASE} characters`);
  const id = await identityFromMnemonic(name, mnemonic);
  const salt = randomBytes(16);
  const nonce = randomBytes(12);
  const key = await deriveKey(passphrase, salt, kdf);
  const aad = enc.encode(`${BACKUP_PREFIX}${id.evm.toLowerCase()}`);
  const ct = gcm(key, nonce, aad).encrypt(enc.encode(id.mnemonic));
  key.fill(0);
  const body: BackupBody = { v: 1, kdf: "scrypt", ...kdf, salt: b64u(salt), nonce: b64u(nonce), ct: b64u(ct), evm: id.evm, name };
  return BACKUP_PREFIX + b64u(enc.encode(JSON.stringify(body)));
}

/** The clear-text header of a backup (no passphrase needed). */
export function inspectBackup(backup: string): { name: string; evm: string; kdf: KdfParams } {
  const b = parse(backup);
  return { name: b.name, evm: b.evm, kdf: { N: b.N, r: b.r, p: b.p } };
}

/** Decrypt and re-derive: the identity must match the address recorded in the backup. */
export async function importBackup(backup: string, passphrase: string) {
  const b = parse(backup);
  const key = await deriveKey(passphrase, unb64u(b.salt), b);
  let plain: Uint8Array;
  try {
    plain = gcm(key, unb64u(b.nonce), enc.encode(`${BACKUP_PREFIX}${b.evm.toLowerCase()}`)).decrypt(unb64u(b.ct));
  } catch {
    throw new BackupError("wrong passphrase, or the backup was altered");
  } finally {
    key.fill(0);
  }
  const id = await identityFromMnemonic(b.name, new TextDecoder().decode(plain));
  if (id.evm.toLowerCase() !== b.evm.toLowerCase()) throw new BackupError("backup decrypts to a different account");
  return id;
}

function parse(backup: string): BackupBody {
  const s = backup.trim();
  if (!s.startsWith(BACKUP_PREFIX)) throw new BackupError("not a Phylax backup (missing phylax-backup-v1. prefix)");
  let b: BackupBody;
  try {
    b = JSON.parse(new TextDecoder().decode(unb64u(s.slice(BACKUP_PREFIX.length))));
  } catch {
    throw new BackupError("backup is corrupted (bad encoding)");
  }
  if (!b || typeof b !== "object") throw new BackupError("backup is corrupted (not an object)");
  if (b.v !== 1 || b.kdf !== "scrypt") throw new BackupError(`unsupported backup version ${b.v}/${b.kdf}`);
  for (const k of ["salt", "nonce", "ct", "evm", "name"] as const)
    if (typeof b[k] !== "string" || !b[k]) throw new BackupError(`backup is corrupted (missing ${k})`);
  if (!/^0x[0-9a-fA-F]{40}$/.test(b.evm)) throw new BackupError("backup is corrupted (bad account address)");
  // `name` is only a label (it is not bound into the AES-GCM data): keep it to an identity-name shape.
  if (!/^[a-z][a-z0-9-]{0,23}$/.test(b.name)) throw new BackupError("backup is corrupted (bad identity name)");
  if (!(b.N >= 2 ** 10 && b.N <= 2 ** 20 && (b.N & (b.N - 1)) === 0) || b.r < 1 || b.r > 32 || b.p < 1 || b.p > 16)
    throw new BackupError("backup has out-of-range KDF parameters");
  return b;
}
