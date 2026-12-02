/**
 * Secrets for the CLIs. Never on disk in the repo, never logged.
 *
 * Order of lookup for identity <name>:
 *   1. PHYLAX_MNEMONIC_<NAME> exported in the current shell (for one session),
 *   2. the macOS keychain item  service "phylax", account <name>.
 */
import { execFileSync } from "node:child_process";
import { identityFromMnemonic, newMnemonic, type Identity } from "../identity.ts";

const SERVICE = "phylax";
const envKey = (name: string) => `PHYLAX_MNEMONIC_${name.toUpperCase().replace(/[^A-Z0-9]/g, "_")}`;

function checkName(name: string) {
  if (!/^[a-z][a-z0-9-]{0,23}$/.test(name)) throw new Error(`identity names are short lowercase words, e.g. owner, agent, bob (got "${name}")`);
}

/** `security` exits with 44 when the item does not exist. */
const ITEM_NOT_FOUND = 44;

function keychainRead(name: string): string | null {
  if (process.platform !== "darwin") return null;
  try {
    return execFileSync("security", ["find-generic-password", "-s", SERVICE, "-a", name, "-w"], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim();
  } catch (e) {
    if ((e as { status?: number }).status === ITEM_NOT_FOUND) return null;
    // A locked keychain or a denied prompt is not "no identity": say so instead of
    // letting the caller go on and create (and overwrite) one.
    throw new Error(`could not read identity "${name}" from the macOS keychain (is it locked, or was access denied?)`);
  }
}

function keychainWrite(name: string, secret: string) {
  if (process.platform !== "darwin") {
    throw new Error(`no macOS keychain here: export ${envKey(name)}="<24 words>" in your shell instead`);
  }
  if (!/^[a-z ]+$/.test(secret)) throw new Error("refusing to store a secret that is not BIP-39 words");
  // The secret goes through stdin (security -i), never argv: argv shows up in `ps`
  // and in the message of any error execFileSync throws.
  try {
    execFileSync("security", ["-i"], {
      input: `add-generic-password -s ${SERVICE} -a ${name} -l "Phylax testnet identity: ${name}" -w "${secret}"\n`,
      stdio: ["pipe", "ignore", "ignore"],
    });
  } catch {
    throw new Error(`could not store identity "${name}" in the macOS keychain (locked, or an item with that name exists)`);
  }
  if (keychainRead(name) !== secret) throw new Error(`the keychain did not keep identity "${name}"`);
}

export function hasIdentity(name: string): boolean {
  checkName(name);
  return Boolean(process.env[envKey(name)]?.trim() || keychainRead(name));
}

export async function loadIdentity(name: string): Promise<Identity> {
  checkName(name);
  const m = process.env[envKey(name)]?.trim() || keychainRead(name);
  if (!m) throw new Error(`no identity "${name}": create it with  npm run phylax -- keys new ${name}  (or export ${envKey(name)})`);
  return identityFromMnemonic(name, m);
}

/** Create a new testnet identity and store its mnemonic in the keychain. Refuses to overwrite. */
export async function createIdentity(name: string): Promise<Identity> {
  checkName(name);
  if (hasIdentity(name)) throw new Error(`identity "${name}" already exists; not overwriting`);
  const m = newMnemonic();
  keychainWrite(name, m);
  return identityFromMnemonic(name, m);
}
