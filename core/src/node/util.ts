import { toEvmAddress, toQorAddress } from "../seal.ts";
import { hasIdentity, loadIdentity } from "./keychain.ts";

const tty = process.stdout.isTTY;
const wrap = (code: string) => (s: string) => (tty ? `\x1b[${code}m${s}\x1b[0m` : s);
export const c = { b: wrap("1"), g: wrap("32"), r: wrap("31"), y: wrap("33"), d: wrap("2"), cy: wrap("36") };

export function flags(args: string[]): Record<string, string> {
  const out: Record<string, string> = {};
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a.startsWith("--")) {
      const k = a.slice(2);
      const v = args[i + 1] && !args[i + 1].startsWith("--") ? args[++i] : "true";
      out[k] = v;
    }
  }
  return out;
}

/** The arguments that are not flags or flag values (the same rule as `flags`). */
export function positional(args: string[]): string[] {
  const out: string[] = [];
  for (let i = 0; i < args.length; i++) {
    if (args[i].startsWith("--")) {
      if (args[i + 1] && !args[i + 1].startsWith("--")) i++;
    } else out.push(args[i]);
  }
  return out;
}

export function fail(msg: string): void {
  console.error(c.r(`error: ${msg}`));
  process.exitCode = 1;
}

/** An identity name, a qor1… or a 0x… address, in the form asked for. */
export async function resolveAddress(s: string, form: "qor1" | "0x"): Promise<string> {
  let evm: string;
  if (s.startsWith("qor1")) evm = toEvmAddress(s);
  else if (/^0x[0-9a-fA-F]{40}$/.test(s)) evm = s;
  else if (hasIdentity(s)) evm = (await loadIdentity(s)).evm;
  else throw new Error(`unknown recipient "${s}": use an identity name, qor1… or 0x…`);
  return form === "0x" ? evm : toQorAddress(evm);
}
