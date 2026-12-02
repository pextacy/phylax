/**
 * phylax-ext: offline and read-only tools for Phylax.
 *
 *   npx tsx tools/src/cli.ts <command> [...]
 *
 *   backup export <identity>          print a passphrase-encrypted backup line (stdout only)
 *   backup verify <backup-line>       check passphrase + integrity, show the account (never prints words)
 *   backup inspect <backup-line>      show the clear header (no passphrase)
 *   decode-pq <hex>                   explain a PqGuard message before signing it
 *   classify <hex>                    what is this blob? (ML-DSA key/sig, ML-KEM key, PQ message)
 *   hash-file <path>                  sha256 docHash for PqNotary / PqEscrow deliveries
 *   op-hash <calls.json> [pred] [salt]  PqTimelock operation id
 *   vest --deposit <wei> --start <s> --cliff <s> --end <s> [--now <s>] [--withdrawn <wei>] [--base <wei>]
 *   escrow-steps --status <Open|Delivered|…> --deadline <s> [--now <s>] [--disputed-at <s>]
 *   lint-session <limits.json> [--treasury <wei>]
 *   decode-revert <hex> [--contract PqStream]
 *   doctor [--rpc <url>]              read-only network + deployment health check
 *
 * Passphrases are read from a hidden prompt, or from PHYLAX_BACKUP_PASSPHRASE
 * exported in the shell for non-interactive use. Nothing is written to disk.
 */
import { readFileSync, realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { createInterface } from "node:readline";
import type { Hex } from "viem";
import chains from "../../config/chains.json" with { type: "json" };
import { exportBackup, importBackup, inspectBackup } from "./backup.ts";
import { classifyPqBytes, decodePqMessage, describePqMessage } from "./pqmsg.ts";
import { docHash, escrowNextSteps, hashOperation, vested, withdrawable, type EscrowStatus, type TimelockCall } from "./ext.ts";
import { lintSession } from "./lint.ts";
import { decodeRevert, EXT_ABIS } from "./decode.ts";
import { doctor, formatChecks, httpTransport } from "./doctor.ts";

export function parseFlags(args: string[]): { pos: string[]; f: Record<string, string> } {
  const pos: string[] = [];
  const f: Record<string, string> = {};
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a.startsWith("--")) f[a.slice(2)] = args[i + 1] && !args[i + 1].startsWith("--") ? args[++i] : "true";
    else pos.push(a);
  }
  return { pos, f };
}

async function passphrase(confirm: boolean): Promise<string> {
  const env = process.env.PHYLAX_BACKUP_PASSPHRASE;
  if (env) return env;
  if (!process.stdin.isTTY) throw new Error("no TTY: export PHYLAX_BACKUP_PASSPHRASE for this shell session");
  const ask = (q: string) =>
    new Promise<string>((res) => {
      // the prompt goes to stderr: stdout carries only the result (e.g. a backup line redirected to a file)
      const rl = createInterface({ input: process.stdin, output: process.stderr, terminal: true });
      const out = rl as unknown as { _writeToOutput: (s: string) => void };
      out._writeToOutput = (s: string) => (s.includes(q) ? process.stderr.write(s) : undefined);
      rl.question(q, (a) => {
        rl.close();
        process.stderr.write("\n");
        res(a);
      });
    });
  const p = await ask("passphrase: ");
  if (confirm && (await ask("again: ")) !== p) throw new Error("passphrases differ");
  return p;
}

const big = (s: string | undefined, name: string) => {
  if (s === undefined) throw new Error(`--${name} is required`);
  return BigInt(s);
};
const nowS = (f: Record<string, string>) => (f.now ? BigInt(f.now) : BigInt(Math.floor(Date.now() / 1000)));
const asHex = (s: string | undefined, what: string): Hex => {
  if (!s || !/^0x[0-9a-fA-F]*$/.test(s)) throw new Error(`${what} must be 0x-prefixed hex`);
  return s as Hex;
};

export async function main(argv: string[], log: (s: string) => void = console.log): Promise<number> {
  const [cmd, ...rest] = argv;
  const { pos, f } = parseFlags(rest);
  switch (cmd) {
    case "backup": {
      const [sub, arg] = pos;
      if (sub === "export") {
        if (!arg) throw new Error("usage: backup export <identity>");
        const { loadIdentity } = await import("../../core/src/node/keychain.ts");
        const id = await loadIdentity(arg);
        log(await exportBackup(id.name, id.mnemonic, await passphrase(true)));
        return 0;
      }
      if (sub === "verify") {
        const id = await importBackup(asLine(arg), await passphrase(false));
        log(`ok: backup of "${id.name}" opens and re-derives ${id.evm} / ${id.cosmos}`);
        return 0;
      }
      if (sub === "inspect") {
        const h = inspectBackup(asLine(arg));
        log(`identity ${h.name}\naccount  ${h.evm}\nkdf      scrypt N=${h.kdf.N} r=${h.kdf.r} p=${h.kdf.p}`);
        return 0;
      }
      throw new Error("usage: backup export|verify|inspect …");
    }
    case "decode-pq":
      log(describePqMessage(decodePqMessage(asHex(pos[0], "message"))));
      return 0;
    case "classify":
      log(classifyPqBytes(asHex(pos[0], "value")));
      return 0;
    case "hash-file":
      if (!pos[0]) throw new Error("usage: hash-file <path>");
      log(docHash(readFileSync(pos[0])));
      return 0;
    case "op-hash": {
      if (!pos[0]) throw new Error("usage: op-hash <calls.json> [predecessor] [salt]");
      const raw = JSON.parse(readFileSync(pos[0], "utf8")) as { target: Hex; value: string | number; data: Hex }[];
      const calls: TimelockCall[] = raw.map((c) => ({ target: c.target, value: BigInt(c.value), data: c.data }));
      const zero = `0x${"0".repeat(64)}` as Hex;
      log(hashOperation(calls, (pos[1] as Hex) ?? zero, (pos[2] as Hex) ?? zero));
      return 0;
    }
    case "vest": {
      const s = {
        deposit: big(f.deposit, "deposit"),
        withdrawn: f.withdrawn ? BigInt(f.withdrawn) : 0n,
        baseVested: f.base ? BigInt(f.base) : 0n,
        start: big(f.start, "start"),
        cliff: f.cliff ? BigInt(f.cliff) : big(f.start, "start"),
        end: big(f.end, "end"),
        pausedAt: 0n,
        cancelled: false,
      };
      const now = nowS(f);
      log(`vested ${vested(s, now)} wei, withdrawable ${withdrawable(s, now)} wei at ${now}`);
      return 0;
    }
    case "escrow-steps": {
      const r = escrowNextSteps((f.status ?? "Open") as EscrowStatus, big(f.deadline, "deadline"), nowS(f), f["disputed-at"] ? BigInt(f["disputed-at"]) : 0n);
      log(r.steps.length ? r.steps.join("\n") : "settled: nothing to do");
      if (r.opensAt) log(`next option opens at ${r.opensAt}`);
      return 0;
    }
    case "lint-session": {
      if (!pos[0]) throw new Error("usage: lint-session <limits.json>");
      const j = JSON.parse(readFileSync(pos[0], "utf8"));
      const r = lintSession(
        { perTxCap: BigInt(j.perTxCap), periodCap: BigInt(j.periodCap), period: BigInt(j.period), expiry: BigInt(j.expiry), maxTxs: Number(j.maxTxs) },
        j.permissions ?? [],
        undefined,
        { treasury: f.treasury ? BigInt(f.treasury) : undefined },
      );
      r.errors.forEach((e) => log(`error: ${e}`));
      r.warnings.forEach((w) => log(`warning: ${w}`));
      log(`worst case over the session: ${r.worstCase} wei`);
      return r.ok ? 0 : 2;
    }
    case "decode-revert": {
      const r = decodeRevert(asHex(pos[0], "revert data"), f.contract as keyof typeof EXT_ABIS | undefined);
      if (!r) {
        log("unknown revert data (not an extension-contract error)");
        return 2;
      }
      log(r.text + (r.hint ? `\nhint: ${r.hint}` : ""));
      return 0;
    }
    case "doctor": {
      const t = chains.testnet;
      const contracts = Object.fromEntries(Object.entries(chains.contracts).map(([k, v]) => [k, (v as { address: string }).address]));
      const checks = await doctor({ evmChainId: t.evmChainId, baseFeeGwei: t.baseFeeGwei, contracts }, httpTransport(f.rpc ?? t.evmRpc));
      log(formatChecks(checks));
      return checks.every((c) => c.ok) ? 0 : 2;
    }
    default:
      log(readFileSync(new URL(import.meta.url), "utf8").split("*/")[0].replace(/^\/\*\*?|^ \* ?/gm, "").trim());
      return cmd && !["help", "--help", "-h"].includes(cmd) ? 1 : 0;
  }
}

const asLine = (s: string | undefined) => {
  if (!s) throw new Error("pass the backup line as an argument");
  return s;
};

if (process.argv[1] && realpathSync(fileURLToPath(import.meta.url)) === realpathSync(process.argv[1])) {
  main(process.argv.slice(2)).then(
    (code) => (process.exitCode = code),
    (e) => {
      console.error(`error: ${(e as Error).message}`);
      process.exitCode = 1;
    },
  );
}
