/**
 * `phylax-ext doctor`: a read-only health check of the network and the
 * deployment before a demo. It sends no transactions and needs no keys:
 * - the EVM endpoint answers and reports the expected chain id,
 * - blocks are being produced and the base fee is what config says,
 * - the pqcVerify / pqcKeyStatus precompiles answer real ABI calls
 *   (a junk signature must be rejected; an empty account must have no key),
 * - every configured contract address actually holds code.
 */
import { createPublicClient, http, parseAbi, type Hex, type PublicClient, type Transport } from "viem";

export const PRECOMPILES = {
  pqcVerify: "0x0000000000000000000000000000000000000a01",
  pqcKeyStatus: "0x0000000000000000000000000000000000000a02",
} as const satisfies Record<string, Hex>;

const PQC_ABI = parseAbi([
  "function pqcVerify(bytes pubkey, bytes signature, bytes message) view returns (bool)",
  "function pqcKeyStatus(address account) view returns (bool registered, uint8 algorithmId, bytes pubkey, bool possessionProven)",
]);

export interface Check {
  name: string;
  ok: boolean;
  detail: string;
}

export interface DoctorInput {
  evmChainId: number;
  baseFeeGwei?: number;
  contracts: Record<string, string>; // name → address ("" = not deployed)
}

export async function doctor(cfg: DoctorInput, transport: Transport): Promise<Check[]> {
  const pub = createPublicClient({ transport }) as PublicClient;
  const checks: Check[] = [];
  const run = async (name: string, f: () => Promise<[boolean, string]>) => {
    try {
      const [ok, detail] = await f();
      checks.push({ name, ok, detail });
    } catch (e) {
      checks.push({ name, ok: false, detail: (e as Error).message.split("\n")[0] });
    }
  };

  await run("chain id", async () => {
    const id = await pub.getChainId();
    return [id === cfg.evmChainId, `${id} (expected ${cfg.evmChainId})`];
  });
  await run("block production", async () => {
    const b = await pub.getBlock();
    const age = Math.floor(Date.now() / 1000) - Number(b.timestamp);
    return [age < 120, `block ${b.number}, ${age}s old`];
  });
  if (cfg.baseFeeGwei !== undefined)
    await run("base fee", async () => {
      const b = await pub.getBlock();
      const gwei = Number((b.baseFeePerGas ?? 0n) / 1_000_000_000n);
      return [gwei <= cfg.baseFeeGwei! * 2, `${gwei} gwei (config ${cfg.baseFeeGwei})`];
    });
  // Precompiles have no bytecode: a well-formed call that decodes is the liveness signal.
  await run("precompile pqcVerify", async () => {
    const ok = await pub.readContract({ address: PRECOMPILES.pqcVerify, abi: PQC_ABI, functionName: "pqcVerify", args: ["0x01", "0x02", "0x03"] });
    return [ok === false, ok === false ? "answers, rejects a junk signature" : "ACCEPTED a junk signature"];
  });
  await run("precompile pqcKeyStatus", async () => {
    const [registered] = await pub.readContract({
      address: PRECOMPILES.pqcKeyStatus, abi: PQC_ABI, functionName: "pqcKeyStatus", args: ["0x0000000000000000000000000000000000000001"],
    });
    return [registered === false, registered ? "reports a key for 0x…01 (unexpected)" : "answers, no key for 0x…01"];
  });
  for (const [name, addr] of Object.entries(cfg.contracts)) {
    if (!addr) {
      checks.push({ name: `contract ${name}`, ok: false, detail: "not deployed (no address in config)" });
      continue;
    }
    await run(`contract ${name}`, async () => {
      const code = await pub.getCode({ address: addr as Hex });
      const n = code ? (code.length - 2) / 2 : 0;
      return [n > 0, n > 0 ? `${addr} (${n} bytes)` : `${addr} has NO code`];
    });
  }
  return checks;
}

export const httpTransport = (url: string) => http(url, { timeout: 10_000, retryCount: 1 });

export function formatChecks(checks: Check[]): string {
  const bad = checks.filter((c) => !c.ok).length;
  return [...checks.map((c) => `${c.ok ? "✔" : "✘"} ${c.name.padEnd(28)} ${c.detail}`), "", bad ? `${bad} problem(s)` : "all good"].join("\n");
}
