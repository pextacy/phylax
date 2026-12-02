import chains from "../../config/chains.json" with { type: "json" };

export type ContractName = (typeof import("./abi.ts").CONTRACT_NAMES)[number];

export interface NetworkConfig {
  name: string;
  cosmosChainId: string;
  evmChainId: number;
  rest: string;
  rpc: string;
  evmRpc: string;
  explorerTx: string;
  explorerAddress: string;
  /** Appended to explorer links: the explorer opens on mainnet unless told otherwise. */
  explorerQuery?: string;
  faucet: string;
  baseFeeGwei: number;
  logRange: number;
}

export interface Deployment {
  address: `0x${string}` | "";
  block: number;
}

const net = chains.testnet as NetworkConfig;

/** The active network. Endpoints can be overridden from the environment (Node) for a private node. */
export const NETWORK: NetworkConfig = {
  ...net,
  rest: envOr("QORE_REST", net.rest),
  rpc: envOr("QORE_RPC", net.rpc),
  evmRpc: envOr("QORE_EVM_RPC", net.evmRpc),
};

/** Deployed contract addresses (config/chains.json, overridable per contract with e.g. PHYLAX_VAULT_ADDRESS). */
export function deployment(name: ContractName): Deployment {
  const d = (chains.contracts as Record<ContractName, Deployment>)[name];
  const envKey = `PHYLAX_${name.replace(/([a-z])([A-Z])/g, "$1_$2").toUpperCase()}_ADDRESS`;
  const override = envOr(envKey, "");
  if (override) return { address: override as `0x${string}`, block: Number(envOr(`${envKey}_BLOCK`, "0")) };
  return d ?? { address: "", block: 0 };
}

export function contractAddress(name: ContractName): `0x${string}` {
  const d = deployment(name);
  if (!d.address) throw new Error(`${name} is not deployed yet: run "npm run phylax -- deploy" (or set its address in config/chains.json)`);
  return d.address;
}

function envOr(key: string, fallback: string): string {
  const p = (globalThis as { process?: { env?: Record<string, string | undefined> } }).process;
  const v = p?.env?.[key]?.trim();
  return v ? v : fallback;
}

/** The governance-approved Native receipts contract the Cross-VM router writes to. */
export const NATIVE_RECEIPTS: string = (chains as { nativeReceiptsContract?: string }).nativeReceiptsContract ?? "";

export const txLink = (hash: string) => `${NETWORK.explorerTx}${hash}${NETWORK.explorerQuery ?? ""}`;
export const addressLink = (addr: string) => `${NETWORK.explorerAddress}${addr}${NETWORK.explorerQuery ?? ""}`;
