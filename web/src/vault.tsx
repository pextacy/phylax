import { StrictMode, useCallback, useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import { encodeAbiParameters, formatUnits, isAddress, parseEther, zeroAddress, type Hex } from "viem";
import { generatePqcKeypair } from "@qorechain/sdk";
import {
  ACTIONS,
  PhylaxTokenAbi as erc20,
  PhylaxVaultAbi as abi,
  PhylaxVaultBytecode,
  action,
  approve,
  deploy,
  deployment,
  explain,
  forge,
  publicClient,
  tamper,
  txLink,
  weiToQor,
  write,
  type Identity,
} from "@phylax/core";
import { IdentityCard, Layout, Log, short, useAction, useIdentity, useLog, PageHero} from "./shared.tsx";
import { duration } from "./lib/bytes.ts";


const MAX = 2n ** 256n - 1n;

/** v2 action ids ("vault.<name>"), computed locally: core's ACTIONS only lists the v1 ones. */
const V2 = {
  freeze: action("vault.freeze"),
  unfreeze: action("vault.unfreeze"),
  queueWithdrawal: action("vault.queueWithdrawal"),
  cancelQueued: action("vault.cancelQueued"),
} as const;

interface Queued {
  id: bigint;
  to: Hex;
  amount: bigint;
  eta: bigint;
  status: number; // 0 none, 1 pending, 2 executed, 3 cancelled
}

interface TokenHolding {
  address: Hex;
  symbol: string;
  decimals: number;
  balance: bigint;
  threshold: bigint;
}

/** State added by PhylaxVault v2 (absent on a v1 vault). */
interface VaultV2 {
  frozen: boolean;
  spent: bigint;
  dailyLimit: bigint;
  windowEnds: bigint;
  instantPqLimit: bigint;
  queued: Queued[];
  token: TokenHolding | null;
}

interface VaultState {
  balance: bigint;
  owner: Hex;
  guardian: Hex;
  threshold: bigint;
  timelock: bigint;
  pending: Hex;
  eta: bigint;
  nonce: bigint;
  v2: VaultV2 | null;
}

async function readV2(address: Hex): Promise<VaultV2 | null> {
  const pub = publicClient();
  const r = <T,>(functionName: string, args: unknown[] = []) => pub.readContract({ address, abi, functionName, args } as never) as Promise<T>;
  let base: [readonly [bigint, bigint, bigint], boolean, bigint, bigint];
  try {
    base = await Promise.all([r<readonly [bigint, bigint, bigint]>("classicalUsage"), r<boolean>("frozen"), r<bigint>("instantPqLimit"), r<bigint>("queuedCount")]);
  } catch {
    return null; // a v1 vault
  }
  const [usage, frozen, instantPqLimit, count] = base;
  const ids = Array.from({ length: Number(count) }, (_, i) => BigInt(i + 1));
  const queued = await Promise.all(
    ids.map(async (id) => {
      const [to, amount, eta, status] = await r<readonly [Hex, bigint, bigint, number]>("queued", [id]);
      return { id, to, amount, eta, status: Number(status) };
    }),
  );
  let token: TokenHolding | null = null;
  const tokenAddr = deployment("PhylaxToken").address;
  if (tokenAddr) {
    try {
      const t = tokenAddr as Hex;
      const [symbol, decimals, balance, threshold] = await Promise.all([
        pub.readContract({ address: t, abi: erc20, functionName: "symbol" }) as Promise<string>,
        pub.readContract({ address: t, abi: erc20, functionName: "decimals" }) as Promise<number>,
        pub.readContract({ address: t, abi: erc20, functionName: "balanceOf", args: [address] }) as Promise<bigint>,
        r<bigint>("tokenThreshold", [t]),
      ]);
      token = { address: t, symbol, decimals: Number(decimals), balance, threshold };
    } catch {
      /* token not reachable */
    }
  }
  return { spent: usage[0], dailyLimit: usage[1], windowEnds: usage[2], frozen, instantPqLimit, queued, token };
}

const QSTATUS = ["none", "pending", "executed", "cancelled"];

async function readVault(address: Hex): Promise<VaultState> {
  const pub = publicClient();
  const r = <T,>(functionName: string, args: unknown[] = []) => pub.readContract({ address, abi, functionName, args } as never) as Promise<T>;
  const [balance, owner, guardian, threshold, timelock, pending, eta] = await Promise.all([
    pub.getBalance({ address }),
    r<Hex>("owner"),
    r<Hex>("guardian"),
    r<bigint>("threshold"),
    r<bigint>("timelock"),
    r<Hex>("pendingGuardian"),
    r<bigint>("pendingGuardianEta"),
  ]);
  const [nonce, v2] = await Promise.all([r<bigint>("pqNonce", [guardian]), readV2(address)]);
  return { balance, owner, guardian, threshold, timelock, pending, eta, nonce, v2 };
}

const wArgs = (to: Hex, amount: bigint) => encodeAbiParameters([{ type: "address" }, { type: "uint256" }], [to, amount]);

/** The last vault address, kept in localStorage when the browser allows it. */
const remember = {
  get: () => {
    try {
      return localStorage.getItem("phylax:vault") ?? "";
    } catch {
      return "";
    }
  },
  set: (v: string) => {
    try {
      localStorage.setItem("phylax:vault", v);
    } catch {
      /* storage blocked: the address just isn't remembered */
    }
  },
};

function VaultApp() {
  const log = useLog();
  const ident = useIdentity("vault-user");
  const { busy, run } = useAction(log.add);
  const [addr, setAddr] = useState<string>(() => remember.get() || deployment("PhylaxVault").address || "");
  const [st, setSt] = useState<VaultState | null>(null);
  const [to, setTo] = useState("");
  const [amount, setAmount] = useState("0.5");
  const [newGuardian, setNewGuardian] = useState("");
  const [dep, setDep] = useState({ threshold: "0.1", timelock: "120", fund: "1" });
  const [now, setNow] = useState(() => BigInt(Math.floor(Date.now() / 1000)));
  useEffect(() => {
    const t = setInterval(() => setNow(BigInt(Math.floor(Date.now() / 1000))), 1000);
    return () => clearInterval(t);
  }, []);

  const vault = isAddress(addr) ? (addr as Hex) : null;
  const refresh = useCallback(() => {
    if (vault) readVault(vault).then(setSt).catch((e) => log.add("bad", `cannot read vault: ${explain(e)}`));
    else setSt(null);
  }, [vault, log.add]);
  useEffect(refresh, [refresh]);
  useEffect(() => {
    if (ident.id && !to) setTo(ident.id.evm);
  }, [ident.id, to]);

  const me = ident.id;
  const isOwner = me && st && me.evm.toLowerCase() === st.owner.toLowerCase();
  const isGuardian = me && st && me.evm.toLowerCase() === st.guardian.toLowerCase();

  const withSigner = (fn: (id: Identity, v: Hex) => Promise<void>) => () =>
    run(async () => {
      if (!me) throw new Error("load an identity first");
      if (!vault) throw new Error("set a vault address or deploy one");
      await fn(me, vault);
      refresh();
    });

  const simulateWithdrawPq = async (label: string, me: Identity, v: Hex, args: unknown[]) => {
    try {
      await publicClient().simulateContract({ account: me.evm, address: v, abi, functionName: "withdrawPq", args: args as never });
      log.add("bad", `${label}: the vault would pay (unexpected)`);
    } catch (e) {
      log.add("ok", `${label}: BLOCKED by the vault · ${explain(e, abi)}`);
    }
  };

  return (
    <Layout page="vault">
      <PageHero
        seed="vault"
        eyebrow="Post-quantum dApp · Vault"
        title="A stolen key moves pocket change"
        lede={
          <>
            The owner withdraws small amounts alone. Anything larger, and every change of rules, needs the guardian's <b>ML-DSA-87</b> signature, checked on chain.
          </>
        }
      />

      <div className="grid">
        <IdentityCard
          role="you"
          title="Your testnet identity"
          hint="Owner and/or guardian of a vault. One set of secret words gives the secp256k1 key and the ML-DSA-87 key."
          ident={ident}
          log={log}
          windowTargets={() => (vault ? [vault] : [])}
          windowTxs={8}
        />

        <div className="card">
          <h2>
            Vault
          </h2>
          <p className="sub">Use the Phylax demo vault, any vault address, or deploy your own (you become owner and guardian).</p>
          <label>Vault address</label>
          <input
            value={addr}
            onChange={(e) => {
              setAddr(e.target.value.trim());
              remember.set(e.target.value.trim());
            }}
            placeholder="0x…"
          />
          {st && (
            <dl className="kv" style={{ marginTop: 12 }}>
              <dt>Balance</dt>
              <dd>{weiToQor(st.balance)}</dd>
              <dt>Owner (ECDSA)</dt>
              <dd>
                {st.owner} {isOwner && <span className="pill ok">you</span>}
              </dd>
              <dt>Guardian (PQ)</dt>
              <dd>
                {st.guardian} {isGuardian && <span className="pill ok">you</span>}
              </dd>
              <dt>Threshold</dt>
              <dd>{weiToQor(st.threshold)} classical max</dd>
              <dt>Timelock</dt>
              <dd>{st.timelock.toString()} s for guardian rotation</dd>
              <dt>PQ approvals used</dt>
              <dd>{st.nonce.toString()}</dd>
              {st.v2 && (
                <>
                  <dt>Status</dt>
                  <dd>{st.v2.frozen ? <span className="pill bad">FROZEN · classical paths closed</span> : <span className="pill ok">active</span>}</dd>
                  <dt>Instant PQ max</dt>
                  <dd>{st.v2.instantPqLimit === MAX ? "unlimited" : `${weiToQor(st.v2.instantPqLimit)} (above: queue)`}</dd>
                  {st.v2.token && (
                    <>
                      <dt>{st.v2.token.symbol}</dt>
                      <dd>
                        {formatUnits(st.v2.token.balance, st.v2.token.decimals)} {st.v2.token.symbol}{" "}
                        <span className="mutedc">
                          (classical ≤ {formatUnits(st.v2.token.threshold, st.v2.token.decimals)}/tx)
                        </span>
                      </dd>
                    </>
                  )}
                </>
              )}
              {st.pending !== zeroAddress && (
                <>
                  <dt>Pending guardian</dt>
                  <dd>
                    {st.pending} from {new Date(Number(st.eta) * 1000).toLocaleTimeString()}
                  </dd>
                </>
              )}
            </dl>
          )}
          <details style={{ marginTop: 12 }}>
            <summary className="mutedc" style={{ cursor: "pointer", fontSize: 13 }}>
              Deploy my own vault
            </summary>
            <div className="row">
              <input value={dep.threshold} onChange={(e) => setDep({ ...dep, threshold: e.target.value })} title="classical threshold (QOR)" />
              <input value={dep.timelock} onChange={(e) => setDep({ ...dep, timelock: e.target.value })} title="timelock (s)" />
              <input value={dep.fund} onChange={(e) => setDep({ ...dep, fund: e.target.value })} title="initial deposit (QOR)" />
            </div>
            <p className="warn">threshold QOR · timelock seconds · initial deposit QOR. Needs an open EVM window without target restriction (contract creation).</p>
            <div className="row">
              <button
                className="primary"
                disabled={busy || !me}
                onClick={() =>
                  run(async () => {
                    log.add("info", "Deploying PhylaxVault (you = owner and guardian)…");
                    const d = await deploy(me!, abi, PhylaxVaultBytecode, [me!.evm, me!.evm, parseEther(dep.threshold), BigInt(dep.timelock)], parseEther(dep.fund));
                    setAddr(d.address);
                    remember.set(d.address);
                    log.add("ok", `PhylaxVault deployed at ${d.address}`, txLink(d.hash));
                  })
                }
              >
                Deploy
              </button>
            </div>
          </details>
        </div>

        <div className="card">
          <h2>
            Withdraw
          </h2>
          <p className="sub">Try the same withdrawal both ways.</p>
          <label>Recipient</label>
          <input value={to} onChange={(e) => setTo(e.target.value.trim())} placeholder="0x…" />
          <label>Amount (QOR)</label>
          <input value={amount} onChange={(e) => setAmount(e.target.value)} />
          <div className="row">
            <button
              disabled={busy || !st}
              onClick={withSigner(async (me, v) => {
                log.add("info", `Classical withdrawal of ${amount} QOR, signed with the ECDSA key only…`);
                try {
                  const r = await write(me, { address: v, abi, functionName: "withdraw", args: [to as Hex, parseEther(amount)], gas: 200_000n });
                  log.add("ok", `WITHDRAWN with ECDSA alone (amount ≤ threshold)`, txLink(r.hash));
                } catch (e) {
                  log.add("bad", `REFUSED · ${explain(e, abi)}`);
                }
              })}
            >
              ECDSA-only withdraw
            </button>
            <button
              className="primary"
              disabled={busy || !st || !isGuardian}
              title={isGuardian ? "" : "only the guardian can sign the PQ approval"}
              onClick={withSigner(async (me, v) => {
                const a = parseEther(amount);
                const ap = await approve(me, v, abi, ACTIONS.vault.withdraw, wArgs(to as Hex, a));
                log.add("info", `Guardian signed with ML-DSA-87 in this tab: message ${(ap.message.length - 2) / 2} B, signature ${(ap.signature.length - 2) / 2} B`);
                const r = await write(me, { address: v, abi, functionName: "withdrawPq", args: [to as Hex, a, ap.deadline, ap.signature], gas: 2_000_000n });
                log.add("ok", `WITHDRAWN ${amount} QOR · pqcVerify: valid · gas ${r.receipt.gasUsed}`, txLink(r.hash));
                await simulateWithdrawPq("Replay of the same approval", me, v, [to, a, ap.deadline, ap.signature]);
              })}
            >
              PQ-approved withdraw
            </button>
          </div>
        </div>

        <div className="card">
          <h2>
            Attacks
          </h2>
          <p className="sub">Simulated against the real contract on testnet; nothing is spent.</p>
          <div className="row">
            <button
              disabled={busy || !st || !isGuardian}
              onClick={withSigner(async (me, v) => {
                const a = parseEther(amount);
                const ap = await approve(me, v, abi, ACTIONS.vault.withdraw, wArgs(to as Hex, a));
                await simulateWithdrawPq("Stolen ECDSA key + attacker's own ML-DSA-87 key", me, v, [to, a, ap.deadline, forge(ap.message, generatePqcKeypair().secretKey)]);
                await simulateWithdrawPq("Genuine approval with one bit flipped", me, v, [to, a, ap.deadline, tamper(ap.signature)]);
                await simulateWithdrawPq("Genuine approval, amount raised ×10", me, v, [to, a * 10n, ap.deadline, ap.signature]);
                await simulateWithdrawPq("Genuine approval, expired deadline", me, v, [to, a, 1n, ap.signature]);
              })}
            >
              Run the four attacks
            </button>
          </div>
        </div>

        <div className="card">
          <h2>
            Guardian rotation
          </h2>
          <p className="sub">PQ-approved and time-locked. The new guardian must already hold a registered, proven ML-DSA-87 key.</p>
          <label>New guardian</label>
          <input value={newGuardian} onChange={(e) => setNewGuardian(e.target.value.trim())} placeholder="0x…" />
          <div className="row">
            <button
              disabled={busy || !isGuardian || !isAddress(newGuardian)}
              onClick={withSigner(async (me, v) => {
                const ap = await approve(me, v, abi, ACTIONS.vault.proposeGuardian, encodeAbiParameters([{ type: "address" }], [newGuardian as Hex]));
                const r = await write(me, { address: v, abi, functionName: "proposeGuardian", args: [newGuardian, ap.deadline, ap.signature], gas: 2_000_000n });
                log.add("ok", "Rotation proposed (ML-DSA-87 approved); active after the timelock", txLink(r.hash));
              })}
            >
              Propose
            </button>
            <button
              disabled={busy || !st || st.pending === zeroAddress}
              onClick={withSigner(async (me, v) => {
                try {
                  const r = await write(me, { address: v, abi, functionName: "activateGuardian", args: [], gas: 200_000n });
                  log.add("ok", "New guardian active", txLink(r.hash));
                } catch (e) {
                  log.add("bad", `Not yet · ${explain(e, abi)}`);
                }
              })}
            >
              Activate
            </button>
            <button
              disabled={busy || !isGuardian || !st || st.pending === zeroAddress}
              onClick={withSigner(async (me, v) => {
                const ap = await approve(me, v, abi, ACTIONS.vault.cancelGuardian, encodeAbiParameters([{ type: "address" }], [st!.pending]));
                const r = await write(me, { address: v, abi, functionName: "cancelGuardian", args: [ap.deadline, ap.signature], gas: 2_000_000n });
                log.add("ok", "Rotation cancelled", txLink(r.hash));
              })}
            >
              Cancel
            </button>
          </div>
        </div>

        {st?.v2 && (
          <div className="card">
            <h2>
              Emergency freeze &amp; daily limit {st.v2.frozen ? <span className="pill bad">FROZEN</span> : <span className="pill ok">active</span>}
            </h2>
            <p className="sub">
              The owner can freeze instantly with ECDSA: freezing only takes power away from the classical key, so a thief gains nothing by it. Unfreezing gives
              that power back, so it always needs the guardian's ML-DSA-87 approval. PQ withdrawals keep working while frozen.
            </p>
            <label>Classical spending in the current 24 h window</label>
            <div className="bar">
              <i
                style={{
                  width: `${st.v2.dailyLimit === 0n ? 100 : Math.min(100, Number((st.v2.spent * 10000n) / (st.v2.dailyLimit === MAX ? MAX : st.v2.dailyLimit)) / 100)}%`,
                }}
              />
            </div>
            <div className="mutedc" style={{ fontSize: 12 }}>
              {weiToQor(st.v2.spent)} of {st.v2.dailyLimit === MAX ? "unlimited" : weiToQor(st.v2.dailyLimit)}
              {st.v2.windowEnds > now ? ` · resets in ${duration(Number(st.v2.windowEnds - now))}` : " · no window open"}
            </div>
            <div className="row">
              <button
                disabled={busy || !isOwner || st.v2.frozen}
                title={isOwner ? "" : "only the owner"}
                onClick={withSigner(async (me, v) => {
                  const r = await write(me, { address: v, abi, functionName: "ownerFreeze", args: [], gas: 200_000n });
                  log.add("ok", "FROZEN instantly with the owner's ECDSA key", txLink(r.hash));
                })}
              >
                Owner freeze (ECDSA)
              </button>
              <button
                disabled={busy || !isGuardian || st.v2.frozen}
                onClick={withSigner(async (me, v) => {
                  const ap = await approve(me, v, abi, V2.freeze, "0x");
                  const r = await write(me, { address: v, abi, functionName: "freeze", args: [ap.deadline, ap.signature], gas: 2_000_000n });
                  log.add("ok", "FROZEN by the guardian (ML-DSA-87 approved)", txLink(r.hash));
                })}
              >
                Guardian freeze (PQ)
              </button>
              <button
                className="primary"
                disabled={busy || !isGuardian || !st.v2.frozen}
                title={isGuardian ? "" : "only the guardian can sign the PQ approval"}
                onClick={withSigner(async (me, v) => {
                  const ap = await approve(me, v, abi, V2.unfreeze, "0x");
                  const r = await write(me, { address: v, abi, functionName: "unfreeze", args: [ap.deadline, ap.signature], gas: 2_000_000n });
                  log.add("ok", "UNFROZEN (ML-DSA-87 approved): classical paths open again", txLink(r.hash));
                })}
              >
                Unfreeze (PQ)
              </button>
            </div>
          </div>
        )}

        {st?.v2 && (
          <div className="card">
            <h2>
              Time-locked queue
            </h2>
            <p className="sub">
              Large withdrawals are queued with the guardian's approval and can be executed by anyone after the {st.timelock.toString()} s timelock; the guardian
              can cancel in between. It uses the recipient and amount from Withdraw.
            </p>
            <div className="row">
              <button
                className="primary"
                disabled={busy || !isGuardian || !isAddress(to)}
                onClick={withSigner(async (me, v) => {
                  const a = parseEther(amount);
                  const ap = await approve(me, v, abi, V2.queueWithdrawal, wArgs(to as Hex, a));
                  const r = await write(me, { address: v, abi, functionName: "queueWithdrawal", args: [to as Hex, a, ap.deadline, ap.signature], gas: 2_000_000n });
                  log.add("ok", `Queued ${amount} QOR → ${to} (ML-DSA-87 approved)`, txLink(r.hash));
                })}
              >
                Queue {amount} QOR
              </button>
            </div>
            {st.v2.queued.length > 0 && (
              <table style={{ marginTop: 12 }}>
                <thead>
                  <tr>
                    <th>#</th>
                    <th>Amount → to</th>
                    <th>Status</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {[...st.v2.queued].reverse().map((q) => {
                    const pending = q.status === 1;
                    const ready = pending && q.eta <= now;
                    return (
                      <tr key={String(q.id)}>
                        <td className="mono">{String(q.id)}</td>
                        <td className="mono">
                          {weiToQor(q.amount)}
                          <br />
                          <span className="mutedc">{short(q.to)}</span>
                        </td>
                        <td>
                          {pending ? (
                            ready ? (
                              <span className="pill ok">ready</span>
                            ) : (
                              <span className="pill">in {duration(Number(q.eta - now))}</span>
                            )
                          ) : (
                            <span className={`pill ${q.status === 2 ? "ok" : "bad"}`}>{QSTATUS[q.status] ?? q.status}</span>
                          )}
                        </td>
                        <td>
                          {pending && (
                            <div className="row" style={{ marginTop: 0 }}>
                              <button
                                disabled={busy || !ready}
                                onClick={withSigner(async (me, v) => {
                                  const r = await write(me, { address: v, abi, functionName: "executeQueued", args: [q.id], gas: 300_000n });
                                  log.add("ok", `Queued withdrawal #${q.id} paid`, txLink(r.hash));
                                })}
                              >
                                Execute
                              </button>
                              <button
                                disabled={busy || !isGuardian}
                                onClick={withSigner(async (me, v) => {
                                  const ap = await approve(me, v, abi, V2.cancelQueued, encodeAbiParameters([{ type: "uint256" }], [q.id]));
                                  const r = await write(me, { address: v, abi, functionName: "cancelQueued", args: [q.id, ap.deadline, ap.signature], gas: 2_000_000n });
                                  log.add("ok", `Queued withdrawal #${q.id} cancelled (ML-DSA-87 approved)`, txLink(r.hash));
                                })}
                              >
                                Cancel
                              </button>
                            </div>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            )}
          </div>
        )}
      </div>
      <Log lines={log.lines} />
    </Layout>
  );
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <VaultApp />
  </StrictMode>,
);
