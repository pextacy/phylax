import { StrictMode, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { createRoot } from "react-dom/client";
import { isAddress, type Hex } from "viem";
import {
  ACTIONS,
  WardenAccountAbi as abi,
  addressLink,
  approve,
  deployment,
  explain,
  getLogsChunked,
  publicClient,
  txLink,
  weiToQor,
  write,
} from "@phylax/core";
import {
  Empty,
  ErrorNote,
  Gauge,
  HowItWorks,
  IdentityCard,
  Layout,
  Loading,
  Log,
  TxButton,
  short,
  useAction,
  useIdentity,
  useInterval,
  useLog,
  useNow,
  FilePicker,
  PageHero,
} from "./shared.tsx";
import { duration } from "./lib/bytes.ts";
import { scanRefused, type RefusedTx, type ScanProgress } from "./lib/refused.ts";

interface SessionView {
  agent: Hex;
  active: boolean;
  epoch: number;
  perTxCap: bigint;
  periodCap: bigint;
  period: bigint;
  periodStart: bigint;
  expiry: bigint;
  maxTxs: number;
  spent: bigint;
  txCount: number;
  remaining: { perTx: bigint; inPeriod: bigint; txs: bigint } | null;
}

interface FeedRow {
  key: string;
  block: bigint;
  name: string;
  detail: string;
  tx: string;
  agent?: string;
  value?: bigint;
}

interface TraceStep {
  invoice: { id: string; vendor: string; amountQor: string; payTo: string };
  intent: { pay: boolean; reasoning: string; planner: string };
  outcome: string;
  reason?: string;
  tx?: string;
}

interface ScanState {
  addr: string;
  next: bigint;
  rows: Map<string, FeedRow>;
  agents: Set<Hex>;
}

const fmtArgs = (a: Record<string, unknown>) =>
  Object.entries(a)
    .map(([k, v]) => `${k}=${typeof v === "bigint" ? v.toString() : typeof v === "string" && v.length > 42 ? `${v.slice(0, 14)}…` : String(v)}`)
    .join(" ");

function describe(name: string, a: Record<string, unknown>): Pick<FeedRow, "detail" | "agent" | "value"> {
  switch (name) {
    case "Executed":
      return {
        detail: `${short(String(a.agent))} paid ${weiToQor(a.value as bigint)} to ${short(String(a.target))} · "${a.memo}" · period total ${weiToQor(a.spentInPeriod as bigint)} · tx #${a.txCount}`,
        agent: String(a.agent).toLowerCase(),
        value: a.value as bigint,
      };
    case "SessionCreated":
      return { detail: `agent ${short(String(a.agent))}, epoch ${a.epoch}`, agent: String(a.agent).toLowerCase() };
    case "SessionRevoked":
      return { detail: `agent ${short(String(a.agent))} revoked (epoch ${a.epoch})`, agent: String(a.agent).toLowerCase() };
    case "Deposited":
      return { detail: `${weiToQor(a.amount as bigint)} from ${short(String(a.from))}` };
    case "OwnerWithdrawal":
      return { detail: `${weiToQor(a.amount as bigint)} to ${short(String(a.to))}` };
    case "PqApproved":
      return { detail: `ML-DSA-87 approval #${a.nonce} by ${short(String(a.signer))}, verified by pqcVerify` };
    case "Paused":
    case "Resumed":
      return { detail: `by ${short(String(a.by))}` };
    case "CallApproved":
      return {
        detail: `owner approved ${weiToQor(a.value as bigint)} call to ${short(String(a.target))} for ${short(String(a.agent))} until ${new Date(Number(a.validUntil) * 1000).toLocaleString()}`,
        agent: String(a.agent).toLowerCase(),
      };
    case "ApprovedCallExecuted":
      return { detail: `${short(String(a.agent))} ran approved call → ${short(String(a.target))} ${weiToQor(a.value as bigint)} · "${a.memo}"`, agent: String(a.agent).toLowerCase() };
    default:
      return { detail: fmtArgs(a) };
  }
}

function WardenApp() {
  const log = useLog();
  const owner = useIdentity("warden-owner");
  const { busy, run } = useAction(log.add);
  const [addr, setAddr] = useState<string>(() => {
    try {
      return localStorage.getItem("phylax:warden") || deployment("WardenAccount").address || "";
    } catch {
      return deployment("WardenAccount").address || "";
    }
  });
  const [state, setState] = useState<{ balance: bigint; paused: boolean; owner: Hex; sessions: SessionView[]; at: number } | null>(null);
  const [loadErr, setLoadErr] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [feed, setFeed] = useState<FeedRow[]>([]);
  const [filter, setFilter] = useState<string>("all");
  const [auto, setAuto] = useState(true);
  const [trace, setTrace] = useState<TraceStep[] | null>(null);
  const [refused, setRefused] = useState<RefusedTx[] | null>(null);
  const [scanBlocks, setScanBlocks] = useState(2000);
  const [progress, setProgress] = useState<ScanProgress | null>(null);
  const abort = useRef<AbortController | null>(null);
  const scan = useRef<ScanState | null>(null);
  /** The address a refresh is running for (null when idle). */
  const inflight = useRef<Hex | null>(null);
  const now = useNow(1000);
  const warden = isAddress(addr) ? (addr as Hex) : null;

  useEffect(() => {
    try {
      if (warden) localStorage.setItem("phylax:warden", warden);
    } catch {
      /* ignore */
    }
    setState(null);
    setFeed([]);
    setRefused(null);
    setLoadErr(null);
    scan.current = null;
    inflight.current = null; // let the new address refresh at once
  }, [warden]);

  /**
   * Incremental refresh: logs are fetched only from the last scanned block, so
   * the 10-second auto refresh stays cheap even for an old account.
   */
  const refresh = useCallback(async () => {
    if (!warden || inflight.current === warden) return;
    inflight.current = warden;
    setLoading(true);
    // a refresh that finishes after the address changed must not show the old account
    const stillCurrent = () => inflight.current === warden;
    try {
      const pub = publicClient();
      const code = await pub.getCode({ address: warden });
      if (!code || code === "0x") throw new Error("no contract at this address on the QoreChain testnet");
      const latest = await pub.getBlockNumber();
      let s = scan.current;
      if (!s || s.addr !== warden) {
        const dep = deployment("WardenAccount");
        const from = dep.address?.toLowerCase() === warden.toLowerCase() && dep.block ? BigInt(dep.block) : latest > 9000n ? latest - 9000n : 0n;
        s = { addr: warden, next: from, rows: new Map(), agents: new Set() };
        scan.current = s;
      }
      if (s.next <= latest) {
        const logs = await getLogsChunked((a, b) => pub.getContractEvents({ address: warden, abi, fromBlock: a, toBlock: b }), s.next);
        for (const l of logs) {
          const name = (l as { eventName?: string }).eventName ?? "?";
          const a = ((l as { args?: unknown }).args ?? {}) as Record<string, unknown>;
          if (name === "SessionCreated") s.agents.add(a.agent as Hex);
          const key = `${l.transactionHash}:${l.logIndex}`;
          s.rows.set(key, { key, block: l.blockNumber ?? 0n, name, tx: l.transactionHash ?? "", ...describe(name, a) });
        }
        s.next = latest + 1n;
      }
      const [balance, paused, ownerAddr] = await Promise.all([
        pub.getBalance({ address: warden }),
        pub.readContract({ address: warden, abi, functionName: "paused" }) as Promise<boolean>,
        pub.readContract({ address: warden, abi, functionName: "owner" }) as Promise<Hex>,
      ]);
      const sessions = await Promise.all(
        [...s.agents].map(async (agent): Promise<SessionView> => {
          const [ss, rem] = await Promise.all([
            pub.readContract({ address: warden, abi, functionName: "session", args: [agent] }) as Promise<{
              limits: { perTxCap: bigint; periodCap: bigint; period: bigint; expiry: bigint; maxTxs: number };
              spentInPeriod: bigint;
              periodStart: bigint;
              txCount: number;
              epoch: number;
              active: boolean;
            }>,
            (pub.readContract({ address: warden, abi, functionName: "remaining", args: [agent] }) as Promise<readonly [bigint, bigint, bigint]>).catch(() => null),
          ]);
          return {
            agent,
            active: ss.active,
            epoch: ss.epoch,
            ...ss.limits,
            periodStart: ss.periodStart,
            spent: ss.spentInPeriod,
            txCount: ss.txCount,
            remaining: rem ? { perTx: rem[0], inPeriod: rem[1], txs: rem[2] } : null,
          };
        }),
      );
      if (!stillCurrent()) return;
      setState({ balance, paused, owner: ownerAddr, sessions, at: Date.now() });
      setFeed([...s.rows.values()].sort((x, y) => (x.block === y.block ? 0 : x.block > y.block ? -1 : 1)));
      setLoadErr(null);
    } catch (e) {
      if (stillCurrent()) setLoadErr(explain(e, abi));
    } finally {
      if (stillCurrent()) {
        inflight.current = null;
        setLoading(false);
      }
    }
  }, [warden]);

  useEffect(() => {
    void refresh();
  }, [refresh]);
  useInterval(() => void refresh(), 10_000, auto && Boolean(warden) && !loadErr);

  const isOwner = owner.id && state && owner.id.evm.toLowerCase() === state.owner.toLowerCase();
  const types = useMemo(() => ["all", ...new Set(feed.map((f) => f.name))], [feed]);
  const shown = filter === "all" ? feed : feed.filter((f) => f.name === filter);

  const pq = async (kind: "pause" | "resume") => {
    const id = owner.id!;
    const ap = await approve(id, warden!, abi, ACTIONS.warden[kind], "0x");
    log.add("info", `Owner signed "${kind}" with ML-DSA-87 in this tab (${(ap.signature.length - 2) / 2} B) · local message = on-chain pqMessage`);
    const r = await write(id, { address: warden!, abi, functionName: kind, args: [ap.deadline, ap.signature], gas: 2_000_000n });
    await refresh();
    return { hash: r.hash, ok: r.ok, note: `${kind === "pause" ? "PAUSED" : "Resumed"} · signature verified on chain by pqcVerify` };
  };

  const startScan = () =>
    run(async () => {
      if (!warden) return;
      abort.current?.abort();
      const ctl = new AbortController();
      abort.current = ctl;
      setRefused([]);
      setProgress({ done: 0, total: scanBlocks });
      log.add("info", `Scanning the last ${scanBlocks} blocks for refused transactions to ${short(warden)}…`);
      try {
        const found = await scanRefused(warden, scanBlocks, (p, f) => {
          setProgress(p);
          setRefused(f);
        }, ctl.signal);
        log.add(found.length ? "bad" : "ok", `${found.length} refused transaction${found.length === 1 ? "" : "s"} found${ctl.signal.aborted ? " (scan stopped early)" : ""}`);
      } finally {
        if (abort.current === ctl) abort.current = null; // a failed scan must not leave the button disabled
      }
    });

  return (
    <Layout page="warden">
      <PageHero
        seed="warden"
        eyebrow="Post-quantum AI agents · Warden"
        title="An agent that cannot overspend"
        lede={
          <>
            Your AI agent pays invoices from an account whose limits live on chain. Opening its session, pausing it and withdrawing need your <b>ML-DSA-87</b> signature.
          </>
        }
      />

      <div className="grid">
        <HowItWorks
          steps={[
            { title: "Owner", sub: "ML-DSA-87 key" },
            { title: "Approval", sub: "4627 B signature", pq: true },
            { title: "WardenAccount", sub: "PqGuard nonce+deadline" },
            { title: "pqcVerify", sub: "precompile 0x…0a01", pq: true },
            { title: "Agent session", sub: "limits enforced" },
          ]}
          edges={["signs", "submitted", "checks", "opens"]}
        >
          The agent never holds the owner's authority: its key only reaches <code>execute</code>, and every payment is checked against the session's caps
          by the contract. A compromised (or hallucinating) agent gets a revert, recorded on chain below as "refused".
        </HowItWorks>

        <div className="card">
          <h2>
            Treasury
          </h2>
          <label htmlFor="warden-addr">WardenAccount address</label>
          <input id="warden-addr" value={addr} onChange={(e) => setAddr(e.target.value.trim())} placeholder="0x…" spellCheck={false} />
          {!addr && <Empty>No WardenAccount deployed in config yet. Paste an address.</Empty>}
          {addr && !warden && <ErrorNote>Not a valid 0x address.</ErrorNote>}
          {loadErr && <ErrorNote>{loadErr}</ErrorNote>}
          {warden && !state && !loadErr && <Loading>Reading the account…</Loading>}
          {state && (
            <dl className="kv" style={{ marginTop: 14 }}>
              <dt>Balance</dt>
              <dd>{weiToQor(state.balance)}</dd>
              <dt>State</dt>
              <dd className={state.paused ? "bad" : "ok"}>{state.paused ? "PAUSED (owner kill switch)" : "running"}</dd>
              <dt>Owner</dt>
              <dd>
                <a href={addressLink(state.owner)} target="_blank" rel="noreferrer">
                  {state.owner}
                </a>
              </dd>
              <dt>Updated</dt>
              <dd className="mutedc">{Math.max(0, Math.round(now - state.at / 1000))} s ago</dd>
            </dl>
          )}
          <div className="row">
            <button disabled={loading || !warden} onClick={() => void refresh()}>
              {loading && <span className="spin" aria-hidden />}Refresh
            </button>
            <label className="check">
              <input type="checkbox" checked={auto} onChange={(e) => setAuto(e.target.checked)} /> auto-refresh every 10 s
            </label>
          </div>
        </div>

        {state && state.sessions.length === 0 && (
          <div className="card">
            <h2>
              Agent sessions
            </h2>
            <Empty>No session created yet. The owner opens one with an ML-DSA-87-signed createSession.</Empty>
          </div>
        )}

        {state?.sessions.map((s) => {
          const expiresIn = Number(s.expiry) - now;
          const expired = expiresIn <= 0;
          const resetIn = Number(s.periodStart + s.period) - now;
          const biggest = feed.filter((f) => f.name === "Executed" && f.agent === s.agent.toLowerCase()).reduce((m, f) => (f.value && f.value > m ? f.value : m), 0n);
          const status = !s.active ? "revoked" : expired ? "expired" : state.paused ? "paused" : "active";
          return (
            <div className="card" key={s.agent}>
              <h2>
                Agent session <span className={`pill ${status === "active" ? "ok" : "bad"}`}>{status}</span>
                <span className="pill">epoch {s.epoch}</span>
              </h2>
              <p className="sub mono">{s.agent}</p>
              <Gauge
                label={`Spent this period (${duration(Number(s.period))} window)`}
                value={Number(s.spent)}
                max={Number(s.periodCap)}
                right={`${weiToQor(s.spent)} / ${weiToQor(s.periodCap)}`}
              />
              <div className="mutedc" style={{ fontSize: 12 }}>
                {resetIn > 0 ? `period resets in ${duration(resetIn)}` : "period elapsed: next payment starts a new one"}
              </div>
              <Gauge label="Largest payment vs per-tx cap" value={Number(biggest)} max={Number(s.perTxCap)} right={`${weiToQor(biggest)} / ≤ ${weiToQor(s.perTxCap)}`} />
              <Gauge label="Transaction budget" value={s.txCount} max={s.maxTxs} right={`${s.txCount} / ${s.maxTxs}`} />
              <dl className="kv" style={{ marginTop: 12 }}>
                <dt>Expires</dt>
                <dd className={expired ? "bad" : expiresIn < 3600 ? "warnc" : ""}>
                  {new Date(Number(s.expiry) * 1000).toLocaleString()} · {expired ? `expired ${duration(-expiresIn).replace(" ago", "")} ago` : `in ${duration(expiresIn)}`}
                </dd>
                {s.remaining && (
                  <>
                    <dt>Can still pay</dt>
                    <dd>
                      ≤ {weiToQor(s.remaining.perTx)} per tx · {weiToQor(s.remaining.inPeriod)} this period · {s.remaining.txs.toString()} txs
                    </dd>
                  </>
                )}
              </dl>
            </div>
          );
        })}

        <IdentityCard
          role="owner"
          title="Owner kill switch"
          hint="Load the owner's secret words to pause or resume the account. The ML-DSA-87 signature is made in this tab."
          ident={owner}
          log={log}
          windowTargets={() => (warden ? [warden] : [])}
          windowTxs={4}
          extra={() =>
            !state ? null : isOwner ? (
              <div className="row">
                <TxButton className="danger" add={log.add} disabled={busy || state.paused} onClick={() => pq("pause")} pendingLabel="Signing & pausing…">
                  PQ-signed pause
                </TxButton>
                <TxButton add={log.add} disabled={busy || !state.paused} onClick={() => pq("resume")} pendingLabel="Signing & resuming…">
                  PQ-signed resume
                </TxButton>
              </div>
            ) : (
              <p className="warn">This identity is not the account's owner ({short(state.owner)}).</p>
            )
          }
        />

        <div className="card wide">
          <h2>
            Refused on chain
          </h2>
          <p className="sub">
            Agent transactions the account reverted. The chain keeps the calldata but not the reason, so each one is re-simulated with <code>eth_call</code>{" "}
            at its block and the custom error is decoded with the WardenAccount ABI. Scans are bounded and run in your browser against the public RPC.
          </p>
          <div className="row">
            <label htmlFor="scan-n" style={{ margin: 0 }}>
              Blocks
            </label>
            <select id="scan-n" value={scanBlocks} onChange={(e) => setScanBlocks(Number(e.target.value))} style={{ width: "auto" }}>
              {[300, 1000, 2000].map((n) => (
                <option key={n} value={n}>
                  last {n} (~{Math.round((n * 1.5) / 60)} min)
                </option>
              ))}
            </select>
            <button className="primary" disabled={busy || !warden || Boolean(abort.current)} onClick={startScan}>
              Scan for refused txs
            </button>
            {abort.current && (
              <button className="danger" onClick={() => abort.current?.abort()}>
                Stop
              </button>
            )}
          </div>
          {progress && progress.done < progress.total && abort.current && (
            <Gauge label="Scanning blocks" value={progress.done} max={progress.total} right={`${progress.done} / ${progress.total}`} warnAt={2} />
          )}
          {refused && refused.length === 0 && progress && progress.done >= progress.total && <Empty>No refused transactions in that range.</Empty>}
          {refused && refused.length > 0 && (
            <div className="tablewrap">
              <table>
                <thead>
                  <tr>
                    <th>Block</th>
                    <th>From</th>
                    <th>Call</th>
                    <th>Refused on chain because</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {refused.map((r) => (
                    <tr key={r.hash} className="refused">
                      <td className="mono mutedc">{r.block.toString()}</td>
                      <td className="mono">{short(r.from)}</td>
                      <td>
                        <b>{r.fn}</b>
                        {r.detail && <div className="mono mutedc">{r.detail}</div>}
                      </td>
                      <td className="mono bad">{r.reason}</td>
                      <td>
                        <a href={txLink(r.hash)} target="_blank" rel="noreferrer" aria-label="open transaction">
                          tx ↗
                        </a>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div className="card wide">
          <h2>
            On-chain event feed {auto && warden && <span className="pill ok">live</span>}
          </h2>
          <div className="filters" role="group" aria-label="Filter events by type">
            {types.map((t) => (
              <button key={t} className={filter === t ? "on" : ""} aria-pressed={filter === t} onClick={() => setFilter(t)}>
                {t} {t !== "all" && <span className="mutedc">{feed.filter((f) => f.name === t).length}</span>}
              </button>
            ))}
          </div>
          {!warden ? (
            <Empty>Load an account to see its events.</Empty>
          ) : shown.length === 0 ? (
            state ? <Empty>No events yet.</Empty> : <Loading />
          ) : (
            <div className="tablewrap">
              <table>
                <tbody>
                  {shown.slice(0, 200).map((f) => (
                    <tr key={f.key}>
                      <td className="mono mutedc">{f.block.toString()}</td>
                      <td>
                        <b className={f.name === "Paused" || f.name === "SessionRevoked" ? "bad" : f.name === "PqApproved" || f.name === "CallApproved" ? "info" : ""}>{f.name}</b>
                      </td>
                      <td className="mono">{f.detail}</td>
                      <td>
                        <a href={txLink(f.tx)} target="_blank" rel="noreferrer" aria-label="open transaction">
                          ↗
                        </a>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div className="card wide">
          <h2>
            Agent run trace
          </h2>
          <p className="sub">
            Load a trace written by <code>npm run agent -- run</code> (warden/.runs/*.json): what the LLM proposed, and what the chain decided.
          </p>
          <label htmlFor="trace-file">Trace file (.json)</label>
          <FilePicker
            id="trace-file"
            accept="application/json"
            label="Choose a trace"
            onFile={async (f) => {
              if (!f) return;
              try {
                const t = (JSON.parse(await f.text()) as { trace?: TraceStep[] }).trace;
                if (!Array.isArray(t)) throw new Error("this file has no trace array");
                setTrace(t);
              } catch (err) {
                log.add("bad", explain(err));
              }
            }}
          />
          {trace && trace.length === 0 && <Empty>The trace is empty.</Empty>}
          {trace && trace.length > 0 && (
            <div className="tablewrap">
              <table>
                <thead>
                  <tr>
                    <th>Invoice</th>
                    <th>LLM intent</th>
                    <th>Chain verdict</th>
                  </tr>
                </thead>
                <tbody>
                  {trace.map((t, i) => (
                    <tr key={i}>
                      <td>
                        <b>{t.invoice.id}</b> {t.invoice.vendor}
                        <br />
                        <span className="mono mutedc">
                          {t.invoice.amountQor} QOR → {short(t.invoice.payTo)}
                        </span>
                      </td>
                      <td className="mutedc">
                        {t.intent.pay ? "pay" : "do not pay"} · {t.intent.reasoning}
                        <div className="mono" style={{ fontSize: 11 }}>
                          planner: {t.intent.planner}
                        </div>
                      </td>
                      <td>
                        <span className={t.outcome === "paid" ? "ok" : t.outcome.startsWith("refused") ? "bad" : "mutedc"}>{t.outcome.toUpperCase()}</span>
                        {t.reason && <div className="mono">{t.reason}</div>}
                        {t.tx && (
                          <a href={txLink(t.tx)} target="_blank" rel="noreferrer">
                            tx ↗
                          </a>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>
      <Log lines={log.lines} onClear={log.clear} />
    </Layout>
  );
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <WardenApp />
  </StrictMode>,
);
