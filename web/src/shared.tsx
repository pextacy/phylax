import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import {
  NETWORK,
  balanceUqor,
  explain,
  formatQor,
  identityFromMnemonic,
  kemStatus,
  newMnemonic,
  openWindow,
  pqStatus,
  publicClient,
  registerPqKey,
  txLink,
  windowStatus,
  type Identity,
} from "@phylax/core";
import "./styles.css";

// ------------------------------------------------------------ guilloché

/** FNV-1a: a stable number from a page name, so every page gets its own engraving. */
function seedOf(s: string): number {
  let h = 2166136261;
  for (const ch of s) h = Math.imul(h ^ ch.charCodeAt(0), 16777619);
  return h >>> 0;
}

const rosetteCache = new Map<string, string[]>();

/**
 * The paths of a guilloché rosette: a few hypotrochoids with slightly shifted
 * phase and pen distance, the way banknote and passport engravings are built.
 * Coordinates fit a 200 x 200 box centred on (100, 100).
 */
function rosettePaths(seed: string, curves: number, points: number): string[] {
  const key = `${seed}|${curves}|${points}`;
  const hit = rosetteCache.get(key);
  if (hit) return hit;
  const h = seedOf(seed);
  const R = 120;
  const r = [23, 29, 31, 37, 41][h % 5];
  const d0 = r + 24 + ((h >>> 5) % 18); // pen outside the rolling circle: loops that cross like an engraving
  const out: string[] = [];
  for (let k = 0; k < curves; k++) {
    const d = d0 - k * 7;
    const ph = k * (0.035 + ((h >>> 9) % 7) * 0.004);
    const reach = R - r + d;
    const turns = 2 * Math.PI * r; // gcd(R, r) = 1 for these radii: the curve closes after r turns
    let p = "";
    for (let i = 0; i <= points; i++) {
      const t = (i / points) * turns + ph;
      const x = (R - r) * Math.cos(t) + d * Math.cos(((R - r) / r) * t);
      const y = (R - r) * Math.sin(t) - d * Math.sin(((R - r) / r) * t);
      p += `${i ? "L" : "M"}${(100 + (x / reach) * 88).toFixed(1)} ${(100 + (y / reach) * 88).toFixed(1)}`;
    }
    out.push(p + "Z");
  }
  rosetteCache.set(key, out);
  return out;
}

/** The page's engraved seal, with the signature scheme in microtext around it. */
export function Rosette({ seed, label = "ML-DSA-87 · FIPS 204 · VERIFIED ON CHAIN BY PQCVERIFY · " }: { seed: string; label?: string }) {
  const paths = rosettePaths(seed, 4, 2400);
  const id = `ring-${seedOf(seed)}`;
  return (
    <svg className="rosette" viewBox="-14 -14 228 228" role="img" aria-label="Post-quantum seal">
      <defs>
        <path id={id} d="M100 -6 a106 106 0 1 1 -0.01 0" />
      </defs>
      <circle cx="100" cy="100" r="99" className="rosette-rim" />
      <g className="engraving">
        {paths.map((d, i) => (
          <path key={i} d={d} className="rosette-line" />
        ))}
      </g>
      <text className="rosette-micro">
        <textPath href={`#${id}`}>{label.repeat(2)}</textPath>
      </text>
    </svg>
  );
}

/** Small seal beside every step and action that needs an ML-DSA-87 signature (and the logo). */
export const SealMark = ({ title = "needs an ML-DSA-87 signature" }: { title?: string }) => (
  <svg className="sealmark" viewBox="0 0 32 32" role="img" aria-label={title}>
    <title>{title}</title>
    <circle cx="16" cy="16" r="14" className="sealmark-rim" />
    <circle cx="16" cy="16" r="8.5" className="sealmark-ring" />
    <circle cx="16" cy="16" r="3" className="sealmark-core" />
  </svg>
);

/**
 * A file chooser that speaks the page's language (the native one is labelled in
 * the browser's locale). The real input stays focusable for the keyboard.
 */
export function FilePicker(props: { id: string; accept?: string; disabled?: boolean; onFile: (f: File | null) => void; label?: string }) {
  const [name, setName] = useState<string | null>(null);
  return (
    <div className="filepick">
      <input
        id={props.id}
        type="file"
        accept={props.accept}
        disabled={props.disabled}
        onChange={(e) => {
          const f = e.target.files?.[0] ?? null;
          setName(f?.name ?? null);
          props.onFile(f);
        }}
      />
      <label htmlFor={props.id} className="filepick-btn">
        {props.label ?? "Choose file"}
      </label>
      <span className={name ? "filepick-name" : "filepick-name mutedc"}>{name ?? "No file chosen"}</span>
    </div>
  );
}

/** The opening of every page: what this guard is, in one sentence, beside its seal. */
export function PageHero({ eyebrow, title, lede, seed }: { eyebrow: string; title: ReactNode; lede: ReactNode; seed: string }) {
  return (
    <section className="page-hero">
      <div className="page-hero-text">
        <p className="eyebrow">{eyebrow}</p>
        <h1>{title}</h1>
        <p className="lede">{lede}</p>
      </div>
      <div className="page-hero-seal" aria-hidden="false">
        <Rosette seed={seed} />
      </div>
    </section>
  );
}

export type PageName = "index" | "warden" | "vault" | "multisig" | "seal" | "pro";

const NAV: [PageName, string][] = [
  ["warden", "Warden"],
  ["vault", "Vault"],
  ["multisig", "Multisig"],
  ["seal", "Seal"],
  ["pro", "Pro"],
];

export function Layout({ page, children }: { page: PageName; children: ReactNode }) {
  return (
    <>
      <a className="skip" href="#main">
        Skip to content
      </a>
      <header className="top">
        <div className="top-inner">
          <a className="brand" href="./index.html" aria-label="Phylax home">
            <SealMark title="Phylax" />
            <span>Phylax</span>
          </a>
          <nav className="nav" aria-label="Guards">
            {NAV.map(([p, label]) => (
              <a key={p} href={`./${p}.html`} className={page === p ? "on" : ""} aria-current={page === p ? "page" : undefined}>
                {label}
              </a>
            ))}
          </nav>
          <NetworkStatus />
        </div>
      </header>
      <main id="main">{children}</main>
      <footer>
        <p>Phylax · post-quantum guards on QoreChain · testnet only: test QOR has no value</p>
        <p className="micro">ML-DSA-87 · FIPS 204 · ML-KEM-1024 · FIPS 203 · keys are derived in your browser and never sent</p>
      </footer>
    </>
  );
}

// ------------------------------------------------------------ hooks

/** Call `fn` every `ms` while `enabled`. The latest `fn` is always used. */
export function useInterval(fn: () => void, ms: number, enabled = true) {
  const ref = useRef(fn);
  ref.current = fn;
  useEffect(() => {
    if (!enabled) return;
    const t = setInterval(() => ref.current(), ms);
    return () => clearInterval(t);
  }, [ms, enabled]);
}

/** The current time in seconds, re-rendering every `ms`. For countdowns. */
export function useNow(ms = 1000) {
  const [now, setNow] = useState(() => Date.now() / 1000);
  useInterval(() => setNow(Date.now() / 1000), ms);
  return now;
}

// ------------------------------------------------------- network status

interface NetState {
  block: bigint;
  baseFeeGwei: number | null;
  at: number;
}

/** Latest block and base fee, polled every 15 s from the public EVM RPC. */
export function NetworkStatus() {
  const [st, setSt] = useState<NetState | null>(null);
  const [err, setErr] = useState(false);
  const poll = useCallback(() => {
    publicClient()
      .getBlock({ blockTag: "latest" })
      .then((b) => {
        setSt({ block: b.number!, baseFeeGwei: b.baseFeePerGas != null ? Number(b.baseFeePerGas) / 1e9 : null, at: Date.now() });
        setErr(false);
      })
      .catch(() => setErr(true));
  }, []);
  useEffect(poll, [poll]);
  useInterval(poll, 15_000);
  return (
    <div className="net" role="status" aria-live="polite" title={err ? "EVM RPC unreachable" : "polled every 15 s"}>
      <span className={`dot ${err ? "off" : st ? "" : "wait"}`} aria-hidden />
      <span className="net-id">
        {NETWORK.cosmosChainId} · EVM {NETWORK.evmChainId}
      </span>
      {st && (
        <>
          <span className="net-sep" aria-hidden>
            ·
          </span>
          <span>#{st.block.toLocaleString("en-US")}</span>
          {st.baseFeeGwei != null && <span className="net-fee">{st.baseFeeGwei.toLocaleString("en-US", { maximumFractionDigits: 1 })} gwei</span>}
        </>
      )}
      {err && <span className="bad">offline</span>}
    </div>
  );
}

// ------------------------------------------------------------------ log

export type LogLine = { t: string; kind: "ok" | "bad" | "info" | "muted"; text: string; href?: string };

export function useLog() {
  const [lines, setLines] = useState<LogLine[]>([]);
  const add = useCallback((kind: LogLine["kind"], text: string, href?: string) => {
    setLines((l) => [...l.slice(-199), { t: new Date().toLocaleTimeString(), kind, text, href }]);
  }, []);
  const clear = useCallback(() => setLines([]), []);
  // Stable identity while the lines do not change: effects that depend on the log
  // (refresh callbacks) must not re-run on every render, or they poll in a loop.
  return useMemo(() => ({ lines, add, clear }), [lines, add, clear]);
}

export function Log({ lines, onClear }: { lines: LogLine[]; onClear?: () => void }) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    ref.current?.scrollTo({ top: ref.current.scrollHeight });
  }, [lines.length]);
  if (!lines.length) return null;
  return (
    <section className="log-wrap" aria-label="Activity log">
      <div className="log-head">
        <span>Activity</span>
        {onClear && (
          <button className="ghost small" onClick={onClear}>
            Clear
          </button>
        )}
      </div>
      <div className="log" ref={ref} role="log" aria-live="polite">
        {lines.map((l, i) => (
          <div key={i} className={`l ${l.kind === "muted" ? "mutedc" : l.kind}`}>
            <span className="mutedc">{l.t} </span>
            {l.text}
            {l.href && (
              <>
                {" "}
                <a href={l.href} target="_blank" rel="noreferrer">
                  tx ↗
                </a>
              </>
            )}
          </div>
        ))}
      </div>
    </section>
  );
}

/** Run an async action with a busy flag; errors go to the log with a readable reason. */
export function useAction(add: ReturnType<typeof useLog>["add"]) {
  const [busy, setBusy] = useState(false);
  const run = useCallback(
    async (fn: () => Promise<void>) => {
      setBusy(true);
      try {
        await fn();
      } catch (e) {
        add("bad", explain(e));
      } finally {
        setBusy(false);
      }
    },
    [add],
  );
  return { busy, run };
}

/**
 * A button for an on-chain (or otherwise slow) action. It disables itself while
 * pending, shows a spinner, logs failures with a decoded reason, and when the
 * action returns `{ hash }` logs a link to the transaction.
 */
export function TxButton(props: {
  children: ReactNode;
  onClick: () => Promise<{ hash?: string; ok?: boolean; note?: string } | void>;
  add: ReturnType<typeof useLog>["add"];
  className?: string;
  disabled?: boolean;
  title?: string;
  pendingLabel?: string;
}) {
  const [pending, setPending] = useState(false);
  const click = async () => {
    setPending(true);
    try {
      const r = await props.onClick();
      if (r && r.hash) props.add(r.ok === false ? "bad" : "ok", r.note ?? (r.ok === false ? "transaction reverted" : "transaction confirmed"), txLink(r.hash));
    } catch (e) {
      props.add("bad", explain(e));
    } finally {
      setPending(false);
    }
  };
  return (
    <button className={props.className} disabled={pending || props.disabled} onClick={click} title={props.title} aria-busy={pending}>
      {pending && <span className="spin" aria-hidden />}
      {pending ? (props.pendingLabel ?? props.children) : props.children}
    </button>
  );
}

export function CopyButton({ text, label = "Copy" }: { text: string; label?: string }) {
  const [done, setDone] = useState(false);
  return (
    <button
      className="small"
      onClick={() =>
        navigator.clipboard
          .writeText(text)
          .then(() => {
            setDone(true);
            setTimeout(() => setDone(false), 1500);
          })
          .catch(() => undefined)
      }
    >
      {done ? "Copied ✓" : label}
    </button>
  );
}

// -------------------------------------------------- empty/loading/error

export const Empty = ({ children }: { children: ReactNode }) => <div className="empty">{children}</div>;
export const Loading = ({ children = "Loading…" }: { children?: ReactNode }) => (
  <div className="empty" role="status">
    <span className="spin" aria-hidden /> {children}
  </div>
);
export const ErrorNote = ({ children }: { children: ReactNode }) => (
  <div className="errnote" role="alert">
    {children}
  </div>
);

export type ChipState = "ok" | "bad" | "wait" | "na";
export const Chip = ({ state, children, title }: { state: ChipState; children: ReactNode; title?: string }) => (
  <span className={`chip ${state}`} title={title}>
    {state === "ok" ? "✓ " : state === "bad" ? "✗ " : state === "wait" ? "… " : "– "}
    {children}
  </span>
);

/** A labelled progress gauge. `value` / `max` (0 max = unlimited). */
export function Gauge({ label, value, max, right, warnAt = 0.8 }: { label: ReactNode; value: number; max: number; right?: ReactNode; warnAt?: number }) {
  const frac = max > 0 ? Math.min(1, value / max) : 0;
  return (
    <div className="gauge">
      <div className="gauge-l">
        <span>{label}</span>
        <span className="mono">{right}</span>
      </div>
      <div className="bar" role="progressbar" aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round(frac * 100)}>
        <i className={frac >= 1 ? "full" : frac >= warnAt ? "warn" : ""} style={{ width: `${frac * 100}%` }} />
      </div>
    </div>
  );
}

// ------------------------------------------------------ how it works

export interface FlowStep {
  title: string;
  sub?: string;
  /** This step is where the ML-DSA-87 signature is made or checked. */
  pq?: boolean;
}

/**
 * The path of one action from the person to the chain, step by step. The order is
 * real, so the steps are numbered; the steps that are post-quantum carry the seal.
 */
export function HowItWorks({ title = "How it works", steps, edges = [], children }: { title?: string; steps: FlowStep[]; edges?: string[]; children?: ReactNode }) {
  return (
    <details className="card wide how" open>
      <summary>
        <h2>{title}</h2>
      </summary>
      <ol className="flow">
        {steps.map((s, i) => (
          <li key={i} className={s.pq ? "step pq" : "step"}>
            {i > 0 && edges[i - 1] && <span className="via">{edges[i - 1]}</span>}
            <span className="step-head">
              <span className="idx">{i + 1}</span>
              {s.pq && <SealMark />}
            </span>
            <b>{s.title}</b>
            {s.sub && <small>{s.sub}</small>}
          </li>
        ))}
      </ol>
      {children && <p className="how-note">{children}</p>}
    </details>
  );
}

// ------------------------------------------------------------- identity

/**
 * A testnet identity held in this browser tab only. The secret words are kept
 * in sessionStorage (cleared when the tab closes) so a page reload does not lose
 * them; they are never sent anywhere. Every key is derived here, in the browser.
 */
export function useIdentity(role: string) {
  const key = `phylax:${role}`;
  const [id, setId] = useState<Identity | null>(null);
  useEffect(() => {
    let m: string | null = null;
    try {
      m = sessionStorage.getItem(key);
    } catch {
      /* storage blocked */
    }
    if (m)
      identityFromMnemonic(role, m)
        .then(setId)
        .catch(() => {
          try {
            sessionStorage.removeItem(key);
          } catch {
            /* ignore */
          }
        });
  }, [key, role]);
  const set = useCallback(
    async (mnemonic: string) => {
      const i = await identityFromMnemonic(role, mnemonic);
      try {
        sessionStorage.setItem(key, i.mnemonic);
      } catch {
        /* storage blocked: keep in memory only */
      }
      setId(i);
    },
    [key, role],
  );
  const forget = useCallback(() => {
    try {
      sessionStorage.removeItem(key);
    } catch {
      /* ignore */
    }
    setId(null);
  }, [key]);
  return { id, set, forget };
}

export interface ChainState {
  balance: bigint;
  pq: boolean;
  pqProven: boolean;
  kem: boolean;
  window: string;
  windowLive: boolean;
}

export async function chainState(id: Identity): Promise<ChainState> {
  const [balance, pq, kem, w] = await Promise.all([balanceUqor(id.cosmos), pqStatus(id.cosmos), kemStatus(id.cosmos), windowStatus(id.cosmos)]);
  return {
    balance,
    pq: pq.registered,
    pqProven: Boolean(pq.possessionProven),
    kem: kem.registered,
    window: !w.found ? "none" : `${w.live ? "live" : "closed"} · ${w.remainingTxs} txs · ${w.remainingBlocks} blocks · ${formatQor(w.remainingValue)}`,
    windowLive: w.live,
  };
}

/**
 * The identity's scoped EVM window: remaining transactions and blocks, polled
 * every 20 s (and whenever `refreshKey` changes). Warns when fewer than 2 txs
 * remain, since most Phylax flows need at least one more EVM transaction.
 */
export function WindowBadge({ address, refreshKey }: { address: string; refreshKey?: unknown }) {
  const [w, setW] = useState<Awaited<ReturnType<typeof windowStatus>> | null>(null);
  const [err, setErr] = useState(false);
  const poll = useCallback(() => {
    windowStatus(address)
      .then((x) => {
        setW(x);
        setErr(false);
      })
      .catch(() => setErr(true));
  }, [address]);
  useEffect(poll, [poll, refreshKey]);
  useInterval(poll, 20_000);
  if (err) return <span className="wbadge na">window status unavailable</span>;
  if (!w) return <span className="wbadge na">window …</span>;
  if (!w.found) return <span className="wbadge na">no EVM window</span>;
  if (!w.live) return <span className="wbadge bad">window closed</span>;
  const low = w.remainingTxs < 2n;
  const mins = Math.round((Number(w.remainingBlocks) * 1.5) / 60);
  return (
    <span
      className={`wbadge ${low ? "warn" : "ok"}`}
      title={`${formatQor(w.remainingValue)} budget left${w.allowedTargets.length ? ` · only ${w.allowedTargets.join(", ")}` : " · any target"}`}
    >
      window live · {w.remainingTxs.toString()} tx{w.remainingTxs === 1n ? "" : "s"} · {w.remainingBlocks.toString()} blocks (~{mins} min)
      {low && " · almost used up"}
      {w.allowedTargets.length > 0 && ` · ${w.allowedTargets.length} target${w.allowedTargets.length > 1 ? "s" : ""}`}
    </span>
  );
}

export function IdentityCard(props: {
  role: string;
  title: string;
  hint: string;
  ident: ReturnType<typeof useIdentity>;
  log: ReturnType<typeof useLog>;
  windowTargets?: () => string[];
  windowTxs?: number;
  /** QOR the page's transactions send along (deposits, top-ups), added to the window's fee budget. */
  windowValueWei?: bigint;
  extra?: (id: Identity, refresh: () => void) => ReactNode;
}) {
  const { ident, log } = props;
  const { busy, run } = useAction(log.add);
  const [words, setWords] = useState("");
  const [st, setSt] = useState<ChainState | null>(null);
  const [tick, setTick] = useState(0);
  const refresh = useCallback(() => {
    setTick((t) => t + 1);
    if (ident.id) chainState(ident.id).then(setSt).catch((e) => log.add("bad", explain(e)));
  }, [ident.id, log.add]);
  useEffect(refresh, [refresh]);
  const fieldId = `words-${props.role}`;

  if (!ident.id) {
    return (
      <div className="card">
        <h2>{props.title}</h2>
        <p className="sub">{props.hint}</p>
        <label htmlFor={fieldId}>Secret words (24-word BIP-39, testnet only)</label>
        <textarea id={fieldId} value={words} onChange={(e) => setWords(e.target.value)} placeholder="paste the identity's words, or create a new one" autoComplete="off" spellCheck={false} />
        <div className="row">
          <button className="primary" disabled={busy || !words.trim()} onClick={() => run(() => ident.set(words))}>
            Use these words
          </button>
          <button disabled={busy} onClick={() => run(() => ident.set(newMnemonic()))}>
            Create new identity
          </button>
        </div>
        <p className="warn">Keys are derived in this tab and kept in session storage until you close it. Nothing secret leaves the browser.</p>
      </div>
    );
  }
  const id = ident.id;
  return (
    <div className="card">
      <h2>
        {props.title} <span className="pill">{props.role}</span>
      </h2>
      <dl className="kv">
        <dt>EVM</dt>
        <dd>{id.evm}</dd>
        <dt>Native</dt>
        <dd>{id.cosmos}</dd>
        <dt>Balance</dt>
        <dd>{st ? formatQor(st.balance) : "…"}</dd>
        <dt>ML-DSA-87</dt>
        <dd className={st?.pq ? "ok" : st ? "bad" : ""}>{st ? (st.pq ? `registered${st.pqProven ? ", possession proven" : ""}` : "not registered") : "…"}</dd>
        <dt>EVM window</dt>
        <dd>
          <WindowBadge address={id.cosmos} refreshKey={tick} />
        </dd>
      </dl>
      <div className="row">
        <button onClick={refresh} disabled={busy}>
          Refresh
        </button>
        {st && st.balance === 0n && (
          <a href={NETWORK.faucet} target="_blank" rel="noreferrer">
            Get test QOR ↗
          </a>
        )}
        {st && !st.pq && st.balance > 0n && (
          <button
            className="primary"
            disabled={busy}
            onClick={() =>
              run(async () => {
                log.add("info", "Registering the ML-DSA-87 key with a proof of possession (the one classical bootstrap tx)…");
                const r = await registerPqKey(id);
                if (r !== "already") log.add(r.code === 0 ? "ok" : "bad", r.code === 0 ? "ML-DSA-87 key registered" : `refused: ${r.rawLog}`, txLink(r.hash));
                refresh();
              })
            }
          >
            {busy && <span className="spin" aria-hidden />}Register ML-DSA-87 key
          </button>
        )}
        {st?.pq && props.windowTargets && (
          <button
            disabled={busy}
            onClick={() =>
              run(async () => {
                const targets = props.windowTargets!();
                log.add("info", `Opening ${targets.length ? "a scoped" : "an unscoped"} EVM window (hybrid-signed): ${props.windowTxs ?? 6} txs, 1200 blocks, ${targets.length ? `only ${targets.join(", ")}` : "any target (needed to deploy)"}`);
                const r = await openWindow(id, { blocks: 1200, maxTxs: props.windowTxs ?? 6, allowedTargets: targets, valueWei: props.windowValueWei });
                log.add(r.code === 0 ? "ok" : "bad", r.code === 0 ? `window open${r.hybridVerified ? " · hybrid ML-DSA-87 verified" : ""}` : `refused: ${r.rawLog}`, txLink(r.hash));
                refresh();
              })
            }
          >
            {busy && <span className="spin" aria-hidden />}Open scoped EVM window
          </button>
        )}
        <button className="danger" onClick={ident.forget}>
          Forget
        </button>
      </div>
      {props.extra?.(id, refresh)}
    </div>
  );
}

export const short = (a: string) => `${a.slice(0, 8)}…${a.slice(-6)}`;
