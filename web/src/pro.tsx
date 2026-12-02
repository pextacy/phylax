/**
 * Phylax Pro: the five extension contracts in the browser.
 *
 *   PqStream    vesting / salary streams; sender pause/resume/cancel and recipient transfer need ML-DSA-87
 *   PqEscrow    buyer/seller/arbiter escrow; release (buyer) and resolve (arbiter) need ML-DSA-87
 *   PqNotary    document attestations; attest, revoke and cosign need ML-DSA-87
 *   PqTimelock  delayed batches; schedule and cancel need a proposer's ML-DSA-87
 *   PqRecovery  social recovery; guardian votes, owner veto and guardian rotation need ML-DSA-87
 *
 * Every PQ action reads the exact bytes from the contract's pqMessage, checks
 * them against the local encoding (core/src/pq.ts), signs them in this tab and
 * submits. Local state (vested amounts, escrow next steps, timelock ids,
 * recovery phase) comes from tools/src/ext.ts, which the parity tests check
 * against the bytecode.
 */
import { StrictMode, useCallback, useEffect, useId, useMemo, useRef, useState, type ReactNode } from "react";
import { createRoot } from "react-dom/client";
import { formatEther, isAddress, type Abi, type Hex } from "viem";
import {
  addressLink,
  approve,
  deploy,
  deployment,
  explain,
  getLogsChunked,
  publicClient,
  txLink,
  weiToQor,
  write,
  type Identity,
  PqEscrowAbi,
  PqEscrowBytecode,
  PqNotaryAbi,
  PqNotaryBytecode,
  PqRecoveryAbi,
  PqRecoveryBytecode,
  PqStreamAbi,
  PqStreamBytecode,
  PqTimelockAbi,
  PqTimelockBytecode,
} from "@phylax/core";
import {
  ESCROW_STATUS,
  EXT_ACTIONS,
  EXT_ARGS,
  docHash,
  escrowNextSteps,
  escrowSplit,
  hashOperation,
  recoveryStatus,
  recoveryTally,
  schemaId,
  streamRate,
  timelockState,
  vested,
  withdrawable,
  type EscrowStatus,
  type StreamSchedule,
  type TimelockCall,
} from "../../tools/src/ext.ts";
import {
  Chip,
  CopyButton,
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
  useIdentity,
  useLog,
  useNow,
  FilePicker,
  PageHero,
} from "./shared.tsx";
import {
  EXT_NAMES,
  NOTARY_STATUS,
  TIMELOCK_STATE,
  ZERO_ADDR,
  ZERO_B32,
  addrKey,
  bindingFor,
  callsValue,
  checkGuardianSet,
  escrowActionsFor,
  escrowRoles,
  expiryFromDays,
  parseAddressList,
  parseCalls,
  parseQor,
  planStream,
  randomSalt,
  requireAddress,
  requireBytes32,
  sameAddress,
  streamPhase,
  streamProgress,
  type ExtName,
} from "./lib/ext-web.ts";
import { duration } from "./lib/bytes.ts";

type LogT = ReturnType<typeof useLog>;
type Res = { hash?: string; ok?: boolean; note?: string };

const ABI: Record<ExtName, Abi> = {
  PqStream: PqStreamAbi as Abi,
  PqEscrow: PqEscrowAbi as Abi,
  PqNotary: PqNotaryAbi as Abi,
  PqTimelock: PqTimelockAbi as Abi,
  PqRecovery: PqRecoveryAbi as Abi,
};
const BYTECODE: Record<ExtName, Hex> = {
  PqStream: PqStreamBytecode as Hex,
  PqEscrow: PqEscrowBytecode as Hex,
  PqNotary: PqNotaryBytecode as Hex,
  PqTimelock: PqTimelockBytecode as Hex,
  PqRecovery: PqRecoveryBytecode as Hex,
};
const GAS_PQ = 3_000_000n;

const read = <T,>(address: Hex, name: ExtName, functionName: string, args: readonly unknown[] = []) =>
  publicClient().readContract({ address, abi: ABI[name], functionName, args } as never) as Promise<T>;

const store = {
  get: (k: string) => {
    try {
      return localStorage.getItem(k) ?? "";
    } catch {
      return "";
    }
  },
  set: (k: string, v: string) => {
    try {
      if (v) localStorage.setItem(k, v);
      else localStorage.removeItem(k);
    } catch {
      /* storage blocked */
    }
  },
};

/**
 * Sign `actionId(args)` with the identity's ML-DSA-87 key (bytes read from the
 * contract's pqMessage and checked against the local encoding), then submit
 * `functionName(...build(deadline, sig))`. Refuses to send if the encodings differ.
 */
async function pqSend(
  me: Identity,
  log: LogT,
  p: { name: ExtName; address: Hex; actionId: Hex; args: Hex; functionName: string; build: (deadline: bigint, sig: Hex) => readonly unknown[]; label: string },
): Promise<Res> {
  const ap = await approve(me, p.address, ABI[p.name], p.actionId, p.args);
  log.add("info", `${p.label}: signed with ML-DSA-87 in this tab (${(ap.signature.length - 2) / 2} B, nonce ${ap.nonce}) · local message = on-chain pqMessage`);
  const r = await write(me, { address: p.address, abi: ABI[p.name], functionName: p.functionName, args: p.build(ap.deadline, ap.signature), gas: GAS_PQ });
  // write() throws on a revert (simulated or on chain), so reaching here means it went through
  return { hash: r.hash, ok: true, note: `${p.label} · ML-DSA-87 verified on chain by pqcVerify` };
}

/** A plain (secp256k1-submitted) call that needs no PQ approval. */
async function send(me: Identity, name: ExtName, address: Hex, functionName: string, args: readonly unknown[], label: string, value?: bigint): Promise<Res> {
  const r = await write(me, { address, abi: ABI[name], functionName, args, value, gas: 1_500_000n });
  return { hash: r.hash, ok: true, note: label };
}

// ------------------------------------------------------------ contract bar

interface Bound {
  raw: string;
  address: Hex | null;
  block: bigint;
  ok: boolean;
  err: string | null;
  set: (a: string, block?: bigint) => void;
}

const initialBinding = (name: ExtName) => bindingFor(name, store.get);

function useBound(name: ExtName): Bound {
  const [raw, setRaw] = useState(() => initialBinding(name).raw);
  const [block, setBlock] = useState(() => initialBinding(name).block);
  const [ok, setOk] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const address = isAddress(raw) ? (raw as Hex) : null;
  useEffect(() => {
    setOk(false);
    setErr(null);
    if (!raw) return;
    if (!address) return setErr("not a valid 0x address");
    let live = true;
    publicClient()
      .getCode({ address })
      .then((c) => {
        if (!live) return;
        if (!c || c === "0x") setErr(`no contract at this address: deploy a ${name} or paste another`);
        else {
          setOk(true);
          store.set(addrKey(name), address);
        }
      })
      .catch((e) => live && setErr(explain(e)));
    return () => {
      live = false;
    };
  }, [raw, address, name]);
  const set = useCallback(
    (a: string, b?: bigint) => {
      setRaw(a.trim());
      if (b !== undefined) {
        setBlock(b);
        store.set(`${addrKey(name)}:block`, b ? b.toString() : "");
      }
    },
    [name],
  );
  return { raw, address, block, ok, err, set };
}

function ContractBar(props: { name: ExtName; bound: Bound; me: Identity | null; log: LogT; ctorArgs?: () => readonly unknown[]; ctorNote?: ReactNode; children?: ReactNode }) {
  const { name, bound, me, log } = props;
  return (
    <div className="card wide">
      <h2>
        {name} <span className={`pill ${bound.ok ? "ok" : ""}`}>{bound.ok ? "loaded" : "no contract"}</span>
      </h2>
      <label htmlFor={`addr-${name}`}>{name} address</label>
      <input id={`addr-${name}`} value={bound.raw} onChange={(e) => bound.set(e.target.value, 0n)} placeholder="0x… paste a deployed address, or deploy one below" spellCheck={false} />
      {bound.err && <ErrorNote>{bound.err}</ErrorNote>}
      {bound.ok && bound.address && (
        <p className="sub">
          <a href={addressLink(bound.address)} target="_blank" rel="noreferrer">
            {bound.address} ↗
          </a>
        </p>
      )}
      {props.children}
      {props.ctorNote}
      <div className="row">
        <TxButton
          add={log.add}
          disabled={!me}
          title={!me ? "load a funded identity first" : "contract creation needs an unscoped EVM window"}
          pendingLabel="Deploying…"
          onClick={async () => {
            const args = props.ctorArgs?.() ?? [];
            log.add("info", `Deploying ${name} from this tab (${(BYTECODE[name].length - 2) / 2} B bytecode)…`);
            const d = await deploy(me!, ABI[name], BYTECODE[name], args);
            bound.set(d.address, BigInt(d.block));
            return { hash: d.hash, ok: true, note: `${name} deployed at ${d.address}` };
          }}
        >
          Deploy a new {name}
        </TxButton>
        {bound.address && (
          <button
            className="ghost small"
            onClick={() => {
              store.set(addrKey(name), "");
              store.set(`${addrKey(name)}:block`, "");
              const d = initialBinding(name);
              bound.set(d.raw === bound.raw ? "" : d.raw, d.raw === bound.raw ? 0n : d.block);
            }}
          >
            {bound.raw === deployment(name).address ? "Unload" : "Back to testnet default"}
          </button>
        )}
      </div>
    </div>
  );
}

const NeedId = ({ me, children }: { me: Identity | null; children: ReactNode }) => (me ? <>{children}</> : <Empty>Load an identity above to use this.</Empty>);

/** One numeric field (minutes, days, bps…). */
function Num(props: { id: string; label: string; value: number; set: (n: number) => void; min?: number; max?: number; step?: number }) {
  return (
    <div>
      <label htmlFor={props.id}>{props.label}</label>
      <input id={props.id} type="number" min={props.min ?? 0} max={props.max} step={props.step ?? 1} value={props.value} onChange={(e) => props.set(Number(e.target.value))} />
    </div>
  );
}

function Text(props: { id: string; label: string; value: string; set: (s: string) => void; placeholder?: string; mono?: boolean }) {
  return (
    <>
      <label htmlFor={props.id}>{props.label}</label>
      <input id={props.id} value={props.value} onChange={(e) => props.set(e.target.value)} placeholder={props.placeholder} spellCheck={false} className={props.mono ? "mono" : undefined} />
    </>
  );
}

/** Read a file chosen by the user and return its sha256 docHash (computed in the browser, never uploaded). */
function FileHash({ onHash }: { onHash: (h: Hex, name: string) => void }) {
  const id = useId();
  return (
    <FilePicker
      id={id}
      label="Choose a document"
      onFile={async (f) => {
        if (f) onHash(docHash(new Uint8Array(await f.arrayBuffer())), f.name);
      }}
    />
  );
}

// ------------------------------------------------------------------ stream

interface StreamRow extends StreamSchedule {
  id: bigint;
  sender: Hex;
  recipient: Hex;
}

function StreamTab({ me, log }: { me: Identity | null; log: LogT }) {
  const bound = useBound("PqStream");
  const now = BigInt(Math.floor(useNow(1000)));
  const [rows, setRows] = useState<StreamRow[] | null>(null);
  const [count, setCount] = useState<bigint>(0n);
  const [lookup, setLookup] = useState("");
  const [recipient, setRecipient] = useState("");
  const [amount, setAmount] = useState("1");
  const [startIn, setStartIn] = useState(0);
  const [cliff, setCliff] = useState(0);
  const [dur, setDur] = useState(60);
  const [topUp, setTopUp] = useState("0.5");
  const [transferTo, setTransferTo] = useState("");
  const [credit, setCredit] = useState(0n);
  const addr = bound.ok ? bound.address : null;

  const load = useCallback(async () => {
    if (!addr) return setRows(null);
    try {
      const n = await read<bigint>(addr, "PqStream", "streamCount");
      setCredit(me ? await read<bigint>(addr, "PqStream", "credit", [me.evm]) : 0n);
      setCount(n);
      const ids = new Set<bigint>();
      if (me) {
        const [by, of] = await Promise.all([read<readonly bigint[]>(addr, "PqStream", "streamsBy", [me.evm]), read<readonly bigint[]>(addr, "PqStream", "streamsOf", [me.evm])]);
        [...by, ...of].forEach((i) => ids.add(i));
      }
      if (/^\d+$/.test(lookup.trim()) && BigInt(lookup.trim()) < n) ids.add(BigInt(lookup.trim()));
      const list = [...ids].sort((a, b) => (a < b ? 1 : -1)).slice(0, 25);
      const got = await Promise.all(
        list.map(async (id) => {
          const s = await read<Omit<StreamRow, "id">>(addr, "PqStream", "getStream", [id]);
          return { ...s, id };
        }),
      );
      setRows(got);
    } catch (e) {
      log.add("bad", explain(e, ABI.PqStream));
    }
  }, [addr, me, lookup, log.add]);
  useEffect(() => {
    void load();
  }, [load]);

  // refresh after every action, also when it reverted (write() throws then)
  const after = async (r: Res | Promise<Res>) => {
    try {
      return await r;
    } finally {
      await load();
    }
  };
  const pq = (s: StreamRow, kind: "pause" | "resume" | "cancel") =>
    pqSend(me!, log, {
      name: "PqStream",
      address: addr!,
      actionId: EXT_ACTIONS.stream[kind],
      args: EXT_ARGS.streamId(s.id),
      functionName: kind,
      build: (d, sig) => [s.id, d, sig],
      label: `stream #${s.id} ${kind}`,
    }).finally(load);

  return (
    <>
      <HowItWorks
        title="PqStream: how it works"
        steps={[
          { title: "Sender", sub: "deposit + schedule" },
          { title: "Vesting", sub: "linear after the cliff" },
          { title: "Recipient", sub: "withdraws any time" },
          { title: "Pause · cancel", sub: "sender ML-DSA-87", pq: true },
          { title: "Transfer", sub: "recipient ML-DSA-87", pq: true },
        ]}
        edges={["create", "accrues", "withdraw", "or"]}
      >
        Creating, topping up and withdrawing are ordinary transactions. Changing who is paid, or stopping the money, needs a post-quantum signature from
        the party who loses something: a stolen secp256k1 key can neither redirect nor freeze a stream.
      </HowItWorks>
      <ContractBar name="PqStream" bound={bound} me={me} log={log} />
      {addr && (
        <>
          <div className="card">
            <h2>
              New stream
            </h2>
            <NeedId me={me}>
              <Text id="s-to" label="Recipient" value={recipient} set={setRecipient} placeholder="0x…" mono />
              <div className="split">
                <div>
                  <label htmlFor="s-amt">Deposit (QOR)</label>
                  <input id="s-amt" value={amount} onChange={(e) => setAmount(e.target.value)} inputMode="decimal" />
                </div>
                <Num id="s-start" label="Starts in (min)" value={startIn} set={setStartIn} />
                <Num id="s-cliff" label="Cliff after start (min)" value={cliff} set={setCliff} />
                <Num id="s-dur" label="Duration (min)" value={dur} set={setDur} min={1} />
              </div>
              <div className="row">
                <TxButton
                  className="primary"
                  add={log.add}
                  onClick={async () => {
                    const to = requireAddress(recipient, "recipient");
                    const v = parseQor(amount);
                    const p = planStream(Date.now() / 1000, startIn, cliff, dur);
                    return after(send(me!, "PqStream", addr, "create", [to, p.start, p.cliff, p.end], `stream to ${short(to)} created: ${amount} QOR over ${dur} min`, v));
                  }}
                >
                  Create stream
                </TxButton>
              </div>
            </NeedId>
          </div>
          <div className="card">
            <h2>
              Find
            </h2>
            <p className="sub">
              {count.toString()} stream(s) on this contract. Yours (as sender or recipient) are listed automatically; add any other id here.
            </p>
            <label htmlFor="s-id">Stream id</label>
            <input id="s-id" value={lookup} onChange={(e) => setLookup(e.target.value)} inputMode="numeric" placeholder="e.g. 0" />
            <div className="split">
              <div>
                <label htmlFor="s-top">Top-up amount (QOR)</label>
                <input id="s-top" value={topUp} onChange={(e) => setTopUp(e.target.value)} inputMode="decimal" />
              </div>
              <div>
                <label htmlFor="s-xfer">Transfer to (recipient only)</label>
                <input id="s-xfer" value={transferTo} onChange={(e) => setTransferTo(e.target.value)} placeholder="0x…" spellCheck={false} />
              </div>
            </div>
            <div className="row">
              <button onClick={() => void load()}>Refresh</button>
            </div>
          </div>
          <div className="card wide">
            <h2>
              Streams
            </h2>
            {me && credit > 0n && (
              <div className="row">
                <span className="warn">{weiToQor(credit)} from a cancelled stream could not be pushed to you.</span>
                <TxButton className="primary" add={log.add} onClick={async () => after(send(me, "PqStream", addr, "withdrawCredit", [], `withdrew ${weiToQor(credit)} of credit`))}>
                  Withdraw credit
                </TxButton>
              </div>
            )}
            {rows === null ? (
              <Loading />
            ) : rows.length === 0 ? (
              <Empty>No streams for this identity yet.</Empty>
            ) : (
              rows.map((s) => {
                const isSender = sameAddress(s.sender, me?.evm);
                const isRecipient = sameAddress(s.recipient, me?.evm);
                const v = vested(s, now);
                const w = withdrawable(s, now);
                const phase = streamPhase(s, now);
                const open = !s.cancelled;
                return (
                  <div key={s.id.toString()} className="card" style={{ marginTop: 12 }}>
                    <h3>
                      #{s.id.toString()} <span className="pill">{phase}</span> {isSender && <span className="pill">you send</span>} {isRecipient && <span className="pill ok">you receive</span>}
                    </h3>
                    <dl className="kv">
                      <dt>From → to</dt>
                      <dd>
                        {short(s.sender)} → {short(s.recipient)}
                      </dd>
                      <dt>Schedule</dt>
                      <dd>
                        {new Date(Number(s.start) * 1000).toLocaleString()} → {new Date(Number(s.end) * 1000).toLocaleString()}
                        {s.cliff > s.start && ` · cliff ${new Date(Number(s.cliff) * 1000).toLocaleTimeString()}`}
                      </dd>
                      <dt>Rate</dt>
                      <dd>{formatEther(streamRate(s))} QOR/s</dd>
                      <dt>Withdrawable now</dt>
                      <dd className="ok">{weiToQor(w)}</dd>
                    </dl>
                    <Gauge label="Vested" value={Number(v)} max={Number(s.deposit)} right={`${weiToQor(v)} / ${weiToQor(s.deposit)}`} warnAt={2} />
                    <Gauge label="Time" value={streamProgress(s, now)} max={1} right={phase === "paused" ? "frozen" : now < s.end ? `${duration(Number(s.end - now))} left` : "ended"} warnAt={2} />
                    <div className="row">
                      {isRecipient && w > 0n && (
                        <TxButton className="primary" add={log.add} onClick={async () => after(send(me!, "PqStream", addr, "withdraw", [s.id, 0n], `withdrew everything vested from #${s.id}`))}>
                          Withdraw ~{weiToQor(w)}
                        </TxButton>
                      )}
                      {open && me && (
                        <TxButton add={log.add} onClick={async () => after(send(me, "PqStream", addr, "topUp", [s.id], `#${s.id} topped up by ${topUp} QOR`, parseQor(topUp)))}>
                          Top up {topUp} QOR
                        </TxButton>
                      )}
                      {isSender && open && s.pausedAt === 0n && (
                        <TxButton add={log.add} onClick={() => pq(s, "pause")} pendingLabel="Signing & pausing…">
                          Pause (PQ)
                        </TxButton>
                      )}
                      {isSender && open && s.pausedAt !== 0n && (
                        <TxButton add={log.add} onClick={() => pq(s, "resume")} pendingLabel="Signing & resuming…">
                          Resume (PQ)
                        </TxButton>
                      )}
                      {isSender && open && (
                        <TxButton className="danger" add={log.add} onClick={() => pq(s, "cancel")} pendingLabel="Signing & cancelling…">
                          Cancel (PQ)
                        </TxButton>
                      )}
                      {isRecipient && open && (
                        <TxButton
                          add={log.add}
                          disabled={!isAddress(transferTo.trim())}
                          title="set 'Transfer to' above"
                          onClick={async () => {
                            const to = requireAddress(transferTo, "transfer to");
                            return pqSend(me!, log, {
                              name: "PqStream",
                              address: addr,
                              actionId: EXT_ACTIONS.stream.transfer,
                              args: EXT_ARGS.streamTransfer(s.id, to),
                              functionName: "transferStream",
                              build: (d, sig) => [s.id, to, d, sig],
                              label: `stream #${s.id} transferred to ${short(to)}`,
                            }).finally(load);
                          }}
                        >
                          Transfer (PQ)
                        </TxButton>
                      )}
                    </div>
                  </div>
                );
              })
            )}
          </div>
        </>
      )}
    </>
  );
}

// ------------------------------------------------------------------ escrow

interface EscrowRow {
  id: bigint;
  buyer: Hex;
  seller: Hex;
  arbiter: Hex;
  amount: bigint;
  deadline: bigint;
  status: number;
  disputedAt: bigint;
  deliveryHash: Hex;
  deliveryUri: string;
}

function EscrowTab({ me, log }: { me: Identity | null; log: LogT }) {
  const bound = useBound("PqEscrow");
  const now = BigInt(Math.floor(useNow(1000)));
  const [rows, setRows] = useState<EscrowRow[] | null>(null);
  const [seller, setSeller] = useState("");
  const [arbiter, setArbiter] = useState("");
  const [amount, setAmount] = useState("1");
  const [hours, setHours] = useState(24);
  const [lookup, setLookup] = useState("");
  const [delHash, setDelHash] = useState("");
  const [delUri, setDelUri] = useState("");
  const [bps, setBps] = useState(5000);
  const [credit, setCredit] = useState(0n);
  const addr = bound.ok ? bound.address : null;

  const load = useCallback(async () => {
    if (!addr) return setRows(null);
    try {
      const n = await read<bigint>(addr, "PqEscrow", "escrowCount");
      setCredit(me ? await read<bigint>(addr, "PqEscrow", "credit", [me.evm]) : 0n);
      const ids = new Set<bigint>(me ? await read<readonly bigint[]>(addr, "PqEscrow", "escrowsOf", [me.evm]) : []);
      if (/^\d+$/.test(lookup.trim()) && BigInt(lookup.trim()) < n) ids.add(BigInt(lookup.trim()));
      const list = [...ids].sort((a, b) => (a < b ? 1 : -1)).slice(0, 25);
      setRows(await Promise.all(list.map(async (id) => ({ ...(await read<Omit<EscrowRow, "id">>(addr, "PqEscrow", "getEscrow", [id])), id }))));
    } catch (e) {
      log.add("bad", explain(e, ABI.PqEscrow));
    }
  }, [addr, me, lookup, log.add]);
  useEffect(() => {
    void load();
  }, [load]);
  // refresh after every action, also when it reverted (write() throws then)
  const after = async (r: Res | Promise<Res>) => {
    try {
      return await r;
    } finally {
      await load();
    }
  };

  return (
    <>
      <HowItWorks
        title="PqEscrow: how it works"
        steps={[
          { title: "Buyer", sub: "locks QOR" },
          { title: "Seller", sub: "deliver(sha256)" },
          { title: "Release", sub: "buyer ML-DSA-87", pq: true },
          { title: "or dispute", sub: "either party" },
          { title: "Resolve", sub: "arbiter ML-DSA-87", pq: true },
        ]}
        edges={["open", "review", "", "arbiter"]}
      >
        The buyer's release signature covers the delivery hash, so it cannot be reused for a different delivery. Silence has defaults: an undelivered
        escrow refunds after the deadline, and a delivered one pays the seller after a 3-day review window.
      </HowItWorks>
      <ContractBar name="PqEscrow" bound={bound} me={me} log={log} />
      {addr && (
        <>
          <div className="card">
            <h2>
              Open (you are the buyer)
            </h2>
            <NeedId me={me}>
              <Text id="e-seller" label="Seller" value={seller} set={setSeller} placeholder="0x…" mono />
              <Text id="e-arb" label="Arbiter" value={arbiter} set={setArbiter} placeholder="0x…" mono />
              <div className="split">
                <div>
                  <label htmlFor="e-amt">Amount (QOR)</label>
                  <input id="e-amt" value={amount} onChange={(e) => setAmount(e.target.value)} inputMode="decimal" />
                </div>
                <Num id="e-h" label="Delivery deadline (hours)" value={hours} set={setHours} min={1} />
              </div>
              <div className="row">
                <TxButton
                  className="primary"
                  add={log.add}
                  onClick={async () => {
                    const s = requireAddress(seller, "seller");
                    const a = requireAddress(arbiter, "arbiter");
                    if (sameAddress(s, me!.evm)) throw new Error("you cannot be your own seller");
                    if (sameAddress(a, me!.evm) || sameAddress(a, s)) throw new Error("the arbiter must be a third party");
                    if (hours <= 0 || hours > 365 * 24) throw new Error("the deadline must be within the next 365 days");
                    const dl = BigInt(Math.floor(Date.now() / 1000 + hours * 3600));
                    return after(send(me!, "PqEscrow", addr, "open", [s, a, dl], `escrow opened: ${amount} QOR for ${short(s)}`, parseQor(amount)));
                  }}
                >
                  Open escrow
                </TxButton>
              </div>
            </NeedId>
          </div>
          <div className="card">
            <h2>
              Delivery & ruling inputs
            </h2>
            <label htmlFor="e-id">Look up another escrow id</label>
            <input id="e-id" value={lookup} onChange={(e) => setLookup(e.target.value)} inputMode="numeric" placeholder="e.g. 0" />
            <label>Delivery file (hashed here, never uploaded)</label>
            <FileHash
              onHash={(h, n) => {
                setDelHash(h);
                if (!delUri) setDelUri(n);
              }}
            />
            <Text id="e-dh" label="Delivery hash (sha256)" value={delHash} set={setDelHash} placeholder="0x…" mono />
            <Text id="e-du" label="Delivery URI" value={delUri} set={setDelUri} placeholder="ipfs://… or a file name" />
            <label htmlFor="e-bps">Arbiter split: {(bps / 100).toFixed(2)}% to seller</label>
            <input id="e-bps" type="range" min={0} max={10000} step={100} value={bps} onChange={(e) => setBps(Number(e.target.value))} />
            <div className="row">
              <button onClick={() => void load()}>Refresh</button>
            </div>
          </div>
          <div className="card wide">
            <h2>
              Escrows
            </h2>
            {me && credit > 0n && (
              <div className="row">
                <span className="warn">{weiToQor(credit)} could not be pushed to you and is waiting here.</span>
                <TxButton className="primary" add={log.add} onClick={async () => after(send(me, "PqEscrow", addr, "withdrawCredit", [], `withdrew ${weiToQor(credit)} of credit`))}>
                  Withdraw credit
                </TxButton>
              </div>
            )}
            {rows === null ? (
              <Loading />
            ) : rows.length === 0 ? (
              <Empty>No escrows involve this identity yet.</Empty>
            ) : (
              <div className="tablewrap">
                <table>
                  <thead>
                    <tr>
                      <th>#</th>
                      <th>Parties</th>
                      <th>Amount</th>
                      <th>Status</th>
                      <th>Next</th>
                      <th>Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {rows.map((e) => {
                      const st = (ESCROW_STATUS[e.status] ?? "None") as EscrowStatus;
                      const roles = escrowRoles(e, me?.evm);
                      const acts = me ? escrowActionsFor(st, e.deadline, now, roles, e.disputedAt) : [];
                      const next = escrowNextSteps(st, e.deadline, now, e.disputedAt);
                      const split = escrowSplit(e.amount, bps);
                      return (
                        <tr key={e.id.toString()}>
                          <td className="mono">#{e.id.toString()}</td>
                          <td className="mono mutedc">
                            buyer {short(e.buyer)}
                            <br />
                            seller {short(e.seller)}
                            <br />
                            arbiter {short(e.arbiter)}
                            <br />
                            you: {roles.join(", ")}
                          </td>
                          <td className="mono">{weiToQor(e.amount)}</td>
                          <td>
                            <Chip state={st === "Released" || st === "Resolved" ? "ok" : st === "Disputed" || st === "Refunded" ? "bad" : "wait"}>{st}</Chip>
                            <div className="mutedc mono" style={{ fontSize: 11 }}>
                              deadline {e.deadline > now ? `in ${duration(Number(e.deadline - now))}` : "passed"}
                            </div>
                            {e.deliveryHash !== ZERO_B32 && (
                              <div className="mutedc mono" style={{ fontSize: 11 }} title={e.deliveryHash}>
                                delivered {e.deliveryHash.slice(0, 10)}… {e.deliveryUri}
                              </div>
                            )}
                          </td>
                          <td className="mutedc" style={{ fontSize: 12 }}>
                            {next.steps.join(" · ") || "settled"}
                            {next.opensAt && next.opensAt > now && <div>timeout path opens in {duration(Number(next.opensAt - now))}</div>}
                          </td>
                          <td>
                            <div className="row" style={{ marginTop: 0 }}>
                              {acts.includes("deliver") && (
                                <TxButton
                                  add={log.add}
                                  onClick={async () => after(send(me!, "PqEscrow", addr, "deliver", [e.id, requireBytes32(delHash, "delivery hash"), delUri.trim()], `#${e.id} delivered`))}
                                >
                                  Deliver
                                </TxButton>
                              )}
                              {acts.includes("release") && (
                                <TxButton
                                  className="primary"
                                  add={log.add}
                                  onClick={() =>
                                    pqSend(me!, log, {
                                      name: "PqEscrow",
                                      address: addr,
                                      actionId: EXT_ACTIONS.escrow.release,
                                      args: EXT_ARGS.escrowRelease(e.id, e.deliveryHash),
                                      functionName: "release",
                                      build: (d, sig) => [e.id, d, sig],
                                      label: `#${e.id} released to the seller`,
                                    }).finally(load)
                                  }
                                >
                                  Release (PQ)
                                </TxButton>
                              )}
                              {acts.includes("dispute") && (
                                <TxButton className="danger" add={log.add} onClick={async () => after(send(me!, "PqEscrow", addr, "dispute", [e.id], `#${e.id} disputed`))}>
                                  Dispute
                                </TxButton>
                              )}
                              {acts.includes("refund") && (
                                <TxButton add={log.add} onClick={async () => after(send(me!, "PqEscrow", addr, "refund", [e.id], `#${e.id} refunded to the buyer`))}>
                                  Refund
                                </TxButton>
                              )}
                              {acts.includes("claim") && (
                                <TxButton add={log.add} onClick={async () => after(send(me!, "PqEscrow", addr, "claim", [e.id], `#${e.id} paid to the seller after review`))}>
                                  Claim for seller
                                </TxButton>
                              )}
                              {acts.includes("resolve") && (
                                <TxButton
                                  className="primary"
                                  add={log.add}
                                  title={`${weiToQor(split.toSeller)} to seller, ${weiToQor(split.toBuyer)} to buyer`}
                                  onClick={() =>
                                    pqSend(me!, log, {
                                      name: "PqEscrow",
                                      address: addr,
                                      actionId: EXT_ACTIONS.escrow.resolve,
                                      args: EXT_ARGS.escrowResolve(e.id, bps),
                                      functionName: "resolve",
                                      build: (d, sig) => [e.id, bps, d, sig],
                                      label: `#${e.id} resolved: ${weiToQor(split.toSeller)} seller / ${weiToQor(split.toBuyer)} buyer`,
                                    }).finally(load)
                                  }
                                >
                                  Resolve {bps / 100}% (PQ)
                                </TxButton>
                              )}
                              {acts.includes("settle") && (
                                <TxButton add={log.add} onClick={async () => after(send(me!, "PqEscrow", addr, "settleStale", [e.id], `#${e.id}: the arbiter never ruled; settled (${e.deliveryHash === ZERO_B32 ? "refunded: nothing was delivered" : "split 50/50"})`))}>
                                  {e.deliveryHash === ZERO_B32 ? "Settle: refund buyer" : "Settle 50/50"}
                                </TxButton>
                              )}
                              {acts.length === 0 && <span className="mutedc">—</span>}
                            </div>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </>
      )}
    </>
  );
}

// ------------------------------------------------------------------ notary

interface Attestation {
  uid: Hex;
  attester: Hex;
  docHash: Hex;
  schema: Hex;
  createdAt: bigint;
  expiresAt: bigint;
  revoked: boolean;
  status: number;
  cosigners: readonly Hex[];
  schemaName: string;
}

function NotaryTab({ me, log }: { me: Identity | null; log: LogT }) {
  const bound = useBound("PqNotary");
  const [doc, setDocRaw] = useState("");
  const [found, setFound] = useState<Attestation[] | null>(null);
  const currentDoc = useRef("");
  // a new hash invalidates the attestations listed for the old one
  const setDoc = (h: string) => {
    currentDoc.current = h.trim().toLowerCase();
    setDocRaw(h);
    setFound(null);
  };
  const [docName, setDocName] = useState("");
  const [text, setText] = useState("");
  const [schemaName, setSchemaName] = useState("phylax/document");
  const [schemaHex, setSchemaHex] = useState("");
  const [days, setDays] = useState(0);
  const [mine, setMine] = useState<Hex[]>([]);
  const addr = bound.ok ? bound.address : null;
  const suggested = me && schemaName.trim() ? schemaId(me.evm, schemaName.trim()) : null;

  const lookup = useCallback(
    async (h: string) => {
      if (!addr) return;
      const dh = requireBytes32(h, "document hash");
      const uids = await read<readonly Hex[]>(addr, "PqNotary", "attestationsOf", [dh]);
      const out = await Promise.all(
        uids.map(async (uid) => {
          const [a, status, cosigners] = await Promise.all([
            read<Omit<Attestation, "uid" | "status" | "cosigners" | "schemaName">>(addr, "PqNotary", "getAttestation", [uid]),
            read<number>(addr, "PqNotary", "statusOf", [uid]),
            read<readonly Hex[]>(addr, "PqNotary", "cosignersOf", [uid]),
          ]);
          const sc = await read<readonly [Hex, string]>(addr, "PqNotary", "schemas", [a.schema]).catch(() => [ZERO_ADDR, ""] as const);
          return { ...a, uid, status, cosigners, schemaName: sc[1] };
        }),
      );
      // a lookup that finishes after the hash changed must not show its results
      if (currentDoc.current === dh.toLowerCase()) setFound(out.reverse());
    },
    [addr],
  );

  const loadMine = useCallback(async () => {
    if (!addr || !me) return setMine([]);
    setMine([...(await read<readonly Hex[]>(addr, "PqNotary", "attestationsBy", [me.evm]))].reverse().slice(0, 20));
  }, [addr, me]);
  useEffect(() => {
    void loadMine().catch((e) => log.add("bad", explain(e, ABI.PqNotary)));
  }, [loadMine, log.add]);

  const reloadNotary = async () => {
    await loadMine().catch(() => undefined);
    if (doc) await lookup(doc).catch(() => undefined);
  };
  // refresh after every action, also when it reverted (write() throws then)
  const refresh = async (r: Res | Promise<Res>) => {
    try {
      return await r;
    } finally {
      await reloadNotary();
    }
  };

  return (
    <>
      <HowItWorks
        title="PqNotary: how it works"
        steps={[
          { title: "Document", sub: "sha256 in the browser" },
          { title: "Attest", sub: "attester ML-DSA-87", pq: true },
          { title: "uid", sub: "schema · expiry" },
          { title: "Co-sign", sub: "others' ML-DSA-87", pq: true },
          { title: "Verify", sub: "anyone, any time" },
        ]}
        edges={["hash", "submit", "endorse", "read"]}
      >
        Only the 32-byte hash goes on chain. Anyone can submit an attestation, but it counts only with the attester's own post-quantum signature, so a
        relayer cannot attest in someone else's name. Revocation also needs the attester's ML-DSA-87 signature.
      </HowItWorks>
      <ContractBar name="PqNotary" bound={bound} me={me} log={log} />
      {addr && (
        <>
          <div className="card">
            <h2>
              Document
            </h2>
            <label>Choose a file (hashed locally)</label>
            <FileHash
              onHash={(h, n) => {
                setDoc(h);
                setDocName(n);
                void lookup(h).catch((e) => log.add("bad", explain(e, ABI.PqNotary)));
              }}
            />
            <label htmlFor="n-text">…or paste text</label>
            <textarea id="n-text" value={text} onChange={(e) => setText(e.target.value)} style={{ minHeight: 60 }} />
            <div className="row">
              <button
                disabled={!text}
                onClick={() => {
                  const h = docHash(text);
                  setDoc(h);
                  setDocName("pasted text");
                  void lookup(h).catch((e) => log.add("bad", explain(e, ABI.PqNotary)));
                }}
              >
                Hash text
              </button>
            </div>
            <Text id="n-doc" label={`Document hash${docName ? ` (${docName})` : ""}`} value={doc} set={setDoc} placeholder="0x… sha256" mono />
            <div className="row">
              <TxButton add={log.add} disabled={!doc} onClick={async () => void (await lookup(doc))}>
                Verify on chain
              </TxButton>
              {doc && <CopyButton text={doc} label="Copy hash" />}
            </div>
          </div>
          <div className="card">
            <h2>
              Attest
            </h2>
            <NeedId me={me}>
              <Text id="n-sn" label="Schema name" value={schemaName} set={setSchemaName} />
              {suggested && <p className="sub mono">your schema id: {suggested}</p>}
              <div className="row">
                <TxButton
                  add={log.add}
                  disabled={!schemaName.trim()}
                  onClick={async () => {
                    const r = await send(me!, "PqNotary", addr, "registerSchema", [schemaName.trim()], `schema "${schemaName.trim()}" registered`);
                    if (r.ok && suggested) setSchemaHex(suggested);
                    return r;
                  }}
                >
                  Register schema
                </TxButton>
                {suggested && (
                  <button className="small" onClick={() => setSchemaHex(suggested)}>
                    Use this schema
                  </button>
                )}
              </div>
              <Text id="n-sh" label="Schema id (register one above, or paste a registered id)" value={schemaHex} set={setSchemaHex} placeholder="0x…" mono />
              <Num id="n-days" label="Expires after (days, 0 = never)" value={days} set={setDays} />
              <div className="row">
                <TxButton
                  className="primary"
                  add={log.add}
                  disabled={!doc || !schemaHex.trim()}
                  title={!schemaHex.trim() ? "an attestation needs a registered schema" : undefined}
                  pendingLabel="Signing & attesting…"
                  onClick={async () => {
                    const dh = requireBytes32(doc, "document hash");
                    const sc = requireBytes32(schemaHex, "schema id");
                    const exp = expiryFromDays(Date.now() / 1000, days);
                    return pqSend(me!, log, {
                      name: "PqNotary",
                      address: addr,
                      actionId: EXT_ACTIONS.notary.attest,
                      args: EXT_ARGS.notaryAttest(dh, sc, exp),
                      functionName: "attest",
                      build: (d, sig) => [me!.evm, dh, sc, exp, d, sig],
                      label: `attested ${dh.slice(0, 10)}…`,
                    }).finally(reloadNotary);
                  }}
                >
                  Attest (PQ)
                </TxButton>
              </div>
            </NeedId>
          </div>
          <div className="card wide">
            <h2>
              Attestations of this document
            </h2>
            {!doc ? (
              <Empty>Hash a document to see who attested it.</Empty>
            ) : found === null ? (
              <Empty>Press "Verify on chain".</Empty>
            ) : found.length === 0 ? (
              <Empty>No attestation for this hash on this notary.</Empty>
            ) : (
              <div className="tablewrap">
                <table>
                  <thead>
                    <tr>
                      <th>uid</th>
                      <th>Attester</th>
                      <th>Schema</th>
                      <th>Status</th>
                      <th>Co-signers</th>
                      <th />
                    </tr>
                  </thead>
                  <tbody>
                    {found.map((a) => {
                      const st = NOTARY_STATUS[a.status] ?? "Unknown";
                      const iAmAttester = sameAddress(a.attester, me?.evm);
                      const iCosigned = a.cosigners.some((c) => sameAddress(c, me?.evm));
                      return (
                        <tr key={a.uid}>
                          <td className="mono" title={a.uid}>
                            {a.uid.slice(0, 12)}…
                          </td>
                          <td className="mono">
                            {short(a.attester)}
                            {iAmAttester && <span className="pill" style={{ marginLeft: 6 }}>you</span>}
                          </td>
                          <td className="mono mutedc">{a.schema === ZERO_B32 ? "—" : a.schemaName || `${a.schema.slice(0, 10)}…`}</td>
                          <td>
                            <Chip state={st === "Valid" ? "ok" : "bad"}>{st}</Chip>
                            <div className="mutedc" style={{ fontSize: 11 }}>
                              {new Date(Number(a.createdAt) * 1000).toLocaleString()}
                              {a.expiresAt > 0n && ` · expires ${new Date(Number(a.expiresAt) * 1000).toLocaleDateString()}`}
                            </div>
                          </td>
                          <td className="mono mutedc">{a.cosigners.length ? a.cosigners.map(short).join(", ") : "—"}</td>
                          <td>
                            <div className="row" style={{ marginTop: 0 }}>
                              {me && st === "Valid" && !iAmAttester && !iCosigned && (
                                <TxButton
                                  add={log.add}
                                  onClick={() =>
                                    pqSend(me, log, {
                                      name: "PqNotary",
                                      address: addr,
                                      actionId: EXT_ACTIONS.notary.cosign,
                                      args: EXT_ARGS.notaryUid(a.uid),
                                      functionName: "cosign",
                                      build: (d, sig) => [a.uid, me.evm, d, sig],
                                      label: `co-signed ${a.uid.slice(0, 10)}…`,
                                    }).finally(reloadNotary)
                                  }
                                >
                                  Co-sign (PQ)
                                </TxButton>
                              )}
                              {me && st === "Valid" && iAmAttester && (
                                <TxButton
                                  className="danger"
                                  add={log.add}
                                  onClick={() =>
                                    pqSend(me, log, {
                                      name: "PqNotary",
                                      address: addr,
                                      actionId: EXT_ACTIONS.notary.revoke,
                                      args: EXT_ARGS.notaryUid(a.uid),
                                      functionName: "revoke",
                                      build: (d, sig) => [a.uid, d, sig],
                                      label: `revoked ${a.uid.slice(0, 10)}…`,
                                    }).finally(reloadNotary)
                                  }
                                >
                                  Revoke (PQ)
                                </TxButton>
                              )}
                            </div>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
            {me && mine.length > 0 && (
              <>
                <h3>Your latest attestations</h3>
                <p className="mono mutedc" style={{ fontSize: 12 }}>
                  {mine.map((u) => `${u.slice(0, 14)}…`).join("  ")}
                </p>
              </>
            )}
          </div>
        </>
      )}
    </>
  );
}

// ---------------------------------------------------------------- timelock

interface ScheduledOp {
  id: Hex;
  proposer: Hex;
  readyAt: bigint;
  predecessor: Hex;
  calls: readonly TimelockCall[];
  tx: Hex;
  ts: bigint;
}

function TimelockTab({ me, log }: { me: Identity | null; log: LogT }) {
  const bound = useBound("PqTimelock");
  const now = BigInt(Math.floor(useNow(1000)));
  const [info, setInfo] = useState<{ minDelay: bigint; proposer: boolean; balance: bigint } | null>(null);
  const [ops, setOps] = useState<ScheduledOp[] | null>(null);
  const [callsText, setCallsText] = useState('[{"target":"0x0000000000000000000000000000000000000001","value":"0","data":"0x"}]');
  const [pred, setPred] = useState("");
  const [salt, setSalt] = useState(() => randomSalt());
  const [delayMin, setDelayMin] = useState(2);
  const [ctorDelay, setCtorDelay] = useState(60);
  const [ctorProposers, setCtorProposers] = useState("");
  const addr = bound.ok ? bound.address : null;

  const draft = useMemo(() => {
    try {
      const calls = parseCalls(callsText);
      const p = pred.trim() ? requireBytes32(pred, "predecessor") : ZERO_B32;
      const s = requireBytes32(salt, "salt");
      return { calls, pred: p, salt: s, id: hashOperation(calls, p, s), err: null as string | null };
    } catch (e) {
      return { calls: [] as TimelockCall[], pred: ZERO_B32, salt: ZERO_B32, id: null as Hex | null, err: (e as Error).message };
    }
  }, [callsText, pred, salt]);

  const load = useCallback(async () => {
    if (!addr) return;
    try {
      const pub = publicClient();
      const [minDelay, proposer, balance] = await Promise.all([
        read<bigint>(addr, "PqTimelock", "minDelay"),
        me ? read<boolean>(addr, "PqTimelock", "isProposer", [me.evm]) : Promise.resolve(false),
        pub.getBalance({ address: addr }),
      ]);
      setInfo({ minDelay, proposer, balance });
      const latest = await pub.getBlockNumber();
      const from = bound.block > 0n ? bound.block : latest > 9000n ? latest - 9000n : 0n;
      const logs = await getLogsChunked((a, b) => pub.getContractEvents({ address: addr, abi: ABI.PqTimelock, eventName: "Scheduled", fromBlock: a, toBlock: b }), from).catch(() => []);
      const rows = await Promise.all(
        logs
          .slice(-15)
          .reverse()
          .map(async (l) => {
            const a = (l as unknown as { args: { id: Hex; proposer: Hex; readyAt: bigint; predecessor: Hex; calls: readonly TimelockCall[] } }).args;
            const ts = await read<bigint>(addr, "PqTimelock", "timestampOf", [a.id]);
            return { ...a, tx: (l as { transactionHash: Hex }).transactionHash, ts };
          }),
      );
      setOps(rows);
    } catch (e) {
      log.add("bad", explain(e, ABI.PqTimelock));
    }
  }, [addr, me, bound.block, log.add]);
  useEffect(() => {
    void load();
  }, [load]);
  // refresh after every action, also when it reverted (write() throws then)
  const after = async (r: Res | Promise<Res>) => {
    try {
      return await r;
    } finally {
      await load();
    }
  };

  const onChainId = useCallback(async () => {
    if (!addr || !draft.id) return;
    const id = await read<Hex>(addr, "PqTimelock", "hashOperation", [draft.calls, draft.pred, draft.salt]);
    log.add(id.toLowerCase() === draft.id.toLowerCase() ? "ok" : "bad", `operation id: local ${draft.id.slice(0, 12)}… ${id.toLowerCase() === draft.id.toLowerCase() ? "=" : "≠"} on-chain ${id.slice(0, 12)}…`);
  }, [addr, draft, log.add]);

  const cancel = (id: Hex) =>
    pqSend(me!, log, {
      name: "PqTimelock",
      address: addr!,
      actionId: EXT_ACTIONS.timelock.cancel,
      args: EXT_ARGS.timelockCancel(id),
      functionName: "cancel",
      build: (d, sig) => [id, me!.evm, d, sig],
      label: `operation ${id.slice(0, 10)}… cancelled`,
    }).finally(load);

  return (
    <>
      <HowItWorks
        title="PqTimelock: how it works"
        steps={[
          { title: "Batch", sub: "calls · predecessor · salt" },
          { title: "Schedule", sub: "proposer ML-DSA-87", pq: true },
          { title: "Delay", sub: "≥ minDelay" },
          { title: "Execute", sub: "anyone, 14-day grace" },
          { title: "Cancel", sub: "proposer ML-DSA-87", pq: true },
        ]}
        edges={["hash", "wait", "ready", "or"]}
      >
        A treasury change has to be announced before it can run, and announcing or cancelling needs a proposer's post-quantum signature. The timelock
        governs itself: changing its delay or proposers is just another scheduled call to its own address.
      </HowItWorks>
      <ContractBar
        name="PqTimelock"
        bound={bound}
        me={me}
        log={log}
        ctorArgs={() => {
          const ps = parseAddressList(ctorProposers || me?.evm || "", "proposers");
          if (ps.length === 0) throw new Error("add at least one proposer");
          if (ctorDelay < 60 || ctorDelay > 30 * 86400) throw new Error("delay must be 60 s .. 30 days");
          return [BigInt(ctorDelay), ps];
        }}
        ctorNote={
          <div className="split">
            <Num id="t-cd" label="New timelock: min delay (s)" value={ctorDelay} set={setCtorDelay} min={60} />
            <Text id="t-cp" label="Proposers (default: you)" value={ctorProposers} set={setCtorProposers} placeholder={me?.evm ?? "0x…, 0x…"} mono />
          </div>
        }
      />
      {addr && (
        <>
          <div className="card">
            <h2>
              Treasury
            </h2>
            {!info ? (
              <Loading />
            ) : (
              <div className="stats">
                <div className="stat">
                  <b>{duration(Number(info.minDelay))}</b>
                  <span>min delay</span>
                </div>
                <div className="stat">
                  <b>{weiToQor(info.balance)}</b>
                  <span>balance</span>
                </div>
                <div className="stat">
                  <b className={info.proposer ? "ok" : "mutedc"}>{info.proposer ? "yes" : "no"}</b>
                  <span>you are a proposer</span>
                </div>
              </div>
            )}
            <div className="row">
              <button onClick={() => void load()}>Refresh</button>
            </div>
          </div>
          <div className="card">
            <h2>
              Compose & schedule
            </h2>
            <label htmlFor="t-calls">Calls (JSON, value in QOR)</label>
            <textarea id="t-calls" className="mono" value={callsText} onChange={(e) => setCallsText(e.target.value)} spellCheck={false} style={{ minHeight: 80 }} />
            <Text id="t-pred" label="Predecessor (optional op id that must be Done first)" value={pred} set={setPred} placeholder={ZERO_B32} mono />
            <label htmlFor="t-salt">Salt</label>
            <div className="row" style={{ marginTop: 0 }}>
              <input id="t-salt" className="mono" value={salt} onChange={(e) => setSalt(e.target.value as Hex)} spellCheck={false} />
              <button className="small" onClick={() => setSalt(randomSalt())}>
                New
              </button>
            </div>
            <Num id="t-delay" label="Delay (minutes)" value={delayMin} set={setDelayMin} min={1} />
            {draft.err ? <ErrorNote>{draft.err}</ErrorNote> : <p className="sub mono">operation id {draft.id} · {draft.calls.length} call(s) · {weiToQor(callsValue(draft.calls))}</p>}
            <div className="row">
              <TxButton add={log.add} disabled={!draft.id} onClick={onChainId}>
                Check id on chain
              </TxButton>
              <TxButton
                className="primary"
                add={log.add}
                disabled={!me || !draft.id || !info?.proposer}
                title={!info?.proposer ? "only a proposer can schedule" : undefined}
                pendingLabel="Signing & scheduling…"
                onClick={async () => {
                  const delay = BigInt(Math.round(delayMin * 60));
                  if (info && delay < info.minDelay) throw new Error(`delay must be at least ${duration(Number(info.minDelay))}`);
                  const id = draft.id!;
                  return pqSend(me!, log, {
                    name: "PqTimelock",
                    address: addr,
                    actionId: EXT_ACTIONS.timelock.schedule,
                    args: EXT_ARGS.timelockSchedule(id, delay),
                    functionName: "schedule",
                    build: (d, sig) => [draft.calls, draft.pred, draft.salt, delay, me!.evm, d, sig],
                    label: `operation ${id.slice(0, 10)}… scheduled, ready in ${duration(Number(delay))}`,
                  }).finally(load);
                }}
              >
                Schedule (PQ)
              </TxButton>
            </div>
          </div>
          <div className="card wide">
            <h2>
              Operations
            </h2>
            {ops === null ? (
              <Loading />
            ) : ops.length === 0 ? (
              <Empty>No Scheduled events in the scanned range.</Empty>
            ) : (
              <div className="tablewrap">
                <table>
                  <thead>
                    <tr>
                      <th>id</th>
                      <th>Calls</th>
                      <th>State</th>
                      <th>Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {ops.map((o) => {
                      const st = timelockState(o.ts, now);
                      const value = callsValue(o.calls as TimelockCall[]);
                      return (
                        <tr key={o.id + o.tx}>
                          <td className="mono" title={o.id}>
                            <a href={txLink(o.tx)} target="_blank" rel="noreferrer">
                              {o.id.slice(0, 12)}…
                            </a>
                            <div className="mutedc">by {short(o.proposer)}</div>
                          </td>
                          <td className="mono mutedc" style={{ fontSize: 12 }}>
                            {o.calls.map((c, i) => (
                              <div key={i}>
                                {short(c.target)} · {weiToQor(c.value)}
                                {c.data !== "0x" && ` · ${c.data.slice(0, 10)}`}
                              </div>
                            ))}
                          </td>
                          <td>
                            <Chip state={st === "Ready" || st === "Done" ? "ok" : st === "Pending" ? "wait" : "bad"}>{st}</Chip>
                            {st === "Pending" && <div className="mutedc">ready in {duration(Number(o.ts - now))}</div>}
                          </td>
                          <td>
                            <div className="row" style={{ marginTop: 0 }}>
                              {st === "Ready" && me && (
                                <TxButton
                                  className="primary"
                                  add={log.add}
                                  onClick={async () => {
                                    // The salt is not in the event: execute only works for the batch composed above.
                                    if (draft.id?.toLowerCase() !== o.id.toLowerCase()) throw new Error("put this operation's calls, predecessor and salt in the composer to execute it");
                                    return after(send(me, "PqTimelock", addr, "execute", [draft.calls, draft.pred, draft.salt], `operation ${o.id.slice(0, 10)}… executed`, value));
                                  }}
                                >
                                  Execute
                                </TxButton>
                              )}
                              {(st === "Pending" || st === "Ready") && me && info?.proposer && (
                                <TxButton className="danger" add={log.add} onClick={() => cancel(o.id)} pendingLabel="Signing & cancelling…">
                                  Cancel (PQ)
                                </TxButton>
                              )}
                            </div>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
            <p className="sub">Executing needs the exact batch (calls, predecessor, salt): keep the composer filled with it, or copy it before scheduling.</p>
            <CopyButton text={JSON.stringify({ calls: callsText, predecessor: draft.pred, salt: draft.salt })} label="Copy batch" />
          </div>
        </>
      )}
    </>
  );
}

// ---------------------------------------------------------------- recovery

interface RecState {
  owner: Hex;
  epoch: bigint;
  threshold: number;
  delay: bigint;
  guardians: Hex[];
  pending: { newOwner: Hex; startedAt: bigint; thresholdReachedAt: bigint; votes: number };
  choices: { guardian: Hex; candidate: Hex }[];
}

function RecoveryTab({ me, log }: { me: Identity | null; log: LogT }) {
  const bound = useBound("PqRecovery");
  const now = BigInt(Math.floor(useNow(1000)));
  const [st, setSt] = useState<RecState | null>(null);
  const [cand, setCand] = useState("");
  const [gList, setGList] = useState("");
  const [gT, setGT] = useState(2);
  const [gDelayH, setGDelayH] = useState(24);
  const addr = bound.ok ? bound.address : null;

  const load = useCallback(async () => {
    if (!addr) return setSt(null);
    try {
      const [owner, epoch, threshold, delay, guardians, p] = await Promise.all([
        read<Hex>(addr, "PqRecovery", "owner"),
        read<bigint>(addr, "PqRecovery", "epoch"),
        read<number>(addr, "PqRecovery", "threshold"),
        read<bigint>(addr, "PqRecovery", "delay"),
        read<readonly Hex[]>(addr, "PqRecovery", "guardians"),
        read<readonly [Hex, bigint, bigint, number]>(addr, "PqRecovery", "pending"),
      ]);
      const picks = await Promise.all(guardians.map((g) => read<Hex>(addr, "PqRecovery", "choiceOf", [epoch, g])));
      setSt({
        owner,
        epoch,
        threshold: Number(threshold),
        delay,
        guardians: [...guardians],
        pending: { newOwner: p[0], startedAt: p[1], thresholdReachedAt: p[2], votes: Number(p[3]) },
        choices: guardians.map((g, i) => ({ guardian: g, candidate: picks[i] })).filter((c) => !sameAddress(c.candidate, ZERO_ADDR)),
      });
    } catch (e) {
      log.add("bad", explain(e, ABI.PqRecovery));
    }
  }, [addr, log.add]);
  useEffect(() => {
    void load();
  }, [load]);
  // refresh after every action, also when it reverted (write() throws then)
  const after = async (r: Res | Promise<Res>) => {
    try {
      return await r;
    } finally {
      await load();
    }
  };

  const status = st ? recoveryStatus(st, now) : null;
  const isOwner = Boolean(st && sameAddress(st.owner, me?.evm));
  const isGuardian = Boolean(st && me && st.guardians.some((g) => sameAddress(g, me.evm)));
  const myChoice = st && me ? st.choices.find((c) => sameAddress(c.guardian, me.evm))?.candidate : undefined;
  const running = Boolean(st && st.pending.startedAt !== 0n);
  const tally = st ? recoveryTally(st) : [];

  const guardianInputs = () => {
    const gs = parseAddressList(gList, "guardians");
    const delay = Math.round(gDelayH * 3600);
    checkGuardianSet(gs, gT, delay);
    return { gs, delay: BigInt(delay) };
  };

  return (
    <>
      <HowItWorks
        title="PqRecovery: how it works"
        steps={[
          { title: "Guardians", sub: "M of N" },
          { title: "Vote", sub: "each ML-DSA-87", pq: true },
          { title: "Armed", sub: "threshold reached" },
          { title: "Veto window", sub: "owner ML-DSA-87", pq: true },
          { title: "Finalize", sub: "anyone" },
        ]}
        edges={["sign", "M votes", "delay", "else"]}
      >
        If the owner loses their keys, M guardians can hand ownership to a new address, but only through post-quantum votes, and the real owner always
        gets a veto window first. A round that does not reach the threshold within 7 days can be expired by anyone.
      </HowItWorks>
      <ContractBar
        name="PqRecovery"
        bound={bound}
        me={me}
        log={log}
        ctorArgs={() => {
          if (!me) throw new Error("load an identity: it becomes the owner");
          const { gs, delay } = guardianInputs();
          return [me.evm, gs, gT, delay];
        }}
        ctorNote={<p className="sub">A new PqRecovery makes you the owner, with the guardians, threshold and veto delay set in “Guardians” below.</p>}
      />
      <div className="card">
        <h2>
          State
        </h2>
        {!addr ? (
          <Empty>Load or deploy a PqRecovery.</Empty>
        ) : !st ? (
          <Loading />
        ) : (
          <>
            <dl className="kv">
              <dt>Owner</dt>
              <dd>
                {st.owner} {isOwner && <span className="pill">you</span>}
              </dd>
              <dt>Epoch</dt>
              <dd>{st.epoch.toString()}</dd>
              <dt>Rule</dt>
              <dd>
                {st.threshold} of {st.guardians.length} guardians · veto delay {duration(Number(st.delay))}
              </dd>
              <dt>Phase</dt>
              <dd className={status?.phase === "idle" ? "" : status?.phase === "ready" ? "ok" : "bad"}>{status?.message}</dd>
            </dl>
            <h3>Guardians</h3>
            {st.guardians.map((g) => (
              <Chip key={g} state={st.choices.some((c) => sameAddress(c.guardian, g)) ? "ok" : "na"} title={g}>
                {short(g)}
                {sameAddress(g, me?.evm) ? " (you)" : ""}
              </Chip>
            ))}
            {tally.length > 0 && (
              <>
                <h3>Votes this round</h3>
                {tally.map((t) => (
                  <Gauge key={t.candidate} label={short(t.candidate)} value={t.votes} max={st.threshold} right={`${t.votes}/${st.threshold}`} warnAt={2} />
                ))}
              </>
            )}
          </>
        )}
      </div>
      <div className="card">
        <h2>
          Act
        </h2>
        {!addr || !st ? (
          <Empty>Nothing loaded.</Empty>
        ) : (
          <NeedId me={me}>
            <Text id="r-cand" label="New owner to vote for (guardians)" value={cand} set={setCand} placeholder="0x… the full address you are voting for" mono />
            {tally.length > 0 && (
              <div className="row">
                {tally.map((t) => (
                  <button key={t.candidate} className="small" onClick={() => setCand(t.candidate)} title="copy this candidate into the field; check it before signing">
                    Use {t.candidate} ({t.votes} vote{t.votes === 1 ? "" : "s"})
                  </button>
                ))}
              </div>
            )}
            {myChoice && <p className="sub">You voted for {short(myChoice)} this round.</p>}
            <div className="row">
              {isGuardian && !myChoice && (status?.phase === "idle" || status?.phase === "collecting") && (
                <TxButton
                  className="primary"
                  add={log.add}
                  pendingLabel="Signing vote…"
                  onClick={async () => {
                    // never default to the leader: a vote must name its candidate explicitly
                    const nw = requireAddress(cand, "new owner");
                    return pqSend(me!, log, {
                      name: "PqRecovery",
                      address: addr,
                      actionId: EXT_ACTIONS.recovery.vote,
                      args: EXT_ARGS.recoveryVote(st.epoch, nw),
                      functionName: "vote",
                      build: (d, sig) => [nw, me!.evm, d, sig],
                      label: `voted to recover ownership to ${short(nw)}`,
                    }).finally(load);
                  }}
                >
                  Vote for {isAddress(cand.trim()) ? short(cand.trim()) : "…"} (PQ)
                </TxButton>
              )}
              {isOwner && running && (
                <TxButton
                  className="danger"
                  add={log.add}
                  pendingLabel="Signing veto…"
                  onClick={() =>
                    pqSend(me!, log, {
                      name: "PqRecovery",
                      address: addr,
                      actionId: EXT_ACTIONS.recovery.veto,
                      args: EXT_ARGS.recoveryVeto(st.epoch),
                      functionName: "veto",
                      build: (d, sig) => [d, sig],
                      label: `recovery round ${st.epoch} vetoed`,
                    }).finally(load)
                  }
                >
                  Veto (PQ)
                </TxButton>
              )}
              {status?.phase === "ready" && (
                <TxButton className="primary" add={log.add} onClick={async () => after(send(me!, "PqRecovery", addr, "finalize", [], `ownership moved to ${short(st.pending.newOwner)}`))}>
                  Finalize
                </TxButton>
              )}
              {status?.phase === "stale" && (
                <TxButton add={log.add} onClick={async () => after(send(me!, "PqRecovery", addr, "expire", [], "stale recovery round expired"))}>
                  Expire round
                </TxButton>
              )}
              <button onClick={() => void load()}>Refresh</button>
            </div>
            {!isGuardian && !isOwner && <p className="warn">This identity is neither the owner nor a guardian: it can only finalize or expire rounds.</p>}
          </NeedId>
        )}
      </div>
      <div className="card wide">
        <h2>
          Guardians {isOwner && <span className="pill">owner only (PQ)</span>}
        </h2>
        <p className="sub">Used to deploy a new PqRecovery, or (owner, no round running) to rotate the guardian set with an ML-DSA-87 signature.</p>
        <label htmlFor="r-gl">Guardian addresses (comma or newline separated, max 16)</label>
        <textarea id="r-gl" className="mono" value={gList} onChange={(e) => setGList(e.target.value)} spellCheck={false} style={{ minHeight: 60 }} />
        <div className="split">
          <Num id="r-gt" label="Threshold" value={gT} set={setGT} min={1} max={16} />
          <Num id="r-gd" label="Veto delay (hours, ≥ 1)" value={gDelayH} set={setGDelayH} min={1} />
        </div>
        {addr && st && isOwner && !running && (
          <div className="row">
            <TxButton
              add={log.add}
              pendingLabel="Signing rotation…"
              onClick={async () => {
                const { gs, delay } = guardianInputs();
                return pqSend(me!, log, {
                  name: "PqRecovery",
                  address: addr,
                  actionId: EXT_ACTIONS.recovery.setGuardians,
                  args: EXT_ARGS.recoverySetGuardians(gs, gT, delay),
                  functionName: "setGuardians",
                  build: (d, sig) => [gs, gT, delay, d, sig],
                  label: `guardians rotated: ${gT} of ${gs.length}`,
                }).finally(load);
              }}
            >
              Rotate guardians (PQ)
            </TxButton>
          </div>
        )}
      </div>
    </>
  );
}

// -------------------------------------------------------------------- app

const TABS: { key: string; name: ExtName; label: string; guards: string }[] = [
  { key: "stream", name: "PqStream", label: "Stream", guards: "Pay someone over time; pausing, cancelling or redirecting it is signed" },
  { key: "escrow", name: "PqEscrow", label: "Escrow", guards: "Hold a payment until delivery; release and the arbiter's ruling are signed" },
  { key: "notary", name: "PqNotary", label: "Notary", guards: "Attest a document by its hash; attesting, co-signing and revoking are signed" },
  { key: "timelock", name: "PqTimelock", label: "Timelock", guards: "Announce treasury calls before they run; scheduling and cancelling are signed" },
  { key: "recovery", name: "PqRecovery", label: "Recovery", guards: "Guardians hand a lost account to a new key; their votes and your veto are signed" },
];

function tabFromHash() {
  const h = location.hash.replace("#", "");
  return TABS.some((t) => t.key === h) ? h : "stream";
}

function ProApp() {
  const log = useLog();
  const ident = useIdentity("pro");
  const [tab, setTab] = useState(tabFromHash);
  useEffect(() => {
    const on = () => setTab(tabFromHash());
    addEventListener("hashchange", on);
    return () => removeEventListener("hashchange", on);
  }, []);
  const me = ident.id;
  const current = TABS.find((t) => t.key === tab)!;

  return (
    <Layout page="pro">
      <PageHero
        seed="pro"
        eyebrow="Post-quantum dApp · Pro"
        title="Whoever gives something up signs for it"
        lede={
          <>
            Streams, escrow, a notary, a timelock and social recovery. Pausing a stream, releasing an escrow or changing an owner needs the <b>ML-DSA-87</b> signature of the person who loses money or authority.
          </>
        }
      />
      <div className="grid">
        <IdentityCard
          role="pro"
          title="You"
          hint="Load an identity to deploy, sign and submit. Deploying needs an unscoped EVM window; using a loaded contract works with a window scoped to it."
          ident={ident}
          log={log}
          windowTargets={() => EXT_NAMES.map((n) => initialBinding(n).raw).filter((a) => isAddress(a))}
          windowTxs={8}
          windowValueWei={5n * 10n ** 18n}
        />
        <nav className="card tablist" aria-label="Pro contracts">
          <h2>Choose a contract</h2>
          <div role="tablist" aria-orientation="vertical">
            {TABS.map((t) => (
              <button
                key={t.key}
                role="tab"
                aria-selected={tab === t.key}
                className={tab === t.key ? "tabrow on" : "tabrow"}
                onClick={() => (location.hash = t.key)}
              >
                <b>{t.label}</b>
                <span>{t.guards}</span>
              </button>
            ))}
          </div>
          <p className="sub">Each loads its testnet deployment. An address you paste or deploy replaces it in this browser only.</p>
        </nav>
        <div role="tabpanel" aria-label={current.label} style={{ display: "contents" }}>
          {tab === "stream" && <StreamTab me={me} log={log} />}
          {tab === "escrow" && <EscrowTab me={me} log={log} />}
          {tab === "notary" && <NotaryTab me={me} log={log} />}
          {tab === "timelock" && <TimelockTab me={me} log={log} />}
          {tab === "recovery" && <RecoveryTab me={me} log={log} />}
        </div>
      </div>
      <Log lines={log.lines} onClear={log.clear} />
    </Layout>
  );
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <ProApp />
  </StrictMode>,
);
