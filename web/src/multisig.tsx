import { StrictMode, useCallback, useEffect, useMemo, useState } from "react";
import { createRoot } from "react-dom/client";
import { bytesToHex, formatEther, hexToBytes, isAddress, isHex, parseEther, type Hex } from "viem";
import { generatePqcKeypair, pqcSign, pqcStatusPublicKey, pqcVerify } from "@qorechain/sdk";
import {
  PqMultisigAbi as abi,
  addressLink,
  deployment,
  explain,
  getLogsChunked,
  msigMessageLocal,
  pqStatus,
  publicClient,
  toQorAddress,
  txLink,
  weiToQor,
  write,
  type Identity,
} from "@phylax/core";
import {
  Chip,
  CopyButton,
  Empty,
  ErrorNote,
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
  PageHero,
} from "./shared.tsx";
import { decodeBundle, encodeBundle, mergeBundles, type ApprovalBundle } from "./lib/bundle.ts";
import { duration, fmtBytes } from "./lib/bytes.ts";

interface GuardianKey {
  registered: boolean;
  proven: boolean;
  publicKey?: Uint8Array;
}

interface MsigState {
  /** The wallet these values were read from. */
  wallet: Hex;
  chainId: number;
  guardians: Hex[];
  threshold: bigint;
  nonce: bigint;
  balance: bigint;
  keys: Record<string, GuardianKey>;
  executed: { nonce: bigint; to: Hex; value: bigint; data: Hex; signers: readonly Hex[]; tx: Hex; block: bigint }[];
}

interface SigCheck {
  signer: Hex;
  sig: Hex;
  guardian: boolean;
  keyOnChain: boolean;
  valid: boolean;
}

async function readMultisig(wallet: Hex): Promise<MsigState> {
  const pub = publicClient();
  const code = await pub.getCode({ address: wallet });
  if (!code || code === "0x") throw new Error("no contract at this address on the QoreChain testnet");
  const r = <T,>(functionName: string) => pub.readContract({ address: wallet, abi, functionName } as never) as Promise<T>;
  const [chainId, guardians, threshold, nonce, balance, latest] = await Promise.all([
    pub.getChainId(),
    r<readonly Hex[]>("guardians"),
    r<bigint>("threshold"),
    r<bigint>("nonce"),
    pub.getBalance({ address: wallet }),
    pub.getBlockNumber(),
  ]);
  const keys: Record<string, GuardianKey> = {};
  await Promise.all(
    guardians.map(async (g) => {
      try {
        const st = await pqStatus(toQorAddress(g));
        keys[g.toLowerCase()] = { registered: st.registered, proven: Boolean(st.possessionProven), publicKey: pqcStatusPublicKey(st) };
      } catch {
        keys[g.toLowerCase()] = { registered: false, proven: false };
      }
    }),
  );
  const dep = deployment("PqMultisig");
  const from = dep.address?.toLowerCase() === wallet.toLowerCase() && dep.block ? BigInt(dep.block) : latest > 9000n ? latest - 9000n : 0n;
  const logs = await getLogsChunked((a, b) => pub.getContractEvents({ address: wallet, abi, eventName: "Executed", fromBlock: a, toBlock: b }), from).catch(() => []);
  const executed = logs
    .slice(-10)
    .reverse()
    .map((l) => {
      const a = l.args as { nonce: bigint; to: Hex; value: bigint; data: Hex; signers: readonly Hex[] };
      return { ...a, tx: l.transactionHash, block: l.blockNumber };
    });
  return { wallet, chainId, guardians: [...guardians], threshold, nonce, balance, keys, executed };
}

/** Ascending by numeric address value: the order PqMultisig.execute requires (it rejects duplicates with SignersNotSorted). */
const sortAsc = <T extends { signer: Hex }>(xs: T[]) => [...xs].sort((a, b) => (BigInt(a.signer) < BigInt(b.signer) ? -1 : 1));

function MultisigApp() {
  const log = useLog();
  const ident = useIdentity("msig-guardian");
  const now = useNow(1000);
  const [addr, setAddr] = useState<string>(() => {
    try {
      return localStorage.getItem("phylax:msig") || deployment("PqMultisig").address || "";
    } catch {
      return deployment("PqMultisig").address || "";
    }
  });
  const [st, setSt] = useState<MsigState | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [to, setTo] = useState("");
  const [value, setValue] = useState("0.1");
  const [data, setData] = useState("");
  const [ttl, setTtl] = useState(60);
  const [bundle, setBundle] = useState<ApprovalBundle | null>(null);
  const [paste, setPaste] = useState("");
  const [sim, setSim] = useState<{ ok: boolean; text: string } | null>(null);
  const [demo, setDemo] = useState<{ signer: Hex; valid: boolean; onChain: string } | null>(null);
  const wallet = isAddress(addr) ? (addr as Hex) : null;

  const load = useCallback(async () => {
    if (!wallet) return;
    setLoading(true);
    try {
      setSt(await readMultisig(wallet));
      setErr(null);
      try {
        localStorage.setItem("phylax:msig", wallet);
      } catch {
        /* ignore */
      }
    } catch (e) {
      setErr(explain(e, abi));
      setSt(null);
    } finally {
      setLoading(false);
    }
  }, [wallet]);
  useEffect(() => {
    void load();
  }, [load]);
  // A bundle belongs to one wallet: switching wallets drops it, so nothing signs another wallet's bytes.
  useEffect(() => {
    if (bundle && wallet && bundle.wallet.toLowerCase() !== wallet.toLowerCase()) {
      setBundle(null);
      setSim(null);
    }
  }, [wallet, bundle]);
  /** The loaded state, the bundle and the address field all describe the same wallet on this chain. */
  const consistent = Boolean(
    bundle && st && wallet && st.wallet.toLowerCase() === wallet.toLowerCase() && bundle.wallet.toLowerCase() === wallet.toLowerCase() && bundle.chainId === st.chainId,
  );

  const me = ident.id;
  const myGuardian = Boolean(me && st?.guardians.some((g) => g.toLowerCase() === me.evm.toLowerCase()));

  /** Every signature in the bundle, verified locally with ML-DSA-87 against the key the chain has registered for that guardian. */
  const checks: SigCheck[] = useMemo(() => {
    if (!bundle || !st) return [];
    const msg = hexToBytes(bundle.message);
    return sortAsc(
      Object.entries(bundle.sigs).map(([signer, sig]) => {
        const k = st.keys[signer.toLowerCase()];
        let valid = false;
        try {
          valid = Boolean(k?.publicKey) && pqcVerify(k!.publicKey!, msg, hexToBytes(sig));
        } catch {
          valid = false;
        }
        return { signer: signer as Hex, sig, guardian: st.guardians.some((g) => g.toLowerCase() === signer.toLowerCase()), keyOnChain: Boolean(k?.publicKey), valid };
      }),
    );
  }, [bundle, st]);
  const good = checks.filter((c) => c.valid && c.guardian);
  const enough = st ? BigInt(good.length) >= st.threshold : false;
  const stale = bundle && st ? bundle.nonce !== st.nonce : false;
  const expired = bundle ? Number(bundle.deadline) <= now : false;
  const bundleText = useMemo(() => (bundle ? encodeBundle(bundle) : ""), [bundle]);

  const propose = async () => {
    if (!wallet || !st) throw new Error("load a multisig first");
    if (!isAddress(to)) throw new Error("recipient must be a 0x address");
    const callData = (data.trim() || "0x") as Hex;
    if (!isHex(callData) || callData.length % 2) throw new Error("calldata must be even-length hex (0x…)");
    const val = parseEther(value || "0");
    const deadline = BigInt(Math.floor(Date.now() / 1000) + ttl * 60);
    const fields = { chainId: st.chainId, wallet, nonce: st.nonce, to: to as Hex, value: val, data: callData, deadline };
    const local = msigMessageLocal(fields);
    const onChain = (await publicClient().readContract({ address: wallet, abi, functionName: "txMessage", args: [fields.to, val, callData, deadline] })) as Hex;
    if (onChain.toLowerCase() !== local.toLowerCase()) throw new Error("the contract's txMessage differs from the locally computed message: refusing to sign");
    setBundle({ v: 1, kind: "phylax-msig-approval", ...fields, message: onChain, sigs: {} });
    setSim(null);
    log.add("ok", `Proposal built: ${fmtBytes((onChain.length - 2) / 2)} message, nonce ${st.nonce}, local bytes = on-chain txMessage ✓`);
  };

  const signWith = async (id: Identity) => {
    if (!bundle || !st) return;
    if (!consistent) throw new Error("this bundle is for another wallet or chain than the one loaded: reload it before signing");
    if (bundle.nonce !== st.nonce) throw new Error(`stale bundle: it was made for nonce ${bundle.nonce}, the wallet is at ${st.nonce}`);
    if (Number(bundle.deadline) <= Date.now() / 1000) throw new Error("this proposal's deadline has passed");
    if (!myGuardian) throw new Error(`${short(id.evm)} is not a guardian of this multisig`);
    const k = st.keys[id.evm.toLowerCase()];
    if (!k?.publicKey) throw new Error("your ML-DSA-87 key is not registered on chain yet");
    if (bytesToHex(k.publicKey) !== bytesToHex(id.pq.publicKey)) throw new Error("the ML-DSA-87 key registered for this address is not the one derived from these words");
    const t0 = performance.now();
    const sig = bytesToHex(pqcSign(id.pq.secretKey, hexToBytes(bundle.message)));
    setBundle({ ...bundle, sigs: { ...bundle.sigs, [id.evm.toLowerCase()]: sig } });
    log.add("ok", `Signed with ML-DSA-87 in this tab (${(sig.length - 2) / 2} B, ${Math.round(performance.now() - t0)} ms). Share the bundle with the next guardian.`);
  };

  const importBundle = () => {
    const b = decodeBundle(paste);
    if (wallet && b.wallet.toLowerCase() !== wallet.toLowerCase()) setAddr(b.wallet);
    if (st && b.chainId !== st.chainId) throw new Error(`bundle is for chain ${b.chainId}, this network is ${st.chainId}`);
    const merged = bundle && bundle.message.toLowerCase() === b.message.toLowerCase() ? mergeBundles(bundle, b) : b;
    setBundle(merged);
    setPaste("");
    setSim(null);
    log.add("ok", `Bundle imported: message recomputed locally and matches; ${Object.keys(merged.sigs).length} signature(s)`);
  };

  const execArgs = (list: { signer: Hex; sig: Hex }[]) => {
    const sorted = sortAsc(list);
    return [bundle!.to, bundle!.value, bundle!.data, bundle!.deadline, sorted.map((s) => s.signer), sorted.map((s) => s.sig)] as const;
  };

  const simulate = async (list: { signer: Hex; sig: Hex }[]) => {
    const account = me?.evm ?? st!.guardians[0];
    try {
      await publicClient().simulateContract({ address: wallet!, abi, functionName: "execute", args: execArgs(list), account });
      return { ok: true, text: "the contract would accept this execution" };
    } catch (e) {
      return { ok: false, text: explain(e, abi) };
    }
  };

  const forgedDemo = async () => {
    if (!bundle || !st) return;
    const victim = st.guardians.find((g) => !bundle.sigs[g.toLowerCase()]) ?? st.guardians[0];
    const attacker = generatePqcKeypair();
    const forged = bytesToHex(pqcSign(attacker.secretKey, hexToBytes(bundle.message)));
    const k = st.keys[victim.toLowerCase()];
    let valid = false;
    try {
      valid = Boolean(k?.publicKey) && pqcVerify(k!.publicKey!, hexToBytes(bundle.message), hexToBytes(forged));
    } catch {
      /* invalid */
    }
    const others = good.filter((g) => g.signer.toLowerCase() !== victim.toLowerCase()).map((g) => ({ signer: g.signer, sig: g.sig }));
    const r = await simulate([...others, { signer: victim, sig: forged }]);
    setDemo({ signer: victim, valid, onChain: r.ok ? "accepted (unexpected!)" : r.text });
    log.add(r.ok ? "bad" : "ok", `Forged signature for ${short(victim)} (fresh ML-DSA-87 key, not the registered one): local pqcVerify ${valid ? "✓" : "✗"}, contract simulation → ${r.text}`);
  };

  return (
    <Layout page="multisig">
      <PageHero
        seed="multisig"
        eyebrow="Post-quantum dApp · Multisig"
        title="No payment without M signatures"
        lede={
          <>
            Every call from this treasury needs M guardians' <b>ML-DSA-87</b> signatures. Guardians sign in their own browsers and pass one approval bundle around.
          </>
        }
      />

      <div className="grid">
        <HowItWorks
          steps={[
            { title: "Proposal", sub: "to · value · data · deadline" },
            { title: "txMessage", sub: "nonce-bound bytes" },
            { title: "M guardians", sub: "ML-DSA-87 each", pq: true },
            { title: "execute()", sub: "signers sorted ↑" },
            { title: "pqcVerify ×M", sub: "registered keys", pq: true },
          ]}
          edges={["encode", "bundle", "submit", "checks"]}
        >
          The message binds chain id, wallet, nonce and deadline, so an approval cannot be replayed on another chain, another wallet or after the next
          execution. Bundles are verified here before you sign or submit: the message is recomputed from the call fields, and each signature is checked
          against the key registered on chain.
        </HowItWorks>

        <div className="card">
          <h2>
            Treasury
          </h2>
          <label htmlFor="msig-addr">PqMultisig address</label>
          <input id="msig-addr" value={addr} onChange={(e) => setAddr(e.target.value.trim())} placeholder="0x…" spellCheck={false} />
          {!addr && <Empty>No PqMultisig in config yet. Deploy one with <code>npm run multisig</code> or paste an address.</Empty>}
          {addr && !wallet && <ErrorNote>Not a valid 0x address.</ErrorNote>}
          {err && <ErrorNote>{err}</ErrorNote>}
          {wallet && !st && !err && <Loading>Reading the multisig…</Loading>}
          {st && (
            <>
              <div className="stats">
                <div className="stat">
                  <b>
                    {st.threshold.toString()} of {st.guardians.length}
                  </b>
                  <span>threshold</span>
                </div>
                <div className="stat">
                  <b>{st.nonce.toString()}</b>
                  <span>nonce</span>
                </div>
                <div className="stat">
                  <b>{weiToQor(st.balance)}</b>
                  <span>balance</span>
                </div>
              </div>
              <h3>Guardians</h3>
              <div className="tablewrap" style={{ marginTop: 0 }}>
                <table>
                  <tbody>
                    {st.guardians.map((g) => {
                      const k = st.keys[g.toLowerCase()];
                      return (
                        <tr key={g}>
                          <td className="mono">
                            <a href={addressLink(g)} target="_blank" rel="noreferrer">
                              {short(g)}
                            </a>
                            {me?.evm.toLowerCase() === g.toLowerCase() && <span className="pill" style={{ marginLeft: 6 }}>you</span>}
                          </td>
                          <td>
                            <Chip state={k?.registered ? "ok" : "bad"}>ML-DSA-87 key</Chip>
                            <Chip state={k?.proven ? "ok" : "na"}>possession proven</Chip>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </>
          )}
          <div className="row">
            <button disabled={loading || !wallet} onClick={() => void load()}>
              {loading && <span className="spin" aria-hidden />}Refresh
            </button>
          </div>
        </div>

        <IdentityCard
          role="guardian"
          title="You (a guardian)"
          hint="Load a guardian's secret words to sign proposals in this tab. Any funded identity with a live window can submit."
          ident={ident}
          log={log}
          windowTargets={() => (wallet ? [wallet] : [])}
          windowTxs={3}
          extra={() =>
            st ? (
              myGuardian ? (
                <p className="warn ok">This identity is a guardian of the loaded multisig.</p>
              ) : (
                <p className="warn">Not a guardian of this multisig: you can import bundles and submit, but not sign.</p>
              )
            ) : null
          }
        />

        <div className="card">
          <h2>
            Propose a call
          </h2>
          <p className="sub">Builds the exact bytes every guardian signs, and checks them against the contract's own <code>txMessage</code>.</p>
          <label htmlFor="p-to">To</label>
          <input id="p-to" value={to} onChange={(e) => setTo(e.target.value.trim())} placeholder="0x… recipient or contract" spellCheck={false} />
          <div className="split">
            <div>
              <label htmlFor="p-val">Value (QOR)</label>
              <input id="p-val" value={value} onChange={(e) => setValue(e.target.value.trim())} inputMode="decimal" />
            </div>
            <div>
              <label htmlFor="p-ttl">Valid for (minutes)</label>
              <input id="p-ttl" type="number" min={1} max={10080} value={ttl} onChange={(e) => setTtl(Math.max(1, Number(e.target.value) || 60))} />
            </div>
          </div>
          <label htmlFor="p-data">Calldata (optional hex)</label>
          <input id="p-data" value={data} onChange={(e) => setData(e.target.value.trim())} placeholder="0x" spellCheck={false} />
          <div className="row">
            <TxButton className="primary" add={log.add} disabled={!st || !to} onClick={propose}>
              Build proposal
            </TxButton>
            {bundle && me && myGuardian && !bundle.sigs[me.evm.toLowerCase()] && (
              <TxButton add={log.add} onClick={() => signWith(me)} pendingLabel="Signing…">
                Sign with my ML-DSA-87 key
              </TxButton>
            )}
          </div>
        </div>

        <div className="card">
          <h2>
            Approval bundle
          </h2>
          <p className="sub">Send this to your co-guardians. It holds the call, the message and the signatures so far; nothing secret.</p>
          {!bundle ? (
            <Empty>Build a proposal, or paste a bundle you received below.</Empty>
          ) : (
            <>
              <dl className="kv">
                <dt>Wallet</dt>
                <dd className={consistent ? "" : "bad"}>
                  {bundle.wallet} · chain {bundle.chainId}
                  {!consistent && " (not the loaded wallet: loading it…)"}
                </dd>
                <dt>Call</dt>
                <dd>
                  {formatEther(bundle.value)} QOR → {bundle.to}
                  {bundle.data !== "0x" && ` · ${(bundle.data.length - 2) / 2} B calldata`}
                </dd>
                <dt>Nonce</dt>
                <dd className={stale ? "bad" : ""}>
                  {bundle.nonce.toString()}
                  {stale && ` (stale: wallet is at ${st?.nonce})`}
                </dd>
                <dt>Deadline</dt>
                <dd className={expired ? "bad" : ""}>{expired ? "expired" : `in ${duration(Number(bundle.deadline) - now)}`}</dd>
                <dt>Size</dt>
                <dd>{fmtBytes(bundleText.length)}</dd>
              </dl>
              <label htmlFor="b-out">Bundle</label>
              <textarea id="b-out" readOnly value={bundleText} className="cipher" style={{ maxHeight: 90 }} onFocus={(e) => e.currentTarget.select()} />
              <div className="row">
                <CopyButton text={bundleText} label="Copy bundle" />
                <a className="small" href={`data:text/plain;charset=utf-8,${encodeURIComponent(bundleText)}`} download={`phylax-msig-${bundle.nonce}.txt`}>
                  Download ↓
                </a>
                <button className="ghost small" onClick={() => setBundle(null)}>
                  Discard
                </button>
              </div>
            </>
          )}
          <label htmlFor="b-in">Paste a bundle from a co-guardian</label>
          <textarea id="b-in" value={paste} onChange={(e) => setPaste(e.target.value)} placeholder="phylax-msig:…" spellCheck={false} style={{ minHeight: 60 }} />
          <div className="row">
            <TxButton add={log.add} disabled={!paste.trim()} onClick={async () => importBundle()}>
              {bundle ? "Import & merge signatures" : "Import bundle"}
            </TxButton>
          </div>
        </div>

        <div className="card wide">
          <h2>
            Signatures & execution{" "}
            {st && bundle && (
              <span className={`pill ${enough ? "ok" : ""}`}>
                {good.length} / {st.threshold.toString()} valid
              </span>
            )}
          </h2>
          {!bundle ? (
            <Empty>No proposal loaded.</Empty>
          ) : checks.length === 0 ? (
            <Empty>No signatures yet.</Empty>
          ) : (
            <div className="tablewrap">
              <table>
                <thead>
                  <tr>
                    <th>Signer (ascending)</th>
                    <th>Guardian</th>
                    <th>Key on chain</th>
                    <th>pqcVerify (local)</th>
                    <th>Size</th>
                  </tr>
                </thead>
                <tbody>
                  {checks.map((c) => (
                    <tr key={c.signer}>
                      <td className="mono">{c.signer}</td>
                      <td className={c.guardian ? "ok" : "bad"}>{c.guardian ? "✓" : "✗ not a guardian"}</td>
                      <td className={c.keyOnChain ? "ok" : "bad"}>{c.keyOnChain ? "✓" : "✗"}</td>
                      <td className={c.valid ? "ok" : "bad"}>{c.valid ? "✓ valid ML-DSA-87" : "✗ invalid"}</td>
                      <td className="mono mutedc">{(c.sig.length - 2) / 2} B</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {stale && <ErrorNote>The multisig has executed since this proposal was made (nonce moved). Build a new proposal.</ErrorNote>}
          {expired && <ErrorNote>This proposal's deadline has passed. The contract will refuse it with Expired(deadline).</ErrorNote>}
          {sim && <p className={`warn ${sim.ok ? "ok" : "bad"}`}>Simulation: {sim.text}</p>}
          <div className="row">
            <TxButton
              add={log.add}
              disabled={!bundle || !st || good.length === 0}
              onClick={async () => {
                const r = await simulate(good);
                setSim(r);
              }}
            >
              Simulate execute (no tx)
            </TxButton>
            <TxButton
              className="primary"
              add={log.add}
              disabled={!bundle || !me || !enough || stale || expired}
              title={!me ? "load an identity to submit" : !enough ? "not enough valid signatures" : undefined}
              pendingLabel="Executing…"
              onClick={async () => {
                if (!consistent) throw new Error("this bundle is for another wallet or chain than the one loaded");
                const list = good.slice(0, Number(st!.threshold));
                log.add("info", `Submitting execute with ${list.length} ML-DSA-87 signatures, signers sorted ascending…`);
                const r = await write(me!, { address: wallet!, abi, functionName: "execute", args: execArgs(list), gas: 3_000_000n + BigInt(list.length) * 400_000n });
                await load();
                if (r.ok) setBundle(null);
                return { hash: r.hash, ok: r.ok, note: r.ok ? `Executed: ${list.length} post-quantum signatures verified on chain` : `reverted: ${r.reason ?? "unknown"}` };
              }}
            >
              Execute ({good.length}/{st?.threshold.toString() ?? "?"})
            </TxButton>
          </div>
          <h3>Attack demo: forged signature</h3>
          <p className="sub">
            An attacker who knows the proposal signs it with their own fresh ML-DSA-87 key and claims to be a guardian. Local verification rejects it,
            and a simulation shows the contract refusing it too. Nothing is sent.
          </p>
          <div className="row">
            <TxButton className="danger" add={log.add} disabled={!bundle || !st} onClick={forgedDemo} pendingLabel="Forging & simulating…">
              Simulate forged signature
            </TxButton>
          </div>
          {demo && (
            <dl className="kv" style={{ marginTop: 12 }}>
              <dt>Claimed signer</dt>
              <dd>{demo.signer}</dd>
              <dt>pqcVerify (local)</dt>
              <dd className={demo.valid ? "ok" : "bad"}>{demo.valid ? "✓ (unexpected)" : "✗ does not verify under the registered key"}</dd>
              <dt>Contract</dt>
              <dd className="bad">{demo.onChain}</dd>
            </dl>
          )}
        </div>

        <div className="card wide">
          <h2>
            Recent executions
          </h2>
          {!st ? (
            <Empty>Load a multisig.</Empty>
          ) : st.executed.length === 0 ? (
            <Empty>No Executed events in the scanned range.</Empty>
          ) : (
            <div className="tablewrap">
              <table>
                <thead>
                  <tr>
                    <th>Nonce</th>
                    <th>Call</th>
                    <th>Signers</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {st.executed.map((x) => (
                    <tr key={x.tx}>
                      <td className="mono">#{x.nonce.toString()}</td>
                      <td className="mono">
                        {weiToQor(x.value)} → {short(x.to)}
                        {x.data !== "0x" && <span className="mutedc"> · {x.data.slice(0, 10)}</span>}
                      </td>
                      <td className="mono mutedc">{x.signers.map(short).join(", ")}</td>
                      <td>
                        <a href={txLink(x.tx)} target="_blank" rel="noreferrer">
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
      </div>
      <Log lines={log.lines} onClear={log.clear} />
    </Layout>
  );
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <MultisigApp />
  </StrictMode>,
);
