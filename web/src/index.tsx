import { Fragment, StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { addressLink, deployment, type ContractName } from "@phylax/core";
import { HowItWorks, Layout, PageHero } from "./shared.tsx";

interface Project {
  name: string;
  category: string;
  pitch: string;
  pq: string[];
  notPq: string[];
  contracts: ContractName[];
  links: [string, string][];
}

/** What each project protects with post-quantum crypto, and, honestly, what it does not. */
const PROJECTS: Project[] = [
  {
    name: "Warden",
    category: "Post-Quantum AI Agents",
    pitch: "An AI agent pays invoices from a smart account whose limits live on chain; the owner's authority is ML-DSA-87.",
    pq: [
      "Owner actions (open/revoke session, pause, withdraw) need an ML-DSA-87 signature, verified on chain by pqcVerify",
      "Session keys must have a registered ML-DSA-87 key; the agent's EVM window is opened by a hybrid-signed native tx",
      "Owner ↔ agent commands: ML-DSA-87 signed, ML-KEM-1024 sealed",
    ],
    notPq: [
      "The agent's own EVM transactions are secp256k1: a stolen agent key is bounded by the on-chain caps, expiry and target allow-list",
      "The LLM planner is untrusted by design; the contract decides",
    ],
    contracts: ["WardenAccount", "WardenFactory", "InvoiceBook"],
    links: [["./warden.html", "Open Warden"]],
  },
  {
    name: "Vault & Multisig",
    category: "Post-Quantum dApp",
    pitch: "ECDSA alone moves at most a threshold; anything larger, and any change of rules, needs post-quantum guardians.",
    pq: [
      "Large withdrawals, guardian rotation and parameter changes: guardian's ML-DSA-87 approval",
      "PqMultisig: every call needs M ML-DSA-87 signatures, each checked with pqcVerify",
      "Replay-proof: chain id, contract, nonce and deadline are signed",
    ],
    notPq: [
      "Small withdrawals under the threshold are plain secp256k1 (by design, bounded)",
      "Submitting a transaction is secp256k1; it carries no authority by itself",
    ],
    contracts: ["PhylaxVault", "PqMultisig"],
    links: [
      ["./vault.html", "Open Vault"],
      ["./multisig.html", "Open Multisig"],
    ],
  },
  {
    name: "Seal",
    category: "Encrypted Apps",
    pitch: "Sealed messages and files to QoreChain addresses; only ciphertext touches the chain.",
    pq: [
      "Key exchange: ML-KEM-1024 (hybrid with X25519), keys in the chain's KEM registry",
      "Recipient cards bind the keys to the account with ML-DSA-87 (+ secp256k1) signatures",
      "Optional EVM KeyRegistry mirror, registration verified by pqcVerify",
    ],
    notPq: [
      "Payload cipher is AES-256-GCM: symmetric, 256-bit keys keep a wide margin against Grover",
      "TLS between your browser and the RPC is not ours and not post-quantum; that is why sealing happens before anything is sent",
      "Metadata (sender, recipients, size, time) is public on chain",
    ],
    contracts: ["PhylaxMailbox", "KeyRegistry"],
    links: [["./seal.html", "Open Seal"]],
  },
  {
    name: "Pro",
    category: "Post-Quantum dApp",
    pitch: "Streams, escrow, a notary, a timelock and social recovery: whoever would lose money or authority must sign with ML-DSA-87.",
    pq: [
      "PqStream: sender pause/resume/cancel and recipient transfer need ML-DSA-87",
      "PqEscrow: buyer release (bound to the delivery hash) and arbiter rulings need ML-DSA-87",
      "PqNotary: attest, revoke and co-sign need the attester's own ML-DSA-87 signature, so relayers cannot attest for anyone",
      "PqTimelock / PqRecovery: scheduling, cancelling, guardian votes and the owner's veto are ML-DSA-87",
    ],
    notPq: [
      "Creating, topping up, withdrawing, delivering, executing and finalizing are plain secp256k1 transactions: they cannot redirect funds",
      "Documents are hashed with SHA-256 in the browser; only the hash is stored",
    ],
    contracts: ["PqStream", "PqEscrow", "PqNotary", "PqTimelock", "PqRecovery"],
    links: [["./pro.html", "Open Pro"]],
  },
];

/** Every deployed contract, grouped by the project that uses it. */
const CONTRACT_GROUPS: [string, [ContractName, string][]][] = [
  [
    "Agents (Warden)",
    [
      ["WardenAccount", "agent smart account: per-tx, per-period, target and token caps, escalation approvals"],
      ["WardenFactory", "CREATE2 factory for PQ-owned Warden accounts"],
      ["InvoiceBook", "on-chain invoices paid through the selector allow-list"],
      ["CrossVmReceipts", "pays and writes a Native receipt atomically via the 0x…0901 bridge"],
    ],
  ],
  [
    "Vault and Multisig",
    [
      ["PhylaxVault", "PQ-gated vault: daily classical limit, freeze, time-locked queue, ERC-20"],
      ["PqMultisig", "M-of-N treasury, every call needs M ML-DSA-87 signatures"],
      ["PhylaxToken", "pUSD test stablecoin"],
    ],
  ],
  [
    "Seal",
    [
      ["PhylaxMailbox", "dead-drop for sealed envelopes, cards and read receipts"],
      ["KeyRegistry", "EVM registry of ML-KEM-1024 keys bound by ML-DSA-87"],
    ],
  ],
  [
    "Pro",
    [
      ["PqStream", "linear payment streams; pause, cancel and transfer are PQ-approved"],
      ["PqEscrow", "buyer/seller escrow; release and arbiter rulings are PQ-approved"],
      ["PqNotary", "PQ-signed document attestations"],
      ["PqTimelock", "PQ-scheduled operation timelock"],
      ["PqRecovery", "guardian-voted account recovery with an owner veto"],
    ],
  ],
];
const CONTRACT_COUNT = CONTRACT_GROUPS.reduce((n, [, rows]) => n + rows.length, 0);


/** The address of a contract, shortened, linked to the explorer. */
const Addr = ({ name }: { name: ContractName }) => {
  const d = deployment(name);
  return d.address ? (
    <a className="mono" href={addressLink(d.address)} target="_blank" rel="noreferrer" title={d.address}>
      {`${d.address.slice(0, 10)}…${d.address.slice(-8)}`}
    </a>
  ) : (
    <span className="mutedc mono">not deployed</span>
  );
};

function Home() {
  return (
    <Layout page="index">
      <PageHero
        seed="index"
        eyebrow="Build Before Q-Day · QoreChain testnet"
        title="One stolen key should never be enough"
        lede={
          <>
            Phylax guards an AI agent&apos;s money, a vault, a treasury and private mail. Every action that matters needs an <b>ML-DSA-87</b> signature,
            checked on chain against the key the signer registered, so neither today&apos;s key thief nor tomorrow&apos;s quantum computer can forge it.
          </>
        }
      />
      <div className="grid">
        <HowItWorks
          title="What every guard checks"
          steps={[
            { title: "Your words", sub: "24 words, kept in this tab" },
            { title: "ML-DSA-87 key", sub: "registered on chain with proof", pq: true },
            { title: "Signed approval", sub: "action, arguments, nonce, deadline" },
            { title: "pqcVerify", sub: "the chain checks the signature", pq: true },
            { title: "Contract acts", sub: "once, on this chain only" },
          ]}
          edges={["derive", "sign", "submit", "valid"]}
        >
          Each approval names one action with its exact arguments, one contract, one chain, a nonce and a deadline. A signature for anything else, or a
          second use of the same one, is refused.
        </HowItWorks>
        {PROJECTS.map((p) => (
          <article className="card feature" key={p.name}>
            <p className="tag">{p.category}</p>
            <h2>{p.name}</h2>
            <p className="sub">{p.pitch}</p>
            <h3>Needs an ML-DSA-87 signature</h3>
            <ul className="pq-list yes">
              {p.pq.map((x) => (
                <li key={x}>{x}</li>
              ))}
            </ul>
            <h3>Classical, and why that is bounded</h3>
            <ul className="pq-list no">
              {p.notPq.map((x) => (
                <li key={x}>{x}</li>
              ))}
            </ul>
            <div className="go row">
              {p.links.map(([href, label]) => (
                <a key={href} href={href}>
                  {label}
                </a>
              ))}
            </div>
          </article>
        ))}
        <section className="card wide">
          <h2>Deployed contracts</h2>
          <p className="sub">All {CONTRACT_COUNT} run on the QoreChain testnet (chain 9800). Each one checks ML-DSA-87 approvals through the shared PqGuard base.</p>
          <div className="tablewrap">
            <table className="registry">
              <tbody>
                {CONTRACT_GROUPS.map(([group, rows]) => (
                  <Fragment key={group}>
                    <tr className="group">
                      <th colSpan={3}>{group}</th>
                    </tr>
                    {rows.map(([n, d]) => (
                      <tr key={n}>
                        <td>
                          <b>{n}</b>
                        </td>
                        <td className="mutedc">{d}</td>
                        <td className="addr">
                          <Addr name={n} />
                        </td>
                      </tr>
                    ))}
                  </Fragment>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      </div>
    </Layout>
  );
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <Home />
  </StrictMode>,
);
