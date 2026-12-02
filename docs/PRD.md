# PRD — Phylax

## 0. Header
| Field | Value |
|---|---|
| Hackathon | Build Before Q-Day: QoreChain Developer Fest |
| Link | https://build.qorechain.io/ (rules: /rules · prizes: /prizes · docs: https://docs.qorechain.io/build-before-qday) |
| Deadline | 2 Dec 2026 23:59 UTC (3 Dec 02:59 Istanbul) |
| Payout | Prizes in stablecoin, 17–22 Dec. Follow-on grants in QOR, by milestone, from Jan 2027. |
| Judging | Automatic and manual checks, then a jury rubric per category (not published). Finalists may get a change request with 48 h to respond. Top-Quality needs a score ≥ 70/100. |
| Multi-entry | "You may build more than one project". Each project belongs to one category. |
| Name | **Phylax**: the guardian on watch. |

## 1. Category strategy (compete everywhere allowed)
| Project | Category | Prize | Team rule |
|---|---|---|---|
| **Phylax Warden** | Post-Quantum AI Agents | $1,500 / $750 | 1–4 ✓ |
| **Phylax Seal** | Encrypted Apps | $1,500 / $750 | 1–4 ✓ |
| **Phylax Vault** | Post-Quantum dApp | $1,500 / $750 / $500 | 1–3 ✓ |
| (stretch) Phylax Bridge-Call | Cross-VM | TBA | 1–4 |
| — | Protocol Builders | $3,000 / $1,500 | 2–4. A solo owner can't enter, so skip unless a teammate joins. |

Special awards stack on top of category bounties:
- **Best AI-Native Build** ($500): the owner ticks AI-native and adds AI_USAGE.md.
- **People's Choice** ($500 / $300 / $200): community vote on QorEX from 6 to 15 Dec. The owner shares the links.
- **Regional: Türkiye** ($200): the team country is set to Türkiye. Only paid to projects that win no other prize, which makes it a safety net for any of the three.
- **Top-Quality** (7 × $250): projects that win no other prize but score ≥ 70 and pass every check.

## 2. Problem
- **Harvest-now-decrypt-later.** Encrypted messages and signatures captured today can be broken by future quantum computers. ECDSA-secured wallets and channels are exposed on that timeline.
- **AI agents with wallets.** Most agent wallets hold a raw key with unlimited authority. One prompt injection or key leak drains everything.
- QoreChain puts ML-DSA-87 and ML-KEM-1024 at genesis, with hybrid signatures. Almost no applications use them yet.

## 3. Solutions
### 3.1 Phylax Warden (PQ AI Agents)
- `WardenAccount` (smart account) plus `SpendPolicy` hold the rules the category requires:
  - per-transaction value cap,
  - per-period cap (rolling 24 h),
  - session duration,
  - target allow-list,
  - function-selector allow-list.
- **Session keys:** the owner creates a session for the agent: the key, its limits, and an expiry. Creating or extending a session needs an **ML-DSA-87 signature from the owner's bound PQ key**, checked with pqcVerify in the scoped EVM window.
- The agent (an LLM) plans payments: paying listed invoices from a test treasury. It can only submit intents the account accepts. Anything over a limit reverts on-chain.
- **Authenticated messaging:**
  - the agent signs status reports with its ML-DSA key;
  - the owner's replies ("approve", "pause") are ML-DSA-signed and ML-KEM-encrypted to the agent's registered key;
  - the contract exposes `pause()`, which only a PQ-signed owner message can trigger.
- Demo: the agent pays 3 valid invoices, then a prompt-injected invoice tries to send 10× to an unknown address. The tx reverts on-chain and the trace shows the reason. Finally the owner sends a PQ-signed pause.

### 3.2 Phylax Seal (Encrypted Apps)
- A `KeyRegistry` contract maps a QoreChain address to its ML-KEM-1024 public key. The binding is proven with an ML-DSA signature over `(address, kem_pk, nonce)`.
- The web app encrypts files and messages in the browser:
  - ML-KEM encapsulation produces a shared secret;
  - an HKDF derives an AES-256-GCM key from it;
  - only the ciphertext is uploaded (IPFS or a simple blob store);
  - the pointer and the KEM ciphertext are stored on-chain or emitted as an event.
- The recipient decrypts client-side. Keys never leave the browser (WebCrypto plus the PQ library).
- Demo: send a "contract draft" to a QoreChain address. The recipient opens it. An observer with chain access sees only ciphertext.

### 3.3 Phylax Vault (PQ dApp)
- An EVM vault for test QOR or test tokens. Deposits are open. **Withdrawals over a threshold, guardian rotation and timelock changes need an ML-DSA-87 approval**, verified with pqcVerify inside the scoped EVM window.
- It has the **two-stage QCAI audit** and the Foundry tests the category requires (definitions to be taken from QoreChain docs, PLAN §5).
- Demo: a classical ECDSA-only withdrawal attempt gets "PQ approval required". The same withdrawal with a valid ML-DSA approval succeeds. A tampered approval is rejected.

## 4. Users
Developers and DAOs preparing for Q-Day, people running AI agents that hold funds, and anyone who needs confidential document exchange that survives the quantum transition.

## 5. Goals
- G1. All three projects deployed on testnet with addresses, a working UI or CLI, and a video each.
- G2. Every category requirement checked off explicitly in each README (copy the requirement list and tick each item, with a code link).
- G3. AI_USAGE.md documents the workflow, the generated work and the human contribution.

## 6. Honesty
These are testnet demos. The PQ primitives come from QoreChain's kit or audited libraries, and we write no crypto of our own. Each README says what is and isn't post-quantum (for example: AES-256-GCM is symmetric and considered quantum-resistant at 256 bits; transport TLS is not under our control).
