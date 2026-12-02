# DOCS — verified facts & links

## 1. Event
| Item | Value |
|---|---|
| Site | https://build.qorechain.io/ · rules /rules · prizes /prizes · FAQ /faq · register /register · start /start |
| Dates | Building 4 Nov → **2 Dec 2026 23:59 UTC** |
| Prize pool | $20,000, 61 prizes. Paid in **stablecoin** to winners 17–22 Dec. Grants in QOR from Jan 2027, by milestone. |
| Submission | Public GitHub repo, README, featured image, video ≤ 3 min, QoreChain testnet address(es), MIT or Apache-2.0 with the LICENSE file in the repo |
| Originality | Built during the event. OSS libraries, QoreChain kits and templates allowed if credited in the README. Copied projects are disqualified. |
| Multi-project | Allowed. Each project belongs to one category. |
| Judging | Automatic and manual checks, then the jury's rubric per category. Finalists may get a change request (48 h). Top-Quality needs ≥ 70/100. |
| Workshop 4 | 27 Nov 16:30 UTC, "Protocol building and submission clinic" (Luma) |

## 2. Category requirements (from /prizes)
- **PQ dApp** (1–3; $1,500/$750/$500): an EVM dApp with post-quantum protection on sensitive actions, using a **scoped EVM window**, **pqcVerify**, a **two-stage QCAI audit**, and **Foundry or Hardhat tests**.
- **PQ AI Agents** (1–4; $1,500/$750): an autonomous agent with **on-chain** limits on **tx, value, duration, target**, plus **smart-account spending rules** and **authenticated messaging**, within a scoped EVM window.
- **Encrypted Apps** (1–4; $1,500/$750): PQ encryption for QoreChain-addressed recipients using **ML-KEM-1024**, **registered recipient keys**, **ML-DSA key binding**, and **client-side encryption/decryption**.
- **Cross-VM** (1–4; TBA): an EVM contract **atomically calls an approved Native contract**, shown on testnet.
- **Protocol Builders** (2–4; $3,000/$1,500): a rollup or sidechain with ML-DSA-signed batches, withdrawal, verified settlement receipts, a watchtower, ML-KEM data protection, and a threat model.
- **Special awards:**
  - Best AI-Native ($500): tick the option and add AI_USAGE.md.
  - People's Choice: QorEX mainnet vote, 6–15 Dec, 3 votes per wallet.
  - Quantum Campus: verified students only.
  - **Regional** (5 × $200, including **Türkiye**): for projects that win nothing else.
  - Top-Quality: 7 × $250.
  - Q-Day Survivor drill (17–18 Nov): already over.

## 3. QoreChain tech (docs.qorechain.io)
- Mainnet network name `qorechain-vladi`, **EVM chain ID 9801** (mainnet), token **QOR** (`uqor`), Cosmos SDK v0.53.
- "Triple-VM runtime": **EVM, CosmWasm, SVM**. The workshops also mention "QoreChain Native" (**verify** how it relates to CosmWasm).
- PQC at genesis: **ML-DSA-87** (Dilithium-5) and **ML-KEM-1024**. Hybrid signatures **secp256k1 + ML-DSA-87** with governance-controlled enforcement.
- Rollup kit: `@qorechain/rdk` (npm). TypeScript SDK over RPC, REST, gRPC and JSON-RPC (**verify** the package name).
- Workshop kit: **github.com/qorechain/build-before-qday**. Tutorials in TypeScript, Rust, Java and Python.
- **verify (Day 1):**
  - testnet chain id(s) and RPC/JSON-RPC URLs,
  - the faucet (test QOR via QorEX),
  - the explorer,
  - the pqcVerify precompile address and ABI,
  - the definition of the scoped EVM window,
  - the QCAI audit tool,
  - the key-binding API,
  - the EVM → Native call API.

## 4. Libraries
- Foundry (forge, cast, anvil), OpenZeppelin (ECDSA, EIP712, ReentrancyGuard)
- TypeScript: viem (EVM JSON-RPC), the QoreChain SDK, `@noble/hashes` (HKDF/SHA-256), WebCrypto AES-GCM
- Optional PQ reference: `@noble/post-quantum` (ml_dsa87, ml_kem1024). Use it only if its encodings match the chain's (**verify**).

## 5. Time
- Deadline 2 Dec 23:59 UTC = **3 Dec 02:59 Istanbul**
- People's Choice vote: 6–15 Dec. Payouts: 17–22 Dec.

## 6. Verified on Day 1 (30 Nov 2026), from the official kit and the live testnet
Source: github.com/qorechain/build-before-qday (Apache-2.0), and live queries against the endpoints below.

| Item | Verified value |
|---|---|
| Testnet | Cosmos chain id `qorechain-diana`, **EVM chain id 9800** |
| Endpoints | REST `https://api-testnet.qore.host` · RPC `https://rpc-testnet.qore.host` · EVM `https://evm-testnet.qore.host` (all CORS `*`) |
| Faucet | dashboard.qorechain.io/faucet: sign in, 100 QOR per 24 h. **No public API**: the SDK's `requestFaucet` needs a configured URL |
| Explorer | explore.qore.network (testnet) · `/tx/<hash>` |
| Fees | EVM base fee 100 gwei. `eth_getLogs` max range **10,000 blocks** |
| PQC params | `hybrid_signature_mode: required`, `allow_classical_fallback: false`, `min_security_level: 5` |
| **pqcVerify** | precompile `0x…0a01`, `pqcVerify(bytes pubkey, bytes signature, bytes message) view returns (bool)`. ML-DSA-87: 2,592 B key, 4,627 B signature, raw message bytes |
| **pqcKeyStatus** | precompile `0x…0a02`, `pqcKeyStatus(address) returns (bool registered, uint8 algorithmId, bytes pubkey, bool possessionProven)`. Contracts read the key each time, so rotation is picked up automatically |
| **Scoped EVM window** | EVM txs (ECDSA only) are admitted only while the account has a live window, opened by a **hybrid-signed** native `MsgOpenEVMWindow` (blocks ≤ 17,280, txs ≤ 1,000, maxValue in uqor = value + gas × fee cap). Optional `allowedTargets` (≤ 16) narrows it to given contracts (contract creation refused), `nativeOnly` to plain transfers. Opening advances the account nonce |
| Key registration | `MsgRegisterPQCKeyV2` with a proof of possession: the only tx accepted classically-signed |
| KEM registry | native `MsgRegisterKEMKey {sender, algorithm_id: 2, public_key}` (1,568 B, hybrid-signed); read at `GET /qorechain/pqc/v1/kem/{addr}` |
| **Two-stage QCAI audit** | dashboard.qorechain.io → AI Audit, setting "Ethereum (EVM/Solidity)". Stage 1: audit the draft and fix every finding (with a test). Stage 2: re-audit the final contract. Keep both dated reports plus a findings table (AUDIT.md) and a README pointer. The quantum rating shows "Not scored" for Solidity: explain the PQ design (pqcVerify) instead |
| **Cross-VM** | bridge precompile `0x…0901`: `executeCrossVMCall(uint8 targetVM /*1 = Native*/, string targetContract, bytes payload)`; normal call only; only governance-approved contracts (`GET /qorechain/crossvm/v1/params`). Approved receipts contract usable by anyone: `qor1xjayq5ev55tkzpml9klxwyshr7gdrha0nurha9jhm0f0gdckksgs3gltw8`, msg `{"record":{"note":"…"}}` |
| Packages | `@qorechain/sdk` 0.14.0, `@qorechain/evm` 0.14.0, `@qorechain/qoreseal` 0.1.0, `@qorechain/qoresign` 0.1.0 (npm). One BIP-39 mnemonic → eth_secp256k1 account (`0x` == `qor1`) + canonical ML-DSA-87 key; sdk and qoresign derive the same key |
| QoreSeal | hybrid ML-KEM-1024 + X25519, HKDF-SHA-256 → AES-256-GCM, purpose-bound envelopes; recipient card signed secp256k1 + ML-DSA-87 binds the keys to the account |
