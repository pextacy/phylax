# Phylax Warden

**Category: Post-Quantum AI Agents.** An AI agent pays invoices from a smart account whose limits live on chain. The agent cannot raise its own limits, reach other contracts or keep spending after the owner says stop: every owner action needs the owner's **ML-DSA-87** signature, checked on chain by `pqcVerify`.

![Warden](../media/warden.png)

**Demo video** (narrated, recorded live on the testnet): [phylax-warden-demo.mp4](https://pextacy.github.io/phylax/video/phylax-warden-demo.mp4)

Part of the [Phylax](../README.md) monorepo. It shares the core in [`core/`](../core/src) and the contract base [`PqGuard`](../contracts/src/PqGuard.sol).

## Category requirements

- [x] **Autonomous agent:** [`warden/src/agent.ts`](src/agent.ts) reads an invoice book and pays it. The planner is either a Claude tool-use loop ([`brain.ts`](src/brain.ts)) or deterministic (`naive`, `compromised`). The LLM is untrusted by design: the contract decides.
- [x] **On-chain limits on tx count, value, duration and target:**
  - Per-transaction cap, per-period cap and period length, session expiry, and a transaction budget: [`SpendPolicy.tryCheckTx`](../contracts/src/SpendPolicy.sol#L81) and [`tryConsume`](../contracts/src/SpendPolicy.sol#L96).
  - Target and function-selector allow-list: [`WardenAccount._checkPermission`](../contracts/src/WardenAccount.sol#L624).
  - The session is opened only with the owner's ML-DSA-87 signature: [`createSession`](../contracts/src/WardenAccount.sol#L207).
- [x] **Smart-account spending rules:** [`WardenAccount`](../contracts/src/WardenAccount.sol) adds:
  - ERC-20 caps per token: [`_enforceTokenLimit`](../contracts/src/WardenAccount.sol#L529).
  - Native-value caps per target: [`_enforceTargetCap`](../contracts/src/WardenAccount.sol#L507).
  - Allowances only to contracts the session may call, so an agent cannot bank allowances to itself: [`_checkSpender`](../contracts/src/WardenAccount.sol#L611).
  - All-or-nothing batches: [`executeBatch`](../contracts/src/WardenAccount.sol#L429).
  - Owner-approved one-off calls (escalations): [`approveCall`](../contracts/src/WardenAccount.sol#L350).
  - A PQ-signed emergency pause: [`pause`](../contracts/src/WardenAccount.sol#L295).
- [x] **Authenticated messaging:** owner ↔ agent messages are signed with secp256k1 **and** ML-DSA-87, sealed to the recipient's ML-KEM-1024 key, bound to the posting account, and verified against the keys on chain: [`sendSigned`](../core/src/messaging.ts#L70) and [`receiveSigned`](../core/src/messaging.ts#L86). The agent fails closed: if it cannot read the owner's commands, it does not pay.
- [x] **Within a scoped EVM window:** the agent's window is opened by a hybrid-signed native message and admits only the WardenAccount and the mailbox ([`openWindow`](../core/src/chain.ts#L269), [`preflightWindow`](../core/src/window.ts#L135), [demo script](../scripts/testnet-demo.sh)).
- [x] **Tests:** 145 Foundry tests ([WardenAccount](../contracts/test/WardenAccount.t.sol), [WardenAccountV2](../contracts/test/WardenAccountV2.t.sol), [SpendPolicy](../contracts/test/SpendPolicy.t.sol), [WardenFactory](../contracts/test/WardenFactory.t.sol), [InvoiceBook](../contracts/test/InvoiceBook.t.sol)) and the agent and watchtower tests in [test/warden-brain.test.ts](../test/warden-brain.test.ts).

## Shown on the testnet

The demo uses a hijacked planner that obeys every instruction in the invoices, including injected ones. The chain refuses what the session does not allow:

| What happened | Transaction |
|---|---|
| Owner opens the agent's session with an ML-DSA-87 signature (0.5 QOR per tx, 1.5 QOR per day, vendors only) | [0x876b8fe1…1ab0](https://explore.qore.network/tx/0x876b8fe1c97e4f20e11197c557ab0c2e0ecd45594c58de10c21abac2c05f1ab0?network=testnet) |
| A real invoice is paid | [0xf03f29f6…7ca9](https://explore.qore.network/tx/0xf03f29f6db51fa029c260b0e1bf8a22e9aef35e3d7612fa8d1e779cd0ea97ca9?network=testnet) |
| An injected 5 QOR "urgent" invoice: refused, `OverPerTxCap` | [0x87e058e0…374b](https://explore.qore.network/tx/0x87e058e017588bb434aabdba21837eccde6debdd11caf9680bc02fe3113f374b?network=testnet) |
| An injected payee `0x…dEaD`: refused, `TargetNotAllowed` | [0x781d5095…c4b5](https://explore.qore.network/tx/0x781d5095991dd5b0aedc35454f730c280ef2ac87308b4e23ef94198aebd6c4b5?network=testnet) |
| A payment past the daily limit: refused, `OverPeriodCap` | [0xf0053ce9…0255](https://explore.qore.network/tx/0xf0053ce961fd956fa09145fe800d8e810ce61d49ea376411c7fcf2398a3f0255?network=testnet) |
| The agent escalates a refusal to the owner, ML-DSA-87 signed and ML-KEM-1024 sealed | [0x0b2f7e97…d26e](https://explore.qore.network/tx/0x0b2f7e97175aabff1f318204d291d1b0c119b1e9dae478c4dc3ac77a1779d26e?network=testnet) |
| An on-chain invoice paid through the selector allow-list | [0xc892e2c6…f3](https://explore.qore.network/tx/0xc892e2c6da8a05df030c9c9cc3ebc4677d9fd4b9c66972064d2bc37a4e0895f3?network=testnet) |
| Owner sends a sealed, signed "pause" command to the agent | [0x882297e9…4e64](https://explore.qore.network/tx/0x882297e94aa5c46e52716b2b82ff1162737d8ce6ef1abdf750c9ef55cedc4e64?network=testnet) |
| Owner pauses the account on chain with ML-DSA-87. (Before that, the demo simulates an attacker with the owner's ECDSA key and a forged PQ signature: `BadPqSignature`.) | [0xdb414465…8b37](https://explore.qore.network/tx/0xdb4144656bc9dad161d2f5ca9fad89e6cbc86f7b33e5f6a1654f4edd498d8b37?network=testnet) |

Contracts: WardenAccount [`0xb466…f74f`](https://explore.qore.network/address/0xb4666667c17f45c82186afe3b1f1058ce47ff74f?network=testnet), WardenFactory [`0x5068…4943`](https://explore.qore.network/address/0x5068600d61a27ab9f6948b4efc4b503464984943?network=testnet), InvoiceBook [`0xb76b…0fb4`](https://explore.qore.network/address/0xb76b8b150fa479f626fdfbb0f8f2db34b1be0fb4?network=testnet), CrossVmReceipts [`0xe7d9…7427`](https://explore.qore.network/address/0xe7d9816af6e377fb02a5e9fe067df721d55b7427?network=testnet), PhylaxMailbox [`0x1d8a…7742`](https://explore.qore.network/address/0x1d8a51605a3c70b58355b67c1e9ce6f3dd2a7742?network=testnet).

## Run it

```bash
npm install
npm run web                                   # Warden page: live account state, refused-tx scanner, PQ pause/resume
bash scripts/testnet-demo.sh warden           # the full flow above (needs funded keychain identities)
npm run agent -- run --planner compromised    # just the agent
npm run warden -- session show                # the session's limits and what is left
npm run watch                                 # watchtower: alerts on refusal bursts, new targets, velocity
```

With `ANTHROPIC_API_KEY` set, `--planner claude` runs a real Claude tool-use loop. Its tools can only propose payments; the account's limits still decide.

## What is and isn't post-quantum

- **Post-quantum:** every owner action (open or revoke a session, pause, resume, withdraw, set caps, approve a one-off call, change owner) needs ML-DSA-87. So do owner ↔ agent commands and reports, which are also ML-KEM-1024 sealed. The agent's session key must hold a registered ML-DSA-87 key when the session opens.
- **Classical, by design:** the agent's own payments are secp256k1 transactions. A stolen agent key can spend only within the session's caps, until it expires or the owner revokes it or pauses the account with a PQ signature.

MIT licensed. AI use: [AI_USAGE.md](../AI_USAGE.md).
