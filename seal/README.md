# Phylax Seal

**Category: Encrypted Apps.** Sealed messages and files for QoreChain addresses that only the recipient can open. Everything is encrypted in your browser or CLI to the recipient's registered **ML-KEM-1024** key, and the chain only ever stores ciphertext. A recipient's keys are bound to their account by a card signed with their secp256k1 **and ML-DSA-87** keys, and every sender checks that card against the chain before sealing.

![Seal](../media/seal.png)

**Demo video** (narrated, recorded live on the testnet): [phylax-seal-demo.mp4](https://pextacy.github.io/phylax/video/phylax-seal-demo.mp4)

Part of the [Phylax](../README.md) monorepo. It shares the core in [`core/`](../core/src).

## Category requirements

- [x] **ML-KEM-1024:** envelopes use a hybrid ML-KEM-1024 + X25519 key exchange, HKDF-SHA-256, and AES-256-GCM with purpose binding, via `@qorechain/qoreseal`: [`sealTo`](../core/src/seal.ts#L224) and [`tryOpen`](../core/src/seal.ts#L247).
- [x] **For QoreChain-addressed recipients:** you send to a `qor1…` (or `0x…`) address. The sender resolves the recipient's keys from the chain, never from the recipient: [`resolveRecipient`](../core/src/seal.ts#L199).
- [x] **Registered recipient keys:**
  - The ML-KEM-1024 key is registered in QoreChain's native KEM registry with a hybrid-signed transaction: [`registerKemKey`](../core/src/chain.ts#L244).
  - The keys are also mirrored in an EVM [`KeyRegistry`](../contracts/src/KeyRegistry.sol#L49), so contracts can read them; that registration is checked on chain by `pqcVerify`.
- [x] **ML-DSA key binding:**
  - The recipient card binds the ML-KEM-1024 and X25519 keys to the account. It is signed with secp256k1 **and** ML-DSA-87: [`makeCard`](../core/src/seal.ts#L58).
  - Senders verify the card against the keys registered on chain before sealing, and refuse revoked or mismatching cards.
  - Each envelope is also bound to the account that posted it ([`sealAad`](../core/src/seal.ts#L241)), so an observer cannot re-post someone else's envelope as their own.
- [x] **Client-side encryption and decryption:** sealing and opening happen only in the browser ([web/src/seal.tsx](../web/src/seal.tsx)) or the CLI ([seal/src/cli.ts](src/cli.ts)). Secret words stay in the tab or the macOS keychain. The [`PhylaxMailbox`](../contracts/src/PhylaxMailbox.sol) contract only ever sees ciphertext.
- [x] **Beyond the minimum:**
  - Large files (the demo sends 100 KB) are sent in ≤ 48 KB chunks with a SHA-256 manifest, reassembled and verified by the recipient.
  - Anonymous envelopes carry no recipient hints.
  - Recipients can post on-chain read receipts.
  - Keys can be rotated, and old mail still opens.
- [x] **Tests:** 38 Foundry tests ([PhylaxMailbox](../contracts/test/PhylaxMailbox.t.sol), [PhylaxMailboxV2](../contracts/test/PhylaxMailboxV2.t.sol), [KeyRegistry](../contracts/test/KeyRegistry.t.sol)) and the sealing and file tests in [test/core.test.ts](../test/core.test.ts) and [test/robust.test.ts](../test/robust.test.ts). Those tests cover:
  - tampered or re-posted envelopes;
  - hostile chunks;
  - card revocation;
  - key rotation.

## Shown on the testnet

| What happened | Transaction |
|---|---|
| Bob's recipient card published (secp256k1 + ML-DSA-87 signed) | [0xef27794a…fa2d](https://explore.qore.network/tx/0xef27794adb562ebb43847617f1f83fe4ee8d5ac48a486501298ab244cb09fa2d?network=testnet) |
| Bob's keys bound in the EVM KeyRegistry, ML-DSA-87 approval checked by `pqcVerify` | [0x5f1e8f35…d653](https://explore.qore.network/tx/0x5f1e8f35c4582ac3d254cc3204a922f84cecf9ee71fefd5de881f8b1b8b1d653?network=testnet) |
| A sealed message to bob (only ciphertext on chain) | [0xb0e062ee…99e0](https://explore.qore.network/tx/0xb0e062ee767517af155b22400a98b6d0abab217c9c8402621e663211602d99e0?network=testnet) |
| An anonymous envelope to two recipients | [0x9bbf0c65…f618](https://explore.qore.network/tx/0x9bbf0c65f277e3df9ca80557a18f4a5345b8a54578361213f2b45f5e5977f618?network=testnet) |
| A 100 KB file: manifest + 3 chunks, then byte-identical after reassembly | [manifest 0xcee1db24…2f03](https://explore.qore.network/tx/0xcee1db242d9f2e81e942d130c236072dbaa23090907a58de51f9504b74652f03?network=testnet), [chunk 1](https://explore.qore.network/tx/0xfc2068003c78789e6bbf18f7d531cbb5b3f8063f8c4ed5267bec7f45ee344495?network=testnet), [chunk 2](https://explore.qore.network/tx/0xce3178bf7a9786456239e185e026f1de2de695738c2156119a60d07c3da994b9?network=testnet), [chunk 3](https://explore.qore.network/tx/0xc9279bdb598884385de6316b7755bd688089fef4a7fb83d1295a47356cfbe79a?network=testnet) |
| Bob's on-chain read receipt | [0x6f0804e9…0807](https://explore.qore.network/tx/0x6f0804e918cfe1fa83ff2412989de5b7ec45f2ba47af825c2607a58622880807?network=testnet) |

The demo then shows three refusals:
- a tampered envelope is refused (AES-256-GCM authentication);
- a copy of the envelope re-posted by eve does not open;
- eve cannot open mail that was not sealed to her.

Finally bob rotates his sealing key, and both new and old mail open.

Contracts: PhylaxMailbox [`0x1d8a…7742`](https://explore.qore.network/address/0x1d8a51605a3c70b58355b67c1e9ce6f3dd2a7742?network=testnet), KeyRegistry [`0x3513…7654`](https://explore.qore.network/address/0x351391c176bf6ab953592ce315b0f73ed36c7654?network=testnet).

## Run it

```bash
npm install
npm run web                                   # Seal page: become a recipient, seal and send, inbox, observer view
bash scripts/testnet-demo.sh seal             # the full flow above
npm run seal -- send owner bob "hello"        # CLI
npm run seal -- inbox bob --save ./inbox
```

## What is and isn't post-quantum

- **Post-quantum:**
  - the key exchange: ML-KEM-1024, hybrid with X25519, so it is never weaker than today's crypto;
  - the binding of keys to accounts: ML-DSA-87 signed cards, and `pqcVerify` in the KeyRegistry;
  - key registration: hybrid-signed native transactions.
- **Not post-quantum, and why it is fine:**
  - The payload cipher is AES-256-GCM: symmetric, with a wide margin against Grover's algorithm.
  - HTTPS to the public RPC is not ours. That is why sealing happens before anything leaves the tab.
  - Metadata (sender, recipient addresses, size, time) is public on chain.

MIT licensed. AI use: [AI_USAGE.md](../AI_USAGE.md).
