# Phylax

Post-quantum guards on QoreChain for an AI agent's money, a vault, a treasury and private mail. Every action that matters needs an **ML-DSA-87** signature, and the chain checks it with the `pqcVerify` precompile against the key the signer registered. A stolen secp256k1 key, or a future quantum computer that breaks one, is not enough to move funds or change rules.

**Live web app:** [pextacy.github.io/phylax](https://pextacy.github.io/phylax/) (testnet).

**Demo videos:** narrated, recorded live on the testnet: [Warden](https://pextacy.github.io/phylax/video/phylax-warden-demo.mp4), [Vault & Multisig](https://pextacy.github.io/phylax/video/phylax-vault-demo.mp4), [Seal](https://pextacy.github.io/phylax/video/phylax-seal-demo.mp4).

Built for **Build Before Q-Day** (QoreChain Developer Fest). Everything runs on the QoreChain testnet (`qorechain-diana`, EVM chain 9800). Test QOR has no value.

![Phylax](media/warden.png)

## The entries

| Project | Category | Read this | Cover |
|---|---|---|---|
| **Warden**: an AI agent that cannot overspend | Post-Quantum AI Agents | [warden/README.md](warden/README.md) | [media/warden.png](media/warden.png) |
| **Vault & Multisig**: a stolen key moves pocket change | Post-Quantum dApp | [vault/README.md](vault/README.md) (entry repo: [pextacy/phylax-vault](https://github.com/pextacy/phylax-vault)) | [media/vault.png](media/vault.png) |
| **Seal**: mail only its recipient can open | Encrypted Apps | [seal/README.md](seal/README.md) (entry repo: [pextacy/phylax-seal](https://github.com/pextacy/phylax-seal)) | [media/seal.png](media/seal.png) |
| **Cross-VM receipts**: one transaction, two virtual machines | Cross-VM | [below](#cross-vm-receipts) | [media/crossvm.png](media/crossvm.png) |

The three projects share one core: the TypeScript library in [`core/`](core/src) and the Solidity base [`PqGuard`](contracts/src/PqGuard.sol). Every Phylax contract that takes a PQ approval inherits `PqGuard`.

## How every guard checks a signature

1. The signer's 24 words derive an ML-DSA-87 key in the browser or CLI. The key is registered on chain with a proof of possession.
2. The signer signs `"PHYLAX-PQ-v1" ‖ chainId ‖ contract ‖ action ‖ signer ‖ nonce ‖ deadline ‖ keccak256(args)`. The client builds these bytes itself and refuses to sign if the contract's `pqMessage` disagrees ([core/src/pq.ts](core/src/pq.ts)).
3. Anyone submits the signature. The contract reads the signer's registered key from `pqcKeyStatus` (`0x…0a02`), checks it with `pqcVerify` (`0x…0a01`), and moves the signer's nonce, so an approval works once, for one action with exact arguments, on one contract and one chain, until its deadline ([PqGuard.sol](contracts/src/PqGuard.sol#L79)).

Every EVM transaction runs inside a **scoped EVM window** that a hybrid-signed (secp256k1 + ML-DSA-87) native message opens. The window limits transactions, blocks, value and target contracts ([core/src/chain.ts](core/src/chain.ts#L269), [core/src/window.ts](core/src/window.ts#L135)).

## Run it

Requirements: Node 20+, [Foundry](https://book.getfoundry.sh) (for contract tests), and Chrome or another modern browser.

```bash
npm install
npm test                          # 96 TypeScript tests (anvil-backed ones run if anvil is installed)
cd contracts && forge test        # 402 Foundry tests
cd .. && npm run web              # the web app (Warden, Vault, Multisig, Seal, Pro) on http://localhost:5173
```

The web app works against the deployed testnet contracts with an identity you create in the page. Keys are derived in the tab and never sent anywhere.

**End to end on the testnet** (CLI). Identities live in the macOS keychain; fund `owner` from the [faucet](https://dashboard.qorechain.io/faucet) first.

```bash
npm run phylax -- keys new owner          # also: agent, bob, eve
bash scripts/testnet-demo.sh setup        # register keys, fund identities, deploy, publish Seal cards
bash scripts/testnet-demo.sh warden       # agent with on-chain limits, hijacked LLM refused by the chain, PQ pause
bash scripts/testnet-demo.sh vault        # classical vs PQ withdrawals, four attacks refused, time-locked rotation
bash scripts/testnet-demo.sh seal         # sealed message, file and 100 KB chunked file; key rotation
bash scripts/testnet-demo.sh multisig     # 2-of-3 ML-DSA-87 multisig payment; forged signature refused
bash scripts/testnet-demo.sh pro          # streams, escrow, notary, timelock, recovery with real pqcVerify
bash scripts/testnet-demo.sh crossvm      # EVM payment + Native receipt in one transaction
npm run doctor                            # read-only health check
```

## Deployed contracts (QoreChain testnet)

| Contract | Address | Used by |
|---|---|---|
| WardenAccount | [`0xb4666667c17f45c82186afe3b1f1058ce47ff74f`](https://explore.qore.network/address/0xb4666667c17f45c82186afe3b1f1058ce47ff74f?network=testnet) | Warden |
| WardenFactory | [`0x5068600d61a27ab9f6948b4efc4b503464984943`](https://explore.qore.network/address/0x5068600d61a27ab9f6948b4efc4b503464984943?network=testnet) | Warden |
| InvoiceBook | [`0xb76b8b150fa479f626fdfbb0f8f2db34b1be0fb4`](https://explore.qore.network/address/0xb76b8b150fa479f626fdfbb0f8f2db34b1be0fb4?network=testnet) | Warden |
| CrossVmReceipts | [`0xe7d9816af6e377fb02a5e9fe067df721d55b7427`](https://explore.qore.network/address/0xe7d9816af6e377fb02a5e9fe067df721d55b7427?network=testnet) | Warden, Cross-VM |
| PhylaxVault | [`0x369afee83281c1b61022623673c6ecb7c4b8e9f3`](https://explore.qore.network/address/0x369afee83281c1b61022623673c6ecb7c4b8e9f3?network=testnet) | Vault |
| PqMultisig | [`0x2963bba0e5de36f091e314aae25fadae3b9c10ee`](https://explore.qore.network/address/0x2963bba0e5de36f091e314aae25fadae3b9c10ee?network=testnet) | Vault |
| PhylaxToken (pUSD test token) | [`0x4848cf5f9d6a17ba08dfefe80dcf09c640d2b620`](https://explore.qore.network/address/0x4848cf5f9d6a17ba08dfefe80dcf09c640d2b620?network=testnet) | Vault |
| PhylaxMailbox | [`0x1d8a51605a3c70b58355b67c1e9ce6f3dd2a7742`](https://explore.qore.network/address/0x1d8a51605a3c70b58355b67c1e9ce6f3dd2a7742?network=testnet) | Seal, Warden messages |
| KeyRegistry | [`0x351391c176bf6ab953592ce315b0f73ed36c7654`](https://explore.qore.network/address/0x351391c176bf6ab953592ce315b0f73ed36c7654?network=testnet) | Seal |
| PqStream | [`0xaaa4ce10d2bcfded54a46bef7688437070dc4563`](https://explore.qore.network/address/0xaaa4ce10d2bcfded54a46bef7688437070dc4563?network=testnet) | Pro (with Vault) |
| PqEscrow | [`0x7ceb9125bc9060d346139d0380795af52103dce5`](https://explore.qore.network/address/0x7ceb9125bc9060d346139d0380795af52103dce5?network=testnet) | Pro |
| PqNotary | [`0x88e36eb4bea0ee9d5bc08d50e4a4f1889789d535`](https://explore.qore.network/address/0x88e36eb4bea0ee9d5bc08d50e4a4f1889789d535?network=testnet) | Pro |
| PqTimelock | [`0xf7b4ac13fed475c3f24bce9cea860c72bf484678`](https://explore.qore.network/address/0xf7b4ac13fed475c3f24bce9cea860c72bf484678?network=testnet) | Pro |
| PqRecovery | [`0xd4e89b265b3d927d6304a10ea8ddef2f6bee617d`](https://explore.qore.network/address/0xd4e89b265b3d927d6304a10ea8ddef2f6bee617d?network=testnet) | Pro |

The same list, with deployment blocks, is in [config/chains.json](config/chains.json).

## Cross-VM receipts

**Category: Cross-VM.** An EVM contract atomically calls a governance-approved QoreChain Native (CosmWasm) contract.

- [x] **EVM contract calls an approved Native contract:** [`CrossVmReceipts.pay`](contracts/src/CrossVmReceipts.sol#L54) pays a vendor on the EVM side and writes a receipt into `qor1xjayq5ev55tkzpml9klxwyshr7gdrha0nurha9jhm0f0gdckksgs3gltw8` through the CrossVM bridge precompile `0x…0901`.
- [x] **Atomic:** a Native failure reverts the payment, and a failed transfer reverts the Native receipt. Both are covered by Foundry tests ([CrossVmReceipts.t.sol](contracts/test/CrossVmReceipts.t.sol), 11 tests).
- [x] **Shown on the testnet:** [tx `0xf015f0ad…04aa`](https://explore.qore.network/tx/0xf015f0ad926cc1b5d8eb694a01a73f0fa0549010429d3d96d24458e5832804aa?network=testnet) paid 0.01 QOR and the Native contract replied `{"id":138,…,"note":"phylax:XVM-MX6BS414:10000000000000000:0x2068…25cf","height":11155709}`.
- [x] **Input cannot break the Native message:** invoice ids are checked character by character, so the JSON note cannot be injected into.
- Run it: `bash scripts/testnet-demo.sh crossvm` ([scripts/crossvm-demo.ts](scripts/crossvm-demo.ts)). The Warden agent also pays through it (`--rail crossvm`); on that rail the agent checks the payee against the vendor list itself, because the account's allow-list only sees `CrossVmReceipts`.

## What is post-quantum, and what is not

| Post-quantum | Classical, and why that is bounded |
|---|---|
| ML-DSA-87 (FIPS 204) approvals for every rule change, large withdrawal, pause, release, vote and veto, verified on chain by `pqcVerify` | The agent's own EVM transactions are secp256k1. A stolen agent key is limited by the on-chain caps, expiry and allow-lists |
| ML-KEM-1024 (FIPS 203) key exchange, hybrid with X25519, for sealed mail and owner ↔ agent commands | Payloads use AES-256-GCM: symmetric, with a wide margin against Grover's algorithm at 256 bits |
| Hybrid secp256k1 + ML-DSA-87 native transactions that open the scoped EVM windows | Submitting a transaction is secp256k1. It carries no authority by itself |
| | HTTPS to the public RPC is not ours and not post-quantum. Sealing happens before anything is sent |

## Repository layout

```
contracts/   Solidity (Foundry): PqGuard, WardenAccount, PhylaxVault, PqMultisig, PhylaxMailbox, KeyRegistry, Pro contracts
core/        TypeScript core: identities, hybrid transactions, EVM windows, PQ approvals, Seal, messaging, CLI
warden/      the agent, its planners (Claude tool loop or deterministic), owner CLI and watchtower
vault/       vault and multisig CLIs
seal/        Seal CLI
tools/       offline tools: backups, PQ message decoder, revert decoder, session linter
web/         the web app (React + Vite)
scripts/     testnet demo scripts
test/        TypeScript tests
docs/        planning documents
```

## Credits

- [QoreChain](https://qorechain.io) Build Before Q-Day kit ([github.com/qorechain/build-before-qday](https://github.com/qorechain/build-before-qday)): the `pqcVerify` / `pqcKeyStatus` precompile interface, and the packages `@qorechain/sdk`, `@qorechain/evm`, `@qorechain/qoreseal` and `@qorechain/qoresign`, which provide ML-DSA-87, ML-KEM-1024, hybrid transactions, EVM windows and sealed envelopes. Phylax writes no cryptography of its own.
- [viem](https://viem.sh), [@noble/hashes and @noble/ciphers](https://paulmillr.com/noble/), [@cosmjs/stargate](https://github.com/cosmos/cosmjs), [Foundry and forge-std](https://github.com/foundry-rs), [React](https://react.dev), [Vite](https://vite.dev), [zod](https://zod.dev), [Anthropic SDK](https://github.com/anthropics/anthropic-sdk-typescript) (the Warden's optional Claude planner).
- Fonts (SIL Open Font License): Archivo, Public Sans, IBM Plex Mono.

## License and AI use

MIT, see [LICENSE](LICENSE). How AI was used to build this is in [AI_USAGE.md](AI_USAGE.md).
