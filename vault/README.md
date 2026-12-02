# Phylax Vault & Multisig

**Category: Post-Quantum dApp.** An EVM vault where a stolen ECDSA key moves pocket change. The owner withdraws small amounts alone. Anything larger, every guardian rotation and every rule change needs the guardian's **ML-DSA-87** signature, checked on chain by `pqcVerify`. Next to it is an M-of-N treasury where every call needs M guardians' ML-DSA-87 signatures.

![Vault](../media/vault.png)

**Demo video** (narrated, recorded live on the testnet): [phylax-vault-demo.mp4](https://pextacy.github.io/phylax/video/phylax-vault-demo.mp4)

Part of the [Phylax](../README.md) monorepo. It shares the core in [`core/`](../core/src) and the contract base [`PqGuard`](../contracts/src/PqGuard.sol).

## Category requirements

- [x] **EVM dApp with post-quantum protection on sensitive actions:**
  - [`PhylaxVault`](../contracts/src/PhylaxVault.sol): classical [`withdraw`](../contracts/src/PhylaxVault.sol#L205) up to a threshold and a daily limit. The PQ actions are:
    - PQ-approved [`withdrawPq`](../contracts/src/PhylaxVault.sol#L214) up to an instant limit;
    - a time-locked [`queueWithdrawal`](../contracts/src/PhylaxVault.sol#L257) above it, for native QOR and for tokens;
    - guardian rotation through [`proposeGuardian`](../contracts/src/PhylaxVault.sol#L353) with a timelock;
    - [`freeze`](../contracts/src/PhylaxVault.sol#L239), unfreeze, owner change and every parameter change.
  - [`PqMultisig.execute`](../contracts/src/PqMultisig.sol#L92): M distinct guardians' ML-DSA-87 signatures, and one key cannot fill two seats.
  - Also in the web app's **Pro** page and on the testnet, built on the same `PqGuard`: [PqStream](../contracts/src/PqStream.sol), [PqEscrow](../contracts/src/PqEscrow.sol), [PqNotary](../contracts/src/PqNotary.sol), [PqTimelock](../contracts/src/PqTimelock.sol) and [PqRecovery](../contracts/src/PqRecovery.sol).
- [x] **Scoped EVM window:** every EVM transaction runs inside a window that a hybrid-signed (secp256k1 + ML-DSA-87) native message opened, scoped to the vault ([`openWindow`](../core/src/chain.ts#L269), [`preflightWindow`](../core/src/window.ts#L135)).
- [x] **pqcVerify:** [`PqGuard._requirePq`](../contracts/src/PqGuard.sol#L79) reads the signer's registered, possession-proven ML-DSA-87 key from `pqcKeyStatus` (`0x…0a02`) and checks it with `pqcVerify` (`0x…0a01`). The signed bytes bind chain, contract, action, arguments, signer, nonce and deadline.
- [ ] **Two-stage QCAI audit:** stage 1 is done (score 82). Its one real finding is fixed with a test and redeployed. The stage 2 re-audit was blocked by a dashboard error ("No wallet found") before the deadline. See [vault/audit/AUDIT.md](audit/AUDIT.md).
- [x] **Foundry tests:** 111 for these contracts ([PhylaxVault](../contracts/test/PhylaxVault.t.sol), [PhylaxVaultV2](../contracts/test/PhylaxVaultV2.t.sol), [PqMultisig](../contracts/test/PqMultisig.t.sol)), plus 88 for the Pro contracts. Run them with `cd contracts && forge test`. The precompiles are mocked in [MockPqc.sol](../contracts/test/MockPqc.sol). The real precompile is exercised on the testnet by the demo scripts.

## Shown on the testnet

| What happened | Transaction |
|---|---|
| Classical withdrawal of 0.05 QOR (below the 0.1 QOR threshold) with the owner's ECDSA key | [0x4a7856d4…989a](https://explore.qore.network/tx/0x4a7856d4ffee77ad8ccf03a5715717cdd98a81a9c2502331caf280a44f31989a?network=testnet) |
| 0.5 QOR withdrawal with the guardian's ML-DSA-87 approval, verified by `pqcVerify` | [0x098c6e4c…ef34](https://explore.qore.network/tx/0x098c6e4c373a13d302b973e0aaa0057942af047690d44597a14b5f5e349aef34?network=testnet) |
| Guardian rotation proposed (PQ-approved, time-locked) | [0x359720c1…96f6](https://explore.qore.network/tx/0x359720c12b164eddd9245ede2fe0fabd427c41d0aa2790fc685ffaf5edde96f6?network=testnet) |
| Rotation cancelled before the timelock | [0x727a9eb1…fcdf](https://explore.qore.network/tx/0x727a9eb1bad35307c78c1489f5b8cc6449a53ec4e4cb84771afc7e78244afcdf?network=testnet) |
| 2-of-3 multisig payment, two ML-DSA-87 signatures verified on chain | [0x7839a683…c783](https://explore.qore.network/tx/0x7839a6835668f2d2e1e0fd3c6ee86cb26854e1840f9fdf0292cfb98d3787c783?network=testnet) |
| Pro: a stream paused, resumed and cancelled, an escrow released, a document attested, co-signed and revoked, each with ML-DSA-87 | e.g. [stream pause 0x07036e96…49d8](https://explore.qore.network/tx/0x07036e960eef72040f8469678364a2414db57bbd3aef7772ee3165331a0749d8?network=testnet), [escrow release 0x8d1e67bd…06a1](https://explore.qore.network/tx/0x8d1e67bda7165e92c8f6e4ce023ed4f73934dea2b6acff0c92651218c68906a1?network=testnet), [attest 0xaedd680d…410f](https://explore.qore.network/tx/0xaedd680d5e464191a9236d7c7d4cd75a4b52fd676c45b9d249ded24464ac410f?network=testnet) |

The demo also simulates attacks against the live contracts and shows each refused (`BadPqSignature`):
- the owner's ECDSA key with a forged ML-DSA-87 approval;
- a genuine approval with one bit flipped;
- the recipient swapped;
- the amount raised;
- the same approval replayed;
- a multisig payment with one forged guardian signature.

Contracts: PhylaxVault [`0x369a…e9f3`](https://explore.qore.network/address/0x369afee83281c1b61022623673c6ecb7c4b8e9f3?network=testnet), PqMultisig [`0x2963…10ee`](https://explore.qore.network/address/0x2963bba0e5de36f091e314aae25fadae3b9c10ee?network=testnet), and the Pro contracts listed in the [main README](../README.md#deployed-contracts-qorechain-testnet).

## Run it

```bash
npm install
npm run web                                  # Vault, Multisig and Pro pages against the testnet contracts
bash scripts/testnet-demo.sh vault           # classical vs PQ withdrawal, attacks, rotation
bash scripts/testnet-demo.sh multisig        # 2-of-3 PQ multisig
bash scripts/testnet-demo.sh pro             # the five Pro contracts with real pqcVerify
npm run vault -- status
```

## What is and isn't post-quantum

- **Post-quantum:** withdrawals above the threshold, queued withdrawals, guardian rotation, owner change, unfreezing and every parameter change (guardian ML-DSA-87); every multisig call (M ML-DSA-87 signatures). Approvals are single-use and bound to chain, contract, nonce and deadline.
- **Classical, by design and bounded:** withdrawals up to the threshold and the daily limit are plain secp256k1. The owner can freeze the classical path instantly with ECDSA; unfreezing needs the guardian's ML-DSA-87 approval. Submitting a transaction is secp256k1 and carries no authority by itself.

MIT licensed. AI use: [AI_USAGE.md](../AI_USAGE.md).
