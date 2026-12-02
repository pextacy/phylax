# PHASES — Phylax

Today: 22 Nov. **Deadline: 3 Dec 02:59 Istanbul (2 Dec 23:59 UTC).**
Rules: no git commit/push without approval · no `.env` · tests only in Phase 6 (including the Foundry tests the PQ dApp needs) · testnet only.

## Phase 0: Register & learn the kit (22–23 Nov)
- The owner registers at build.qorechain.io/register and sets the team country to **Türkiye**.
- Clone the official kit and run the 30-minute beginner tutorial: connect QorEX, get test QOR, send a hybrid-signed tx.
- Resolve every **verify** in DOCS.md §3, and quote the docs for the scoped EVM window, pqcVerify and the QCAI audit.
- Start the AI-usage log, which later becomes AI_USAGE.md.
- **Exit:** a hybrid-signed tx on testnet and a pqcVerify call from a scratch contract that returns true and false correctly.

## Phase 1: Core + contracts (24–25 Nov)
- `core/`: keys, binding, hybridTx, pqc, kem.
- Contracts: KeyRegistry, PqGuard, SpendPolicy, WardenAccount, PhylaxVault. Deploy to testnet with `forge script` (key entered at runtime).
- **Exit:** all contracts deployed, addresses in `config/chains.json`, and manual cast calls behaving as designed.

## Phase 2: Phylax Warden (26–27 Nov)
- Agent loop, a session-create CLI with the owner's PQ signature, the invoice demo with an injected invoice, encrypted and signed owner commands, a pause path, and a minimal dashboard (event feed).
- Join Workshop 4 (27 Nov 16:30 UTC) and ask about the submission format and multiple projects.
- **Exit:** a recorded run: 3 good payments, 1 blocked on-chain, 1 PQ pause.

## Phase 3: Phylax Vault (28–29 Nov)
- UI for deposit, PQ-gated withdraw, guardian rotation and timelock.
- Run the **two-stage QCAI audit** as QoreChain defines it and save its artifacts in `vault/audit/`.
- **Exit:** the classical-only withdrawal is refused, the PQ-approved one succeeds, and a tampered approval is rejected.

## Phase 4: Phylax Seal (29–30 Nov)
- In-browser keygen, KEM registration with an ML-DSA binding, encrypt and upload, `Sealed` events, decrypt.
- **Exit:** a document sent and opened between two addresses, with the observer view showing only ciphertext.

## Phase 5: Stretch & hardening (1 Dec)
- Cross-VM, only if all three are solid: the Warden calls an approved Native contract atomically.
- Replay protection, deadlines, revert reasons, and UI error states.

## Phase 6: Tests (1–2 Dec), the final build phase
- Foundry:
  - SpendPolicy limits (per-tx, rolling 24 h, expiry, allow-lists)
  - WardenAccount session lifecycle
  - PqGuard valid, invalid and replayed
  - Vault threshold logic, rotation, timelock
  - KeyRegistry binding
  - fuzz tests on the caps
- TS: kem round-trip, typed-data encoding parity with the contracts.
- **Exit:** all green and a gas report. Show the results to the owner.

## Phase 7: Ship (2 Dec, by 22:00 TR), with owner approval
- Ask before commit and push. For each of the three repos:
  - README (requirement checklist ✓, kit credits, run steps, testnet addresses),
  - MIT LICENSE,
  - featured image,
  - ≤ 3-min video,
  - AI_USAGE.md.
- Submit the three entries, each with its category and the AI-native box ticked, before **3 Dec 02:59 TR**.
- 3–10 Dec: watch for change requests (48 h). 6–15 Dec: the owner shares the People's Choice links.

### Checklist
- [ ] 3 projects × (repo, README, LICENSE, image, video, addresses)
- [ ] AI_USAGE.md in each
- [ ] Country = Türkiye
- [ ] Kit and libraries credited
- [ ] Submitted on time
