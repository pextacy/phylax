# Two-stage QCAI audit

The Post-Quantum dApp category requires a two-stage audit with QoreChain's AI audit tool (QCAI).

**Status:**
- Stage 1 is done (score 82): one finding fixed, the others answered.
- Stage 2 was blocked by a dashboard error before the deadline.

Details are in [AUDIT.md](AUDIT.md).

## How it is run

1. Open [dashboard.qorechain.io](https://dashboard.qorechain.io) → **AI Audit** and choose **Ethereum (EVM/Solidity)**.
2. **Stage 1:** audit [`PhylaxVault.sol`](../../contracts/src/PhylaxVault.sol), together with [`PqGuard.sol`](../../contracts/src/PqGuard.sol) and [`PqMultisig.sol`](../../contracts/src/PqMultisig.sol).
   - Save the dated report here as `stage-1-YYYY-MM-DD.pdf`.
   - Fix every finding and add a Foundry test for each fix.
3. **Stage 2:** re-audit the final contracts and save `stage-2-YYYY-MM-DD.pdf` here.
4. Record each finding, its fix and its test in [AUDIT.md](AUDIT.md).

QCAI shows "Not scored" for the quantum rating of Solidity code. The post-quantum design is the on-chain ML-DSA-87 check: [`PqGuard._requirePq`](../../contracts/src/PqGuard.sol#L79) calls the `pqcVerify` precompile against the signer's registered key.

## Before QCAI

The contracts went through two independent manual security reviews during the build. Every confirmed finding was fixed with a regression test before the final testnet deployment. Examples:

- **PhylaxVault:** PQ token withdrawals now go through the time-locked queue.
- **PhylaxVault:** a new guardian's key is re-checked when the rotation activates.
- **PqMultisig:** one key cannot fill two guardian seats.
- **PqGuard:** only ML-DSA-87 keys are accepted (algorithm id 1).
