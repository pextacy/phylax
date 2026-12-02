# QCAI findings

Each stage audits the flattened source: `forge flatten src/PhylaxVault.sol`, which covers PhylaxVault, PqGuard and PqKeys. QCAI shows the quantum rating of Solidity code as "Not scored". The post-quantum check is the on-chain ML-DSA-87 verification through `pqcVerify`.

## Stage 1 (2 Dec 2026): score 82, risk Medium

| # | Finding | QCAI severity | Outcome | Fix / reason | Test |
|---|---|---|---|---|---|
| 1 | `activateGuardian()` can be called by anyone once the timelock has passed | High | **Fixed** | Only the owner, the current guardian or the incoming guardian can finalise a rotation now (`NotOwnerOrGuardian`). The rotation itself was always gated: `proposeGuardian` needs the guardian's ML-DSA-87 signature, the new guardian's key is checked at proposal and again at activation, and the guardian can cancel during the timelock. So a stranger could only finalise a rotation that was already approved. The restriction removes even that. | [`test_rotation_activateOnlyByOwnerOrGuardians`](../../contracts/test/PhylaxVault.t.sol) |
| 2 | `thr * TOKEN_DAILY_MULTIPLIER` could overflow in `_tokenDailyLimit` | Medium | No change: already handled | The function already saturates at `type(uint256).max` before multiplying (`thr > max / 10 ? max : thr * 10`). Solidity 0.8 would also revert on overflow instead of wrapping. | `test_defaultDailyLimitSaturates` in [PhylaxVaultV2.t.sol](../../contracts/test/PhylaxVaultV2.t.sol) |
| 3 | Anyone can submit `queueWithdrawal` / `queueTokenWithdrawal`, so they could be front-run | Medium | No change: not exploitable | Submitting is open by design, but every call needs the guardian's ML-DSA-87 signature over the exact `(token, to, amount)`, bound to chain, contract, nonce and deadline. A front-runner can only queue the same withdrawal the guardian approved, and the original submission then fails on the used nonce. Each queued item executes on its own, after its own timelock, so order cannot be manipulated. | `test_queue_*` in [PhylaxVaultV2.t.sol](../../contracts/test/PhylaxVaultV2.t.sol) |
| 4 | The `queued` mapping grows without bound | Low | No change: by design | A mapping lookup costs the same at any size, and no code iterates over it. Executed and cancelled entries are kept on purpose as an on-chain audit trail, and they block a second execution. | n/a |
| 5 | The ERC-20 helper supports both standard and legacy tokens | Info | n/a | Positive note. | n/a |

The fix was redeployed to the testnet as PhylaxVault `0x369afee83281c1b61022623673c6ecb7c4b8e9f3`, and `bash scripts/testnet-demo.sh vault` passes against it. Foundry: 402 tests pass.

## Stage 2 (2 Dec 2026)

The fixed source (above) was submitted to QCAI for the re-audit. The dashboard refused to run it on both testnet and mainnet with "No wallet found. Create a wallet and claim faucet QOR first.", even after a wallet was created and faucet QOR claimed. This happened before the deadline, and the re-audit had not run when we submitted.

In its place, the fix is verified by:
- the new Foundry test `test_rotation_activateOnlyByOwnerOrGuardians`;
- the full suite: 402 tests pass;
- the live vault demo against the redeployed contract, `0x369afee83281c1b61022623673c6ecb7c4b8e9f3`.

A stage 2 report will be added here if the dashboard accepts it later.
