/**
 * WardenAccount ABI and the pieces of the escalation flow (owner-approved one-off calls).
 *
 * Security model of an approved call:
 *   - The agent's session caps refuse a payment (OverPerTxCap, OverPeriodCap,
 *     TargetNotAllowed...). The agent asks the owner, over a signed + sealed message.
 *   - The owner signs `warden.approveCall` with ML-DSA-87 over
 *     abi.encode(agent, target, value, keccak256(data), validUntil). The contract
 *     checks it with pqcVerify and stores the approval under an id.
 *   - Only that agent can spend it, once, before validUntil, in the same session,
 *     and only with the exact target, value and calldata (the contract compares keccak256(data)).
 */
import { keccak256, toHex, type Abi, type Hex } from "viem";
import { WardenAccountAbi } from "@phylax/core";

export const ACTION_APPROVE_CALL: Hex = keccak256(toHex("warden.approveCall"));
export const ACTION_REVOKE_APPROVAL: Hex = keccak256(toHex("warden.revokeApproval"));

export const WardenAbi = WardenAccountAbi as unknown as Abi;

/** Session-cap errors after which the agent should ask the owner instead of retrying. */
export const ESCALATABLE_ERRORS = ["OverPerTxCap", "OverPeriodCap", "TargetNotAllowed", "SelectorNotAllowed", "OverTargetCap", "OverTokenPerTxCap", "OverTokenPeriodCap"] as const;

export function isEscalatable(reason: string | undefined): boolean {
  return !!reason && ESCALATABLE_ERRORS.some((e) => reason.startsWith(`${e}(`) || reason === e);
}
