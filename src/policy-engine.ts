import {
  decodeFunctionData,
  getAddress,
  parseAbi,
  size,
  slice,
  type Address,
  type Hex,
} from "viem";

import type {
  AegisPolicy,
  ExecutionIntent,
  Finding,
  IntentContext,
  PolicyDecision,
} from "./types.js";

const approveAbi = parseAbi(["function approve(address spender, uint256 amount) returns (bool)"]);
const setApprovalForAllAbi = parseAbi([
  "function setApprovalForAll(address operator, bool approved)",
]);

const APPROVE_SELECTOR = "0x095ea7b3";
const SET_APPROVAL_FOR_ALL_SELECTOR = "0xa22cb465";

function includesAddress(addresses: Address[], candidate: Address): boolean {
  const normalized = getAddress(candidate);
  return addresses.some((address) => getAddress(address) === normalized);
}

function selectorOf(data: Hex): Hex {
  return size(data) >= 4 ? slice(data, 0, 4) : "0x";
}

function evaluateTarget(
  policy: AegisPolicy,
  intent: ExecutionIntent,
  context: IntentContext,
  findings: Finding[],
): void {
  if (includesAddress(policy.blockedTargets, intent.target)) {
    findings.push({
      code: "TARGET_BLOCKED",
      message: `Target ${intent.target} is explicitly blocked`,
    });
  }

  if (policy.allowedTargets.length > 0 && !includesAddress(policy.allowedTargets, intent.target)) {
    findings.push({
      code: "TARGET_NOT_ALLOWED",
      message: `Target ${intent.target} is not in the target allowlist`,
    });
  }

  if (!context.targetHasCode && !policy.allowEOATargets) {
    findings.push({
      code: "EOA_TARGET_REJECTED",
      message: "Policy rejects targets without deployed bytecode",
    });
  }

  const allowedSelectors = policy.allowedSelectors[getAddress(intent.target)];
  if (allowedSelectors !== undefined && !allowedSelectors.includes(selectorOf(intent.data))) {
    findings.push({
      code: "SELECTOR_NOT_ALLOWED",
      message: `Selector ${selectorOf(intent.data)} is not allowed for ${intent.target}`,
    });
  }
}

function evaluateApprovals(
  policy: AegisPolicy,
  intent: ExecutionIntent,
  findings: Finding[],
): void {
  const selector = selectorOf(intent.data).toLowerCase();

  if (selector === APPROVE_SELECTOR) {
    try {
      const decoded = decodeFunctionData({ abi: approveAbi, data: intent.data });
      const [spender, amount] = decoded.args;

      if (policy.approval.mode === "deny") {
        findings.push({
          code: "APPROVAL_DENIED",
          message: "ERC-20 approvals are disabled by policy",
        });
      }
      if (amount > BigInt(policy.approval.maxAmount)) {
        findings.push({
          code: "APPROVAL_AMOUNT_EXCEEDED",
          message: `Approval amount ${amount} exceeds ${policy.approval.maxAmount}`,
        });
      }
      if (!includesAddress(policy.approval.allowedSpenders, spender)) {
        findings.push({
          code: "SPENDER_NOT_ALLOWED",
          message: `Spender ${spender} is not allowed`,
        });
      }
    } catch {
      findings.push({
        code: "MALFORMED_APPROVAL",
        message: "ERC-20 approval calldata is malformed",
      });
    }
  }

  if (selector === SET_APPROVAL_FOR_ALL_SELECTOR) {
    try {
      const decoded = decodeFunctionData({ abi: setApprovalForAllAbi, data: intent.data });
      const [operator, approved] = decoded.args;

      if (approved && !includesAddress(policy.approval.allowedOperators, operator)) {
        findings.push({
          code: "OPERATOR_NOT_ALLOWED",
          message: `NFT operator ${operator} is not allowed`,
        });
      }
    } catch {
      findings.push({
        code: "MALFORMED_APPROVAL",
        message: "NFT operator approval calldata is malformed",
      });
    }
  }
}

export function evaluateIntent(
  policy: AegisPolicy,
  intent: ExecutionIntent,
  context: IntentContext,
): PolicyDecision {
  const findings: Finding[] = [];

  evaluateTarget(policy, intent, context, findings);

  if (intent.value > BigInt(policy.maxNativeValue)) {
    findings.push({
      code: "NATIVE_VALUE_EXCEEDED",
      message: `Native value ${intent.value} exceeds ${policy.maxNativeValue}`,
    });
  }

  if (!context.simulation.success) {
    findings.push({
      code: "SIMULATION_FAILED",
      message: context.simulation.error ?? "The exact call simulation failed",
    });
  }

  evaluateApprovals(policy, intent, findings);

  return {
    approved: findings.length === 0,
    findings,
  };
}
