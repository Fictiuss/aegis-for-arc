import type { Address, Hex } from "viem";

export type ApprovalMode = "deny" | "bounded";

export interface ApprovalPolicy {
  mode: ApprovalMode;
  maxAmount: string;
  allowedSpenders: Address[];
  allowedOperators: Address[];
}

export interface AegisPolicy {
  version: 1;
  allowEOATargets: boolean;
  allowedTargets: Address[];
  blockedTargets: Address[];
  allowedSelectors: Record<string, Hex[]>;
  maxNativeValue: string;
  approval: ApprovalPolicy;
}

export interface ExecutionIntent {
  account: Address;
  target: Address;
  value: bigint;
  data: Hex;
}

export interface IntentContext {
  targetHasCode: boolean;
  simulation: {
    success: boolean;
    error?: string;
  };
}

export type FindingCode =
  | "TARGET_BLOCKED"
  | "TARGET_NOT_ALLOWED"
  | "EOA_TARGET_REJECTED"
  | "SELECTOR_NOT_ALLOWED"
  | "NATIVE_VALUE_EXCEEDED"
  | "SIMULATION_FAILED"
  | "MALFORMED_APPROVAL"
  | "APPROVAL_DENIED"
  | "APPROVAL_AMOUNT_EXCEEDED"
  | "SPENDER_NOT_ALLOWED"
  | "OPERATOR_NOT_ALLOWED";

export interface Finding {
  code: FindingCode;
  message: string;
}

export interface PolicyDecision {
  approved: boolean;
  findings: Finding[];
}

export interface ExecutionAttestation {
  account: Address;
  target: Address;
  value: bigint;
  dataHash: Hex;
  policyHash: Hex;
  nonce: bigint;
  validAfter: number;
  validUntil: number;
}
