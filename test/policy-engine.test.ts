import assert from "node:assert/strict";
import { describe, it } from "node:test";

import {
  encodeFunctionData,
  getAddress,
  keccak256,
  maxUint256,
  parseAbi,
  toHex,
  type Address,
  type Hex,
} from "viem";

import { evaluateIntent } from "../src/policy-engine.js";
import { canonicalPolicyJson, hashPolicy } from "../src/policy-hash.js";
import { parsePolicy } from "../src/policy.js";
import type { AegisPolicy, ExecutionIntent, FindingCode } from "../src/types.js";

const ACCOUNT = getAddress("0x1000000000000000000000000000000000000001");
const TOKEN = getAddress("0x2000000000000000000000000000000000000002");
const SPENDER = getAddress("0x3000000000000000000000000000000000000003");
const OPERATOR = getAddress("0x4000000000000000000000000000000000000004");
const BLOCKED = getAddress("0x5000000000000000000000000000000000000005");
const STRANGER = getAddress("0x6000000000000000000000000000000000000006");

const erc20Abi = parseAbi(["function approve(address spender, uint256 amount) returns (bool)"]);
const nftAbi = parseAbi(["function setApprovalForAll(address operator, bool approved)"]);

function policyInput(overrides: Record<string, unknown> = {}) {
  return {
    version: 1,
    allowEOATargets: false,
    allowedTargets: [TOKEN],
    blockedTargets: [BLOCKED],
    allowedSelectors: {
      [TOKEN]: ["0x095ea7b3"],
    },
    maxNativeValue: "1000000000000000",
    approval: {
      mode: "bounded",
      maxAmount: "1000",
      allowedSpenders: [SPENDER],
      allowedOperators: [OPERATOR],
    },
    ...overrides,
  };
}

function intent(data: Hex, overrides: Partial<ExecutionIntent> = {}): ExecutionIntent {
  return {
    account: ACCOUNT,
    target: TOKEN,
    value: 0n,
    data,
    ...overrides,
  };
}

function codes(policy: AegisPolicy, execution: ExecutionIntent): FindingCode[] {
  return evaluateIntent(policy, execution, {
    targetHasCode: true,
    simulation: { success: true },
  }).findings.map(({ code }) => code);
}

describe("policy parsing and hashing", () => {
  it("normalizes ordering, casing, and duplicates into a stable commitment", () => {
    const first = parsePolicy({
      ...policyInput(),
      allowedTargets: [TOKEN.toLowerCase(), TOKEN],
      approval: {
        ...policyInput().approval,
        allowedSpenders: [SPENDER.toLowerCase(), SPENDER],
      },
    });
    const second = parsePolicy(policyInput());

    assert.equal(canonicalPolicyJson(first), canonicalPolicyJson(second));
    assert.equal(hashPolicy(first), hashPolicy(second));
    assert.equal(hashPolicy(first), keccak256(toHex(canonicalPolicyJson(first))));
  });

  it("rejects unknown keys and malformed unsigned integers", () => {
    assert.throws(() => parsePolicy({ ...policyInput(), surprise: true }));
    assert.throws(() => parsePolicy({ ...policyInput(), maxNativeValue: "-1" }));
  });
});

describe("policy engine", () => {
  const policy = parsePolicy(policyInput());

  it("approves an exact bounded ERC-20 approval", () => {
    const data = encodeFunctionData({
      abi: erc20Abi,
      functionName: "approve",
      args: [SPENDER, 1000n],
    });

    assert.deepEqual(codes(policy, intent(data)), []);
  });

  it("rejects unlimited and unapproved-spender approvals", () => {
    const data = encodeFunctionData({
      abi: erc20Abi,
      functionName: "approve",
      args: [STRANGER, maxUint256],
    });

    assert.deepEqual(codes(policy, intent(data)), [
      "APPROVAL_AMOUNT_EXCEEDED",
      "SPENDER_NOT_ALLOWED",
    ]);
  });

  it("rejects a blocked or unlisted target", () => {
    const data = "0x095ea7b3" as Hex;
    assert.deepEqual(codes(policy, intent(data, { target: BLOCKED })), [
      "TARGET_BLOCKED",
      "TARGET_NOT_ALLOWED",
      "MALFORMED_APPROVAL",
    ]);
    assert.deepEqual(codes(policy, intent("0x12345678", { target: STRANGER })), [
      "TARGET_NOT_ALLOWED",
    ]);
  });

  it("rejects an EOA target, excess native value, and failed simulation", () => {
    const decision = evaluateIntent(
      policy,
      intent(
        encodeFunctionData({
          abi: erc20Abi,
          functionName: "approve",
          args: [SPENDER, 1n],
        }),
        { value: 1_000_000_000_000_001n },
      ),
      {
        targetHasCode: false,
        simulation: { success: false, error: "execution reverted" },
      },
    );

    assert.deepEqual(
      decision.findings.map(({ code }) => code),
      ["EOA_TARGET_REJECTED", "NATIVE_VALUE_EXCEEDED", "SIMULATION_FAILED"],
    );
  });

  it("enforces per-target function selectors", () => {
    assert.deepEqual(codes(policy, intent("0x12345678")), ["SELECTOR_NOT_ALLOWED"]);
  });

  it("rejects an unapproved NFT operator", () => {
    const nftPolicy = parsePolicy({
      ...policyInput(),
      allowedSelectors: { [TOKEN]: ["0xa22cb465"] },
    });
    const data = encodeFunctionData({
      abi: nftAbi,
      functionName: "setApprovalForAll",
      args: [STRANGER, true],
    });

    assert.deepEqual(codes(nftPolicy, intent(data)), ["OPERATOR_NOT_ALLOWED"]);
  });

  it("does not flag revoking an NFT operator", () => {
    const nftPolicy = parsePolicy({
      ...policyInput(),
      allowedSelectors: { [TOKEN]: ["0xa22cb465"] },
    });
    const data = encodeFunctionData({
      abi: nftAbi,
      functionName: "setApprovalForAll",
      args: [STRANGER, false],
    });

    assert.deepEqual(codes(nftPolicy, intent(data)), []);
  });
});
