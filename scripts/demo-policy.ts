import { readFile } from "node:fs/promises";

import { encodeFunctionData, parseAbi } from "viem";

import { evaluateIntent, hashPolicy, parsePolicy } from "../src/index.js";

const policy = parsePolicy(
  JSON.parse(await readFile(new URL("../config/policy.example.json", import.meta.url), "utf8")),
);

const token = policy.allowedTargets[0];
const spender = policy.approval.allowedSpenders[0];
if (token === undefined || spender === undefined) throw new Error("Example policy is incomplete");

const approvalAbi = parseAbi(["function approve(address spender, uint256 amount) returns (bool)"]);
const context = { targetHasCode: true, simulation: { success: true } } as const;

const safe = evaluateIntent(
  policy,
  {
    account: "0x3333333333333333333333333333333333333333",
    target: token,
    value: 0n,
    data: encodeFunctionData({
      abi: approvalAbi,
      functionName: "approve",
      args: [spender, 500_000n],
    }),
  },
  context,
);

const unsafe = evaluateIntent(
  policy,
  {
    account: "0x3333333333333333333333333333333333333333",
    target: token,
    value: 0n,
    data: encodeFunctionData({
      abi: approvalAbi,
      functionName: "approve",
      args: [spender, 2n ** 256n - 1n],
    }),
  },
  context,
);

console.log(
  JSON.stringify(
    {
      policyHash: hashPolicy(policy),
      boundedApproval: safe,
      unlimitedApproval: unsafe,
    },
    null,
    2,
  ),
);
