import { getAddress, isAddress, type Address, type Hex } from "viem";
import { z } from "zod";

import type { AegisPolicy } from "./types.js";

const addressSchema = z.string().refine(isAddress, "Expected an EVM address");
const uintStringSchema = z
  .string()
  .regex(/^(0|[1-9][0-9]*)$/, "Expected an unsigned base-10 integer");
const selectorSchema = z
  .string()
  .regex(/^0x[0-9a-fA-F]{8}$/, "Expected a four-byte function selector");

const rawPolicySchema = z
  .object({
    version: z.literal(1),
    allowEOATargets: z.boolean(),
    allowedTargets: z.array(addressSchema),
    blockedTargets: z.array(addressSchema),
    allowedSelectors: z.record(addressSchema, z.array(selectorSchema)),
    maxNativeValue: uintStringSchema,
    approval: z.object({
      mode: z.enum(["deny", "bounded"]),
      maxAmount: uintStringSchema,
      allowedSpenders: z.array(addressSchema),
      allowedOperators: z.array(addressSchema),
    }),
  })
  .strict();

function uniqueAddresses(addresses: string[]): Address[] {
  return [...new Set(addresses.map((address) => getAddress(address)))].sort((a, b) =>
    a.toLowerCase().localeCompare(b.toLowerCase()),
  );
}

function normalizeSelectors(selectors: string[]): Hex[] {
  return [...new Set(selectors.map((selector) => selector.toLowerCase() as Hex))].sort();
}

export function parsePolicy(input: unknown): AegisPolicy {
  const policy = rawPolicySchema.parse(input);
  const allowedSelectors = Object.fromEntries(
    Object.entries(policy.allowedSelectors)
      .map(([target, selectors]) => [getAddress(target), normalizeSelectors(selectors)] as const)
      .sort(([a], [b]) => a.toLowerCase().localeCompare(b.toLowerCase())),
  );

  return {
    version: 1,
    allowEOATargets: policy.allowEOATargets,
    allowedTargets: uniqueAddresses(policy.allowedTargets),
    blockedTargets: uniqueAddresses(policy.blockedTargets),
    allowedSelectors,
    maxNativeValue: policy.maxNativeValue,
    approval: {
      mode: policy.approval.mode,
      maxAmount: policy.approval.maxAmount,
      allowedSpenders: uniqueAddresses(policy.approval.allowedSpenders),
      allowedOperators: uniqueAddresses(policy.approval.allowedOperators),
    },
  };
}
