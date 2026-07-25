import { keccak256, toHex, type Hex } from "viem";

import { parsePolicy } from "./policy.js";
import type { AegisPolicy } from "./types.js";

function canonicalize(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalize).join(",")}]`;

  const entries = Object.entries(value as Record<string, unknown>).sort(([a], [b]) =>
    a.localeCompare(b),
  );
  return `{${entries
    .map(([key, entryValue]) => `${JSON.stringify(key)}:${canonicalize(entryValue)}`)
    .join(",")}}`;
}

export function canonicalPolicyJson(policy: AegisPolicy): string {
  return canonicalize(parsePolicy(policy));
}

export function hashPolicy(policy: AegisPolicy): Hex {
  return keccak256(toHex(canonicalPolicyJson(policy)));
}
