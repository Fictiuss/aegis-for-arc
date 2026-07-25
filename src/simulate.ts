import type { PublicClient } from "viem";

import { evaluateIntent } from "./policy-engine.js";
import type { AegisPolicy, ExecutionIntent, IntentContext, PolicyDecision } from "./types.js";

export async function simulateIntent(
  client: PublicClient,
  intent: ExecutionIntent,
): Promise<IntentContext> {
  const bytecode = await client.getCode({ address: intent.target });

  try {
    await client.call({
      account: intent.account,
      to: intent.target,
      data: intent.data,
      value: intent.value,
    });

    return {
      targetHasCode: bytecode !== undefined && bytecode !== "0x",
      simulation: { success: true },
    };
  } catch (error) {
    return {
      targetHasCode: bytecode !== undefined && bytecode !== "0x",
      simulation: {
        success: false,
        error: error instanceof Error ? error.message : "Unknown simulation error",
      },
    };
  }
}

export async function verifyIntent(
  client: PublicClient,
  policy: AegisPolicy,
  intent: ExecutionIntent,
): Promise<PolicyDecision> {
  return evaluateIntent(policy, intent, await simulateIntent(client, intent));
}
