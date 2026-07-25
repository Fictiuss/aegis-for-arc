import { hashTypedData, keccak256, recoverTypedDataAddress, type Address, type Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";

import type { ExecutionAttestation, ExecutionIntent } from "./types.js";

export const executionAttestationTypes = {
  ExecutionAttestation: [
    { name: "account", type: "address" },
    { name: "target", type: "address" },
    { name: "value", type: "uint256" },
    { name: "dataHash", type: "bytes32" },
    { name: "policyHash", type: "bytes32" },
    { name: "nonce", type: "uint256" },
    { name: "validAfter", type: "uint48" },
    { name: "validUntil", type: "uint48" },
  ],
} as const;

export function attestationDomain(chainId: number, guard: Address) {
  return {
    name: "AegisPolicyGuard",
    version: "1",
    chainId,
    verifyingContract: guard,
  } as const;
}

export function buildAttestation(
  intent: ExecutionIntent,
  policyHash: Hex,
  nonce: bigint,
  validAfter: number,
  validUntil: number,
): ExecutionAttestation {
  if (validUntil < validAfter) throw new Error("validUntil must not precede validAfter");

  return {
    account: intent.account,
    target: intent.target,
    value: intent.value,
    dataHash: keccak256(intent.data),
    policyHash,
    nonce,
    validAfter,
    validUntil,
  };
}

export function hashAttestation(
  chainId: number,
  guard: Address,
  attestation: ExecutionAttestation,
): Hex {
  return hashTypedData({
    domain: attestationDomain(chainId, guard),
    types: executionAttestationTypes,
    primaryType: "ExecutionAttestation",
    message: attestation,
  });
}

export async function signAttestation(
  privateKey: Hex,
  chainId: number,
  guard: Address,
  attestation: ExecutionAttestation,
): Promise<Hex> {
  const account = privateKeyToAccount(privateKey);
  return account.signTypedData({
    domain: attestationDomain(chainId, guard),
    types: executionAttestationTypes,
    primaryType: "ExecutionAttestation",
    message: attestation,
  });
}

export async function sortSignatures(
  chainId: number,
  guard: Address,
  attestation: ExecutionAttestation,
  signatures: Hex[],
): Promise<Hex[]> {
  const recovered = await Promise.all(
    signatures.map(async (signature) => ({
      signature,
      signer: await recoverTypedDataAddress({
        domain: attestationDomain(chainId, guard),
        types: executionAttestationTypes,
        primaryType: "ExecutionAttestation",
        message: attestation,
        signature,
      }),
    })),
  );

  recovered.sort((a, b) => a.signer.toLowerCase().localeCompare(b.signer.toLowerCase()));
  return recovered.map(({ signature }) => signature);
}
