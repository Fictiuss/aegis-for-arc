# Protocol specification

## Attestation

Each verifier signs the EIP-712 structure:

```solidity
ExecutionAttestation(
    address account,
    address target,
    uint256 value,
    bytes32 dataHash,
    bytes32 policyHash,
    uint256 nonce,
    uint48 validAfter,
    uint48 validUntil
)
```

The EIP-712 domain is:

- name: `AegisPolicyGuard`
- version: `1`
- chain ID: the current network
- verifying contract: the guard being authorized

This prevents a signature from being reused on another chain or guard.

## Signature ordering

Signatures must be sorted by recovered signer address in strictly ascending
numeric order. The guard checks every recovered address against the active
registry. Strict ordering provides O(n) duplicate detection without storage
writes or nested loops.

## Execution sequence

1. Validate account, target, active policy, calldata hash, nonce, and time.
2. Compute the typed-data digest.
3. Recover and validate the sorted verifier quorum.
4. Mark the nonce used.
5. Call the exact target with the exact native value and calldata.
6. Revert the entire operation, including nonce consumption, if the target
   call fails.

## Policy commitment

Policies are validated and normalized before canonical JSON serialization. The
guard stores only `keccak256(canonicalPolicyJson)`. This keeps the onchain
surface small while preventing verifiers from silently evaluating different
policy versions.
