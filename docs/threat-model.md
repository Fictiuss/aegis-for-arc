# Threat model

## Protected against

- A compromised controller attempting to alter target, value, or calldata
  after verifier approval.
- Reuse of an old attestation nonce.
- Cross-chain and cross-guard signature replay.
- Duplicate signatures counted toward quorum.
- Signatures from accounts outside the active registry.
- Long-lived or not-yet-valid approvals.
- Execution under a policy different from the active policy commitment.
- Common approval hazards caught by the reference policy engine.

## Not protected against

- A malicious quorum of authorized verifiers.
- Immediate malicious changes by the registry or guard owner.
- State changes between simulation and execution.
- Vulnerabilities that pass every configured verifier check.
- Compromise of verifier signing keys.
- Front-running outside the guarantees of the target application.
- Economic loss caused by valid but poor business decisions.

## Operational mitigations

- Use independent verifier operators and threshold greater than one.
- Put owner roles behind a multisig/timelock.
- Keep validity windows short.
- Pin simulation to a recent finalized Arc block.
- Apply transaction monitoring after execution.
- Rotate compromised verifiers and pause guards during incidents.
