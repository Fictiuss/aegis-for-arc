# Security policy

## Status

Aegis is an experimental Arc Testnet MVP. It has automated adversarial tests
but has not received an independent audit. Do not use it to custody production
funds.

## Trust assumptions

- The registry owner can add or remove verifiers and change the quorum.
- The guard owner can pause execution, rotate the controller or registry, and
  activate a new policy hash.
- Verifiers are externally owned accounts in v0.1. ERC-1271 verifier
  signatures are not supported.
- A quorum attests that an exact execution passed its configured checks. It
  does not prove that the target contract is free of unknown vulnerabilities.
- Simulation is only predictive for the state and block against which it ran.
  Attestations should therefore use short validity windows.
- Policies and findings are public/offchain in v0.1. Arc Privacy Sector is a
  future integration, not a current dependency.

For production, administrative control should be held by a multisig or
timelock, verifier infrastructure should be independently operated, and the
contracts should receive a professional audit.

## Reporting a vulnerability

Do not open a public issue for an unpatched vulnerability. Contact the
maintainer privately through the security contact on the GitHub profile and
include:

- affected commit and component;
- exact impact and prerequisites;
- reproducible test or proof of concept;
- suggested mitigation, if known.

Reports that merely identify owner powers already documented above are not
security vulnerabilities.
