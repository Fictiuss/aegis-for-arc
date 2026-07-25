# Aegis for Arc

> Pre-execution security attestations for autonomous agents on Arc.

[![CI](https://github.com/Fictiuss/aegis-for-arc/actions/workflows/ci.yml/badge.svg)](https://github.com/Fictiuss/aegis-for-arc/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-0b7285.svg)](LICENSE)
[![Arc Testnet](https://img.shields.io/badge/Arc-Testnet-625DF5)](https://docs.arc.network/)

Aegis is a defensive execution layer for autonomous accounts. Before an agent
can move value or call another contract, a configurable quorum of independent
verifiers must sign an EIP-712 attestation over the **exact** target, value,
calldata, policy, nonce, validity window, chain, and guard contract.

The first release is an audited-by-tests MVP for Arc Testnet. It is not a
formal-verification system, an insurance product, or a claim that every
approved transaction is vulnerability-free.

## Why this exists

Arc provides stablecoin-native settlement, deterministic finality, EVM
compatibility, and standards for agent identity and job settlement. Aegis
explores the missing control plane between an agent deciding to act and value
actually leaving its account:

1. The agent prepares an execution intent.
2. Verifiers simulate and evaluate it against a versioned policy.
3. Verifiers sign the exact intent using EIP-712.
4. `AegisPolicyGuard` checks the quorum and executes atomically.
5. Replays, expired approvals, policy drift, and calldata substitution fail
   onchain.

## Architecture

```mermaid
flowchart LR
    A["Agent / controller"] -->|execution intent| V["Verifier service"]
    V -->|simulate + policy checks| R["Independent verifiers"]
    R -->|sorted EIP-712 signatures| G["AegisPolicyGuard"]
    G -->|exact approved call| T["Target contract"]
    G -.->|reads quorum| Q["VerifierRegistry"]
```

### Onchain components

- `AegisVerifierRegistry` maintains the authorized verifier set and quorum.
- `AegisPolicyGuard` binds attestations to one guard, chain, policy, call,
  nonce, and time window before forwarding the call.

### Offchain components

- `policy-engine.ts` performs deterministic allowlist, value, selector, code,
  simulation, ERC-20 approval, and NFT operator checks.
- `attestation.ts` builds, signs, recovers, and canonically sorts EIP-712
  signatures.
- `simulate.ts` runs the exact target call from the guard address before a
  verifier signs.

## Security properties

| Property             | Enforcement                                             |
| -------------------- | ------------------------------------------------------- |
| Calldata integrity   | `keccak256(callData)` is signed and checked onchain     |
| Chain separation     | EIP-712 domain includes `chainId`                       |
| Guard separation     | EIP-712 domain and message bind the guard address       |
| Replay resistance    | Every nonce is single-use per guard                     |
| Short-lived approval | `validAfter`, `validUntil`, and maximum lifetime        |
| Policy pinning       | Signed policy hash must equal the guard's active policy |
| Quorum integrity     | Authorized, unique, strictly sorted recovered signers   |
| Controller isolation | Only the configured controller may request execution    |
| Emergency response   | Owner-controlled pause                                  |

See [SECURITY.md](SECURITY.md) for trust assumptions, limitations, and the
responsible disclosure process.

## Quick start

Requirements: Node.js 22.13 or newer.

```bash
npm ci
npm run verify
npm run demo
```

`npm run verify` runs formatting checks, TypeScript type checking, Solidity
compilation, and the complete adversarial test suite.

## Policy example

```json
{
  "version": 1,
  "allowEOATargets": false,
  "allowedTargets": ["0x1111111111111111111111111111111111111111"],
  "blockedTargets": [],
  "allowedSelectors": {},
  "maxNativeValue": "0",
  "approval": {
    "mode": "bounded",
    "maxAmount": "1000000",
    "allowedSpenders": ["0x2222222222222222222222222222222222222222"],
    "allowedOperators": []
  }
}
```

The canonical policy hash is:

```bash
npm run policy:hash -- config/policy.example.json
```

## Arc Testnet deployment

Copy the environment and deployment-parameter examples, provide a funded
testnet-only key, replace every placeholder, and deploy:

```bash
cp .env.example .env
cp ignition/parameters/arc-testnet.example.json ignition/parameters/arc-testnet.json
npx hardhat ignition deploy ignition/modules/Aegis.ts \
  --network arcTestnet \
  --parameters ignition/parameters/arc-testnet.json
```

Network details are pinned in `hardhat.config.ts`:

- Chain ID: `5042002`
- RPC: `https://rpc.testnet.arc.network`
- Explorer: `https://testnet.arcscan.app`
- EVM baseline: Osaka
- Gas token: USDC

No production deployment is claimed in this repository. Deployment addresses
will be added only after they are independently verified on Arc Testnet.

## Repository layout

```text
contracts/            Solidity guard, registry, interfaces, and test mocks
src/                  Policy evaluation, simulation, and attestations
test/                 Adversarial contract and policy-engine tests
ignition/modules/     Reproducible deployment module
scripts/              Local policy demo and canonical hash utility
config/               Example verifier policy
docs/                 Protocol and threat-model documentation
```

## Design principles

- **Fail closed.** Missing simulation data, unknown targets, and malformed
  approvals are rejected by default.
- **Exact authorization.** Verifiers approve one concrete execution, not a
  broad session.
- **No fake certainty.** Static checks and simulations reduce risk; they do not
  prove the absence of vulnerabilities.
- **Small onchain surface.** Complex analysis stays offchain while the contract
  verifies deterministic commitments.

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md). Security findings should follow
[SECURITY.md](SECURITY.md), not public issues.

## License

MIT © 2026 Fictiuss.
