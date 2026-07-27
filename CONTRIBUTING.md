# Contributing

Thanks for helping improve Aegis. Contributions of code, tests, documentation,
threat-model analysis, and integration examples are welcome.

By participating, you agree to follow the
[Code of Conduct](CODE_OF_CONDUCT.md). Security findings must follow
[SECURITY.md](SECURITY.md), not a public issue.

## Before you start

1. Search existing issues and pull requests before opening a duplicate.
2. Open an issue for a substantial change so the design and threat model can be
   discussed before implementation.
3. Keep the onchain verification surface minimal and preserve fail-closed
   defaults.

## Development

Requirements: Node.js 22.13 or newer.

```bash
npm ci
npm run verify
npm run coverage
```

Every behavioral change must include a regression test. Changes to signing,
policy evaluation, nonce handling, validity windows, or execution must also
document the security assumptions they affect.

## Pull requests

- Keep commits focused and use imperative commit messages.
- Explain the problem, approach, security impact, and validation performed.
- Keep pull requests small enough to review confidently.
- Update documentation when behavior or public interfaces change.
- Ensure CI passes before requesting review.

Maintainers may ask for additional adversarial tests when a change expands the
execution or trust surface.
