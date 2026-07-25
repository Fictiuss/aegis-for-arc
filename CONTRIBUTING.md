# Contributing

Thanks for helping improve Aegis.

1. Open an issue describing the change unless it is a small documentation fix.
2. Keep the onchain verification surface minimal.
3. Add a regression test for every behavioral change.
4. Run `npm run verify` before opening a pull request.
5. Do not weaken fail-closed defaults for convenience.

Commits should be focused and use imperative messages. Pull requests should
explain the threat model, user impact, and validation performed.

Security reports must follow [SECURITY.md](SECURITY.md).
