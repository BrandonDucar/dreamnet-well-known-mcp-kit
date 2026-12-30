# Contributing to DreamNet Open-Core Repositories

Thank you for contributing! Every DreamNet Tier-1 verification repository follows strict zero-dependency, fail-closed quality and provenance standards.

## 1. Developer Certificate of Origin (DCO 1.1)

All contributions require a `Signed-off-by` trailer certifying the **Developer Certificate of Origin (DCO 1.1)** (`https://developercertificate.org/`):

```bash
git commit -s -m "feat: concise description of change"
```

This adds:

```text
Signed-off-by: Your Name <your.email@example.com>
```

Commits without a valid `Signed-off-by` line cannot be merged.

## 2. Engineering & Test Bar

- **Zero External Runtime Dependencies:** Keep `"dependencies"` absent/empty in `package.json`. Use Node.js `>=20.0.0` ESM built-ins only.
- **100% Passing Test Suite:** Run `npm test` (`node --test test/*.test.mjs`) before submitting a PR. Every bug fix or feature must include deterministic unit/negative tests (no network calls, no flaky timers).
- **Zero-Leak Hygiene:** Never commit private filesystem paths, Tailscale/internal IPs, API tokens, or private keys.
- **Fail-Closed Defaults:** Preserve `authority_granted: false`, `pricing: null`, and strict input sanitization (`assertPlainObject` / `sanitizePlainValue`).
- **Trademark Isolation:** Do not add unauthorized `"DreamNet Verified"` badges or claim DreamNet endorsement for third-party forks (see `TRADEMARK.md`).
