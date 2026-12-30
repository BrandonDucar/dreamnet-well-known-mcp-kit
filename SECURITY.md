# Security Policy

## Supported Versions

Security fixes are maintained for the active `1.x` release line on `main`.

## Security & Trust Invariants

All DreamNet open-core verification primitives enforce:

- **Zero Runtime Dependencies:** Node.js `>=20.0.0` built-ins only (`node:crypto`, `node:fs`, `node:path`, `node:util`).
- **Offline Verifiability & Zero Phone-Home:** Cryptographic verification and hygiene scans run locally with zero outbound telemetry.
- **Fail-Closed Governance Defaults:** `authority_granted: false`, `pricing: null`, and strict role separation (`author !== auditor`).
- **Hardened Input Parsing:** Rejects prototype pollution (`__proto__`, `constructor`, `prototype`), `Proxy` objects, accessor getters/setters, `Symbol` keys, and non-finite numbers (`NaN`, `Infinity`).

## Reporting a Vulnerability

**Do NOT open a public GitHub issue with exploit payloads containing real credentials, PII, or private infrastructure details.**

1. Report vulnerabilities privately via GitHub **Security Advisories** ("Report a vulnerability" in this repository's Security tab) or the security contact listed at `https://dreamnet.ink`.
2. Include the repository name, affected version/commit SHA, minimal reproduction steps, and expected vs. actual behavior.
3. Initial triage acknowledgment target: within **72 hours**.

## Scope Exclusions

- Do **not** run automated scanners, fuzzers, or fault injection against live external hosts or third-party endpoints.
- Chaos-Class-0 drills and pre-publish gate tests operate strictly inside ephemeral `os.tmpdir()` directories.
