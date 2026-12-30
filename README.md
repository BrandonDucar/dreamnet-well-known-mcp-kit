# dreamnet-well-known-mcp-kit

Zero-dependency Node ESM kit & CLI for building and validating triple `/.well-known/` AI discovery cards (`mcp.json`, `agent-card.json`, `ai-catalog.json`), validating **MCP `2026-07-28`** stateless OAuth 2.1 + RFC 8693 token-exchange requests, and auditing **FastAPI `0.169.0` `app.mcp()`** mounts for route-`Depends()` auth gaps.

## 1-Command CLI Quickstart

```bash
# Audit any Python/FastAPI repo directory for app.mcp() auth-dependency gaps
npx dreamnet-well-known-mcp-kit --scan ./path/to/fastapi-repo

# Generate & validate the Triple /.well-known/ discovery bundle
npx dreamnet-well-known-mcp-kit --generate-well-known
```

## Why It Exists

Mounting MCP endpoints in modern agent backends introduces silent authorization gaps when HTTP route dependencies do not propagate to `app.mcp()` tools, and requires consistent `/.well-known/` discovery metadata across MCP `2026-07-28` and A2A `1.0`.

## Programmatic Usage

```js
import {
  buildWellKnownDiscoveryBundle,
  validateWellKnownDiscoveryBundle,
  validateMcp2026Request,
  auditFastApiMcpAuth,
  scanDirectoryForFastApiMcp
} from "dreamnet-well-known-mcp-kit";
```

Run tests:

```bash
npm test
```

## Key Exports

- `buildMcpServerCard`, `buildA2aAgentCard`, `buildAiCatalog`, `buildWellKnownDiscoveryBundle`
- `validateMcpServerCard`, `validateA2aAgentCard`, `validateAiCatalog`, `validateWellKnownDiscoveryBundle`
- `validateMcp2026Request(req, opts)` — stateless `Mcp-Method` / `Mcp-Name` + OAuth 2.1 / RFC 8693 guard
- `auditFastApiMcpAuth(sourceText)` & `scanDirectoryForFastApiMcp(dirPath)`

## License, Trademark & Governance

- **License:** [MIT](./LICENSE) (see [NOTICE](./NOTICE))
- **Trademark & Seal Policy:** [TRADEMARK.md](./TRADEMARK.md) — open-source code rights are separate from `"DreamNet"` / `"DreamNet Verified"` catalog seal marks.
- **Security & Contributing:** [SECURITY.md](./SECURITY.md) · [CONTRIBUTING.md](./CONTRIBUTING.md) (DCO 1.1 `Signed-off-by` required)

---

Part of the **DreamNet Trust & Verification Stack** — https://dreamnet.ink
