# dreamnet-well-known-mcp-kit

Zero-dependency Node ESM kit for building and validating triple `/.well-known/` AI discovery cards (`mcp.json`, `agent-card.json`, `ai-catalog.json`), validating **MCP `2026-07-28`** stateless OAuth 2.1 + RFC 8693 token-exchange requests, and auditing **FastAPI `0.169.0` `app.mcp()`** mounts for route-`Depends()` auth gaps.

## Why It Exists

Mounting MCP endpoints in modern agent backends introduces silent authorization gaps when HTTP route dependencies do not propagate to `app.mcp()` tools, and requires consistent `/.well-known/` discovery metadata across MCP `2026-07-28` and A2A `1.0`.

## Quickstart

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

---

Part of the **DreamNet Trust & Verification Stack** — https://dreamnet.ink
