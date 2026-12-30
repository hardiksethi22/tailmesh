# ADR 0005: Server-Sent Events (SSE) Over WebSocket

- **Status:** Accepted
- **Date:** 2026-12-30

## Context
The web UI needs live updates when peer connectivity (direct vs. DERP), exposures, policies, or isolation checks change. The only client-to-server action is an infrequent, bounded, rate-limited `POST /api/ping`.

## Decision
Use Server-Sent Events (`GET /api/tailmesh/stream`) rather than WebSockets:
- Strictly unidirectional push fits a read-only server.
- Works natively over HTTP/1.1 and HTTP/2, through `tailscale serve` and standard reverse proxies, with built-in browser `EventSource` reconnect.
- Reuses the exact same `Host`, `WhoIs`, and CSP middleware as REST routes, capped at 16 concurrent clients (`sseSem`).

## Consequences
- One-off pings use a normal `POST /api/ping` request with `Origin`/`Sec-Fetch-Site` validation instead of multiplexing over a socket.
- Browsers limit HTTP/1.1 concurrent connections per origin, which is acceptable for a single-tab operator dashboard and disappears over HTTP/2.
