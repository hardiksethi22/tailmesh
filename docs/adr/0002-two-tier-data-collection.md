# ADR 0002: Two-Tier Data Collection (LocalAPI Default, Optional Cloud API)

- **Status:** Accepted
- **Date:** 2026-12-30

## Context
Most Tailscale visibility tools require a Tailscale Cloud API key before showing anything, which blocks quick local debugging and breaks when the internet or control plane is unreachable.

## Decision
Split collection into two tiers:
- **Tier 1 (default, zero keys):** LocalAPI over `tailscaled.sock` powers `tailmesh serve` (peer graph, direct vs. DERP, Serve/Funnel exposures, compiled `PacketFilter`, disco ping) and every offline check in `tailmesh doctor`.
- **Tier 2 (optional, read-only scopes):** Cloud API OAuth client or read-only API key unlocks full device inventory, HuJSON policy fetch, Tailnet Services, and bounded `/acl/preview` cross-checks, coalesced behind a cache and `singleFlight`.

## Consequences
- `tailmesh serve` and `tailmesh doctor` work immediately on a broken or offline tailnet.
- Without Tier 2 (or `--policy-file`), peer-to-peer ACL evaluation can only inspect what local `PacketFilter` exposes for the local node; missing data is explicitly marked `unverified`.
