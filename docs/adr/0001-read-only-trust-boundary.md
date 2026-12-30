# ADR 0001: Strictly Read-Only Trust Boundary & Static Enforcement

- **Status:** Accepted
- **Date:** 2026-12-30

## Context
Homelab dashboards commonly bundle Tailscale topology inspection alongside SSH terminals, Docker socket mounts, and config editors. Operators who only want network visibility or diagnostics end up giving a web UI far more privilege than it needs.

## Decision
Keep `tailmesh` strictly read-only:
- `internal/localapi/client.go` wraps only read-only `tailscale.com/client/local` methods.
- HTTP endpoints allow only `GET`/`HEAD` plus a bounded, peer-allowlisted, same-origin, rate-limited `POST /api/ping`.
- `internal/deps_isolation_test.go` enforces the boundary in CI by failing on SSH/Docker dependencies, direct `os/exec` imports, or mutating LocalAPI selectors in production packages.

## Consequences
- Safe to mount `tailscaled.sock:ro` inside a non-root distroless container with `cap_drop: [ALL]` and a read-only rootfs.
- Cannot edit ACLs, approve routes, or SSH into hosts — users who want those capabilities should use Porchlight or the Tailscale admin console.
