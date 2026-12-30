# ADR 0004: HTTP `Host` Validation and Fail-Closed `--tsnet` `WhoIs` Auth

- **Status:** Accepted
- **Date:** 2026-12-30

## Context
`tailmesh` exposes a tailnet's complete peer inventory, IPs, exposures, and ACL policy. Binding to a non-loopback address or running via `--tsnet` without strict request gating risks DNS rebinding against localhost or exposing the full policy to unintended tailnet members, tagged devices, or cross-tailnet shared nodes.

## Decision
- Validate the `Host` header on every route (including static assets and SSE), returning `421 Misdirected Request` for anything outside loopback, explicit `--allowed-host` / `TAILMESH_ALLOWED_HOSTS`, and (under `--tsnet`) the node's own MagicDNS names and tailnet IPs.
- Log a loud stderr warning whenever `--listen` is non-loopback.
- In `--tsnet` mode, resolve every request via `LocalClient.WhoIs`. Allow only the same-tailnet node owner by default; reject cross-tailnet shared nodes and foreign tags unless explicitly listed by login via `--allow-user`; fail closed (`403`) on tagged self nodes without `--allow-user` and on lookup errors.

## Consequences
- Reverse-proxy deployments (e.g. `tailscale serve`) must explicitly configure `TAILMESH_ALLOWED_HOSTS`.
- Safe-by-default against DNS rebinding and accidental tailnet-wide policy disclosure.
