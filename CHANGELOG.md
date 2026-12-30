# Changelog

All notable changes to **tailmesh** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.1] - 2026-12-30

### Fixed

- Cleared volatile `CheckedAt` timestamps on `IsolationChecks` embedded inside `ReachabilityMatrix.Cells` during `snapshotSignature` hashing so live SSE streams emit `event: heartbeat` when idle instead of re-sending full snapshots every poll tick (caught during live OCI verification of `0.3.0`).

## [0.3.0] - 2026-12-30

### Added

- `tailmesh diff [--peers] [--isolation] [--json] <old.hujson> <new.hujson>` CLI for CI policy reachability review, keeping `unverified` distinct from `newly_closed` (exit `0`/`1`/`2`).
- Recorded-fixture and opt-in live Tailscale `/acl/preview` differential conformance harness (`internal/policy/differential_test.go`) and `docs/conformance.md`.
- CI check verifying `README.md`, `docs/deploy-oci.md`, and `docker-compose.yml` image/release tags match `brand.Version` and `docker.yml` (`internal/brand/doc_tags_test.go`).
- 5 Architecture Decision Records under `docs/adr/` and a 3-line Porchlight relationship note in `README.md`.
- Expanded frontend tests (`TailmeshMatrix`, `graph/buildElements`, `policy/buildConnections`, `useTailmeshData` SSE/reconnect/error states, `ErrorBoundary`) and Go coverage (`reconcileUserPreview`, `TSNetAuth` edge cases, `cloudapi` `sanitizeError`).

### Fixed

- Hashed the full normalized snapshot (minus volatile fields `CollectedAt`, `CheckedAt`, `TxBytes`, `RxBytes`, `LastSeen`, `Active`) with SHA-256 so policy edits, isolation flips, and equal-count exposure changes always stream over SSE, and emitted named `event: heartbeat` frames so healthy idle streams no longer trigger fallback polling.
- Marked `ipset:` / `ipsets` selectors as `unverified` instead of silently evaluating to `denied`.

### Changed

- Tightened `README.md` above the fold to the problem, target audience, one screenshot, and one command.

## [0.2.2] - 2026-12-30

### Fixed

- Constrained horizontal topology `channel` curve lead-in to the adjacent sub-column gap (`gapNextTo`) so cross-zone edges never graze neighboring cards in 2-sub-column zones.
- Increased vertical mobile row spacing (`V_ROW_GAP`) from `32` to `40` so edge chips stay clear of stacked peer cards.

## [0.2.1] - 2026-12-30

### Changed

- Redesigned the topology graph for readability on larger tailnets: horizontal zones with 5 or more members pack into 2 side-by-side sub-columns under a spanning header, peer/subnet cards are tightened to `228×108`, edges default to a calm **Key links** mode (whispering same-zone links, soft cross-zone links, port chips only on blocked/drift/focused edges) with zero-jump hover tracing and an **All links** toggle, and opposing vertical stack chips are spaced apart to prevent overlap.

## [0.2.0] - 2026-12-30

### Security

- Validated the `Host` header on every route (including static assets and SSE), allowing loopback by default, repeatable `--allowed-host` / `TAILMESH_ALLOWED_HOSTS`, and dynamic `--tsnet` MagicDNS names and tailnet IPs; rejected others (including empty, malformed, and repeated headers) with HTTP `421`.
- Authenticated `--tsnet` mode via Tailscale `WhoIs`. Defaults to the node owner only, rejects cross-tailnet shared nodes unless explicitly listed by login via `--allow-user` / `TAILMESH_ALLOW_USERS`, ignores foreign tags, fails closed on tagged self nodes without `--allow-user`, and denies unresolved identities with `403`.
- Added a loud stderr `WARNING:` when `--listen` is not a loopback address.
- Sanitized error responses from `/api/tailmesh` and `/api/ping` (plus `PolicySummary.Error` and ping `Error`/`RawOutput` in redact mode) while logging details server-side.
- Bounded resource use: capped concurrent SSE streams at `16` (`503`), rate-limited `?force=1` with a `2s` cooldown (`429` + `Retry-After`), and coalesced concurrent cold cache misses and force refreshes onto a single `Status` call.
- Marked unmodeled ACL/grants constructs as `unverified` (never `allowed`) and added Tailscale documentation conformance fixtures.

### Fixed

- Fixed 4 redactor bugs discovered by `FuzzRedactText` (infinite recursion on invalid `/41` CIDR, invalid UTF-8 `strings.ToLower` byte-length panic, regex `\b` rewriting `node-01`, greedy `emailRe` fusing adjacent tokens).
- Registered Serve/Funnel exposure paths in the frontend privacy redactor token map (`privacy.tsx`).

### Changed

- Added Vitest + React Testing Library coverage for privacy redaction, layout functions, and main views.
- Split `TailmeshGraph.tsx`, `TailmeshPolicyDiagrams.tsx`, and `TailmeshView.tsx` into focused modules under 400 lines each and lazy-loaded views via `React.lazy` (initial JS bundle trimmed from `672.71 kB` to `304.19 kB`).
- Added frontend tests, stale-`dist` verification, and live `Host: attacker.example` `421` smoke check to CI and `Makefile`.
- Updated `README.md`, `SECURITY.md`, and `docs/configuration.md` to match test-proven behavior.

## [0.1.1] - 2026-12-30

### Security

- Upgraded `golang.org/x/net` from `v0.62.0` to `v0.64.0` to fix `CVE-2026-97044` (HIGH, DoS via unrestricted DNS label length) flagged by Trivy container scanning.
- Upgraded `golang.org/x/crypto` from `v0.59.0` to `v0.60.0` (indirect).

## [0.1.0] - 2026-12-30

### Added

- Single-binary CLI (`tailmesh serve`, `tailmesh doctor`, `tailmesh version`, `tailmesh help`) with centralized branding metadata in `internal/brand/brand.go` and `web/src/brand.ts`.
- Read-only LocalAPI collector (Tier 1, zero API keys required) covering peer topology, direct vs. DERP paths, subnet routes, Serve/Funnel configs, Tailnet Services, and compiled node `PacketFilter` rules.
- Optional read-only Tailscale Cloud API client (Tier 2) supporting OAuth client credentials or API keys with TTL caching (`30s`), single-flight coalescing, bounded timeouts (`10s`), `8 MiB` response caps, and secret scrubbing across `/devices`, `/acl`, `/services`, and `/acl/preview`.
- HuJSON ACL and Grants parser and evaluator with static hygiene checks (missing ports, `autogroup:self` in `src`, `tagOwners` self-ownership/cycles, unused tags, overly permissive `* -> *:*` rules), compiled `PacketFilter` drift detection, bounded `/acl/preview` reconciliation, and honest verification badges (`acl-preview`, `packet-filter`, `hujson-estimate`, `drift`, `unverified`).
- Declarative `expectedIsolation` assertion loader (YAML/JSON, up to 1 MiB) shared by `tailmesh serve` and `tailmesh doctor`.
- Offline-first `tailmesh doctor` diagnostic CLI covering daemon state, key expiry, DERP/NAT ratio, MagicDNS/split DNS and Linux `/etc/resolv.conf`, IP forwarding/UDP GRO/`--accept-routes`/exit node checks, opt-in disco pings (`--ping`, `--peer`), Serve/Funnel exposure, clock skew, and policy assertions with `--json`, `--redact`, and `0`/`1`/`2` exit codes.
- Embedded React + TypeScript web UI (`//go:embed internal/server/dist`) with zero external CDN requests, locally bundled `Inter` and `JetBrains Mono` variable fonts, interactive topology graph, reachability matrix, exposure summary, live SSE streaming (`/api/tailmesh/stream`), synthetic `--demo` mode, and deterministic Privacy Mode (`P` key / `--redact`).
- Optional embedded `tsnet` hosting mode (`--tsnet`, `--tsnet-hostname`, `--tsnet-dir`, `--tsnet-tls`).
- Minimal HTTP security surface (`GET`/`HEAD` plus same-origin, peer-allowlisted, rate-limited `POST /api/ping`), strict CSP/security headers, and `internal/deps_isolation_test.go` enforcing zero SSH/Docker dependencies, zero direct `os/exec` imports, and zero LocalAPI mutations.
- Hardened multi-stage distroless `Dockerfile`, `docker-compose.yml`, CI workflow (`web`, `go`, `workflow-lint`, `secret-scan`, `container`), multi-arch GHCR publish workflow (with SBOM and provenance), and tag-triggered release workflow.
