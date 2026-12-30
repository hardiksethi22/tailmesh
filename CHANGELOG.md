# Changelog

All notable changes to **tailmesh** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
