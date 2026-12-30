# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in **tailmesh** (for example: a bypass of the read-only boundary, an unintended LocalAPI/Cloud API mutation, an XSS/CSP bypass, credential leakage, or a `redact` leak), please **do not** open a public GitHub issue.

Report it privately using **GitHub Security Advisories**:

- https://github.com/hardiksethi22/tailmesh/security/advisories/new

Maintainer: `@hardiksethi22`.

Please include:

1. Affected version (`tailmesh version`) and deployment mode (`serve`, `serve --tsnet`, `doctor`, or Docker).
2. Minimal reproduction steps (with any real tailnet identifiers scrubbed).
3. Impact assessment and suggested remediation, if known.

We aim to acknowledge reports within 72 hours and coordinate a fix and release before public disclosure.

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.1.x` | Yes |

## Security Model & Trust Boundary

tailmesh is designed to be **strictly read-only**:

- **LocalAPI allowlist:** [internal/localapi/client.go](internal/localapi/client.go) exposes only read-only methods (`Status`, `Ping`, `GetServeConfig`, `DebugPacketFilterRules`, `GetServices`, `CurrentDERPMap`, `GetPrefs`, `CheckIPForwarding`, `CheckUDPGROForwarding`, `GetDNSOSConfig`, `QueryDNS`, `CheckUpdate`).
- **Build-graph & AST enforcement:** [internal/deps_isolation_test.go](internal/deps_isolation_test.go) fails CI if SSH/Docker dependencies, direct `os/exec` imports, or mutating LocalAPI selectors enter `cmd/` or `internal/` production code.
- **Minimal HTTP surface:**
  - Defaults to loopback (`127.0.0.1:8080`) and logs a stderr `WARNING:` when configured or bound to a non-loopback address.
  - Validates the `Host` header on every route (including static assets and SSE), allowing only loopback (`localhost`, `127.0.0.1`, `::1`), explicit `--allowed-host` / `TAILMESH_ALLOWED_HOSTS` entries, and (under `--tsnet`) the node's MagicDNS names and tailnet IPs. Empty, malformed, repeated, or unlisted `Host` values receive `421 Misdirected Request`.
  - In `--tsnet` mode, authenticates every route via Tailscale `WhoIs`. By default only the same-tailnet owner of a non-tagged node is allowed; cross-tailnet shared nodes are rejected unless explicitly listed by login via `--allow-user` / `TAILMESH_ALLOW_USERS`. Tagged nodes have no owner and fail closed (`403`) without `--allow-user`. Foreign tailnet tags are never trusted. Missing or failed identity lookups return `403`.
  - Returns safe, fixed error messages from `/api/tailmesh` and `/api/ping` while logging detailed errors server-side; redact mode (`--redact` / `?redact=1`) sanitizes ping result `Error`/`RawOutput` as well.
  - Bounds resource use: caps concurrent SSE streams at `16` (`503`), rate-limits `?force=1` refreshes with a `2s` cooldown (`429`), and coalesces concurrent `Collector.Collect` cache misses and force refreshes onto a single collection.
  - Only `GET`/`HEAD` endpoints plus a bounded (`4096` bytes), strict-JSON, same-origin (`Sec-Fetch-Site` and `Origin`), peer-allowlisted, per-IP rate-limited (`2s` cooldown) `POST /api/ping`. All other mutating methods return `405 Method Not Allowed`.
  - Strict `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: same-origin`, `Cross-Origin-Opener-Policy: same-origin`, and `Permissions-Policy`.
- **Zero external CDN:** Frontend bundles and variable fonts are served locally from `//go:embed`. CI checks `internal/server/dist` for external resource/CDN URLs and fails if committed `internal/server/dist` is out of sync with `web/src`.
- **Secret handling:** `Config.String()` omits secrets, and `cloudapi.Client` scrubs bearer tokens, API keys, and OAuth secrets from error messages while enforcing `10s` timeouts and an `8 MiB` response cap.
- **Container hardening:** Distroless non-root image (`65532:65532`), read-only root filesystem, `cap_drop: [ALL]`, `no-new-privileges:true`, and a `:ro` `tailscaled.sock` mount in `docker-compose.yml`.

## Supply Chain

- Release workflows verify the Git tag matches `internal/brand/brand.go`'s `Version` and publish `SHA256SUMS.txt` alongside `CGO_ENABLED=0` static archives.
- Container images are published multi-arch (`linux/amd64`, `linux/arm64`) with SBOM and build provenance (`provenance: mode=max`).
- GitHub Actions workflows use full commit SHA pins and are checked by `actionlint`, `gitleaks`, and `trivy` in CI.
