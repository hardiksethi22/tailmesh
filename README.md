# tailmesh

[![CI](https://github.com/hardiksethi22/tailmesh/actions/workflows/ci.yml/badge.svg)](https://github.com/hardiksethi22/tailmesh/actions/workflows/ci.yml)
[![Demo](https://img.shields.io/badge/Live%20Demo-GitHub%20Pages-0ea5e9)](https://hardiksethi22.github.io/tailmesh/)
[![Release](https://img.shields.io/github/v/release/hardiksethi22/tailmesh)](https://github.com/hardiksethi22/tailmesh/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Go](https://img.shields.io/github/go-mod/go-version/hardiksethi22/tailmesh)](go.mod)

Single-binary, strictly read-only Tailscale topology visualizer, ACL/Grants reachability verifier, Serve/Funnel exposure inspector, and local `doctor` diagnostic CLI.

> **Try it now:** [Interactive Demo (GitHub Pages)](https://hardiksethi22.github.io/tailmesh/) — runs fully in your browser with synthetic tailnet data, Privacy Mode (`P`), Funnel/Serve badges, PacketFilter drift, and a failing isolation check.
>
> **Independent open-source project, not affiliated with or endorsed by Tailscale Inc.**

## Screenshots

| Topology Graph | Reachability Matrix |
| --- | --- |
| ![tailmesh topology graph](docs/screenshots/graph-desktop.png) | ![tailmesh reachability matrix](docs/screenshots/matrix-desktop.png) |

| Exposures & Funnel Summary | Privacy Mode (`P`) |
| --- | --- |
| ![tailmesh exposures summary](docs/screenshots/exposures-desktop.png) | ![tailmesh privacy mode](docs/screenshots/privacy-desktop.png) |

<p align="center">
  <img src="docs/screenshots/graph-mobile.png" alt="tailmesh mobile topology view" width="280" />
</p>

## Install

### Go Install

```bash
go install github.com/hardiksethi22/tailmesh/cmd/tailmesh@v0.2.0
```

### Prebuilt Binaries

Download static `CGO_ENABLED=0` archives (`linux/amd64`, `linux/arm64`, `darwin/amd64`, `darwin/arm64`) and `SHA256SUMS.txt` from [GitHub Releases](https://github.com/hardiksethi22/tailmesh/releases/tag/v0.2.0).

```bash
curl -fsSLO https://github.com/hardiksethi22/tailmesh/releases/download/v0.2.0/tailmesh_0.2.0_linux_amd64.tar.gz
curl -fsSLO https://github.com/hardiksethi22/tailmesh/releases/download/v0.2.0/SHA256SUMS.txt
sha256sum --ignore-missing -c SHA256SUMS.txt
tar -xzf tailmesh_0.2.0_linux_amd64.tar.gz
```

### Docker

Multi-arch images (`linux/amd64`, `linux/arm64`) are published to GHCR with SBOM and build provenance:

```bash
# Quick demo (no tailscaled socket required)
docker run --rm --read-only --cap-drop=ALL --security-opt=no-new-privileges \
  -p 127.0.0.1:8080:8080 ghcr.io/hardiksethi22/tailmesh:v0.2.0 serve --demo --listen 0.0.0.0:8080

# Live tailscaled via Docker Compose
docker compose up -d
```

`docker-compose.yml` runs non-root (`65532:65532`) on a read-only root filesystem with `cap_drop: [ALL]`, `no-new-privileges:true`, and a read-only `tailscaled.sock` mount.

### Build from Source

```bash
make build
```

## Quickstart

```bash
# Explore the built-in synthetic demo tailnet (no Tailscale required)
tailmesh serve --demo

# Inspect your live local tailscaled node (zero API keys)
tailmesh serve

# Run offline-first diagnostics with identifiers scrubbed for sharing
tailmesh doctor --redact
```

Open `http://127.0.0.1:8080` in demo mode to explore direct peers, a DERP-relayed phone, a subnet router, an exit node, a public Funnel service, mixed ACLs + Grants, a PacketFilter drift example, and an intentionally failing `expectedIsolation` assertion.

## Why tailmesh?

| Capability | `tailscale status` CLI | Tailscale Admin Console | `tailmesh` |
| --- | --- | --- | --- |
| Live Direct vs. DERP peer topology graph | Text only | List only | Interactive graph + table |
| ACL & Grants reachability matrix + drift detection | No | Policy editor / preview | Cross-checks HuJSON vs. `PacketFilter` & `/acl/preview` |
| `expectedIsolation` assertions | No | No | Built-in (`serve` & `doctor`) |
| Serve / Funnel Exposure Summary | Per-command | Partial | Centralized warning badges & summary |
| Local broken-tailnet diagnostics (`doctor`) | Manual commands | Requires internet | Offline-first CLI (`--json`, `--redact`, exit codes `0/1/2`) |
| One-keystroke Privacy Mode (`P`) | No | No | Deterministic scrubbing for screenshots/issues |
| Zero API keys required | Yes | No | Yes (Tier 1 LocalAPI; Tier 2 Cloud API optional) |

## Configuration

Tier 1 works out of the box against local `tailscaled` (override socket path with `TAILSCALE_SOCKET` / `--tailscale-socket`).

Optional Tier 2 read-only Cloud API credentials unlock full device inventory, policy file fetch, Tailnet Services discovery, and bounded `/acl/preview` verification:

- `TS_TAILNET` / `--tailnet` (defaults to `-`)
- `TS_OAUTH_CLIENT_ID` + `TS_OAUTH_CLIENT_SECRET` (scopes: `policy_file:read`, `devices:core:read`, `devices:posture_attributes:read`, `services:read`, `dns:read`)
- or `TS_API_KEY` (read-only API key)
- `TAILMESH_POLICY_FILE` / `--policy-file`: optional local HuJSON policy file
- `TAILMESH_ISOLATION_FILE` / `--isolation-file`: optional YAML/JSON `expectedIsolation` assertions

See [docs/configuration.md](docs/configuration.md) for every CLI flag, environment variable, HTTP endpoint, and the `expectedIsolation` schema, and [docs/architecture.md](docs/architecture.md) for data flow, policy verification, and `doctor` checks.

## Security & Trust Model

- **Strictly read-only:** Contains zero SSH libraries, zero Docker SDKs/sockets, zero direct `os/exec` imports in `cmd/` or `internal/` production code, and zero Tailscale mutation calls (`EditPrefs`, `SetServeConfig`, `Logout`, etc.). Enforced in CI by [internal/deps_isolation_test.go](internal/deps_isolation_test.go).
- **Minimal HTTP surface:** Binds to `127.0.0.1:8080` by default (warns loudly on non-loopback addresses), validates `Host` headers on every route (`421` otherwise), enforces Tailscale `WhoIs` auth under `--tsnet` (`403` when denied/unresolved; tagged nodes fail closed without `--allow-user`), sanitizes error responses while logging details server-side, caps concurrent SSE clients (`16`) and `?force=1` refresh rate (`2s`), and accepts only `GET`/`HEAD` plus a bounded, same-origin, peer-allowlisted, rate-limited `POST /api/ping`. All other mutating methods return `405 Method Not Allowed`.
- **Zero external CDN:** Frontend assets and variable fonts (`Inter`, `JetBrains Mono`) are bundled locally and embedded via `//go:embed` with a strict `Content-Security-Policy`.
- **Honest verification:** Reachability verdicts explicitly distinguish `acl-preview`, `packet-filter`, `hujson-estimate`, `drift`, and `unverified` instead of overclaiming certainty. Unmodeled policy constructs (`via`, `srcPosture`/`defaultSrcPosture`, inferred `autogroup:admin`, unknown `autogroup:*`, `svc:`/`cap:`, unmodeled protocols, invalid port spans) evaluate to `unverified` rather than `allowed`.
- **Centralized naming:** Binary name, CLI root, module path, image slug, and version live in [internal/brand/brand.go](internal/brand/brand.go) (and [web/src/brand.ts](web/src/brand.ts)).

Report vulnerabilities privately via [SECURITY.md](SECURITY.md).

## Documentation & Community

- [Architecture](docs/architecture.md)
- [Configuration Reference](docs/configuration.md)
- [Deploy on Oracle Cloud (OCI ARM)](docs/deploy-oci.md)
- [Contributing](CONTRIBUTING.md)
- [Security Policy](SECURITY.md)
- [Code of Conduct](CODE_OF_CONDUCT.md)
- [Changelog](CHANGELOG.md)

## License

[MIT](LICENSE)
