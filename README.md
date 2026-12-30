# tailmesh

[![CI](https://github.com/hardiksethi22/tailmesh/actions/workflows/ci.yml/badge.svg)](https://github.com/hardiksethi22/tailmesh/actions/workflows/ci.yml)
[![Demo](https://img.shields.io/badge/Live%20Demo-GitHub%20Pages-0ea5e9)](https://hardiksethi22.github.io/tailmesh/)
[![Release](https://img.shields.io/github/v/release/hardiksethi22/tailmesh)](https://github.com/hardiksethi22/tailmesh/releases)
[![GitHub stars](https://img.shields.io/github/stars/hardiksethi22/tailmesh)](https://github.com/hardiksethi22/tailmesh/stargazers)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**See which Tailscale devices can actually talk to each other, why a peer fell back to DERP, and what is publicly exposed via Funnel — without granting write access or handing over SSH keys.**

Built for self-hosters and engineers operating Tailscale tailnets who want read-only topology, ACL/Grants verification, and an offline `doctor` CLI instead of clicking through raw JSON policies.

![tailmesh topology graph](docs/screenshots/graph-desktop.png)

Try it in one command (synthetic demo tailnet, no Tailscale required):

```bash
docker run --rm --read-only --cap-drop=ALL --security-opt=no-new-privileges \
  -p 127.0.0.1:8080:8080 ghcr.io/hardiksethi22/tailmesh:0.3.1 serve --demo --listen 0.0.0.0:8080
```

Or open the [live browser demo](https://hardiksethi22.github.io/tailmesh/). Independent open-source project, not affiliated with or endorsed by Tailscale Inc.

If tailmesh helps you inspect or debug your tailnet, consider giving it a star on [GitHub](https://github.com/hardiksethi22/tailmesh).

## Relationship to Porchlight

Both **tailmesh** and [Porchlight](https://github.com/hardiksethi22/porchlight) render a Tailscale topology and ACL reachability graph.
Porchlight is a broader homelab operations dashboard (hosts, containers, logs, files, and opt-in SSH) that embeds a Tailmesh view alongside privileged tools.
Use **tailmesh** when you want a minimal, strictly read-only Tailscale visibility tool and local `doctor` CLI with zero SSH or Docker access; use **Porchlight** when you want one console for your whole homelab.

## More Views

| Reachability Matrix | Exposures & Funnel Summary | Privacy Mode (`P`) |
| --- | --- | --- |
| ![tailmesh reachability matrix](docs/screenshots/matrix-desktop.png) | ![tailmesh exposures summary](docs/screenshots/exposures-desktop.png) | ![tailmesh privacy mode](docs/screenshots/privacy-desktop.png) |

## Install

### Go Install

```bash
go install github.com/hardiksethi22/tailmesh/cmd/tailmesh@v0.3.1
```

### Prebuilt Binaries

Download static `CGO_ENABLED=0` archives (`linux/amd64`, `linux/arm64`, `darwin/amd64`, `darwin/arm64`) and `SHA256SUMS.txt` from [GitHub Releases](https://github.com/hardiksethi22/tailmesh/releases/tag/v0.3.1):

```bash
curl -fsSLO https://github.com/hardiksethi22/tailmesh/releases/download/v0.3.1/tailmesh_0.3.1_linux_amd64.tar.gz
curl -fsSLO https://github.com/hardiksethi22/tailmesh/releases/download/v0.3.1/SHA256SUMS.txt
sha256sum --ignore-missing -c SHA256SUMS.txt
tar -xzf tailmesh_0.3.1_linux_amd64.tar.gz
```

### Docker Compose & Source

```bash
# Live tailscaled (read-only socket mount, non-root, read-only rootfs)
docker compose up -d

# Build from source
make build
```

## Quickstart

```bash
tailmesh serve --demo          # Synthetic demo tailnet on http://127.0.0.1:8080
tailmesh serve                 # Live local tailscaled (zero API keys)
tailmesh doctor --redact       # Offline diagnostics with scrubbed output
```

## Security Model

- **Strictly read-only:** Zero SSH libraries, zero Docker SDKs/sockets, zero direct `os/exec` calls in production code, and zero Tailscale mutation APIs.
- **Minimal HTTP surface:** Loopback bind by default, `Host` allowlist validation (`421` otherwise), fail-closed `WhoIs` auth in `--tsnet` mode, sanitized error responses, capped SSE connections, and zero external CDN requests.
- **Honest verdicts:** Distinguishes `acl-preview`, `packet-filter`, `hujson-estimate`, `drift`, and `unverified`. Unmodeled policy constructs never silently pass as `allowed`.

See [SECURITY.md](SECURITY.md) for the enforcement details, CI verification checks, and vulnerability reporting.

## Documentation

- [Architecture](docs/architecture.md) & [Architecture Decision Records](docs/adr/)
- [Configuration Reference](docs/configuration.md)
- [Deploy on Oracle Cloud (OCI ARM)](docs/deploy-oci.md)
- [Contributing](CONTRIBUTING.md) · [Code of Conduct](CODE_OF_CONDUCT.md) · [Changelog](CHANGELOG.md)

## License

[MIT](LICENSE)
