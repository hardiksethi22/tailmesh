# Configuration Reference

`tailmesh` works out of the box with zero configuration against local `tailscaled` (Tier 1). All flags and environment variables below match [cmd/tailmesh/main.go](../cmd/tailmesh/main.go) and [internal/config/config.go](../internal/config/config.go).

## CLI Commands

| Command | Description |
| --- | --- |
| `tailmesh serve [flags]` | Start the strictly read-only web UI and API server (default `127.0.0.1:8080`) |
| `tailmesh doctor [flags]` | Run local read-only Tailscale diagnostics (exits `0` OK/SKIP, `1` WARN, `2` FAIL) |
| `tailmesh version` | Print version and module path (aliases: `--version`, `-v`) |
| `tailmesh help` | Print usage summary (aliases: `--help`, `-h`) |

## Shared Configuration (Environment Variables & Flags)

CLI flags override values read from environment variables.

| Environment Variable | CLI Flag (`serve` & `doctor`) | Default | Description |
| --- | --- | --- | --- |
| `TAILSCALE_SOCKET` | `--tailscale-socket` | daemon default | Override path to `tailscaled` Unix socket |
| `TS_TAILNET` | `--tailnet` | `-` (in Cloud API client) | Tailnet name or `-` for default authenticated tailnet |
| `TS_OAUTH_CLIENT_ID` | *(env only)* | empty | OAuth client ID for Tier 2 Cloud API (preferred when paired with `TS_OAUTH_CLIENT_SECRET`) |
| `TS_OAUTH_CLIENT_SECRET` | *(env only)* | empty | OAuth client secret for Tier 2 Cloud API |
| `TS_API_KEY` | *(env only)* | empty | Read-only Tailscale API key for Tier 2 Cloud API |
| `TAILMESH_POLICY_FILE` | `--policy-file` | empty | Optional local read-only HuJSON ACL policy file (max 2 MiB when loaded by collector) |
| `TAILMESH_ISOLATION_FILE` | `--isolation-file` | empty | Optional local read-only YAML/JSON `expectedIsolation` assertions file (max 1 MiB) |

### Recommended OAuth Scopes (Tier 2 Cloud API)

When using `TS_OAUTH_CLIENT_ID` + `TS_OAUTH_CLIENT_SECRET`, grant only read scopes:

- `policy_file:read`
- `devices:core:read`
- `devices:posture_attributes:read`
- `services:read`
- `dns:read`

If both `--policy-file` and Cloud API credentials are set, the local `--policy-file` is used as the HuJSON source while Cloud API can still provide devices, services, and bounded `/acl/preview` checks.

## `tailmesh serve` Flags

| Flag | Default | Description |
| --- | --- | --- |
| `--listen` | `127.0.0.1:8080` | HTTP listen address (ignored when `--tsnet` is enabled) |
| `--demo` | `false` | Serve built-in synthetic demo tailnet (no Tailscale required) |
| `--redact` | `false` | Deterministically redact identifiers in API/SSE/ping responses |
| `--tsnet` | `false` | Serve directly on the tailnet via embedded `tsnet` instead of `--listen` |
| `--tsnet-hostname` | `tailmesh` | MagicDNS hostname when `--tsnet` is enabled |
| `--tsnet-dir` | `<UserConfigDir>/tailmesh-tsnet` | State directory when `--tsnet` is enabled (falls back to `.tailmesh-tsnet` if config dir is unavailable) |
| `--tsnet-tls` | `false` | Serve HTTPS on `:443` via Tailscale TLS instead of HTTP on `:80` when `--tsnet` is enabled |
| `--allowed-host` | *(loopback only)* | Repeatable extra allowed `Host` header value (env: `TAILMESH_ALLOWED_HOSTS`, comma-separated). `--tsnet` automatically allows the node's MagicDNS names and tailnet IPs. |
| `--allow-user` | *(owner only)* | Repeatable allowed Tailscale login or `tag:` entry for `--tsnet` `WhoIs` auth (env: `TAILMESH_ALLOW_USERS`, comma-separated). Required on tagged nodes (otherwise all requests return `403`). |

## `tailmesh doctor` Flags

| Flag | Default | Description |
| --- | --- | --- |
| `--json` | `false` | Output structured JSON report |
| `--redact` | `false` | Deterministically scrub hostnames, IPs, emails, auth URLs, and tailnet domains |
| `--ping` | `false` | Run active `tailscale` disco pings against online peers (capped at 5 peers) |
| `--peer` | `""` | Ping a specific peer by hostname, DNS name, or IP |
| `--timeout` | `15s` | Overall diagnostic timeout |
| `--verbose` | `false` | Show detailed diagnostic output |
| `--clock-url` | `""` | Optional HTTPS URL for clock skew `HEAD` check (defaults to node `ControlURL` or Tailscale default control plane) |

## `expectedIsolation` Schema

`--isolation-file` / `TAILMESH_ISOLATION_FILE` accepts either a top-level list of rules or an object containing an `expectedIsolation` key, in YAML or JSON (maximum size: `1 MiB`).

| Field | Type | Required | Rules |
| --- | --- | --- | --- |
| `id` | string | yes | Unique identifier across the file |
| `name` | string | no | Human-readable label (defaults to `id`) |
| `fromNodeId` | string | yes | Source peer `NodeID` or derived peer `ID` |
| `targetHost` | string | yes | Destination peer Tailscale IP, or an IP within an advertised subnet route CIDR |
| `port` | integer | yes | `1` to `65535` |
| `protocol` | string | no | Defaults to `"tcp"`; only `"tcp"` is currently supported |
| `expect` | string | yes | `"allowed"` or `"blocked"` |
| `description` | string | no | Optional context shown alongside results |

### YAML Example

```yaml
expectedIsolation:
  - id: edge-no-ssh-nas
    name: Edge cannot SSH to NAS
    fromNodeId: nEdgeNode01
    targetHost: 100.64.0.20
    port: 22
    protocol: tcp
    expect: blocked
    description: Keep internet-facing edge nodes isolated from admin SSH on storage.

  - id: admin-metrics
    name: Admin can scrape Prometheus
    fromNodeId: nAdminLaptop
    targetHost: 100.64.0.20
    port: 9090
    expect: allowed
```

### JSON Example

```json
[
  {
    "id": "edge-no-lan-db",
    "name": "Edge cannot reach LAN database",
    "fromNodeId": "nEdgeNode01",
    "targetHost": "192.168.10.50",
    "port": 5432,
    "expect": "blocked"
  }
]
```

## HTTP API Endpoints

| Method & Path | Query / Body | Description |
| --- | --- | --- |
| `GET` / `HEAD` `/api/healthz` | — | Health probe returning `status`, `name`, `version`, `readOnly: true`, `demo` |
| `GET` / `HEAD` `/api/tailmesh` | `?force=1`, `?redact=1` | Full topology, exposure, policy, reachability matrix, and isolation snapshot |
| `GET` `/api/tailmesh/stream` | `?redact=1` | Server-Sent Events stream pushing snapshots on change (3.5s poll, 15s keepalive) |
| `POST` `/api/ping` | `{"targetIp":"100.64.x.x"}` | Bounded, same-origin, peer-allowlisted, 2s-cooldown disco ping |
| `*` `/api/*` (other) | — | Non-`GET`/`HEAD` returns `405 Method Not Allowed`; unknown `GET`/`HEAD` returns `404` |
