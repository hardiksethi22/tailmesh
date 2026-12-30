# Architecture

`tailmesh` is a single Go binary with an embedded React frontend (`//go:embed internal/server/dist`). It operates in a strictly read-only mode across two optional data tiers.

## System Overview

```mermaid
flowchart LR
  subgraph Host["Local Host / Container (read-only)"]
    TSD["tailscaled (LocalAPI Unix socket)"]
    CLI["tailmesh doctor"]
    SRV["tailmesh serve (HTTP / SSE / optional tsnet)"]
    UI["Embedded Web UI (internal/server/dist)"]
    ISO["Optional Files (HuJSON policy, expectedIsolation)"]
  end

  subgraph Cloud["Tailscale Cloud API (Optional Tier 2)"]
    OAUTH["POST /api/v2/oauth/token"]
    DEVS["GET /api/v2/tailnet/{t}/devices?fields=all"]
    ACL["GET /api/v2/tailnet/{t}/acl"]
    SVCS["GET /api/v2/tailnet/{t}/services"]
    PREV["POST /api/v2/tailnet/{t}/acl/preview"]
  end

  TSD -- "Read-only LocalAPI" --> CLI
  TSD -- "Read-only LocalAPI" --> SRV
  ISO -- "Read-only parse" --> CLI
  ISO -- "Read-only parse" --> SRV
  SRV -. "Tier 2 (if auth set)" .-> OAUTH
  SRV -. "Tier 2" .-> DEVS
  SRV -. "Tier 2" .-> ACL
  SRV -. "Tier 2" .-> SVCS
  SRV -. "Tier 2 (bounded <=5/snap)" .-> PREV
  CLI -. "Tier 2 (when configured)" .-> OAUTH
  CLI -. "Tier 2" .-> ACL
  SRV -- "GET/HEAD + SSE + guarded POST /api/ping" --> UI
```

## Two-Tier Data Sources

### Tier 1: LocalAPI (Default, Zero API Keys)

Implemented in [internal/localapi/client.go](../internal/localapi/client.go). Only twelve read-only methods are exposed through the `localapi.Client` interface:

- Topology & state: `Status`, `CurrentDERPMap`, `GetPrefs`, `CheckUpdate`
- Policy & services: `GetServeConfig`, `DebugPacketFilterRules`, `GetServices`
- Diagnostics & probes: `Ping` (`tailcfg.PingDisco`), `CheckIPForwarding`, `CheckUDPGROForwarding`, `GetDNSOSConfig`, `QueryDNS`

Mutating methods (`EditPrefs`, `SetServeConfig`, `Logout`, `ShutdownTailscaled`, `StartLoginInteractive`, `PushFile`, `DeleteProfile`, `SwitchProfile`, `SetUseExitNode`) are absent from the wrapper and blocked by [internal/deps_isolation_test.go](../internal/deps_isolation_test.go).

### Tier 2: Tailscale Cloud API (Optional)

Implemented in [internal/cloudapi/client.go](../internal/cloudapi/client.go). Activated only when `TS_API_KEY` or both `TS_OAUTH_CLIENT_ID` and `TS_OAUTH_CLIENT_SECRET` are set (OAuth client credentials take precedence).

- Endpoints called:
  - `POST /api/v2/oauth/token` (token exchange, cached until 60s before expiry)
  - `GET /api/v2/tailnet/{tailnet}/devices?fields=all`
  - `GET /api/v2/tailnet/{tailnet}/acl`
  - `GET /api/v2/tailnet/{tailnet}/services`
  - `POST /api/v2/tailnet/{tailnet}/acl/preview?type=user|ipport&previewFor=...` (read-only evaluation)
- Safeguards: `10s` per-request timeout, `8 MiB` response body cap, `30s` TTL cache (max 128 preview entries), single-flight coalescing per request type, and scrubbing of tokens/keys/secrets from returned error strings.

## Read-Only Trust Boundary & Isolation Guard

1. **Static build-graph check (`TestNoForbiddenSSHOrDockerDependencies`):** runs `go list -deps ./cmd/tailmesh` and fails if any SSH, SFTP, SCP, `tailscale.com/ssh`, Docker, Moby, containerd, or OpenContainers package enters the dependency graph.
2. **AST check (`TestNoDirectOSExecOrLocalAPIMutationsInOwnCode`):** walks all non-test `.go` files under `cmd/` and `internal/` and fails on direct `os/exec` imports (note: `tailscale.com/client/local` transitively imports `os/exec`) or forbidden mutating LocalAPI method selectors.
3. **HTTP surface ([internal/server/server.go](../internal/server/server.go)):**
   - Binds to `127.0.0.1:8080` by default (or via embedded `tsnet` when `--tsnet` is passed).
   - `GET`/`HEAD` routes: `/api/healthz`, `/api/tailmesh` (`?force=1`, `?redact=1`), and embedded static assets (`/`).
   - `GET` SSE route: `/api/tailmesh/stream` (`?redact=1`, `3.5s` poll interval, `15s` keepalive).
   - Single `POST` route: `/api/ping` with `{"targetIp":"..."}`, capped at `4096` bytes, `DisallowUnknownFields`, same-origin enforcement (`Sec-Fetch-Site` and `Origin`), allowlist validation against known tailnet peer IPs, and a `2s` per-IP cooldown (`512`-entry bounded cache in the live pinger).
   - All other non-`GET`/`HEAD` requests under `/api/*` return `405 Method Not Allowed`.
   - Security headers include a strict `Content-Security-Policy` (`default-src 'self'`, `connect-src 'self'`, `object-src 'none'`, `frame-ancestors 'none'`), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: same-origin`, `Cross-Origin-Opener-Policy: same-origin`, and `Permissions-Policy`.
4. **Offline frontend:** all JS, CSS, and variable fonts (`Inter`, `JetBrains Mono`) are built into `internal/server/dist` and embedded at compile time. CI fails if any `http://` or `https://` URL appears in `internal/server/dist`.

## Policy Evaluation & Verification Flow

```mermaid
flowchart TD
  SRC["Policy Source: --policy-file (max 2 MiB) or Cloud API /acl"] --> PARSE["ParseHuJSON (tailscale/hujson + hygiene warnings)"]
  PARSE --> EVAL["Evaluate ACLs & Grants against live peers + subnet zones"]
  PF["LocalAPI DebugPacketFilterRules (self node)"] --> DIFF["Compare HuJSON estimate vs. compiled PacketFilter"]
  EVAL --> DIFF
  DIFF --> PREVIEW["Optional Cloud API /acl/preview (<=5 distinct non-tagged users)"]
  PREVIEW --> ISO["EvaluateIsolationChecks (expectedIsolation YAML/JSON)"]
  ISO --> BADGE["Verification badges: packet-filter | acl-preview | hujson-estimate | drift | unverified"]
```

Key behaviors:

- **App-only Grants:** grants without an `ip` array confer zero L3/L4 port access in the reachability matrix.
- **Static hygiene warnings:** flags invalid ACL actions, `autogroup:self` in `src`, ACL `dst` missing `:ports`, self-owned/cyclic `tagOwners`, unused tags, undeclared peer tags, tagged nodes unreferenced by rules, and overly permissive `* -> *:*` rules.
- **Compiled `PacketFilter` ground truth:** when `DebugPacketFilterRules` succeeds for the destination node (currently self), disagreements with HuJSON are flagged as `drift` and the enforced `PacketFilter` result wins.
- **Bounded `/acl/preview` reconciliation:** when Cloud API credentials and a parsed policy are available, the collector queries up to 5 distinct non-tagged users via `POST /api/v2/tailnet/{tailnet}/acl/preview` and upgrades matching cells from `hujson-estimate` to `acl-preview` or flags disagreements as `drift`.
- **Honest `expectedIsolation` checks:** missing source nodes, unknown targets, absent policy data, and conditional rules (e.g., `via`, `srcPosture`, inferred `autogroup:admin`) without `PacketFilter`/`/acl/preview` confirmation report `unverified` instead of faking `pass`. Drift reports `drift`.

## `tailmesh doctor` Checks & Exit Codes

`doctor` runs checks against a shared `local.Client.Status` snapshot with an overall timeout (default `15s`), capped at `5s` per check and `3s` per disco ping probe.

| Category | Check IDs | Behavior |
| --- | --- | --- |
| Daemon & Control Plane | `daemon.localapi`, `daemon.version`, `daemon.health` | Checks socket reachability, `BackendState`, urgent/available client updates, and plain-English `Status.Health` warnings |
| Auth & Key Expiry | `expiry.self`, `expiry.peers` | Flags expired keys (`FAIL`) and keys expiring within 14 days (`WARN`) for self and active/online/tagged peers |
| DERP Relay & NAT Traversal | `derp.map`, `derp.ratio` | Verifies DERP map and home region selection; warns when active peers rely on DERP |
| MagicDNS & Split DNS | `dns.config`, `dns.tailnet_lookup`, `dns.external_lookup`, `dns.linux_resolv` | Checks MagicDNS / `--accept-dns`, queries a tailnet name via LocalAPI, resolves `controlplane.tailscale.com`, and inspects `/etc/resolv.conf` on Linux |
| Host Routing & Performance | `routing.ip_forwarding`, `routing.udp_gro`, `routing.accept_routes`, `routing.exit_node` | Checks forwarding for advertised routes, Linux UDP GRO forwarding, Linux `--accept-routes` conflicts, and selected exit node health |
| Active Packet Probes | `ping.probe` / `ping.<peer>` | Skipped unless `--ping` (up to 5 online peers) or `--peer <name>` is passed |
| Serve & Funnel Exposure | `exposure.funnel`, `exposure.serve` | Warns on active internet-facing Funnel endpoints; summarizes tailnet-only Serve endpoints |
| Clock Skew | `clock.skew` | `HEAD` request to `--clock-url` (or `ControlURL` / default control plane); `WARN` at `>30s`, `FAIL` at `>5m`, `SKIP` when unreachable |
| Policy Assertions | `policy.assertions` / `isolation:<id>` | Runs only when `--policy-file`, `--isolation-file`, or Cloud API auth is configured; maps `pass`->`OK`, `fail`->`FAIL`, `drift`/`unverified`->`WARN` |

Exit codes (`doctor.ExitCode`):

- `0`: all checks are `OK` or `SKIP`
- `1`: one or more `WARN`, zero `FAIL`
- `2`: one or more `FAIL` (also used for CLI flag, config file, or output formatting errors)

## Redaction Behavior

- `tailmesh doctor --redact` scrubs hostnames (`node-N`), tailnet domains (`<tailnet>.ts.net`), emails (`user-N@example.test`), auth URLs (`https://login.tailscale.com/a/<redacted-auth>`), Tailscale IPs (`100.64.0.x` / `fd7a:115c:a1e0::x`), and public IPs (`203.0.113.x` / `2001:db8::x`), while preserving `100.100.100.100`, loopback/link-local/unspecified, and RFC1918 private LAN addresses so subnet-router diagnostics stay legible.
- `tailmesh serve --redact` (or `?redact=1` on API/SSE routes) deterministically redacts snapshots via `internal/redact`, replacing hostnames (`node-NN`), tailnet domain (`example.ts.net`), emails (`user-N@example.test`), DERP codes (`derp-NN`), services (`svc:service-NN`), Tailscale IPs (`100.64.x.x` / `fd7a:115c:a1e0::x`), RFC1918 IPs/CIDRs (`10.255.x.x`), and public IPs (`203.0.113.x` / `2001:db8::x`).
