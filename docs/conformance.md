# Policy Evaluator Conformance & Differential Testing

`tailmesh` evaluates Tailscale HuJSON policies locally so users can inspect reachability without handing over write credentials. Because a local evaluator must never report a fake green check or false `allowed`, every construct that is not faithfully modeled must degrade to `unverified`.

## Release-Blocking Invariant

When comparing local evaluation against Tailscale's `/acl/preview`:

- **False `allowed`** (local says `full` or `scoped`, `/acl/preview` denies) is **release blocking** (`compareCellWithPreview` fails the test immediately).
- **`unverified`** is counted separately and is **never** counted as `agreed` or `denied`.

## Recorded Fixture Results (Offline CI)

Command:

```bash
go test -v -run 'TestDifferentialAgainstRecordedACLPreviewFixtures' ./internal/policy/
```

Fixtures covered (`internal/policy/differential_test.go`, 7 cases):

- `agreed`: **3** (`basic_acl_tcp_443_allowed`, `implicit_default_deny`, `app_only_grant_confers_no_l3_access`)
- `disagreed`: **0**
- `unverified`: **4** (`via_grant_stays_unverified`, `posture_grant_stays_unverified`, `ipset_stays_unverified`, `unmodeled_protocol_sctp_stays_unverified`)
- `false_allow`: **0**

> These are offline recorded contract fixtures, **not** live Tailscale control-plane responses.

## Live `/acl/preview` Differential Test (Not Yet Run)

No live test tailnet credentials were available when this harness was added, so live control-plane counts are intentionally left blank rather than estimated. To run it against a dedicated test tailnet with a read-only API key or OAuth client:

```bash
TAILMESH_DIFF_POLICY_FILE=/path/to/test-policy.hujson \
TS_TAILNET=- \
TS_API_KEY=tskey-api-readonly-... \
go test -v -run TestLiveDifferentialAgainstACLPreview ./internal/policy/
```

It skips cleanly in CI when those variables are unset. Record the printed `agreed`, `disagreed`, `unverified`, and `false_allow` counts (plus tailnet size and Tailscale version) in this file when executed.

## Supported vs. Unmodeled Constructs

### Modeled Locally

- `groups` (including nested groups with cycle protection)
- `hosts` (IPv4, IPv6, CIDR aliases)
- `acls` (`accept`, `*`, `tcp`/`6`, `udp`/`17`, `icmp`/`icmpv4`/`icmpv6`/`1`/`58`, port ranges, bracketed IPv6)
- `grants` (`ip` port/proto selectors; app-only grants confer zero L3/L4 access)
- Selectors: `*`, `autogroup:internet` (not peer-to-peer), `autogroup:tagged`, `autogroup:member`, `autogroup:self`, `tag:*`, `group:*`, user emails, IP/CIDR, hostname/NodeID

### Unmodeled (Must Yield `unverified` When Referenced)

| Construct | Current Behavior |
| --- | --- |
| `ipset:` / `ipsets` | Fixed to emit `unverified` (previously silently missed and returned `denied`). |
| `via` | Emits `unverified` (grant routing via app connector/router is not simulated). |
| `srcPosture` / `defaultSrcPosture` | Emits `unverified` (runtime device posture attributes are not evaluated locally; explicit `srcPosture: []` opts out of `defaultSrcPosture`). |
| `autogroup:admin` | Inferred membership is unavailable locally; emits `unverified`. |
| Unknown `autogroup:*`, `svc:*`, `cap:*` | Emits `unverified`. |
| Non-TCP/UDP/ICMP protocols (e.g. `sctp`, `gre`/`47`) | Emits `unverified`. |
| Invalid port specs / multi-colon grant `ip` tokens | Emits `unverified`. |

### Parsed Only (Not Evaluated Into Reachability Matrix)

- `ssh` rules
- `tests` assertions
- `autoApprovers`
- `nodeAttrs`
- `postures` rule bodies

## Known Caveats (Tracked Separately)

1. **`equivalentPortToken` bare ports** (`internal/policy/packetfilter.go`): treats bare `"443"` as matching either `tcp:443` or `udp:443`, which can mask TCP vs. UDP protocol drift in `PacketFilter` comparisons.
2. **Mixed unconditional + conditional rules** (`internal/policy/evaluate.go`): when a peer pair matches both an unconditional scoped rule (e.g. `:443`) and a conditional rule (`via`/`srcPosture`), the cell currently drops the unconditional port list and reports `unknown`/`unverified`.
3. **Production `/acl/preview` sampling** (`internal/collector/collector.go`): live collection queries `PreviewTypeUser` only (capped at 5 non-tagged users); tagged peers are not cross-checked via `PreviewTypeIPPort` in production today.
