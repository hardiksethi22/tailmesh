package doctor

import (
	"context"
	"fmt"
	"strings"

	"tailscale.com/client/local"
	"tailscale.com/ipn/ipnstate"
)

func runDaemonChecks(ctx context.Context, client LocalClient, st *ipnstate.Status, stErr error, probe SysProbe) []CheckResult {
	var results []CheckResult

	// 1. LocalAPI reachability and BackendState.
	start := probe.Now()
	if stErr != nil || st == nil {
		msg := "LocalAPI unreachable"
		detail := "Could not query tailscaled status."
		fix := "sudo systemctl status tailscaled"
		if stErr != nil {
			detail = stErr.Error()
			if local.IsAccessDeniedError(stErr) {
				msg = "LocalAPI access denied"
				fix = "sudo tailmesh doctor"
			} else if strings.Contains(strings.ToLower(stErr.Error()), "no such file") ||
				strings.Contains(strings.ToLower(stErr.Error()), "connection refused") {
				msg = "tailscaled is not running or socket is unreachable"
				fix = "sudo systemctl start tailscaled"
			}
		}
		results = append(results, CheckResult{
			ID:         "daemon.localapi",
			Category:   CategoryDaemon,
			Status:     StatusFAIL,
			Summary:    msg,
			Detail:     detail,
			FixCommand: fix,
			DocURL:     "https://tailscale.com/kb/1069/uninstall",
			Duration:   probe.Now().Sub(start),
		})
		results = append(results, CheckResult{
			ID:       "daemon.version",
			Category: CategoryDaemon,
			Status:   StatusSKIP,
			Summary:  "Client version check skipped (LocalAPI unavailable)",
		})
		results = append(results, CheckResult{
			ID:       "daemon.health",
			Category: CategoryDaemon,
			Status:   StatusSKIP,
			Summary:  "Daemon health warnings skipped (LocalAPI unavailable)",
		})
		return results
	}

	stateRes := CheckResult{
		ID:       "daemon.localapi",
		Category: CategoryDaemon,
		Duration: probe.Now().Sub(start),
	}
	switch st.BackendState {
	case "Running":
		stateRes.Status = StatusOK
		stateRes.Summary = fmt.Sprintf("LocalAPI reachable, BackendState=%s", st.BackendState)
		if st.Version != "" {
			stateRes.Detail = fmt.Sprintf("Tailscale version: %s, TUN: %v", st.Version, st.TUN)
		}
	case "NeedsLogin", "NeedsMachineAuth":
		stateRes.Status = StatusFAIL
		stateRes.Summary = fmt.Sprintf("Node requires authentication (BackendState=%s)", st.BackendState)
		if st.AuthURL != "" {
			stateRes.Detail = fmt.Sprintf("Auth URL: %s", st.AuthURL)
		}
		stateRes.FixCommand = "tailscale up"
		stateRes.DocURL = "https://tailscale.com/kb/1080/cli#up"
	case "Stopped":
		stateRes.Status = StatusFAIL
		stateRes.Summary = "Tailscale daemon is stopped (BackendState=Stopped)"
		stateRes.FixCommand = "tailscale up"
		stateRes.DocURL = "https://tailscale.com/kb/1080/cli#up"
	case "Starting", "NoState":
		stateRes.Status = StatusWARN
		stateRes.Summary = fmt.Sprintf("Tailscale daemon is not ready (BackendState=%s)", st.BackendState)
		stateRes.Detail = "Daemon is still initializing or waiting on control plane state."
		stateRes.FixCommand = "tailscale status"
	default:
		stateRes.Status = StatusWARN
		stateRes.Summary = fmt.Sprintf("Unexpected BackendState=%s", st.BackendState)
		stateRes.FixCommand = "tailscale status"
	}
	results = append(results, stateRes)

	// 2. Client version hygiene.
	vStart := probe.Now()
	cv := st.ClientVersion
	if cv == nil {
		uCtx, cancel := withSubTimeout(ctx, perCheckMaxTimeout)
		if fetched, err := client.CheckUpdate(uCtx); err == nil {
			cv = fetched
		}
		cancel()
	}
	verRes := CheckResult{
		ID:       "daemon.version",
		Category: CategoryDaemon,
		Duration: probe.Now().Sub(vStart),
	}
	switch {
	case cv == nil:
		verRes.Status = StatusSKIP
		verRes.Summary = "Update status unavailable from daemon"
		if st.Version != "" {
			verRes.Detail = fmt.Sprintf("Running version: %s", st.Version)
		}
	case cv.UrgentSecurityUpdate:
		verRes.Status = StatusFAIL
		verRes.Summary = fmt.Sprintf("Urgent security update available (%s -> %s)", st.Version, cv.LatestVersion)
		verRes.Detail = strings.TrimSpace(cv.NotifyText)
		verRes.FixCommand = "tailscale update"
		verRes.DocURL = "https://tailscale.com/download"
	case !cv.RunningLatest && cv.LatestVersion != "":
		verRes.Status = StatusWARN
		verRes.Summary = fmt.Sprintf("Tailscale update available (%s -> %s)", st.Version, cv.LatestVersion)
		verRes.Detail = strings.TrimSpace(cv.NotifyText)
		verRes.FixCommand = "tailscale update"
		verRes.DocURL = "https://tailscale.com/download"
	case cv.RunningLatest:
		verRes.Status = StatusOK
		if st.Version != "" {
			verRes.Summary = fmt.Sprintf("Client version is up to date (%s)", st.Version)
		} else {
			verRes.Summary = "Client version is up to date"
		}
	default:
		verRes.Status = StatusSKIP
		verRes.Summary = "Client version check returned no version details"
	}
	results = append(results, verRes)

	// 3. Plain-English rendering of Status.Health warnings.
	hStart := probe.Now()
	healthRes := CheckResult{
		ID:       "daemon.health",
		Category: CategoryDaemon,
		Duration: probe.Now().Sub(hStart),
	}
	if len(st.Health) == 0 {
		healthRes.Status = StatusOK
		healthRes.Summary = "No daemon health warnings"
	} else {
		healthRes.Status = StatusWARN
		healthRes.Summary = fmt.Sprintf("%d daemon health warning(s) reported", len(st.Health))
		var lines []string
		for _, w := range st.Health {
			lines = append(lines, explainHealthWarning(w))
		}
		healthRes.Detail = strings.Join(lines, "\n")
		healthRes.FixCommand = "tailscale status"
		healthRes.DocURL = "https://tailscale.com/kb/1023/troubleshooting"
	}
	results = append(results, healthRes)

	return results
}

func explainHealthWarning(raw string) string {
	lower := strings.ToLower(raw)
	switch {
	case strings.Contains(lower, "unable to connect to the tailscale coordination server"),
		strings.Contains(lower, "not connected to control"),
		strings.Contains(lower, "control server"):
		return fmt.Sprintf("- Control plane unreachable: check outbound HTTPS (TCP 443), DNS, or proxy settings. (%s)", raw)
	case strings.Contains(lower, "dns"):
		return fmt.Sprintf("- DNS subsystem issue: check --accept-dns and host resolver configuration. (%s)", raw)
	case strings.Contains(lower, "derp"), strings.Contains(lower, "relay"), strings.Contains(lower, "home"):
		return fmt.Sprintf("- Relay/DERP connectivity degraded: verify outbound TCP 443 and UDP 3478 (STUN). (%s)", raw)
	case strings.Contains(lower, "ip forwarding"), strings.Contains(lower, "ip_forward"):
		return fmt.Sprintf("- IP forwarding misconfigured: subnet routing or exit node traffic may drop. (%s)", raw)
	case strings.Contains(lower, "udp gro"), strings.Contains(lower, "gro forwarding"):
		return fmt.Sprintf("- UDP GRO forwarding suboptimal: Linux forwarding throughput may be reduced. (%s)", raw)
	case strings.Contains(lower, "key"), strings.Contains(lower, "expir"):
		return fmt.Sprintf("- Node authentication key warning: re-authenticate or update key expiry policy. (%s)", raw)
	case strings.Contains(lower, "exit node"):
		return fmt.Sprintf("- Exit node warning: verify the selected exit node is online and reachable. (%s)", raw)
	case strings.Contains(lower, "update"):
		return fmt.Sprintf("- Client update notice: upgrade Tailscale to stay current. (%s)", raw)
	default:
		return fmt.Sprintf("- %s", raw)
	}
}
