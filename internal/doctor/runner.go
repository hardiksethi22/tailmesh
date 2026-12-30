package doctor

import (
	"context"
	"sort"
	"strings"
	"time"

	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
)

const maxTopFixes = 5

// ExitCode returns 0 when all checks are OK or SKIP, 1 for warnings only,
// and 2 when one or more checks report FAIL.
func ExitCode(r *Report) int {
	if r == nil {
		return 0
	}
	if r.Summary.FAIL > 0 {
		return 2
	}
	if r.Summary.WARN > 0 {
		return 1
	}
	return 0
}

// Run executes all diagnostic checks against client with bounded timeouts and
// returns a structured Report.
func Run(ctx context.Context, client LocalClient, opts Options) *Report {
	probe := opts.SysProbe
	if probe == nil {
		probe = DefaultSysProbe()
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	start := probe.Now()
	report := &Report{
		Timestamp: start,
	}

	if client == nil {
		report.Checks = append(report.Checks, CheckResult{
			ID:       "daemon.localapi",
			Category: CategoryDaemon,
			Status:   StatusFAIL,
			Summary:  "Tailscale LocalAPI client is nil",
		})
		finalizeReport(report, probe.Now().Sub(start), opts, nil, nil)
		return report
	}

	// Fetch status once so every check shares a consistent snapshot.
	stCtx, stCancel := withSubTimeout(runCtx, perCheckMaxTimeout)
	st, stErr := client.Status(stCtx)
	stCancel()

	var prefs *ipn.Prefs
	if stErr == nil && st != nil {
		pCtx, pCancel := withSubTimeout(runCtx, perCheckMaxTimeout)
		prefs, _ = client.GetPrefs(pCtx)
		pCancel()
	}

	report.Checks = append(report.Checks, runDaemonChecks(runCtx, client, st, stErr, probe)...)
	report.Checks = append(report.Checks, runExpiryChecks(st, stErr, probe)...)
	report.Checks = append(report.Checks, runDERPChecks(runCtx, client, st, stErr, probe)...)
	report.Checks = append(report.Checks, runDNSChecks(runCtx, client, st, stErr, prefs, probe)...)
	report.Checks = append(report.Checks, runRoutingChecks(runCtx, client, st, stErr, prefs, probe)...)
	report.Checks = append(report.Checks, runPingChecks(runCtx, client, st, stErr, opts, probe)...)

	exposureResults, serveCfg := runExposureChecks(runCtx, client, stErr, probe)
	report.Checks = append(report.Checks, exposureResults...)

	report.Checks = append(report.Checks, runClockCheck(runCtx, prefs, opts, probe))
	report.Checks = append(report.Checks, runPolicyChecks(runCtx, st, opts, probe)...)

	finalizeReport(report, probe.Now().Sub(start), opts, st, serveCfg)
	return report
}

func finalizeReport(report *Report, elapsed time.Duration, opts Options, st *ipnstate.Status, serveCfg *ipn.ServeConfig) {
	if elapsed < 0 {
		elapsed = 0
	}
	report.Duration = elapsed
	report.Summary = Summary{}
	for _, c := range report.Checks {
		switch c.Status {
		case StatusOK:
			report.Summary.OK++
		case StatusWARN:
			report.Summary.WARN++
		case StatusFAIL:
			report.Summary.FAIL++
		case StatusSKIP:
			report.Summary.SKIP++
		}
	}
	report.TopFixes = extractTopFixes(report.Checks)
	report.ExitCode = ExitCode(report)

	if opts.Redact {
		redactor := NewRedactor(st, serveCfg)
		redactor.RedactReport(report)
	}
}

func extractTopFixes(checks []CheckResult) []FixItem {
	var candidates []CheckResult
	for _, c := range checks {
		if (c.Status == StatusFAIL || c.Status == StatusWARN) && c.FixCommand != "" {
			candidates = append(candidates, c)
		}
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		return statusRank(candidates[i].Status) < statusRank(candidates[j].Status)
	})

	seen := make(map[string]bool)
	fixes := make([]FixItem, 0, maxTopFixes)
	for _, c := range candidates {
		if seen[c.FixCommand] {
			continue
		}
		seen[c.FixCommand] = true
		fixes = append(fixes, FixItem{
			CheckID:    c.ID,
			Status:     c.Status,
			Summary:    c.Summary,
			FixCommand: c.FixCommand,
			DocURL:     c.DocURL,
		})
		if len(fixes) >= maxTopFixes {
			break
		}
	}
	return fixes
}

func statusRank(s Status) int {
	switch s {
	case StatusFAIL:
		return 0
	case StatusWARN:
		return 1
	default:
		return 2
	}
}

func peerLabel(p *ipnstate.PeerStatus) string {
	if p == nil {
		return ""
	}
	if p.DNSName != "" {
		short, _, _ := strings.Cut(strings.TrimSuffix(p.DNSName, "."), ".")
		if short != "" {
			return short
		}
	}
	if p.HostName != "" {
		return p.HostName
	}
	if len(p.TailscaleIPs) > 0 {
		return p.TailscaleIPs[0].String()
	}
	return string(p.ID)
}
