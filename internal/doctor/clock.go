package doctor

import (
	"context"
	"fmt"
	"strings"
	"time"

	"tailscale.com/ipn"
)

const (
	clockSkewWarnThreshold = 30 * time.Second
	clockSkewFailThreshold = 5 * time.Minute
)

func runClockCheck(ctx context.Context, prefs *ipn.Prefs, opts Options, probe SysProbe) CheckResult {
	start := probe.Now()
	refURL := strings.TrimSpace(opts.ClockURL)
	if refURL == "" && prefs != nil && strings.HasPrefix(prefs.ControlURL, "http") {
		refURL = prefs.ControlURL
	}
	if refURL == "" {
		refURL = ipn.DefaultControlURL
	}

	cCtx, cancel := withSubTimeout(ctx, perCheckMaxTimeout)
	serverTime, err := probe.FetchServerTime(cCtx, refURL)
	cancel()

	res := CheckResult{
		ID:       "clock.skew",
		Category: CategoryClock,
		DocURL:   "https://tailscale.com/kb/1023/troubleshooting",
		Duration: probe.Now().Sub(start),
	}
	if err != nil {
		res.Status = StatusSKIP
		res.Summary = "Clock skew check skipped (reference endpoint unreachable)"
		res.Detail = fmt.Sprintf("URL: %s (%v)", refURL, err)
		return res
	}

	localTime := probe.Now()
	skew := localTime.Sub(serverTime)
	absSkew := skew.Abs()
	dir := "ahead of"
	if skew < 0 {
		dir = "behind"
	}

	switch {
	case absSkew > clockSkewFailThreshold:
		res.Status = StatusFAIL
		res.Summary = fmt.Sprintf("Severe clock skew: local clock is %s %s reference", absSkew.Round(time.Second), dir)
		res.Detail = "WireGuard handshakes and TLS validation fail reliably with multi-minute clock drift."
		res.FixCommand = "timedatectl status  # ensure NTP/chrony sync is active"
	case absSkew > clockSkewWarnThreshold:
		res.Status = StatusWARN
		res.Summary = fmt.Sprintf("Clock skew detected: local clock is %s %s reference (>30s)", absSkew.Round(time.Second), dir)
		res.Detail = "Clock drift over 30s can disrupt WireGuard sessions, key expiry checks, and TLS."
		res.FixCommand = "timedatectl status  # ensure NTP/chrony sync is active"
	default:
		res.Status = StatusOK
		res.Summary = fmt.Sprintf("Clock skew within tolerance (%s %s reference)", absSkew.Round(time.Second), dir)
	}
	return res
}
