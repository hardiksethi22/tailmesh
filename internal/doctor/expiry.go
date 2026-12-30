package doctor

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"tailscale.com/ipn/ipnstate"
)

const keyExpiryWarnWindow = 14 * 24 * time.Hour

func runExpiryChecks(st *ipnstate.Status, stErr error, probe SysProbe) []CheckResult {
	if stErr != nil || st == nil {
		return []CheckResult{{
			ID:       "expiry.self",
			Category: CategoryExpiry,
			Status:   StatusSKIP,
			Summary:  "Key expiry checks skipped (LocalAPI unavailable)",
		}}
	}

	now := probe.Now()
	var results []CheckResult

	// Self node key expiry.
	selfStart := probe.Now()
	selfRes := CheckResult{
		ID:       "expiry.self",
		Category: CategoryExpiry,
		DocURL:   "https://tailscale.com/kb/1028/key-expiry",
	}
	if st.Self == nil {
		selfRes.Status = StatusSKIP
		selfRes.Summary = "Self node status unavailable"
	} else {
		switch {
		case st.Self.Expired || (st.Self.KeyExpiry != nil && !st.Self.KeyExpiry.After(now)):
			selfRes.Status = StatusFAIL
			selfRes.Summary = "This node's key has expired"
			if st.Self.KeyExpiry != nil {
				selfRes.Detail = fmt.Sprintf("Expired on %s (%s ago).", st.Self.KeyExpiry.UTC().Format(time.RFC3339), formatAge(now.Sub(*st.Self.KeyExpiry)))
			}
			selfRes.FixCommand = "tailscale up --force-reauth"
		case st.Self.KeyExpiry != nil && st.Self.KeyExpiry.Sub(now) <= keyExpiryWarnWindow:
			remaining := st.Self.KeyExpiry.Sub(now)
			selfRes.Status = StatusWARN
			selfRes.Summary = fmt.Sprintf("This node's key expires in %s", formatAge(remaining))
			selfRes.Detail = fmt.Sprintf("Expires on %s. Re-authenticate or disable key expiry in the admin console.", st.Self.KeyExpiry.UTC().Format(time.RFC3339))
			selfRes.FixCommand = "tailscale up --force-reauth"
		case st.Self.KeyExpiry == nil:
			selfRes.Status = StatusOK
			selfRes.Summary = "This node's key expiry is disabled"
		default:
			remaining := st.Self.KeyExpiry.Sub(now)
			selfRes.Status = StatusOK
			selfRes.Summary = fmt.Sprintf("This node's key expires in %s", formatAge(remaining))
			selfRes.Detail = fmt.Sprintf("Expires on %s.", st.Self.KeyExpiry.UTC().Format(time.RFC3339))
		}
	}
	selfRes.Duration = probe.Now().Sub(selfStart)
	results = append(results, selfRes)

	// Active or tagged peers expiring within 14 days (or already expired).
	peerStart := probe.Now()
	var expiredLines []string
	var expiringLines []string
	checkedPeers := 0

	var peers []*ipnstate.PeerStatus
	for _, p := range st.Peer {
		if p == nil || p.ShareeNode {
			continue
		}
		if !(p.Active || p.Online || p.IsTagged()) {
			continue
		}
		peers = append(peers, p)
	}
	sort.Slice(peers, func(i, j int) bool {
		return peerLabel(peers[i]) < peerLabel(peers[j])
	})

	for _, p := range peers {
		checkedPeers++
		name := peerLabel(p)
		role := "active"
		if p.IsTagged() {
			role = "tagged"
		} else if !p.Active && p.Online {
			role = "online"
		}
		if p.Expired || (p.KeyExpiry != nil && !p.KeyExpiry.After(now)) {
			when := "expired"
			if p.KeyExpiry != nil {
				when = fmt.Sprintf("expired %s ago (%s)", formatAge(now.Sub(*p.KeyExpiry)), p.KeyExpiry.UTC().Format("2006-01-02"))
			}
			expiredLines = append(expiredLines, fmt.Sprintf("- %s (%s): %s", name, role, when))
			continue
		}
		if p.KeyExpiry != nil && p.KeyExpiry.Sub(now) <= keyExpiryWarnWindow {
			expiringLines = append(expiringLines, fmt.Sprintf("- %s (%s): expires in %s (%s)", name, role, formatAge(p.KeyExpiry.Sub(now)), p.KeyExpiry.UTC().Format("2006-01-02")))
		}
	}

	peerRes := CheckResult{
		ID:       "expiry.peers",
		Category: CategoryExpiry,
		DocURL:   "https://tailscale.com/kb/1028/key-expiry",
		Duration: probe.Now().Sub(peerStart),
	}
	switch {
	case len(expiredLines) > 0:
		peerRes.Status = StatusFAIL
		peerRes.Summary = fmt.Sprintf("%d active/tagged peer(s) have expired keys", len(expiredLines))
		if len(expiringLines) > 0 {
			peerRes.Summary += fmt.Sprintf(" and %d expiring within 14d", len(expiringLines))
		}
		peerRes.Detail = strings.Join(append(expiredLines, expiringLines...), "\n")
		peerRes.FixCommand = "tailscale up --force-reauth  # run on affected peer(s), or disable expiry in admin console"
	case len(expiringLines) > 0:
		peerRes.Status = StatusWARN
		peerRes.Summary = fmt.Sprintf("%d active/tagged peer(s) expiring within 14 days", len(expiringLines))
		peerRes.Detail = strings.Join(expiringLines, "\n")
		peerRes.FixCommand = "tailscale up --force-reauth  # run on affected peer(s), or disable expiry in admin console"
	case checkedPeers == 0:
		peerRes.Status = StatusSKIP
		peerRes.Summary = "No active or tagged peers to inspect for key expiry"
	default:
		peerRes.Status = StatusOK
		peerRes.Summary = fmt.Sprintf("All %d active/tagged peer(s) have healthy key expiry", checkedPeers)
	}
	results = append(results, peerRes)

	return results
}

func formatAge(d time.Duration) string {
	if d < 0 {
		d = -d
	}
	if d >= 24*time.Hour {
		days := int(d / (24 * time.Hour))
		return fmt.Sprintf("%dd", days)
	}
	if d >= time.Hour {
		return fmt.Sprintf("%dh", int(d/time.Hour))
	}
	if d >= time.Minute {
		return fmt.Sprintf("%dm", int(d/time.Minute))
	}
	return fmt.Sprintf("%ds", int(d/time.Second))
}
