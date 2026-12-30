package doctor

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
)

func runDERPChecks(ctx context.Context, client LocalClient, st *ipnstate.Status, stErr error, probe SysProbe) []CheckResult {
	if stErr != nil || st == nil {
		return []CheckResult{{
			ID:       "derp.map",
			Category: CategoryDERP,
			Status:   StatusSKIP,
			Summary:  "DERP checks skipped (LocalAPI unavailable)",
		}}
	}

	var results []CheckResult

	// 1. DERP map, preferred home region, and health-reported reachability.
	mapStart := probe.Now()
	dCtx, cancel := withSubTimeout(ctx, perCheckMaxTimeout)
	derpMap, err := client.CurrentDERPMap(dCtx)
	cancel()

	mapRes := CheckResult{
		ID:       "derp.map",
		Category: CategoryDERP,
		DocURL:   "https://tailscale.com/kb/1232/derp-servers",
		Duration: probe.Now().Sub(mapStart),
	}

	homeCode := ""
	if st.Self != nil {
		homeCode = st.Self.Relay
	}
	derpHealthIssues := findDERPHealthIssues(st.Health)

	switch {
	case err != nil:
		mapRes.Status = StatusWARN
		mapRes.Summary = "Could not retrieve DERP map from LocalAPI"
		mapRes.Detail = err.Error()
	case derpMap == nil || len(derpMap.Regions) == 0:
		mapRes.Status = StatusFAIL
		mapRes.Summary = "DERP map is empty — no relay regions available"
		mapRes.Detail = "Check control plane connectivity and custom DERP map configuration."
		mapRes.FixCommand = "tailscale netcheck"
	case len(derpHealthIssues) > 0:
		mapRes.Status = StatusWARN
		mapRes.Summary = fmt.Sprintf("DERP reachability issue reported (%d warning(s))", len(derpHealthIssues))
		mapRes.Detail = strings.Join(derpHealthIssues, "\n") + "\nVerify outbound TCP 443 and UDP 3478 (STUN) are allowed."
		mapRes.FixCommand = "tailscale netcheck"
	case homeCode == "":
		mapRes.Status = StatusWARN
		mapRes.Summary = fmt.Sprintf("No home DERP region selected (%d regions in map)", len(derpMap.Regions))
		mapRes.Detail = "STUN/HTTPS DERP probes may be blocked by a firewall or captive portal."
		mapRes.FixCommand = "tailscale netcheck"
	default:
		region, customCount := findDERPRegionByCode(derpMap, homeCode)
		if region != nil {
			mapRes.Status = StatusOK
			mapRes.Summary = fmt.Sprintf("Home DERP region: %s (%s, id=%d, %d regions total)",
				region.RegionCode, region.RegionName, region.RegionID, len(derpMap.Regions))
			var details []string
			details = append(details, fmt.Sprintf("Home region nodes: %d", len(region.Nodes)))
			if customCount > 0 {
				details = append(details, fmt.Sprintf("Custom DERP regions (900+): %d (omitDefaultRegions=%v)", customCount, derpMap.OmitDefaultRegions))
			}
			mapRes.Detail = strings.Join(details, "; ")
		} else {
			mapRes.Status = StatusWARN
			mapRes.Summary = fmt.Sprintf("Home DERP region %q not found in current DERP map", homeCode)
			mapRes.FixCommand = "tailscale netcheck"
		}
	}
	results = append(results, mapRes)

	// 2. Active peer direct vs. DERP ratio.
	ratioStart := probe.Now()
	var activeCount, directCount, peerRelayCount, derpCount int
	var relayedPeers []string
	for _, p := range st.Peer {
		if p == nil || p.ShareeNode || !p.Active {
			continue
		}
		activeCount++
		switch {
		case p.CurAddr != "":
			directCount++
		case p.PeerRelay != "":
			peerRelayCount++
		case p.Relay != "":
			derpCount++
			relayedPeers = append(relayedPeers, fmt.Sprintf("%s (via %s)", peerLabel(p), p.Relay))
		default:
			derpCount++
			relayedPeers = append(relayedPeers, fmt.Sprintf("%s (via DERP)", peerLabel(p)))
		}
	}
	sort.Strings(relayedPeers)

	ratioRes := CheckResult{
		ID:       "derp.ratio",
		Category: CategoryDERP,
		DocURL:   "https://tailscale.com/kb/1181/firewalls",
		Duration: probe.Now().Sub(ratioStart),
	}
	switch {
	case activeCount == 0:
		ratioRes.Status = StatusSKIP
		ratioRes.Summary = "No active peer connections to measure direct vs. DERP ratio"
	case derpCount == 0:
		ratioRes.Status = StatusOK
		ratioRes.Summary = fmt.Sprintf("Active paths: %d/%d direct", directCount, activeCount)
		if peerRelayCount > 0 {
			ratioRes.Summary += fmt.Sprintf(", %d peer-relay", peerRelayCount)
		}
		ratioRes.Summary += ", 0 DERP"
	default:
		ratioRes.Status = StatusWARN
		ratioRes.Summary = fmt.Sprintf("Active paths: %d/%d direct, %d/%d relayed via DERP",
			directCount, activeCount, derpCount, activeCount)
		if peerRelayCount > 0 {
			ratioRes.Summary += fmt.Sprintf(", %d peer-relay", peerRelayCount)
		}
		ratioRes.Detail = fmt.Sprintf(
			"Relayed peers: %s\nPeers stuck on DERP are typically blocked by symmetric/hard NAT, double NAT, or firewalls blocking UDP 41641.",
			strings.Join(relayedPeers, ", "),
		)
		ratioRes.FixCommand = "tailscale netcheck"
	}
	results = append(results, ratioRes)

	return results
}

func findDERPRegionByCode(m *tailcfg.DERPMap, code string) (matched *tailcfg.DERPRegion, customCount int) {
	for id, r := range m.Regions {
		if r == nil {
			continue
		}
		if id >= 900 {
			customCount++
		}
		if strings.EqualFold(r.RegionCode, code) {
			matched = r
		}
	}
	return matched, customCount
}

func findDERPHealthIssues(health []string) []string {
	var issues []string
	for _, h := range health {
		lower := strings.ToLower(h)
		if strings.Contains(lower, "derp") || strings.Contains(lower, "stun") ||
			strings.Contains(lower, "relay") || strings.Contains(lower, "home-derp") {
			issues = append(issues, "- "+h)
		}
	}
	return issues
}
