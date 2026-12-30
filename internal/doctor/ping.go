package doctor

import (
	"context"
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
)

const maxAutoPingPeers = 5

func runPingChecks(ctx context.Context, client LocalClient, st *ipnstate.Status, stErr error, opts Options, probe SysProbe) []CheckResult {
	if !opts.Ping && opts.Peer == "" {
		return []CheckResult{{
			ID:       "ping.probe",
			Category: CategoryPing,
			Status:   StatusSKIP,
			Summary:  "Active packet probes skipped (pass --ping or --peer <name>)",
		}}
	}
	if stErr != nil || st == nil {
		return []CheckResult{{
			ID:       "ping.probe",
			Category: CategoryPing,
			Status:   StatusSKIP,
			Summary:  "Active packet probes skipped (LocalAPI unavailable)",
		}}
	}

	var targets []*ipnstate.PeerStatus
	if opts.Peer != "" {
		peer := findPeer(st, opts.Peer)
		if peer == nil {
			return []CheckResult{{
				ID:       "ping.probe",
				Category: CategoryPing,
				Status:   StatusFAIL,
				Summary:  fmt.Sprintf("Peer %q not found in tailnet status", opts.Peer),
				DocURL:   "https://tailscale.com/kb/1080/cli#ping",
			}}
		}
		targets = []*ipnstate.PeerStatus{peer}
	} else {
		for _, p := range st.Peer {
			if p == nil || p.ShareeNode || !p.Online || len(p.TailscaleIPs) == 0 {
				continue
			}
			targets = append(targets, p)
		}
		sort.Slice(targets, func(i, j int) bool {
			return peerLabel(targets[i]) < peerLabel(targets[j])
		})
		if len(targets) > maxAutoPingPeers {
			targets = targets[:maxAutoPingPeers]
		}
		if len(targets) == 0 {
			return []CheckResult{{
				ID:       "ping.probe",
				Category: CategoryPing,
				Status:   StatusSKIP,
				Summary:  "No online peers available to ping",
			}}
		}
	}

	var results []CheckResult
	for _, peer := range targets {
		name := peerLabel(peer)
		pStart := probe.Now()
		res := CheckResult{
			ID:       "ping." + sanitizeID(name),
			Category: CategoryPing,
			DocURL:   "https://tailscale.com/kb/1080/cli#ping",
		}
		if len(peer.TailscaleIPs) == 0 {
			res.Status = StatusFAIL
			res.Summary = fmt.Sprintf("Peer %s has no Tailscale IPs", name)
			res.Duration = probe.Now().Sub(pStart)
			results = append(results, res)
			continue
		}

		ip := preferredPingIP(peer.TailscaleIPs)
		pCtx, cancel := withSubTimeout(ctx, perPingMaxTimeout)
		pr, err := client.Ping(pCtx, ip, tailcfg.PingDisco)
		cancel()
		res.Duration = probe.Now().Sub(pStart)

		switch {
		case err != nil:
			res.Status = StatusFAIL
			res.Summary = fmt.Sprintf("Disco ping to %s (%s) failed", name, ip)
			res.Detail = err.Error()
			res.FixCommand = fmt.Sprintf("tailscale ping %s", ip)
		case pr == nil:
			res.Status = StatusFAIL
			res.Summary = fmt.Sprintf("Disco ping to %s (%s) returned empty result", name, ip)
		case pr.Err != "":
			res.Status = StatusFAIL
			res.Summary = fmt.Sprintf("Disco ping to %s (%s) returned error", name, ip)
			res.Detail = pr.Err
			res.FixCommand = fmt.Sprintf("tailscale ping %s", ip)
		case pr.Endpoint != "":
			res.Status = StatusOK
			res.Summary = fmt.Sprintf("Ping %s (%s): direct via %s in %.1fms", name, ip, pr.Endpoint, pr.LatencySeconds*1000)
		case pr.PeerRelay != "":
			res.Status = StatusOK
			res.Summary = fmt.Sprintf("Ping %s (%s): peer relay %s in %.1fms", name, ip, pr.PeerRelay, pr.LatencySeconds*1000)
		case pr.DERPRegionID != 0 || pr.DERPRegionCode != "":
			res.Status = StatusWARN
			code := pr.DERPRegionCode
			if code == "" {
				code = fmt.Sprintf("id=%d", pr.DERPRegionID)
			}
			res.Summary = fmt.Sprintf("Ping %s (%s): relayed via DERP(%s) in %.1fms", name, ip, code, pr.LatencySeconds*1000)
			res.Detail = "Direct UDP path was not established; check UDP 41641, symmetric NAT, or firewall rules."
			res.FixCommand = "tailscale netcheck"
		default:
			res.Status = StatusOK
			res.Summary = fmt.Sprintf("Ping %s (%s): reachable in %.1fms", name, ip, pr.LatencySeconds*1000)
		}
		results = append(results, res)
	}

	return results
}

func findPeer(st *ipnstate.Status, query string) *ipnstate.PeerStatus {
	q := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(query), "."))
	if q == "" || st == nil {
		return nil
	}
	var keys []string
	byKey := make(map[string]*ipnstate.PeerStatus)
	for _, p := range st.Peer {
		if p == nil || p.ShareeNode {
			continue
		}
		label := strings.ToLower(peerLabel(p))
		byKey[label] = p
		keys = append(keys, label)
	}
	sort.Strings(keys)
	for _, k := range keys {
		p := byKey[k]
		dnsFull := strings.ToLower(strings.TrimSuffix(p.DNSName, "."))
		dnsShort, _, _ := strings.Cut(dnsFull, ".")
		if strings.EqualFold(p.HostName, q) || dnsFull == q || dnsShort == q {
			return p
		}
		for _, ip := range p.TailscaleIPs {
			if ip.String() == q {
				return p
			}
		}
	}
	return nil
}

func preferredPingIP(ips []netip.Addr) netip.Addr {
	for _, ip := range ips {
		if ip.Is4() {
			return ip
		}
	}
	return ips[0]
}

func sanitizeID(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	if b.Len() == 0 {
		return "peer"
	}
	return b.String()
}
