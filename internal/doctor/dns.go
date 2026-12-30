package doctor

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"tailscale.com/client/local"
	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
)

const externalLookupDomain = "controlplane.tailscale.com"

func runDNSChecks(ctx context.Context, client LocalClient, st *ipnstate.Status, stErr error, prefs *ipn.Prefs, probe SysProbe) []CheckResult {
	var results []CheckResult

	var dnsCfg *tailcfg.DNSConfig
	var osCfg *apitype.DNSOSConfig
	if stErr == nil && st != nil {
		dCtx, cancel := withSubTimeout(ctx, perCheckMaxTimeout)
		dnsCfg, _ = client.DNSConfig(dCtx)
		cancel()

		oCtx, oCancel := withSubTimeout(ctx, perCheckMaxTimeout)
		osCfg, _ = client.GetDNSOSConfig(oCtx)
		oCancel()
	}

	// 1. MagicDNS & Split DNS config check.
	cfgStart := probe.Now()
	cfgRes := CheckResult{
		ID:       "dns.config",
		Category: CategoryDNS,
		DocURL:   "https://tailscale.com/kb/1081/magicdns",
	}
	magicEnabled := false
	suffix := ""
	selfDNS := ""
	if stErr != nil || st == nil {
		cfgRes.Status = StatusSKIP
		cfgRes.Summary = "MagicDNS config check skipped (LocalAPI unavailable)"
	} else if st.CurrentTailnet == nil {
		cfgRes.Status = StatusSKIP
		cfgRes.Summary = "MagicDNS config check skipped (not connected to a tailnet)"
	} else {
		magicEnabled = st.CurrentTailnet.MagicDNSEnabled
		suffix = strings.TrimSuffix(st.CurrentTailnet.MagicDNSSuffix, ".")
		if st.Self != nil {
			selfDNS = st.Self.DNSName
		}
		splitCount := 0
		if dnsCfg != nil {
			splitCount = len(dnsCfg.Routes)
		}
		switch {
		case !magicEnabled:
			cfgRes.Status = StatusWARN
			cfgRes.Summary = "MagicDNS is disabled on this tailnet"
			cfgRes.Detail = fmt.Sprintf("MagicDNSSuffix=%q, split DNS routes=%d", suffix, splitCount)
			cfgRes.DocURL = "https://tailscale.com/kb/1081/magicdns"
		case prefs != nil && !prefs.CorpDNS:
			cfgRes.Status = StatusWARN
			cfgRes.Summary = "MagicDNS enabled on tailnet, but --accept-dns is disabled locally"
			cfgRes.Detail = fmt.Sprintf("Suffix=%s, Self.DNSName=%s, split DNS routes=%d", suffix, selfDNS, splitCount)
			cfgRes.FixCommand = "tailscale set --accept-dns=true"
		case suffix == "":
			cfgRes.Status = StatusWARN
			cfgRes.Summary = "MagicDNS enabled but tailnet suffix is empty"
		default:
			cfgRes.Status = StatusOK
			cfgRes.Summary = fmt.Sprintf("MagicDNS active (%s, split routes=%d)", suffix, splitCount)
			if selfDNS != "" {
				cfgRes.Detail = fmt.Sprintf("Self.DNSName: %s", selfDNS)
			}
		}
	}
	cfgRes.Duration = probe.Now().Sub(cfgStart)
	results = append(results, cfgRes)

	// 2. Tailnet peer lookup via LocalAPI QueryDNS.
	tnStart := probe.Now()
	tnRes := CheckResult{
		ID:       "dns.tailnet_lookup",
		Category: CategoryDNS,
		DocURL:   "https://tailscale.com/kb/1081/magicdns",
	}
	target := pickTailnetDNSName(st)
	switch {
	case stErr != nil || st == nil:
		tnRes.Status = StatusSKIP
		tnRes.Summary = "Tailnet DNS lookup skipped (LocalAPI unavailable)"
	case !magicEnabled || (prefs != nil && !prefs.CorpDNS):
		tnRes.Status = StatusSKIP
		tnRes.Summary = "Tailnet DNS lookup skipped (MagicDNS or --accept-dns disabled)"
	case target == "":
		tnRes.Status = StatusSKIP
		tnRes.Summary = "No tailnet DNS name available to query"
	default:
		qCtx, cancel := withSubTimeout(ctx, perCheckMaxTimeout)
		raw, resolvers, err := client.QueryDNS(qCtx, target, "A")
		cancel()
		switch {
		case err != nil && local.IsAccessDeniedError(err):
			tnRes.Status = StatusWARN
			tnRes.Summary = fmt.Sprintf("Tailnet DNS lookup permission denied for %s", target)
			tnRes.Detail = err.Error()
		case err != nil:
			tnRes.Status = StatusFAIL
			tnRes.Summary = fmt.Sprintf("Tailnet DNS lookup failed for %s", target)
			tnRes.Detail = err.Error()
			tnRes.FixCommand = "tailscale dns status"
		case len(raw) == 0:
			tnRes.Status = StatusWARN
			tnRes.Summary = fmt.Sprintf("Tailnet DNS lookup returned empty response for %s", target)
			tnRes.FixCommand = "tailscale dns status"
		default:
			tnRes.Status = StatusOK
			var rAddrs []string
			for _, r := range resolvers {
				if r != nil && r.Addr != "" {
					rAddrs = append(rAddrs, r.Addr)
				}
			}
			tnRes.Summary = fmt.Sprintf("Tailnet DNS lookup succeeded for %s", target)
			if len(rAddrs) > 0 {
				tnRes.Detail = fmt.Sprintf("Resolvers: %s (%d bytes)", strings.Join(rAddrs, ", "), len(raw))
			}
		}
	}
	tnRes.Duration = probe.Now().Sub(tnStart)
	results = append(results, tnRes)

	// 3. External DNS resolution check.
	extStart := probe.Now()
	eCtx, eCancel := withSubTimeout(ctx, perCheckMaxTimeout)
	addrs, extErr := probe.LookupHost(eCtx, externalLookupDomain)
	eCancel()
	extRes := CheckResult{
		ID:       "dns.external_lookup",
		Category: CategoryDNS,
		Duration: probe.Now().Sub(extStart),
	}
	switch {
	case extErr != nil:
		extRes.Status = StatusFAIL
		extRes.Summary = fmt.Sprintf("External DNS lookup failed for %s", externalLookupDomain)
		extRes.Detail = extErr.Error()
		extRes.FixCommand = "tailscale dns status"
		extRes.DocURL = "https://tailscale.com/kb/1235/resolv-conf"
	case len(addrs) == 0:
		extRes.Status = StatusWARN
		extRes.Summary = fmt.Sprintf("External DNS lookup returned no addresses for %s", externalLookupDomain)
	default:
		extRes.Status = StatusOK
		extRes.Summary = fmt.Sprintf("External DNS lookup succeeded for %s (%d address(es))", externalLookupDomain, len(addrs))
	}
	results = append(results, extRes)

	// 4. Linux systemd-resolved / /etc/resolv.conf conflict check (read-only).
	linStart := probe.Now()
	linRes := CheckResult{
		ID:       "dns.linux_resolv",
		Category: CategoryDNS,
		DocURL:   "https://tailscale.com/kb/1235/resolv-conf",
	}
	if probe.GOOS() != "linux" {
		linRes.Status = StatusSKIP
		linRes.Summary = fmt.Sprintf("Linux resolv.conf inspection skipped on %s", probe.GOOS())
	} else {
		data, err := probe.ReadFile("/etc/resolv.conf")
		if err != nil {
			linRes.Status = StatusSKIP
			linRes.Summary = "Could not read /etc/resolv.conf"
			linRes.Detail = err.Error()
		} else {
			content := string(data)
			hasMagic := containsNameserver(content, "100.100.100.100")
			hasStub := containsNameserver(content, "127.0.0.53")
			acceptDNS := prefs != nil && prefs.CorpDNS

			switch {
			case hasMagic && hasStub:
				linRes.Status = StatusWARN
				linRes.Summary = "/etc/resolv.conf lists both 100.100.100.100 and systemd-resolved stub 127.0.0.53"
				linRes.Detail = "Mixed resolver management can cause slow or inconsistent MagicDNS lookups."
				linRes.FixCommand = "tailscale dns status"
			case acceptDNS && magicEnabled && !hasMagic && !hasStub:
				linRes.Status = StatusWARN
				linRes.Summary = "--accept-dns is enabled, but /etc/resolv.conf lacks 100.100.100.100 and 127.0.0.53"
				linRes.Detail = "DHCP, NetworkManager, or resolvconf may be overwriting Tailscale DNS settings."
				linRes.FixCommand = "tailscale dns status"
			case hasStub && acceptDNS && magicEnabled && osCfg != nil && suffix != "" && !containsDomain(osCfg.SearchDomains, suffix) && !containsDomain(osCfg.MatchDomains, suffix):
				linRes.Status = StatusWARN
				linRes.Summary = "systemd-resolved stub detected without tailnet MagicDNS suffix in OS DNS config"
				linRes.Detail = fmt.Sprintf("Expected %s in search/match domains; check systemd-resolved integration.", suffix)
				linRes.FixCommand = "resolvectl status"
			case hasMagic:
				linRes.Status = StatusOK
				linRes.Summary = "/etc/resolv.conf points to MagicDNS (100.100.100.100)"
			case hasStub:
				linRes.Status = StatusOK
				linRes.Summary = "/etc/resolv.conf uses systemd-resolved stub (127.0.0.53)"
			default:
				linRes.Status = StatusOK
				linRes.Summary = "/etc/resolv.conf has no obvious Tailscale conflict"
			}
		}
	}
	linRes.Duration = probe.Now().Sub(linStart)
	results = append(results, linRes)

	return results
}

func pickTailnetDNSName(st *ipnstate.Status) string {
	if st == nil {
		return ""
	}
	var candidates []string
	for _, p := range st.Peer {
		if p == nil || p.ShareeNode || !p.Online || p.DNSName == "" {
			continue
		}
		name := p.DNSName
		if !strings.HasSuffix(name, ".") {
			name += "."
		}
		candidates = append(candidates, name)
	}
	if len(candidates) > 0 {
		sort.Strings(candidates)
		return candidates[0]
	}
	if st.Self != nil && st.Self.DNSName != "" {
		name := st.Self.DNSName
		if !strings.HasSuffix(name, ".") {
			name += "."
		}
		return name
	}
	return ""
}

func containsNameserver(resolvConf, ip string) bool {
	for _, line := range strings.Split(resolvConf, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "nameserver" && fields[1] == ip {
			return true
		}
	}
	return false
}

func containsDomain(domains []string, target string) bool {
	target = strings.ToLower(strings.TrimSuffix(target, "."))
	for _, d := range domains {
		if strings.ToLower(strings.TrimSuffix(d, ".")) == target {
			return true
		}
	}
	return false
}
