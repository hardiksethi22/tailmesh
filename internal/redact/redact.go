// Package redact provides deterministic scrubbing of sensitive Tailnet identifiers
// (hostnames, Tailscale/RFC1918/public IPs, emails, tailnet domains, DERP codes,
// and Funnel/Serve public endpoints) while keeping redacted topology graphs valid.
package redact

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/hardiksethi22/tailmesh/internal/collector"
)

var (
	emailRe    = regexp.MustCompile(`\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b`)
	tsDomainRe = regexp.MustCompile(`(?i)\b(?:[a-z0-9](?:[a-z0-9\-]*[a-z0-9])?\.)+ts\.net\b`)
	derpCallRe = regexp.MustCompile(`(?i)\bDERP\(([a-z0-9\-]+)\)`)
	cidrRe     = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}/\d{1,2}\b`)
	ipv4Re     = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	ipv6Re     = regexp.MustCompile(`(?i)\b(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{1,4}\b|\bfd7a:115c:a1e0::[0-9a-f:]*\b`)
	tailnetTS  = netip.MustParsePrefix("100.64.0.0/10")
	tailnetV6  = netip.MustParsePrefix("fd7a:115c:a1e0::/48")
	rfc1918A   = netip.MustParsePrefix("10.0.0.0/8")
	rfc1918B   = netip.MustParsePrefix("172.16.0.0/12")
	rfc1918C   = netip.MustParsePrefix("192.168.0.0/16")
	loopback4  = netip.MustParsePrefix("127.0.0.0/8")
	testNet3   = netip.MustParsePrefix("203.0.113.0/24")
	privateOut = netip.MustParsePrefix("10.255.0.0/16")
	docV6      = netip.MustParsePrefix("2001:db8::/32")
)

// Redactor deterministically maps real identifiers to synthetic placeholders.
type Redactor struct {
	mu sync.Mutex

	hosts       map[string]string
	hostCount   int
	tsIPs       map[string]string
	tsIPCount   int
	tsIPv6Count int
	privIPs     map[string]string
	privCount   int
	pubIPs      map[string]string
	pubCount    int
	pubV6Count  int
	emails      map[string]string
	emailCount  int
	derps       map[string]string
	derpCount   int
	tailnets    map[string]bool
	services    map[string]string
	svcCount    int
	generated   map[string]bool
}

// New creates an empty deterministic Redactor.
func New() *Redactor {
	return &Redactor{
		hosts:     make(map[string]string),
		tsIPs:     make(map[string]string),
		privIPs:   make(map[string]string),
		pubIPs:    make(map[string]string),
		emails:    make(map[string]string),
		derps:     make(map[string]string),
		tailnets:  make(map[string]bool),
		services:  make(map[string]string),
		generated: make(map[string]bool),
	}
}

// RedactSnapshot returns a deep-cloned, deterministically redacted copy of s.
// The input snapshot is never modified.
func RedactSnapshot(s *collector.Snapshot) *collector.Snapshot {
	return New().RedactSnapshot(s)
}

// RedactSnapshot deep-clones s and scrubs all sensitive identifiers consistently.
func (r *Redactor) RedactSnapshot(s *collector.Snapshot) *collector.Snapshot {
	if s == nil {
		return nil
	}
	raw, err := json.Marshal(s)
	if err != nil {
		return nil
	}
	var out collector.Snapshot
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil
	}

	if out.TailnetName != "" {
		r.registerTailnet(out.TailnetName)
	}

	// Deterministic registration pass sorted by original peer ID.
	peerOrder := make([]collector.TailmeshPeer, len(out.Peers))
	copy(peerOrder, out.Peers)
	slices.SortFunc(peerOrder, func(a, b collector.TailmeshPeer) int {
		return strings.Compare(a.ID, b.ID)
	})

	idMap := make(map[string]string, len(peerOrder)*2)
	for _, p := range peerOrder {
		alias := r.Host(p.HostName)
		if p.ID != "" {
			idMap[p.ID] = alias
			r.registerHostAlias(p.ID, alias)
		}
		if p.NodeID != "" {
			idMap[p.NodeID] = alias
			r.registerHostAlias(p.NodeID, alias)
		}
		if p.DNSName != "" {
			if idx := strings.IndexByte(p.DNSName, '.'); idx > 0 {
				r.registerTailnet(p.DNSName[idx+1:])
			}
		}
		if p.TailscaleIP != "" {
			r.IP(p.TailscaleIP)
		}
		for _, ip := range p.TailscaleIPs {
			r.IP(ip)
		}
		if p.CurAddr != "" {
			r.Endpoint(p.CurAddr)
		}
		if p.Relay != "" {
			r.DERP(p.Relay)
		}
		if p.UserLogin != "" {
			r.Email(p.UserLogin)
		}
	}

	out.TailnetName = "example.ts.net"

	for i := range out.Peers {
		r.redactPeer(&out.Peers[i], idMap)
	}
	if out.Self != nil {
		r.redactPeer(out.Self, idMap)
	}

	zoneIDMap := make(map[string]string, len(out.SubnetZones))
	for i := range out.SubnetZones {
		z := &out.SubnetZones[i]
		origID := z.ID
		z.CIDR = r.CIDR(z.CIDR)
		if alias, ok := idMap[z.RouterPeerID]; ok {
			z.RouterPeerID = alias
		} else {
			z.RouterPeerID = r.Host(z.RouterPeerID)
		}
		if z.RouterNodeID != "" {
			if alias, ok := idMap[z.RouterNodeID]; ok {
				z.RouterNodeID = alias
			} else {
				z.RouterNodeID = r.Host(z.RouterNodeID)
			}
		}
		z.RouterName = r.Host(z.RouterName)
		z.ID = fmt.Sprintf("subnet:%s:%s", z.RouterPeerID, z.CIDR)
		zoneIDMap[origID] = z.ID

		for j := range z.ReachableFromPeers {
			if alias, ok := idMap[z.ReachableFromPeers[j]]; ok {
				z.ReachableFromPeers[j] = alias
			} else {
				z.ReachableFromPeers[j] = r.Host(z.ReachableFromPeers[j])
			}
		}
		if len(z.AccessByPeer) > 0 {
			next := make(map[string][]string, len(z.AccessByPeer))
			for k, v := range z.AccessByPeer {
				nk := k
				if alias, ok := idMap[k]; ok {
					nk = alias
				} else {
					nk = r.Host(k)
				}
				next[nk] = v
			}
			z.AccessByPeer = next
		}
	}

	for i := range out.Exposures {
		r.redactExposure(&out.Exposures[i], idMap)
	}
	for i := range out.Services {
		r.redactService(&out.Services[i])
	}

	r.redactPolicySummary(&out.PolicySummary, idMap)

	for i := range out.ReachabilityMatrix.PeerIDs {
		orig := out.ReachabilityMatrix.PeerIDs[i]
		if alias, ok := idMap[orig]; ok {
			out.ReachabilityMatrix.PeerIDs[i] = alias
		} else {
			out.ReachabilityMatrix.PeerIDs[i] = r.Host(orig)
		}
	}
	for i := range out.ReachabilityMatrix.Cells {
		for j := range out.ReachabilityMatrix.Cells[i] {
			cell := &out.ReachabilityMatrix.Cells[i][j]
			cell.SrcPeerID = remapID(cell.SrcPeerID, idMap, r.Host)
			cell.DstPeerID = remapID(cell.DstPeerID, idMap, r.Host)
			cell.VerificationDetail = r.RedactText(cell.VerificationDetail)
			cell.Drift = r.RedactText(cell.Drift)
			for k := range cell.Conditions {
				cell.Conditions[k] = r.RedactText(cell.Conditions[k])
			}
			for k := range cell.IsolationChecks {
				r.redactIsolation(&cell.IsolationChecks[k], idMap)
			}
			for k := range cell.MatchingRules {
				r.redactPolicyRule(&cell.MatchingRules[k])
			}
		}
	}

	for i := range out.IsolationChecks {
		r.redactIsolation(&out.IsolationChecks[i], idMap)
	}

	for i := range out.Edges {
		e := &out.Edges[i]
		if alias, ok := idMap[e.SourcePeerID]; ok {
			e.SourcePeerID = alias
		} else {
			e.SourcePeerID = r.Host(e.SourcePeerID)
		}
		if alias, ok := idMap[e.TargetPeerID]; ok {
			e.TargetPeerID = alias
		} else if zAlias, ok := zoneIDMap[e.TargetPeerID]; ok {
			e.TargetPeerID = zAlias
		} else {
			e.TargetPeerID = r.RedactText(e.TargetPeerID)
		}
		e.ID = r.RedactText(e.ID)
		if e.Relay != "" {
			e.Relay = r.DERP(e.Relay)
		}
		e.Label = r.RedactText(e.Label)
		e.Drift = r.RedactText(e.Drift)
		e.Description = r.RedactText(e.Description)
	}

	for i := range out.Warnings {
		out.Warnings[i] = r.RedactText(out.Warnings[i])
	}

	return &out
}

func (r *Redactor) redactPeer(p *collector.TailmeshPeer, idMap map[string]string) {
	if p.ID != "" {
		p.ID = remapID(p.ID, idMap, r.Host)
	}
	if p.NodeID != "" {
		p.NodeID = remapID(p.NodeID, idMap, r.Host)
	}
	p.HostName = r.Host(p.HostName)
	p.DNSName = p.HostName + ".example.ts.net"
	if p.TailscaleIP != "" {
		p.TailscaleIP = r.IP(p.TailscaleIP)
	}
	for i := range p.TailscaleIPs {
		p.TailscaleIPs[i] = r.IP(p.TailscaleIPs[i])
	}
	if p.Relay != "" {
		p.Relay = r.DERP(p.Relay)
	}
	if p.CurAddr != "" {
		p.CurAddr = r.Endpoint(p.CurAddr)
	}
	if p.UserLogin != "" {
		p.UserLogin = r.Email(p.UserLogin)
	}
	for i := range p.AdvertisedRoutes {
		p.AdvertisedRoutes[i] = r.CIDR(p.AdvertisedRoutes[i])
	}
	for i := range p.ApprovedRoutes {
		p.ApprovedRoutes[i] = r.CIDR(p.ApprovedRoutes[i])
	}
	for i := range p.ExposedPorts {
		p.ExposedPorts[i] = r.RedactText(p.ExposedPorts[i])
	}
	for i := range p.Exposures {
		r.redactExposure(&p.Exposures[i], idMap)
	}
	for i := range p.Services {
		r.redactService(&p.Services[i])
	}
}

func (r *Redactor) redactExposure(ex *collector.TailmeshExposure, idMap map[string]string) {
	ex.PeerID = remapID(ex.PeerID, idMap, r.Host)
	ex.PeerName = r.Host(ex.PeerName)
	if strings.HasPrefix(ex.HostName, "svc:") {
		ex.HostName = r.serviceName(ex.HostName)
	} else if ex.HostName != "" {
		ex.HostName = ex.PeerName + ".example.ts.net"
	}
	if ex.Target != "" {
		ex.Target = r.Target(ex.Target)
	}
	if ex.Path != "" && ex.Path != "/" {
		ex.Path = "/redacted"
	}
	ex.ID = fmt.Sprintf("%s:%s:%s:%d:%s", ex.Source, ex.Kind, ex.HostName, ex.Port, ex.Path)
}

func (r *Redactor) redactService(svc *collector.TailmeshService) {
	origName := svc.Name
	svc.Name = r.serviceName(origName)
	if svc.DisplayName != "" {
		svc.DisplayName = strings.ToUpper(strings.TrimPrefix(svc.Name, "svc:"))
	}
	for i := range svc.Addrs {
		svc.Addrs[i] = r.IP(svc.Addrs[i])
	}
}

func (r *Redactor) redactPolicySummary(ps *collector.TailmeshPolicySummary, idMap map[string]string) {
	if len(ps.Groups) > 0 {
		next := make(map[string][]string, len(ps.Groups))
		for k, members := range ps.Groups {
			clean := make([]string, len(members))
			for i, m := range members {
				clean[i] = r.RedactText(m)
			}
			next[k] = clean
		}
		ps.Groups = next
	}
	if len(ps.Hosts) > 0 {
		next := make(map[string]string, len(ps.Hosts))
		for k, v := range ps.Hosts {
			next[k] = r.CIDR(v)
		}
		ps.Hosts = next
	}
	if len(ps.TagOwners) > 0 {
		next := make(map[string][]string, len(ps.TagOwners))
		for k, owners := range ps.TagOwners {
			clean := make([]string, len(owners))
			for i, o := range owners {
				clean[i] = r.RedactText(o)
			}
			next[k] = clean
		}
		ps.TagOwners = next
	}
	for i := range ps.Rules {
		r.redactPolicyRule(&ps.Rules[i])
	}
	for i := range ps.SSHRules {
		sr := &ps.SSHRules[i]
		for j := range sr.Src {
			sr.Src[j] = r.RedactText(sr.Src[j])
		}
		for j := range sr.Dst {
			sr.Dst[j] = r.RedactText(sr.Dst[j])
		}
	}
	if ps.AutoApprovers != nil && len(ps.AutoApprovers.Routes) > 0 {
		next := make(map[string][]string, len(ps.AutoApprovers.Routes))
		for cidr, list := range ps.AutoApprovers.Routes {
			next[r.CIDR(cidr)] = list
		}
		ps.AutoApprovers.Routes = next
	}
	for i := range ps.PolicyTests {
		pt := &ps.PolicyTests[i]
		pt.Src = r.RedactText(pt.Src)
		for j := range pt.Accept {
			pt.Accept[j] = r.RedactText(pt.Accept[j])
		}
		for j := range pt.Deny {
			pt.Deny[j] = r.RedactText(pt.Deny[j])
		}
	}
	for i := range ps.PacketFilterNodes {
		ps.PacketFilterNodes[i] = remapID(ps.PacketFilterNodes[i], idMap, r.Host)
	}
	for i := range ps.Warnings {
		w := &ps.Warnings[i]
		w.ID = r.RedactText(w.ID)
		w.Title = r.RedactText(w.Title)
		w.Detail = r.RedactText(w.Detail)
	}
	if ps.Error != "" {
		ps.Error = r.RedactText(ps.Error)
	}
}

func (r *Redactor) redactPolicyRule(rule *collector.TailmeshPolicyRuleSummary) {
	for i := range rule.Src {
		rule.Src[i] = r.RedactText(rule.Src[i])
	}
	for i := range rule.Dst {
		rule.Dst[i] = r.RedactText(rule.Dst[i])
	}
	rule.Description = r.RedactText(rule.Description)
}

func (r *Redactor) redactIsolation(iso *collector.TailmeshIsolationSummary, idMap map[string]string) {
	iso.FromNodeID = remapID(iso.FromNodeID, idMap, r.Host)
	iso.TargetHost = r.IP(iso.TargetHost)
	iso.Name = r.RedactText(iso.Name)
	iso.Detail = r.RedactText(iso.Detail)
	iso.Description = r.RedactText(iso.Description)
}

// Host returns the deterministic placeholder ("node-01", ...) for hostname.
func (r *Redactor) Host(hostname string) string {
	trimmed := strings.TrimSpace(hostname)
	if trimmed == "" {
		return ""
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.generated[trimmed] {
		return trimmed
	}
	key := strings.ToLower(trimmed)
	if existing, ok := r.hosts[key]; ok {
		return existing
	}
	r.hostCount++
	alias := fmt.Sprintf("node-%02d", r.hostCount)
	r.hosts[key] = alias
	r.generated[alias] = true
	return alias
}

func (r *Redactor) registerHostAlias(raw, alias string) {
	key := strings.ToLower(strings.TrimSpace(raw))
	if key == "" || alias == "" {
		return
	}
	r.mu.Lock()
	r.hosts[key] = alias
	r.mu.Unlock()
}

func (r *Redactor) registerTailnet(domain string) {
	d := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	if d == "" || d == "example.ts.net" {
		return
	}
	r.mu.Lock()
	r.tailnets[d] = true
	r.mu.Unlock()
}

func (r *Redactor) serviceName(name string) string {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return ""
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.generated[trimmed] {
		return trimmed
	}
	if existing, ok := r.services[trimmed]; ok {
		return existing
	}
	r.svcCount++
	alias := fmt.Sprintf("svc:service-%02d", r.svcCount)
	r.services[trimmed] = alias
	r.generated[alias] = true
	return alias
}

// IP deterministically maps Tailscale, RFC1918, or public IP addresses to safe placeholders.
func (r *Redactor) IP(raw string) string {
	trimmed := strings.TrimSpace(raw)
	addr, err := netip.ParseAddr(trimmed)
	if err != nil {
		return r.CIDR(trimmed)
	}
	addr = addr.Unmap()
	canon := addr.String()

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.generated[canon] {
		return canon
	}
	if loopback4.Contains(addr) || addr.IsLoopback() {
		return canon
	}

	if tailnetTS.Contains(addr) {
		if existing, ok := r.tsIPs[canon]; ok {
			return existing
		}
		r.tsIPCount++
		octet3 := (r.tsIPCount - 1) / 250
		octet4 := ((r.tsIPCount - 1) % 250) + 1
		alias := fmt.Sprintf("100.64.%d.%d", octet3, octet4)
		r.tsIPs[canon] = alias
		r.generated[alias] = true
		return alias
	}
	if tailnetV6.Contains(addr) {
		if existing, ok := r.tsIPs[canon]; ok {
			return existing
		}
		r.tsIPv6Count++
		alias := fmt.Sprintf("fd7a:115c:a1e0::%x", r.tsIPv6Count)
		r.tsIPs[canon] = alias
		r.generated[alias] = true
		return alias
	}
	if rfc1918A.Contains(addr) || rfc1918B.Contains(addr) || rfc1918C.Contains(addr) {
		if existing, ok := r.privIPs[canon]; ok {
			return existing
		}
		r.privCount++
		octet3 := (r.privCount - 1) / 250
		octet4 := ((r.privCount - 1) % 250) + 1
		alias := fmt.Sprintf("10.255.%d.%d", octet3, octet4)
		r.privIPs[canon] = alias
		r.generated[alias] = true
		return alias
	}
	if existing, ok := r.pubIPs[canon]; ok {
		return existing
	}
	if addr.Is4() {
		r.pubCount++
		octet4 := ((r.pubCount - 1) % 250) + 1
		alias := fmt.Sprintf("203.0.113.%d", octet4)
		r.pubIPs[canon] = alias
		r.generated[alias] = true
		return alias
	}
	r.pubV6Count++
	alias := fmt.Sprintf("2001:db8::%x", r.pubV6Count)
	r.pubIPs[canon] = alias
	r.generated[alias] = true
	return alias
}

// CIDR deterministically scrubs an IPv4/IPv6 CIDR prefix or falls back to IP.
func (r *Redactor) CIDR(raw string) string {
	trimmed := strings.TrimSpace(raw)
	pfx, err := netip.ParsePrefix(trimmed)
	if err != nil {
		if _, err2 := netip.ParseAddr(trimmed); err2 == nil {
			return r.IP(trimmed)
		}
		return r.RedactText(trimmed)
	}
	masked := pfx.Masked()
	if masked.Addr().Is4() && (rfc1918A.Contains(masked.Addr()) || rfc1918B.Contains(masked.Addr()) || rfc1918C.Contains(masked.Addr())) {
		r.mu.Lock()
		defer r.mu.Unlock()
		key := masked.String()
		if r.generated[key] {
			return key
		}
		if existing, ok := r.privIPs[key]; ok {
			return existing
		}
		r.privCount++
		alias := fmt.Sprintf("10.255.%d.0/%d", r.privCount%250, masked.Bits())
		if masked.Bits() > 24 {
			alias = fmt.Sprintf("10.255.%d.%d/%d", (r.privCount/250)%250, (r.privCount%250)+1, masked.Bits())
		}
		r.privIPs[key] = alias
		r.generated[alias] = true
		return alias
	}
	base := r.IP(masked.Addr().String())
	return fmt.Sprintf("%s/%d", base, masked.Bits())
}

// Endpoint scrubs host:port endpoints while preserving the port number.
func (r *Redactor) Endpoint(raw string) string {
	host, port, err := net.SplitHostPort(strings.TrimSpace(raw))
	if err != nil {
		return r.IP(raw)
	}
	return net.JoinHostPort(r.IP(host), port)
}

// Target scrubs Serve/Funnel backend target strings.
func (r *Redactor) Target(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if strings.HasPrefix(trimmed, "path:") {
		return "path:/redacted"
	}
	if strings.HasPrefix(trimmed, "redirect:") {
		return "redirect:" + r.Target(strings.TrimPrefix(trimmed, "redirect:"))
	}
	if u, err := url.Parse(trimmed); err == nil && u.Scheme != "" && u.Host != "" {
		host, port, err := net.SplitHostPort(u.Host)
		if err != nil {
			host = u.Host
			port = ""
		}
		redactedHost := host
		if _, err := netip.ParseAddr(host); err == nil {
			redactedHost = r.IP(host)
		} else if !strings.EqualFold(host, "localhost") {
			redactedHost = r.Host(host)
		}
		if port != "" {
			u.Host = net.JoinHostPort(redactedHost, port)
		} else {
			u.Host = redactedHost
		}
		if u.Path != "" && u.Path != "/" {
			u.Path = "/redacted"
		}
		u.RawQuery = ""
		u.Fragment = ""
		return u.String()
	}
	if strings.Contains(trimmed, ":") {
		return r.Endpoint(trimmed)
	}
	return r.RedactText(trimmed)
}

// Email returns the deterministic placeholder ("user-1@example.test", ...) for email.
func (r *Redactor) Email(email string) string {
	trimmed := strings.TrimSpace(email)
	if trimmed == "" {
		return ""
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.generated[trimmed] {
		return trimmed
	}
	key := strings.ToLower(trimmed)
	if existing, ok := r.emails[key]; ok {
		return existing
	}
	r.emailCount++
	alias := fmt.Sprintf("user-%d@example.test", r.emailCount)
	r.emails[key] = alias
	r.generated[alias] = true
	return alias
}

// DERP returns the deterministic placeholder ("derp-01", ...) for a DERP region code.
func (r *Redactor) DERP(code string) string {
	trimmed := strings.TrimSpace(code)
	if trimmed == "" {
		return ""
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.generated[trimmed] {
		return trimmed
	}
	key := strings.ToLower(trimmed)
	if existing, ok := r.derps[key]; ok {
		return existing
	}
	r.derpCount++
	alias := fmt.Sprintf("derp-%02d", r.derpCount)
	r.derps[key] = alias
	r.generated[alias] = true
	return alias
}

// RedactText scrubs emails, *.ts.net domains, DERP(code) references, CIDRs,
// IPv4/IPv6 addresses, and any previously registered hostnames/tailnet domains.
func (r *Redactor) RedactText(input string) string {
	if input == "" {
		return ""
	}
	out := emailRe.ReplaceAllStringFunc(input, func(m string) string {
		if strings.HasSuffix(strings.ToLower(m), "@example.test") {
			return m
		}
		return r.Email(m)
	})
	out = tsDomainRe.ReplaceAllStringFunc(out, func(m string) string {
		low := strings.ToLower(m)
		if low == "example.ts.net" || strings.HasSuffix(low, ".example.ts.net") {
			return m
		}
		first := strings.SplitN(m, ".", 2)[0]
		return r.Host(first) + ".example.ts.net"
	})
	out = derpCallRe.ReplaceAllStringFunc(out, func(m string) string {
		sub := derpCallRe.FindStringSubmatch(m)
		if len(sub) < 2 {
			return m
		}
		return "DERP(" + r.DERP(sub[1]) + ")"
	})
	out = cidrRe.ReplaceAllStringFunc(out, func(m string) string {
		pfx, err := netip.ParsePrefix(m)
		if err != nil {
			// Invalid prefix (e.g. /41 or octet > 255): leave for ipv4Re so CIDR() never recurses back into RedactText.
			return m
		}
		if privateOut.Contains(pfx.Addr()) || testNet3.Contains(pfx.Addr()) {
			return m
		}
		return r.CIDR(m)
	})
	out = ipv4Re.ReplaceAllStringFunc(out, func(m string) string {
		addr, err := netip.ParseAddr(m)
		if err != nil {
			return m
		}
		r.mu.Lock()
		isGen := r.generated[addr.String()]
		r.mu.Unlock()
		if isGen || loopback4.Contains(addr) || testNet3.Contains(addr) || privateOut.Contains(addr) {
			return m
		}
		return r.IP(m)
	})
	out = ipv6Re.ReplaceAllStringFunc(out, func(m string) string {
		addr, err := netip.ParseAddr(m)
		if err != nil {
			return m
		}
		r.mu.Lock()
		isGen := r.generated[addr.String()]
		r.mu.Unlock()
		if isGen || addr.IsLoopback() || docV6.Contains(addr) {
			return m
		}
		return r.IP(m)
	})

	// Replace known tailnet domain suffixes and registered hostnames longest-first.
	r.mu.Lock()
	var tailnets []string
	for t := range r.tailnets {
		tailnets = append(tailnets, t)
	}
	type pair struct{ orig, alias string }
	var hostPairs []pair
	for orig, alias := range r.hosts {
		if len(orig) >= 3 && !r.generated[orig] {
			hostPairs = append(hostPairs, pair{orig: orig, alias: alias})
		}
	}
	r.mu.Unlock()

	slices.SortFunc(tailnets, func(a, b string) int { return len(b) - len(a) })
	for _, t := range tailnets {
		re := regexp.MustCompile(`(?i)` + regexp.QuoteMeta(t))
		out = re.ReplaceAllString(out, "example.ts.net")
	}

	slices.SortFunc(hostPairs, func(a, b pair) int { return len(b.orig) - len(a.orig) })
	for _, hp := range hostPairs {
		out = replaceHostToken(out, hp.orig, hp.alias)
	}

	return out
}

func isHostTokenChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '-'
}

func asciiLower(s string) string {
	var b []byte
	for i := range len(s) {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			if b == nil {
				b = []byte(s)
			}
			b[i] = c + ('a' - 'A')
		}
	}
	if b == nil {
		return s
	}
	return string(b)
}

// replaceHostToken performs case-insensitive (ASCII) replacement of old with repl only on
// hostname-label boundaries (treating '-' as part of a token) so placeholders like
// "node-01.example.ts.net" are never rewritten when a real host is named "node".
// Using ASCII-only lowercasing guarantees byte indices match s for arbitrary UTF-8 input.
func replaceHostToken(s, old, repl string) string {
	if old == "" || len(s) < len(old) {
		return s
	}
	lowerS := asciiLower(s)
	lowerOld := asciiLower(old)
	var b strings.Builder
	idx := 0
	for {
		pos := strings.Index(lowerS[idx:], lowerOld)
		if pos < 0 {
			if idx == 0 {
				return s
			}
			b.WriteString(s[idx:])
			break
		}
		start := idx + pos
		end := start + len(old)
		leftOK := start == 0 || !isHostTokenChar(s[start-1])
		rightOK := end == len(s) || !isHostTokenChar(s[end])
		if leftOK && rightOK {
			b.WriteString(s[idx:start])
			b.WriteString(repl)
			idx = end
		} else {
			b.WriteString(s[idx:end])
			idx = end
		}
	}
	return b.String()
}

func remapID(orig string, idMap map[string]string, fallback func(string) string) string {
	if orig == "" {
		return ""
	}
	if alias, ok := idMap[orig]; ok {
		return alias
	}
	return fallback(orig)
}
