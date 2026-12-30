package doctor

import (
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"

	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
)

var (
	authURLPattern   = regexp.MustCompile(`https://[^\s/]+/a/[A-Za-z0-9_-]+`)
	emailPattern     = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)
	tsNetPattern     = regexp.MustCompile(`\b(?:[a-zA-Z0-9-]+\.)*ts\.net\.?\b`)
	ipv4Pattern      = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	ipv6Pattern      = regexp.MustCompile(`\b(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}\b`)
	tailscaleV4Range = netip.MustParsePrefix("100.64.0.0/10")
	tailscaleV6Range = netip.MustParsePrefix("fd7a:115c:a1e0::/48")
	magicDNSResolver = netip.MustParseAddr("100.100.100.100")
)

// Redactor deterministically scrubs tailnet-identifying values from diagnostic text
// so reports can be safely shared on GitHub or Reddit.
type Redactor struct {
	literalPairs []literalPair
	emails       map[string]string
	tailnets     map[string]string
	tsIPv4       map[string]string
	pubIPv4      map[string]string
	tsIPv6       map[string]string
	pubIPv6      map[string]string
}

type literalPair struct {
	old string
	new string
}

// NewRedactor constructs a deterministic Redactor seeded from Tailscale state.
func NewRedactor(st *ipnstate.Status, serveCfg *ipn.ServeConfig) *Redactor {
	r := &Redactor{
		emails:   make(map[string]string),
		tailnets: make(map[string]string),
		tsIPv4:   make(map[string]string),
		pubIPv4:  make(map[string]string),
		tsIPv6:   make(map[string]string),
		pubIPv6:  make(map[string]string),
	}

	literals := make(map[string]string)
	addLit := func(raw, repl string) {
		raw = strings.TrimSpace(raw)
		if raw == "" || len(raw) < 3 {
			return
		}
		if _, exists := literals[raw]; !exists {
			literals[raw] = repl
		}
	}

	if st != nil {
		if st.CurrentTailnet != nil {
			if sfx := strings.TrimSuffix(st.CurrentTailnet.MagicDNSSuffix, "."); sfx != "" {
				r.tailnets[strings.ToLower(sfx)] = "<tailnet>.ts.net"
				addLit(sfx+".", "<tailnet>.ts.net.")
				addLit(sfx, "<tailnet>.ts.net")
			}
			if name := st.CurrentTailnet.Name; name != "" {
				if strings.Contains(name, "@") {
					r.mapEmail(name)
				} else {
					addLit(name, "<tailnet>")
				}
			}
		}

		var nodeNames []string
		nodeMap := make(map[string]*ipnstate.PeerStatus)
		if st.Self != nil {
			label := peerLabel(st.Self)
			if label != "" {
				nodeNames = append(nodeNames, label)
				nodeMap[label] = st.Self
			}
		}
		for _, peer := range st.Peer {
			if peer == nil {
				continue
			}
			label := peerLabel(peer)
			if label != "" {
				if _, seen := nodeMap[label]; !seen {
					nodeNames = append(nodeNames, label)
					nodeMap[label] = peer
				}
			}
		}
		sort.Strings(nodeNames)
		for i, label := range nodeNames {
			alias := fmt.Sprintf("node-%d", i+1)
			peer := nodeMap[label]
			for _, ip := range peer.TailscaleIPs {
				r.mapIP(ip.String())
			}
			if dns := strings.TrimSuffix(peer.DNSName, "."); dns != "" {
				addLit(dns+".", alias+".<tailnet>.ts.net.")
				addLit(dns, alias+".<tailnet>.ts.net")
				if short, _, ok := strings.Cut(dns, "."); ok && short != "" && short != "localhost" {
					addLit(short, alias)
				}
			}
			if peer.HostName != "" && !strings.EqualFold(peer.HostName, "localhost") {
				addLit(peer.HostName, alias)
			}
		}

		var userIDs []int64
		for id := range st.User {
			userIDs = append(userIDs, int64(id))
		}
		sort.Slice(userIDs, func(i, j int) bool { return userIDs[i] < userIDs[j] })
		for _, id := range userIDs {
			for k, u := range st.User {
				if int64(k) != id {
					continue
				}
				if u.LoginName != "" {
					if strings.Contains(u.LoginName, "@") {
						r.mapEmail(u.LoginName)
					} else {
						addLit(u.LoginName, "<user>")
					}
				}
				if u.DisplayName != "" && len(u.DisplayName) >= 3 {
					addLit(u.DisplayName, "<user>")
				}
			}
		}
	}

	if serveCfg != nil {
		r.seedServeHosts(serveCfg, addLit)
	}

	// Longest literals first so FQDNs are replaced before short hostnames.
	r.literalPairs = make([]literalPair, 0, len(literals))
	for old, newVal := range literals {
		r.literalPairs = append(r.literalPairs, literalPair{old: old, new: newVal})
	}
	sort.Slice(r.literalPairs, func(i, j int) bool {
		if len(r.literalPairs[i].old) != len(r.literalPairs[j].old) {
			return len(r.literalPairs[i].old) > len(r.literalPairs[j].old)
		}
		return r.literalPairs[i].old < r.literalPairs[j].old
	})

	return r
}

func (r *Redactor) seedServeHosts(cfg *ipn.ServeConfig, addLit func(raw, repl string)) {
	var hosts []string
	seen := make(map[string]bool)
	collect := func(c *ipn.ServeConfig) {
		for hp := range c.AllowFunnel {
			host := hostFromHostPort(string(hp))
			if host != "" && !seen[host] {
				seen[host] = true
				hosts = append(hosts, host)
			}
		}
		for hp := range c.Web {
			host := hostFromHostPort(string(hp))
			if host != "" && !seen[host] {
				seen[host] = true
				hosts = append(hosts, host)
			}
		}
		for _, fg := range c.Foreground {
			if fg != nil {
				for hp := range fg.AllowFunnel {
					host := hostFromHostPort(string(hp))
					if host != "" && !seen[host] {
						seen[host] = true
						hosts = append(hosts, host)
					}
				}
				for hp := range fg.Web {
					host := hostFromHostPort(string(hp))
					if host != "" && !seen[host] {
						seen[host] = true
						hosts = append(hosts, host)
					}
				}
			}
		}
	}
	collect(cfg)
	sort.Strings(hosts)
	for i, h := range hosts {
		addLit(h, fmt.Sprintf("host-%d.<tailnet>.ts.net", i+1))
	}
}

func hostFromHostPort(hp string) string {
	idx := strings.LastIndex(hp, ":")
	if idx <= 0 {
		return ""
	}
	return strings.Trim(hp[:idx], "[]")
}

// Text returns a scrubbed copy of s with deterministic placeholder substitutions.
func (r *Redactor) Text(s string) string {
	if s == "" {
		return s
	}
	s = authURLPattern.ReplaceAllString(s, "https://login.tailscale.com/a/<redacted-auth>")
	s = emailPattern.ReplaceAllStringFunc(s, r.mapEmail)
	for _, p := range r.literalPairs {
		if strings.Contains(p.old, ".") || strings.Contains(p.old, " ") {
			s = strings.ReplaceAll(s, p.old, p.new)
		} else {
			s = replaceToken(s, p.old, p.new)
		}
	}
	s = tsNetPattern.ReplaceAllStringFunc(s, func(m string) string {
		trailing := ""
		base := m
		if strings.HasSuffix(base, ".") {
			trailing = "."
			base = strings.TrimSuffix(base, ".")
		}
		lower := strings.ToLower(base)
		if lower == "<tailnet>.ts.net" {
			return m
		}
		if repl, ok := r.tailnets[lower]; ok {
			return repl + trailing
		}
		return "<tailnet>.ts.net" + trailing
	})
	s = ipv4Pattern.ReplaceAllStringFunc(s, r.mapIP)
	s = ipv6Pattern.ReplaceAllStringFunc(s, r.mapIP)
	return s
}

func replaceToken(s, old, repl string) string {
	if old == "" {
		return s
	}
	isIdent := func(b byte) bool {
		return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '-' || b == '_'
	}
	var b strings.Builder
	idx := 0
	for {
		pos := strings.Index(s[idx:], old)
		if pos < 0 {
			b.WriteString(s[idx:])
			break
		}
		start := idx + pos
		end := start + len(old)
		leftOK := start == 0 || !isIdent(s[start-1])
		rightOK := end == len(s) || !isIdent(s[end])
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

func (r *Redactor) mapEmail(addr string) string {
	key := strings.ToLower(addr)
	if repl, ok := r.emails[key]; ok {
		return repl
	}
	repl := fmt.Sprintf("user-%d@example.test", len(r.emails)+1)
	r.emails[key] = repl
	return repl
}

func (r *Redactor) mapIP(raw string) string {
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return raw
	}
	// Preserve well-known diagnostic sentinel addresses and default routes.
	if addr == magicDNSResolver || addr.IsLoopback() || addr.IsUnspecified() || addr.IsLinkLocalUnicast() {
		return raw
	}
	if addr.Is4() {
		if tailscaleV4Range.Contains(addr) {
			key := addr.String()
			if repl, ok := r.tsIPv4[key]; ok {
				return repl
			}
			repl := fmt.Sprintf("100.64.0.%d", len(r.tsIPv4)+1)
			r.tsIPv4[key] = repl
			return repl
		}
		// Leave RFC1918 private LAN addresses intact so subnet-router diagnostics stay legible.
		if addr.IsPrivate() {
			return raw
		}
		key := addr.String()
		if repl, ok := r.pubIPv4[key]; ok {
			return repl
		}
		repl := fmt.Sprintf("203.0.113.%d", len(r.pubIPv4)+1)
		r.pubIPv4[key] = repl
		return repl
	}
	if tailscaleV6Range.Contains(addr) {
		key := addr.String()
		if repl, ok := r.tsIPv6[key]; ok {
			return repl
		}
		repl := fmt.Sprintf("fd7a:115c:a1e0::%d", len(r.tsIPv6)+1)
		r.tsIPv6[key] = repl
		return repl
	}
	if addr.IsPrivate() {
		return raw
	}
	key := addr.String()
	if repl, ok := r.pubIPv6[key]; ok {
		return repl
	}
	repl := fmt.Sprintf("2001:db8::%d", len(r.pubIPv6)+1)
	r.pubIPv6[key] = repl
	return repl
}

// RedactReport scrubs identifying strings inside a report in place and marks Redacted=true.
func (r *Redactor) RedactReport(rep *Report) {
	if rep == nil {
		return
	}
	for i := range rep.Checks {
		rep.Checks[i].Summary = r.Text(rep.Checks[i].Summary)
		rep.Checks[i].Detail = r.Text(rep.Checks[i].Detail)
		rep.Checks[i].FixCommand = r.Text(rep.Checks[i].FixCommand)
	}
	for i := range rep.TopFixes {
		rep.TopFixes[i].Summary = r.Text(rep.TopFixes[i].Summary)
		rep.TopFixes[i].FixCommand = r.Text(rep.TopFixes[i].FixCommand)
	}
	rep.Redacted = true
}
