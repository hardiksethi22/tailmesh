package policy

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"tailscale.com/tailcfg"
)

var numericPortSpanRe = regexp.MustCompile(`^\d+(?:-\d+)?$`)

// CompiledAccessEvaluation summarizes what a node's compiled PacketFilter permits.
type CompiledAccessEvaluation struct {
	Allowed    bool
	FullAccess bool
	Ports      []string
}

type addrRange struct {
	start netip.Addr
	end   netip.Addr
}

func parseAddrRange(raw string) (addrRange, bool) {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "[")
	s = strings.TrimSuffix(s, "]")
	if s == "" || strings.HasPrefix(s, "cap:") {
		return addrRange{}, false
	}

	if dash := strings.IndexByte(s, '-'); dash > 0 {
		start, err1 := netip.ParseAddr(strings.TrimSpace(s[:dash]))
		end, err2 := netip.ParseAddr(strings.TrimSpace(s[dash+1:]))
		if err1 != nil || err2 != nil {
			return addrRange{}, false
		}
		start = start.Unmap()
		end = end.Unmap()
		if start.Is4() != end.Is4() || start.Compare(end) > 0 {
			return addrRange{}, false
		}
		return addrRange{start: start, end: end}, true
	}

	if strings.Contains(s, "/") {
		pfx, err := netip.ParsePrefix(s)
		if err != nil {
			return addrRange{}, false
		}
		return prefixToRange(pfx.Masked()), true
	}

	addr, err := netip.ParseAddr(s)
	if err != nil {
		return addrRange{}, false
	}
	addr = addr.Unmap()
	return addrRange{start: addr, end: addr}, true
}

func prefixToRange(pfx netip.Prefix) addrRange {
	addr := pfx.Addr().Unmap()
	bits := pfx.Bits()
	if pfx.Addr().Is4In6() && bits >= 96 {
		bits -= 96
	}
	if addr.Is4() {
		b := addr.As4()
		var mask uint32
		if bits == 0 {
			mask = 0
		} else {
			mask = ^uint32(0) << (32 - bits)
		}
		val := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
		start := val & mask
		end := start | ^mask
		return addrRange{
			start: netip.AddrFrom4([4]byte{byte(start >> 24), byte(start >> 16), byte(start >> 8), byte(start)}),
			end:   netip.AddrFrom4([4]byte{byte(end >> 24), byte(end >> 16), byte(end >> 8), byte(end)}),
		}
	}

	b := addr.As16()
	var startB, endB [16]byte
	for i := range 16 {
		bitOffset := i * 8
		switch {
		case bits >= bitOffset+8:
			startB[i] = b[i]
			endB[i] = b[i]
		case bits <= bitOffset:
			startB[i] = 0
			endB[i] = 0xff
		default:
			rem := uint(bits - bitOffset)
			mask := byte(0xff << (8 - rem))
			startB[i] = b[i] & mask
			endB[i] = startB[i] | ^mask
		}
	}
	return addrRange{
		start: netip.AddrFrom16(startB),
		end:   netip.AddrFrom16(endB),
	}
}

func (r addrRange) overlaps(other addrRange) bool {
	if r.start.Is4() != other.start.Is4() {
		return false
	}
	return r.start.Compare(other.end) <= 0 && other.start.Compare(r.end) <= 0
}

// IPInCIDR reports whether ip belongs to cidr (IPv4 or IPv6).
func IPInCIDR(ip, cidr string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return false
	}
	pfx, err := netip.ParsePrefix(strings.TrimSpace(cidr))
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	pfxAddr := pfx.Addr().Unmap()
	if addr.Is4() != pfxAddr.Is4() {
		return false
	}
	if pfx.Addr().Is4In6() && pfx.Bits() >= 96 {
		pfx = netip.PrefixFrom(pfxAddr, pfx.Bits()-96)
	}
	return pfx.Contains(addr)
}

// CIDRsOverlap reports whether two IP/CIDR/range expressions share at least one address.
func CIDRsOverlap(a, b string) bool {
	return FilterExprMatchesTarget(a, b)
}

// FilterExprMatchesTarget checks whether a Tailscale FilterRule IP/CIDR/range/"*"
// expression overlaps target. Capability selectors ("cap:...") never match L3 traffic.
func FilterExprMatchesTarget(expr, target string) bool {
	e := strings.TrimSpace(expr)
	t := strings.TrimSpace(target)
	if e == "" || t == "" || strings.HasPrefix(e, "cap:") || strings.HasPrefix(t, "cap:") {
		return false
	}
	if e == "*" || t == "*" {
		return true
	}
	er, ok1 := parseAddrRange(e)
	tr, ok2 := parseAddrRange(t)
	if !ok1 || !ok2 {
		return false
	}
	return er.overlaps(tr)
}

func normalizeSrcExprWithBits(src string, bits []int, idx int) string {
	s := strings.TrimSpace(src)
	if s == "*" || s == "" || strings.Contains(s, "/") || strings.Contains(s, "-") || strings.HasPrefix(s, "cap:") {
		return s
	}
	if idx < len(bits) && bits[idx] >= 0 {
		return fmt.Sprintf("%s/%d", s, bits[idx])
	}
	return s
}

func normalizeDstExprWithBits(dst tailcfg.NetPortRange) string {
	s := strings.TrimSpace(dst.IP)
	if s == "*" || s == "" || strings.Contains(s, "/") || strings.Contains(s, "-") || dst.Bits == nil {
		return s
	}
	return fmt.Sprintf("%s/%d", s, *dst.Bits)
}

func ipProtoName(proto int) string {
	switch proto {
	case 1, 58:
		return "icmp"
	case 6:
		return "tcp"
	case 17:
		return "udp"
	default:
		return fmt.Sprintf("proto:%d", proto)
	}
}

func formatPortSpan(first, last uint16) string {
	if first == 0 && last == 65535 {
		return "*"
	}
	if first == last {
		return fmt.Sprintf("%d", first)
	}
	return fmt.Sprintf("%d-%d", first, last)
}

// EvaluateCompiledFilter evaluates a node's compiled PacketFilter rules for
// traffic from srcIPs to dstTargets. CapGrant-only rules confer zero L3/L4 access.
func EvaluateCompiledFilter(rules []tailcfg.FilterRule, srcIPs, dstTargets []string) CompiledAccessEvaluation {
	portsSet := make(map[string]struct{})
	fullAccess := false
	matchedAny := false

	for _, rule := range rules {
		if len(rule.DstPorts) == 0 {
			continue
		}

		srcMatched := false
		for i, rawSrc := range rule.SrcIPs {
			srcExpr := normalizeSrcExprWithBits(rawSrc, rule.SrcBits, i)
			for _, srcIP := range srcIPs {
				if FilterExprMatchesTarget(srcExpr, srcIP) {
					srcMatched = true
					break
				}
			}
			if srcMatched {
				break
			}
		}
		if !srcMatched {
			continue
		}

		for _, dst := range rule.DstPorts {
			dstExpr := normalizeDstExprWithBits(dst)
			dstMatched := false
			for _, target := range dstTargets {
				if FilterExprMatchesTarget(dstExpr, target) {
					dstMatched = true
					break
				}
			}
			if !dstMatched {
				continue
			}

			matchedAny = true
			span := formatPortSpan(dst.Ports.First, dst.Ports.Last)
			isAllPorts := span == "*"
			if len(rule.IPProto) == 0 {
				if isAllPorts {
					fullAccess = true
					portsSet["*"] = struct{}{}
				} else {
					portsSet[span] = struct{}{}
				}
				continue
			}
			for _, proto := range rule.IPProto {
				if proto < 0 || proto > 255 {
					continue
				}
				name := ipProtoName(proto)
				if name == "icmp" {
					portsSet["icmp"] = struct{}{}
				} else if isAllPorts {
					portsSet[name+":*"] = struct{}{}
				} else {
					portsSet[name+":"+span] = struct{}{}
				}
			}
		}
	}

	if !matchedAny {
		return CompiledAccessEvaluation{Allowed: false, FullAccess: false, Ports: []string{}}
	}
	if fullAccess {
		return CompiledAccessEvaluation{Allowed: true, FullAccess: true, Ports: []string{"*"}}
	}
	ports := make([]string, 0, len(portsSet))
	for p := range portsSet {
		ports = append(ports, p)
	}
	slices.SortFunc(ports, comparePortTokens)
	return CompiledAccessEvaluation{Allowed: true, FullAccess: false, Ports: ports}
}

func equivalentPortToken(hujsonToken, pfToken string) bool {
	if hujsonToken == pfToken {
		return true
	}
	if hujsonToken == "*" && pfToken == "*" {
		return true
	}
	if numericPortSpanRe.MatchString(hujsonToken) {
		return pfToken == "tcp:"+hujsonToken || pfToken == "udp:"+hujsonToken
	}
	if numericPortSpanRe.MatchString(pfToken) {
		return hujsonToken == "tcp:"+pfToken || hujsonToken == "udp:"+pfToken
	}
	return false
}

// DiffAccessAgainstPacketFilter returns a human-readable drift message if the
// HuJSON prediction disagrees with the enforced compiled PacketFilter evaluation.
func DiffAccessAgainstPacketFilter(hujsonAccess string, hujsonPorts []string, pf CompiledAccessEvaluation) string {
	hAllowed := hujsonAccess == "full" || hujsonAccess == "scoped"
	if hAllowed != pf.Allowed {
		if hAllowed {
			shown := strings.Join(hujsonPorts, ", ")
			if shown == "" {
				shown = "*"
			}
			return fmt.Sprintf("Drift: HuJSON allows %s, but enforced PacketFilter denies access.", shown)
		}
		shown := strings.Join(pf.Ports, ", ")
		if shown == "" {
			shown = "*"
		}
		return fmt.Sprintf("Drift: HuJSON denies access, but enforced PacketFilter allows %s.", shown)
	}
	if !hAllowed && !pf.Allowed {
		return ""
	}

	hFull := hujsonAccess == "full"
	if hFull != pf.FullAccess {
		if hFull {
			return fmt.Sprintf("Drift: HuJSON predicts *:* full access, but enforced PacketFilter scopes to %s.", strings.Join(pf.Ports, ", "))
		}
		return fmt.Sprintf("Drift: HuJSON scopes to %s, but enforced PacketFilter allows *:* full access.", strings.Join(hujsonPorts, ", "))
	}
	if hFull && pf.FullAccess {
		return ""
	}

	hSet := normalizePortTokens(hujsonPorts)
	pSet := normalizePortTokens(pf.Ports)

	var missingInPF, extraInPF []string
	for _, h := range hSet {
		if !slices.ContainsFunc(pSet, func(p string) bool { return equivalentPortToken(h, p) }) {
			missingInPF = append(missingInPF, h)
		}
	}
	for _, p := range pSet {
		if !slices.ContainsFunc(hSet, func(h string) bool { return equivalentPortToken(h, p) }) {
			extraInPF = append(extraInPF, p)
		}
	}
	if len(missingInPF) == 0 && len(extraInPF) == 0 {
		return ""
	}

	var parts []string
	if len(extraInPF) > 0 {
		parts = append(parts, "enforced adds "+strings.Join(extraInPF, ", "))
	}
	if len(missingInPF) > 0 {
		parts = append(parts, "enforced omits "+strings.Join(missingInPF, ", "))
	}
	return "Drift vs PacketFilter: " + strings.Join(parts, "; ") + "."
}

func normalizePortTokens(ports []string) []string {
	seen := make(map[string]struct{}, len(ports))
	out := make([]string, 0, len(ports))
	for _, p := range ports {
		c := strings.ToLower(strings.TrimSpace(p))
		if c == "" {
			continue
		}
		if _, ok := seen[c]; ok {
			continue
		}
		seen[c] = struct{}{}
		out = append(out, c)
	}
	slices.SortFunc(out, comparePortTokens)
	return out
}
