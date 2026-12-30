package policy

import (
	"cmp"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
)

// FormatPort formats a Tailmesh port token cleanly without double colons
// (e.g. "22" -> ":22", "tcp:22" -> "tcp:22", "*" -> "*:*").
func FormatPort(port string) string {
	clean := strings.TrimSpace(port)
	if clean == "" {
		return ""
	}
	if clean == "*" || clean == "*:*" {
		return "*:*"
	}
	if strings.HasPrefix(clean, ":") {
		return clean
	}
	if strings.EqualFold(clean, "icmp") || strings.Contains(clean, ":") {
		return clean
	}
	return ":" + clean
}

func portSortKey(portExpr string) int {
	raw := portExpr
	if idx := strings.IndexByte(raw, ':'); idx != -1 {
		raw = raw[idx+1:]
	}
	raw = strings.TrimPrefix(raw, ":")
	if dash := strings.IndexByte(raw, '-'); dash != -1 {
		raw = raw[:dash]
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return math.MaxInt
	}
	return n
}

func comparePortTokens(a, b string) int {
	if c := cmp.Compare(portSortKey(a), portSortKey(b)); c != 0 {
		return c
	}
	return cmp.Compare(a, b)
}

func formatPortsLabel(ports []string) string {
	if slices.Contains(ports, "*") {
		return "*:*"
	}
	if len(ports) == 0 {
		return "app-cap"
	}
	uniq := uniqueSortedStrings(ports)
	slices.SortFunc(uniq, comparePortTokens)
	formatted := make([]string, 0, len(uniq))
	for _, p := range uniq {
		if fp := FormatPort(p); fp != "" {
			formatted = append(formatted, fp)
		}
	}
	return strings.Join(formatted, ", ")
}

func collapsePortSet(ports []string) []string {
	seen := make(map[string]struct{}, len(ports))
	list := make([]string, 0, len(ports))
	for _, p := range ports {
		c := strings.TrimSpace(p)
		if c == "" {
			continue
		}
		if _, ok := seen[c]; ok {
			continue
		}
		seen[c] = struct{}{}
		list = append(list, c)
	}
	if slices.Contains(list, "*") {
		return []string{"*"}
	}

	bareAll := make(map[string]bool)
	protoWild := make(map[string]bool)
	for _, p := range list {
		colon := strings.IndexByte(p, ':')
		if colon == -1 && !strings.EqualFold(p, "icmp") {
			bareAll[p] = true
		} else if colon > 0 && p[colon+1:] == "*" {
			protoWild[strings.ToLower(p[:colon])] = true
		}
	}

	out := make([]string, 0, len(list))
	for _, entry := range list {
		colon := strings.IndexByte(entry, ':')
		if colon <= 0 {
			out = append(out, entry)
			continue
		}
		proto := strings.ToLower(entry[:colon])
		span := entry[colon+1:]
		if span == "*" {
			out = append(out, entry)
			continue
		}
		if bareAll[span] || protoWild[proto] {
			continue
		}
		out = append(out, entry)
	}
	slices.SortFunc(out, comparePortTokens)
	return out
}

func expandGroupMembers(groupName string, groups map[string][]string, visited map[string]bool) []string {
	if visited[groupName] {
		return nil
	}
	visited[groupName] = true
	var out []string
	for _, m := range groups[groupName] {
		if strings.HasPrefix(m, "group:") {
			out = append(out, expandGroupMembers(m, groups, visited)...)
		} else {
			out = append(out, m)
		}
	}
	return out
}

func peerIPs(p PeerInput) []string {
	seen := make(map[string]struct{}, len(p.TailscaleIPs)+1)
	out := make([]string, 0, len(p.TailscaleIPs)+1)
	if ip := strings.TrimSpace(p.TailscaleIP); ip != "" {
		seen[ip] = struct{}{}
		out = append(out, ip)
	}
	for _, raw := range p.TailscaleIPs {
		ip := strings.TrimSpace(raw)
		if ip == "" {
			continue
		}
		if _, ok := seen[ip]; ok {
			continue
		}
		seen[ip] = struct{}{}
		out = append(out, ip)
	}
	return out
}

func matchesSelector(selector string, peer PeerInput, groups map[string][]string, hosts map[string]string, otherPeer *PeerInput) bool {
	sel := strings.TrimSpace(selector)
	if sel == "" {
		return false
	}
	switch sel {
	case "*":
		return true
	case "autogroup:internet":
		return false
	case "autogroup:tagged":
		return len(peer.Tags) > 0
	case "autogroup:member":
		return len(peer.Tags) == 0
	case "autogroup:self":
		return len(peer.Tags) == 0 &&
			otherPeer != nil &&
			len(otherPeer.Tags) == 0 &&
			peer.UserLogin != "" &&
			otherPeer.UserLogin != "" &&
			peer.UserLogin == otherPeer.UserLogin
	case "autogroup:admin":
		// Tagged nodes lose user identity and can never hold autogroup:admin.
		// Admin roles are absent from HuJSON, so ruleConditions marks these conditional.
		return len(peer.Tags) == 0
	}

	if strings.HasPrefix(sel, "tag:") {
		return slices.Contains(peer.Tags, sel)
	}
	if strings.HasPrefix(sel, "group:") {
		members := expandGroupMembers(sel, groups, make(map[string]bool))
		return peer.UserLogin != "" && slices.Contains(members, peer.UserLogin)
	}
	if strings.Contains(sel, "@") {
		return len(peer.Tags) == 0 && peer.UserLogin == sel
	}

	resolved := sel
	if mapped, ok := hosts[sel]; ok {
		resolved = mapped
	}
	ips := peerIPs(peer)
	if slices.Contains(ips, resolved) {
		return true
	}
	if strings.Contains(resolved, "/") {
		for _, ip := range ips {
			if IPInCIDR(ip, resolved) {
				return true
			}
		}
	}
	return strings.EqualFold(peer.HostName, sel) || (peer.NodeID != "" && peer.NodeID == sel)
}

func ruleConditions(rule PolicyRuleSummary, p *ParsedPolicy, srcPeer PeerInput) []string {
	var out []string
	out = append(out, rule.UnmodeledReasons...)
	if len(rule.Via) > 0 {
		out = append(out, fmt.Sprintf("Routes traffic via %s; router/app-connector enforcement is not verified from HuJSON alone", strings.Join(rule.Via, ", ")))
	}
	var posture []string
	if len(rule.SrcPosture) > 0 {
		posture = rule.SrcPosture
	} else if !rule.SkipDefaultPosture {
		posture = p.DefaultSrcPosture
	}
	if len(posture) > 0 {
		out = append(out, "Requires device posture "+strings.Join(posture, ", "))
	}
	if slices.Contains(rule.Src, "autogroup:admin") {
		matchedNonAdmin := slices.ContainsFunc(rule.Src, func(s string) bool {
			return s != "autogroup:admin" && matchesSelector(s, srcPeer, p.Groups, p.Hosts, nil)
		})
		if !matchedNonAdmin {
			out = append(out, "autogroup:admin membership is inferred; admin roles are not part of the policy file")
		}
	}
	return out
}

func ruleHasUnmodeledSelector(list []string, isACL bool) bool {
	for _, raw := range list {
		target := raw
		if isACL {
			target, _ = splitACLTargetAndPorts(raw)
		}
		if unmodeledSelectorReason(target) != "" {
			return true
		}
	}
	return false
}

func resolveCompiledFilterForPeer(dst PeerInput, filters map[string]CompiledNodePacketFilter) (CompiledNodePacketFilter, bool) {
	if len(filters) == 0 {
		return CompiledNodePacketFilter{}, false
	}
	if dst.NodeID != "" {
		if f, ok := filters[dst.NodeID]; ok {
			return f, true
		}
	}
	if f, ok := filters[dst.ID]; ok {
		return f, true
	}
	for _, ip := range peerIPs(dst) {
		if f, ok := filters[ip]; ok {
			return f, true
		}
	}
	return CompiledNodePacketFilter{}, false
}

func dstMatchesSubnetCIDR(rawDst, cidr string, hosts map[string]string) bool {
	resolved := rawDst
	if mapped, ok := hosts[rawDst]; ok {
		resolved = mapped
	}
	if resolved == "*" {
		return true
	}
	if strings.HasPrefix(resolved, "tag:") ||
		strings.HasPrefix(resolved, "group:") ||
		strings.HasPrefix(resolved, "autogroup:") ||
		strings.Contains(resolved, "@") {
		return false
	}
	return CIDRsOverlap(resolved, cidr)
}

func uniqueSortedStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	slices.Sort(out)
	return out
}

// Evaluate computes the policy reachability matrix, policy edges, subnet access
// maps, and honest verification badges for a set of peers.
func Evaluate(p *ParsedPolicy, source PolicySource, peers []PeerInput, opts EvaluateOptions) *EvaluationResult {
	warnings := make([]PolicyWarning, 0)
	if p != nil {
		warnings = append(warnings, p.Warnings...)
	}

	packetFilterNodes := make(map[string]struct{})
	if p != nil {
		referencedTags := make(map[string]bool)
		trackTag := func(raw string) {
			target, _ := splitACLTargetAndPorts(raw)
			if strings.HasPrefix(target, "tag:") {
				referencedTags[target] = true
			}
		}
		for _, r := range p.Rules {
			for _, s := range r.Src {
				trackTag(s)
			}
			for _, d := range r.Dst {
				trackTag(d)
			}
			for _, v := range r.Via {
				trackTag(v)
			}
		}
		for _, s := range p.SSHRules {
			for _, src := range s.Src {
				trackTag(src)
			}
			for _, dst := range s.Dst {
				trackTag(dst)
			}
		}
		for _, peer := range peers {
			for _, tag := range peer.Tags {
				if _, ok := p.TagOwners[tag]; !ok {
					warnings = append(warnings, PolicyWarning{
						ID:       fmt.Sprintf("peer-missing-tagowner:%s:%s", peer.ID, tag),
						Severity: "warn",
						Title:    fmt.Sprintf("Peer %s uses undeclared tag %s", peer.HostName, tag),
						Detail:   fmt.Sprintf("Live peer %q carries %s, which is missing from tagOwners.", peer.HostName, tag),
					})
				}
				if !referencedTags[tag] {
					warnings = append(warnings, PolicyWarning{
						ID:       fmt.Sprintf("peer-unreferenced-tag:%s:%s", peer.ID, tag),
						Severity: "warn",
						Title:    fmt.Sprintf("Tagged node %s (%s) missing from ACL/grant rules", peer.HostName, tag),
						Detail:   fmt.Sprintf("Peer %q carries %s, which is not matched by any ACL or grant rule.", peer.HostName, tag),
					})
				}
			}
		}
	}

	peerIDs := make([]string, len(peers))
	for i, peer := range peers {
		peerIDs[i] = peer.ID
	}

	cells := make([][]ReachabilityCell, len(peers))
	policyEdges := make([]PolicyEdge, 0)

	for i, srcPeer := range peers {
		row := make([]ReachabilityCell, len(peers))
		srcIPs := peerIPs(srcPeer)

		for j, dstPeer := range peers {
			if srcPeer.ID == dstPeer.ID {
				row[j] = ReachabilityCell{
					SrcPeerID:       srcPeer.ID,
					DstPeerID:       dstPeer.ID,
					Access:          "self",
					Ports:           []string{},
					RuleTypes:       []string{},
					MatchingRules:   []PolicyRuleSummary{},
					IsolationChecks: []IsolationCheckResult{},
					Verification:    VerificationUnverified,
				}
				continue
			}

			compiledDst, hasPF := resolveCompiledFilterForPeer(dstPeer, opts.CompiledFilters)
			if hasPF {
				nodeKey := dstPeer.NodeID
				if nodeKey == "" {
					nodeKey = dstPeer.ID
				}
				packetFilterNodes[nodeKey] = struct{}{}
			}

			if p == nil && !hasPF {
				row[j] = ReachabilityCell{
					SrcPeerID:          srcPeer.ID,
					DstPeerID:          dstPeer.ID,
					Access:             "unknown",
					Ports:              []string{},
					RuleTypes:          []string{},
					MatchingRules:      []PolicyRuleSummary{},
					IsolationChecks:    []IsolationCheckResult{},
					Verification:       VerificationUnverified,
					VerificationDetail: "No policy document or compiled PacketFilter available.",
				}
				continue
			}

			var matchingRules []PolicyRuleSummary
			var grantedPorts []string
			var unconditionalPorts []string
			ruleTypesSet := make(map[string]bool)
			var conditionNotes []string
			var viaSet []string
			hasUnconditionalRule := false

			if p != nil {
				for _, rule := range p.Rules {
					srcMatch := slices.ContainsFunc(rule.Src, func(s string) bool {
						return matchesSelector(s, srcPeer, p.Groups, p.Hosts, &dstPeer)
					})
					unmodeledSrc := ruleHasUnmodeledSelector(rule.Src, false)
					if !srcMatch && !unmodeledSrc {
						continue
					}

					ruleMatchedDst := false
					ruleAddedPort := false
					var rulePorts []string
					unmodeledDst := ruleHasUnmodeledSelector(rule.Dst, rule.RuleType == "acl")
					if rule.RuleType == "acl" {
						for _, rawDst := range rule.Dst {
							target, dstPorts := splitACLTargetAndPorts(rawDst)
							if matchesSelector(target, dstPeer, p.Groups, p.Hosts, &srcPeer) {
								ruleMatchedDst = true
								proto := ""
								if len(rule.IPProto) > 0 {
									proto = rule.IPProto[0]
								}
								for _, pt := range applyACLProto(dstPorts, proto) {
									rulePorts = append(rulePorts, pt)
									ruleAddedPort = true
								}
							}
						}
					} else {
						if slices.ContainsFunc(rule.Dst, func(target string) bool {
							return matchesSelector(target, dstPeer, p.Groups, p.Hosts, &srcPeer)
						}) {
							ruleMatchedDst = true
							// App-only capability grants have empty rule.Ports and grant zero L3/L4 port access.
							for _, pt := range rule.Ports {
								rulePorts = append(rulePorts, pt)
								ruleAddedPort = true
							}
						}
					}

					// App-only grant with no L3/L4 ports grants zero network access regardless of posture/via.
					if rule.RuleType == "grant" && len(rule.Ports) == 0 && len(rule.UnmodeledReasons) == 0 {
						continue
					}

					if (ruleMatchedDst || unmodeledDst) && (ruleAddedPort || len(rule.UnmodeledReasons) > 0) {
						matchingRules = append(matchingRules, rule)
						ruleTypesSet[rule.RuleType] = true
						viaSet = append(viaSet, rule.Via...)
						reasons := ruleConditions(rule, p, srcPeer)
						if (unmodeledSrc || unmodeledDst) && len(reasons) == 0 {
							reasons = append(reasons, "Rule contains selector not modeled by evaluator")
						}
						if len(reasons) > 0 {
							conditionNotes = append(conditionNotes, reasons...)
						} else if srcMatch && ruleMatchedDst {
							hasUnconditionalRule = true
							unconditionalPorts = append(unconditionalPorts, rulePorts...)
							grantedPorts = append(grantedPorts, rulePorts...)
						}
					}
				}
			}

			uncondCollapsed := collapsePortSet(unconditionalPorts)
			uncondFull := slices.Contains(uncondCollapsed, "*")
			portsList := collapsePortSet(grantedPorts)
			fullAccess := slices.Contains(portsList, "*")
			conditional := len(conditionNotes) > 0 && !uncondFull
			conditions := uniqueSortedStrings(conditionNotes)
			via := uniqueSortedStrings(viaSet)

			access := "unknown"
			verifiedByPF := false
			verification := VerificationHuJSONEstimate
			verificationDetail := "Estimated from HuJSON policy; not verified by compiled PacketFilter or /acl/preview."
			if p != nil {
				switch {
				case conditional:
					// Unmodeled constructs MUST produce unverified, never allowed.
					access = "unknown"
					portsList = []string{}
					fullAccess = false
					verification = VerificationUnverified
					verificationDetail = "Unverified from HuJSON alone (" + strings.Join(conditions, "; ") + ")."
				case !hasUnconditionalRule:
					access = "denied"
					portsList = []string{}
					fullAccess = false
				case fullAccess:
					access = "full"
				default:
					access = "scoped"
				}
			}
			drift := ""

			if hasPF {
				dstIPs := peerIPs(dstPeer)
				pfRes := EvaluateCompiledFilter(compiledDst.Rules, srcIPs, dstIPs)
				verifiedByPF = true
				if p != nil {
					if diffMsg := DiffAccessAgainstPacketFilter(access, portsList, pfRes); diffMsg != "" {
						drift = diffMsg
						verification = VerificationDrift
						verificationDetail = diffMsg
						warnings = append(warnings, PolicyWarning{
							ID:       fmt.Sprintf("packet-filter-drift:%s->%s", srcPeer.ID, dstPeer.ID),
							Severity: "warn",
							Title:    fmt.Sprintf("PacketFilter drift: %s -> %s", srcPeer.HostName, dstPeer.HostName),
							Detail:   diffMsg,
						})
					} else {
						verification = VerificationPacketFilter
						verificationDetail = "Matches node compiled PacketFilter."
					}
				} else {
					verification = VerificationPacketFilter
					verificationDetail = "Verified from node compiled PacketFilter (no HuJSON policy loaded)."
				}
				// Enforced PacketFilter is ground truth for the destination node.
				portsList = pfRes.Ports
				fullAccess = pfRes.FullAccess
				switch {
				case !pfRes.Allowed:
					access = "denied"
				case pfRes.FullAccess:
					access = "full"
				default:
					access = "scoped"
				}
				conditional = false
			}

			if matchingRules == nil {
				matchingRules = []PolicyRuleSummary{}
			}
			if portsList == nil {
				portsList = []string{}
			}
			ruleTypes := make([]string, 0, len(ruleTypesSet))
			if ruleTypesSet["acl"] {
				ruleTypes = append(ruleTypes, "acl")
			}
			if ruleTypesSet["grant"] {
				ruleTypes = append(ruleTypes, "grant")
			}

			row[j] = ReachabilityCell{
				SrcPeerID:              srcPeer.ID,
				DstPeerID:              dstPeer.ID,
				Access:                 access,
				Ports:                  portsList,
				RuleTypes:              ruleTypes,
				MatchingRules:          matchingRules,
				IsolationChecks:        []IsolationCheckResult{},
				Conditional:            conditional,
				Conditions:             conditions,
				VerifiedByPacketFilter: verifiedByPF,
				Verification:           verification,
				VerificationDetail:     verificationDetail,
				Via:                    via,
				Drift:                  drift,
			}

			if access == "full" || access == "scoped" {
				connType := dstPeer.ConnectionType
				if connType == "self" || connType == "" {
					connType = srcPeer.ConnectionType
				}
				ruleType := "acl"
				if ruleTypesSet["grant"] {
					ruleType = "grant"
				}
				latency := dstPeer.LatencyMs
				if latency == nil {
					latency = srcPeer.LatencyMs
				}
				relay := dstPeer.Relay
				if relay == "" {
					relay = srcPeer.Relay
				}
				policyEdges = append(policyEdges, PolicyEdge{
					ID:                     fmt.Sprintf("policy:%s->%s", srcPeer.ID, dstPeer.ID),
					SourcePeerID:           srcPeer.ID,
					TargetPeerID:           dstPeer.ID,
					ConnectionType:         connType,
					Ports:                  append([]string(nil), portsList...),
					RuleType:               ruleType,
					FullAccess:             fullAccess,
					Allowed:                true,
					Conditional:            conditional,
					VerifiedByPacketFilter: verifiedByPF,
					Verification:           verification,
					Via:                    append([]string(nil), via...),
					Drift:                  drift,
					LatencyMs:              latency,
					Relay:                  relay,
					Label:                  formatPortsLabel(portsList),
				})
			}
		}
		cells[i] = row
	}

	// Evaluate approved subnet router CIDRs separately from router host IPs.
	subnetAccess := make(map[string]SubnetAccessResult, len(opts.SubnetZones))
	subnetUnverified := make(map[string]map[string][]string, len(opts.SubnetZones))
	peerByID := make(map[string]PeerInput, len(peers))
	for _, peer := range peers {
		peerByID[peer.ID] = peer
	}
	for _, zone := range opts.SubnetZones {
		sa := SubnetAccessResult{
			ZoneID:             zone.ID,
			ReachableFromPeers: []string{},
			AccessByPeer:       map[string][]string{},
		}
		unvByPeer := map[string][]string{}
		if zone.Approved && (p != nil || len(opts.CompiledFilters) > 0) {
			routerPeer, hasRouter := peerByID[zone.RouterPeerID]
			var compiledRouter CompiledNodePacketFilter
			var hasCompiledRouter bool
			if hasRouter {
				compiledRouter, hasCompiledRouter = resolveCompiledFilterForPeer(routerPeer, opts.CompiledFilters)
			}
			for _, srcPeer := range peers {
				if srcPeer.ID == zone.RouterPeerID {
					continue
				}
				if hasCompiledRouter {
					pfRes := EvaluateCompiledFilter(compiledRouter.Rules, peerIPs(srcPeer), []string{zone.CIDR})
					if pfRes.Allowed {
						sa.ReachableFromPeers = append(sa.ReachableFromPeers, srcPeer.ID)
						sa.AccessByPeer[srcPeer.ID] = pfRes.Ports
					}
					continue
				}
				if p == nil {
					continue
				}
				var other *PeerInput
				if hasRouter {
					rp := routerPeer
					other = &rp
				}
				var ports []string
				var unvReasons []string
				for _, rule := range p.Rules {
					srcMatch := slices.ContainsFunc(rule.Src, func(s string) bool {
						return matchesSelector(s, srcPeer, p.Groups, p.Hosts, other)
					})
					unmodeledSrc := ruleHasUnmodeledSelector(rule.Src, false)
					if !srcMatch && !unmodeledSrc {
						continue
					}
					if rule.RuleType == "grant" && len(rule.Ports) == 0 && len(rule.UnmodeledReasons) == 0 {
						continue
					}
					var rulePorts []string
					matched := false
					unmodeledDst := ruleHasUnmodeledSelector(rule.Dst, rule.RuleType == "acl")
					if rule.RuleType == "acl" {
						proto := ""
						if len(rule.IPProto) > 0 {
							proto = rule.IPProto[0]
						}
						for _, rawDst := range rule.Dst {
							target, dstPorts := splitACLTargetAndPorts(rawDst)
							if dstMatchesSubnetCIDR(target, zone.CIDR, p.Hosts) {
								matched = true
								rulePorts = append(rulePorts, applyACLProto(dstPorts, proto)...)
							}
						}
					} else if slices.ContainsFunc(rule.Dst, func(target string) bool {
						return dstMatchesSubnetCIDR(target, zone.CIDR, p.Hosts)
					}) {
						matched = true
						rulePorts = append(rulePorts, rule.Ports...)
					}
					if matched || unmodeledDst {
						reasons := ruleConditions(rule, p, srcPeer)
						if (unmodeledSrc || unmodeledDst) && len(reasons) == 0 {
							reasons = append(reasons, "Rule contains selector not modeled by evaluator")
						}
						if len(reasons) > 0 {
							unvReasons = append(unvReasons, reasons...)
						} else if srcMatch && matched {
							ports = append(ports, rulePorts...)
						}
					}
				}
				collapsed := collapsePortSet(ports)
				if len(unvReasons) > 0 && !slices.Contains(collapsed, "*") {
					unvByPeer[srcPeer.ID] = uniqueSortedStrings(unvReasons)
					continue
				}
				if len(collapsed) > 0 {
					sa.ReachableFromPeers = append(sa.ReachableFromPeers, srcPeer.ID)
					sa.AccessByPeer[srcPeer.ID] = collapsed
				}
			}
		}
		subnetAccess[zone.ID] = sa
		if len(unvByPeer) > 0 {
			subnetUnverified[zone.ID] = unvByPeer
		}
	}

	allTagsSet := make(map[string]struct{})
	if p != nil {
		for tag := range p.TagOwners {
			allTagsSet[tag] = struct{}{}
		}
	}
	for _, peer := range peers {
		for _, tag := range peer.Tags {
			allTagsSet[tag] = struct{}{}
		}
	}
	allTags := make([]string, 0, len(allTagsSet))
	for tag := range allTagsSet {
		allTags = append(allTags, tag)
	}
	slices.Sort(allTags)

	pfNodes := make([]string, 0, len(packetFilterNodes))
	for n := range packetFilterNodes {
		pfNodes = append(pfNodes, n)
	}
	slices.Sort(pfNodes)

	summary := PolicySummary{
		Loaded:    p != nil || len(pfNodes) > 0,
		Source:    source,
		Tags:      allTags,
		TagOwners: map[string][]string{},
		Groups:    map[string][]string{},
		Hosts:     map[string]string{},
		Rules:     []PolicyRuleSummary{},
		SSHRules:  []SSHRuleSummary{},
		NodeAttrs: []NodeAttrSummary{},
		Postures:  map[string][]string{},
		Warnings:  warnings,
	}
	if len(pfNodes) > 0 {
		summary.PacketFilterNodes = pfNodes
	}
	if p != nil {
		sshCount := len(p.SSHRules)
		testsCount := len(p.PolicyTests)
		summary.GroupsCount = len(p.Groups)
		summary.HostsCount = len(p.Hosts)
		summary.TagOwnersCount = len(p.TagOwners)
		summary.ACLsCount = p.ACLsCount
		summary.GrantsCount = p.GrantsCount
		summary.SSHCount = &sshCount
		summary.TestsCount = &testsCount
		summary.TagOwners = p.TagOwners
		summary.Groups = p.Groups
		summary.Hosts = p.Hosts
		summary.Rules = p.Rules
		summary.SSHRules = p.SSHRules
		summary.AutoApprovers = p.AutoApprovers
		summary.NodeAttrs = p.NodeAttrs
		summary.Postures = p.Postures
		summary.PolicyTests = p.PolicyTests
	}

	return &EvaluationResult{
		PolicySummary:    summary,
		PeerIDs:          peerIDs,
		Cells:            cells,
		PolicyEdges:      policyEdges,
		SubnetAccess:     subnetAccess,
		SubnetUnverified: subnetUnverified,
	}
}
