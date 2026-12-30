package policy

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/tailscale/hujson"
)

type rawACLEntry struct {
	Action     string   `json:"action"`
	Src        []string `json:"src"`
	Dst        []string `json:"dst"`
	Proto      string   `json:"proto"`
	SrcPosture []string `json:"srcPosture"`
}

type rawGrantEntry struct {
	Src        []string       `json:"src"`
	Dst        []string       `json:"dst"`
	IP         []string       `json:"ip"`
	Via        []string       `json:"via"`
	App        map[string]any `json:"app"`
	SrcPosture []string       `json:"srcPosture"`
}

type rawSSHEntry struct {
	Action      string   `json:"action"`
	Src         []string `json:"src"`
	Dst         []string `json:"dst"`
	Users       []string `json:"users"`
	CheckPeriod string   `json:"checkPeriod"`
	Recorder    []string `json:"recorder"`
}

type rawTestEntry struct {
	Src        string   `json:"src"`
	Accept     []string `json:"accept"`
	Deny       []string `json:"deny"`
	SrcPosture []string `json:"srcPosture"`
}

type rawNodeAttrEntry struct {
	Target []string       `json:"target"`
	Attr   []string       `json:"attr"`
	App    map[string]any `json:"app"`
}

type rawPolicy struct {
	Groups            map[string][]string   `json:"groups"`
	Hosts             map[string]string     `json:"hosts"`
	IPSets            map[string][]string   `json:"ipsets"`
	TagOwners         map[string][]string   `json:"tagOwners"`
	ACLs              []rawACLEntry         `json:"acls"`
	Grants            []rawGrantEntry       `json:"grants"`
	SSH               []rawSSHEntry         `json:"ssh"`
	Tests             []rawTestEntry        `json:"tests"`
	AutoApprovers     *AutoApproversSummary `json:"autoApprovers"`
	NodeAttrs         []rawNodeAttrEntry    `json:"nodeAttrs"`
	Postures          map[string][]string   `json:"postures"`
	DefaultSrcPosture []string              `json:"defaultSrcPosture"`
}

// ParseHuJSON parses a Tailscale HuJSON policy document using tailscale/hujson
// Standardize and returns normalized rules plus static hygiene warnings.
func ParseHuJSON(raw string) (*ParsedPolicy, error) {
	standardized, err := hujson.Standardize([]byte(raw))
	if err != nil {
		return nil, fmt.Errorf("policy: invalid HuJSON: %w", err)
	}

	var parsed rawPolicy
	if err := json.Unmarshal(standardized, &parsed); err != nil {
		return nil, fmt.Errorf("policy: decode JSON: %w", err)
	}

	groups := parsed.Groups
	if groups == nil {
		groups = map[string][]string{}
	}
	hosts := parsed.Hosts
	if hosts == nil {
		hosts = map[string]string{}
	}
	tagOwners := parsed.TagOwners
	if tagOwners == nil {
		tagOwners = map[string][]string{}
	}
	postures := parsed.Postures
	if postures == nil {
		postures = map[string][]string{}
	}

	rules := make([]PolicyRuleSummary, 0, len(parsed.ACLs)+len(parsed.Grants))
	warnings := make([]PolicyWarning, 0)
	ruleIdx := 0

	for _, acl := range parsed.ACLs {
		action := strings.ToLower(strings.TrimSpace(acl.Action))
		if action == "" {
			action = "accept"
		}
		if action != "accept" {
			warnings = append(warnings, PolicyWarning{
				ID:       fmt.Sprintf("invalid-acl-action:%d", ruleIdx),
				Severity: "warn",
				Title:    fmt.Sprintf("Unsupported ACL action %q", acl.Action),
				Detail:   `Tailscale ACLs are default-deny and only support action "accept".`,
			})
			continue
		}

		src := append([]string(nil), acl.Src...)
		rawDsts := append([]string(nil), acl.Dst...)
		if slices.Contains(src, "autogroup:self") {
			warnings = append(warnings, PolicyWarning{
				ID:       "autogroup-self-src",
				Severity: "warn",
				Title:    "autogroup:self used in src",
				Detail:   "Tailscale only permits autogroup:self as a destination selector, never in src.",
			})
		}

		ports := make([]string, 0)
		var unmodeled []string
		for _, s := range src {
			if reason := unmodeledSelectorReason(s); reason != "" {
				unmodeled = appendUnique(unmodeled, reason)
			}
		}
		if proto := strings.ToLower(strings.TrimSpace(acl.Proto)); proto != "" {
			if _, ok := normalizeModeledProto(proto); !ok {
				unmodeled = appendUnique(unmodeled, fmt.Sprintf("unmodeled protocol %q", proto))
			}
		}
		for _, d := range rawDsts {
			trimmed := strings.TrimSpace(d)
			if trimmed != "" &&
				trimmed != "*" &&
				trimmed != "autogroup:internet" &&
				!strings.HasPrefix(trimmed, "autogroup:internet:") {
				if !aclDstHasPort(trimmed) {
					warnings = append(warnings, PolicyWarning{
						ID:       fmt.Sprintf("acl-dst-missing-port:%d:%s", ruleIdx, trimmed),
						Severity: "warn",
						Title:    fmt.Sprintf("ACL dst %q omits :ports", trimmed),
						Detail:   "Tailscale ACL dst entries require an explicit port suffix (for example :443 or :*).",
					})
				}
			}
			target, dstPorts := splitACLTargetAndPorts(d)
			if reason := unmodeledSelectorReason(target); reason != "" {
				unmodeled = appendUnique(unmodeled, reason)
			}
			for _, pt := range dstPorts {
				if !isValidPortSpanToken(pt) {
					unmodeled = appendUnique(unmodeled, fmt.Sprintf("unmodeled port spec %q", pt))
				}
			}
			for _, p := range applyACLProto(dstPorts, acl.Proto) {
				if !slices.Contains(ports, p) {
					ports = append(ports, p)
				}
			}
		}
		if len(ports) == 0 {
			ports = []string{"*"}
		}

		rule := PolicyRuleSummary{
			Index:            ruleIdx,
			RuleType:         "acl",
			Action:           "accept",
			Src:              src,
			Dst:              rawDsts,
			Ports:            ports,
			UnmodeledReasons: unmodeled,
		}
		if proto := strings.TrimSpace(acl.Proto); proto != "" {
			if norm, ok := normalizeModeledProto(proto); ok {
				rule.IPProto = []string{norm}
			} else {
				rule.IPProto = []string{strings.ToLower(proto)}
			}
		}
		if acl.SrcPosture != nil && len(acl.SrcPosture) == 0 {
			rule.SkipDefaultPosture = true
		} else if len(acl.SrcPosture) > 0 {
			rule.SrcPosture = append([]string(nil), acl.SrcPosture...)
		}
		rules = append(rules, rule)
		ruleIdx++
	}

	for _, grant := range parsed.Grants {
		src := append([]string(nil), grant.Src...)
		dst := append([]string(nil), grant.Dst...)
		var unmodeled []string
		for _, s := range src {
			if reason := unmodeledSelectorReason(s); reason != "" {
				unmodeled = appendUnique(unmodeled, reason)
			}
		}
		for _, d := range dst {
			if reason := unmodeledSelectorReason(d); reason != "" {
				unmodeled = appendUnique(unmodeled, reason)
			}
		}
		if slices.Contains(src, "autogroup:self") {
			warnings = append(warnings, PolicyWarning{
				ID:       "autogroup-self-src",
				Severity: "warn",
				Title:    "autogroup:self used in src",
				Detail:   "Tailscale only permits autogroup:self as a destination selector, never in src.",
			})
		}
		if len(grant.Via) > 0 {
			warnings = append(warnings, PolicyWarning{
				ID:       fmt.Sprintf("grant-via:%d", ruleIdx),
				Severity: "info",
				Title:    fmt.Sprintf("Grant #%d routes traffic via %s", ruleIdx+1, strings.Join(grant.Via, ", ")),
				Detail:   "Enforced through the named router/app connector; verify with PacketFilter or /acl/preview.",
			})
		}

		// App-only capability grants confer zero L3/L4 network port access.
		ports, ipUnmodeled := normalizeGrantIPPortsChecked(grant.IP)
		for _, reason := range ipUnmodeled {
			unmodeled = appendUnique(unmodeled, reason)
		}
		rule := PolicyRuleSummary{
			Index:            ruleIdx,
			RuleType:         "grant",
			Action:           "accept",
			Src:              src,
			Dst:              dst,
			Ports:            ports,
			UnmodeledReasons: unmodeled,
		}
		if len(grant.App) > 0 {
			rule.GrantApps = grant.App
		}
		if len(grant.Via) > 0 {
			rule.Via = append([]string(nil), grant.Via...)
		}
		if grant.SrcPosture != nil && len(grant.SrcPosture) == 0 {
			rule.SkipDefaultPosture = true
		} else if len(grant.SrcPosture) > 0 {
			rule.SrcPosture = append([]string(nil), grant.SrcPosture...)
		}
		rules = append(rules, rule)
		ruleIdx++
	}

	sshRules := make([]SSHRuleSummary, 0, len(parsed.SSH))
	for idx, entry := range parsed.SSH {
		action := "accept"
		if strings.EqualFold(strings.TrimSpace(entry.Action), "check") {
			action = "check"
		}
		sshRules = append(sshRules, SSHRuleSummary{
			Index:       idx,
			Action:      action,
			Src:         append([]string(nil), entry.Src...),
			Dst:         append([]string(nil), entry.Dst...),
			Users:       append([]string(nil), entry.Users...),
			CheckPeriod: entry.CheckPeriod,
			Recorder:    append([]string(nil), entry.Recorder...),
		})
	}

	nodeAttrs := make([]NodeAttrSummary, 0, len(parsed.NodeAttrs))
	for _, entry := range parsed.NodeAttrs {
		na := NodeAttrSummary{
			Target: append([]string(nil), entry.Target...),
			Attr:   append([]string(nil), entry.Attr...),
		}
		if len(entry.App) > 0 {
			na.App = entry.App
		}
		nodeAttrs = append(nodeAttrs, na)
	}

	policyTests := make([]PolicyTestCase, 0, len(parsed.Tests))
	for idx, t := range parsed.Tests {
		src := t.Src
		if src == "" {
			src = "*"
		}
		policyTests = append(policyTests, PolicyTestCase{
			Index:      idx,
			Src:        src,
			Accept:     append([]string(nil), t.Accept...),
			Deny:       append([]string(nil), t.Deny...),
			SrcPosture: append([]string(nil), t.SrcPosture...),
		})
	}

	// Static policy hygiene checks: direct self-ownership and multi-hop tagOwners cycles.
	for tag, owners := range tagOwners {
		if slices.Contains(owners, tag) {
			warnings = append(warnings, PolicyWarning{
				ID:       "tag-self-owner:" + tag,
				Severity: "warn",
				Title:    "Tag self-ownership on " + tag,
				Detail:   fmt.Sprintf("tagOwners[%q] lists %q as its own owner, which is invalid or cyclic in Tailscale ACLs.", tag, tag),
			})
		}
	}
	for tag := range tagOwners {
		if hasTagCycle(tag, tagOwners) {
			warnings = append(warnings, PolicyWarning{
				ID:       "tag-cycle:" + tag,
				Severity: "warn",
				Title:    "Cyclic tagOwners chain on " + tag,
				Detail:   "tagOwners contains a cycle involving " + tag + ".",
			})
		}
	}

	referencedTags := make(map[string]bool)
	recordTag := func(expr string) {
		target, _ := splitACLTargetAndPorts(expr)
		if strings.HasPrefix(target, "tag:") {
			referencedTags[target] = true
		}
	}
	for _, r := range rules {
		for _, s := range r.Src {
			recordTag(s)
		}
		for _, d := range r.Dst {
			recordTag(d)
		}
		for _, v := range r.Via {
			recordTag(v)
		}
	}
	for _, ssh := range sshRules {
		for _, s := range ssh.Src {
			recordTag(s)
		}
		for _, d := range ssh.Dst {
			recordTag(d)
		}
	}
	for _, na := range nodeAttrs {
		for _, t := range na.Target {
			recordTag(t)
		}
	}
	if parsed.AutoApprovers != nil {
		for _, approvers := range parsed.AutoApprovers.Routes {
			for _, a := range approvers {
				recordTag(a)
			}
		}
		for _, a := range parsed.AutoApprovers.ExitNode {
			recordTag(a)
		}
	}

	for tag := range tagOwners {
		if !referencedTags[tag] {
			warnings = append(warnings, PolicyWarning{
				ID:       "unused-tag:" + tag,
				Severity: "info",
				Title:    fmt.Sprintf("Tag %s has no policy rules", tag),
				Detail:   tag + " is defined in tagOwners but is not referenced in any ACL or grant rule.",
			})
		}
	}

	for _, r := range rules {
		if slices.Contains(r.Src, "*") && slices.Contains(r.Ports, "*") {
			if slices.ContainsFunc(r.Dst, func(d string) bool { return d == "*" || d == "*:*" }) {
				warnings = append(warnings, PolicyWarning{
					ID:       fmt.Sprintf("open-wildcard-rule:%d", r.Index),
					Severity: "warn",
					Title:    "Overly permissive * -> *:* rule detected",
					Detail:   fmt.Sprintf("Rule #%d (%s) permits all sources to reach all destinations on all ports.", r.Index+1, r.RuleType),
				})
			}
		}
	}

	return &ParsedPolicy{
		Groups:            groups,
		Hosts:             hosts,
		TagOwners:         tagOwners,
		Rules:             rules,
		SSHRules:          sshRules,
		AutoApprovers:     parsed.AutoApprovers,
		NodeAttrs:         nodeAttrs,
		Postures:          postures,
		DefaultSrcPosture: append([]string(nil), parsed.DefaultSrcPosture...),
		PolicyTests:       policyTests,
		Warnings:          warnings,
		ACLsCount:         len(parsed.ACLs),
		GrantsCount:       len(parsed.Grants),
		RawHuJSON:         raw,
	}, nil
}

func hasTagCycle(start string, tagOwners map[string][]string) bool {
	visiting := make(map[string]bool)
	var dfs func(cur string) bool
	dfs = func(cur string) bool {
		if visiting[cur] {
			return true
		}
		visiting[cur] = true
		for _, owner := range tagOwners[cur] {
			if strings.HasPrefix(owner, "tag:") && owner != cur && dfs(owner) {
				return true
			}
		}
		delete(visiting, cur)
		return false
	}
	return dfs(start)
}

func aclDstHasPort(trimmed string) bool {
	if strings.HasPrefix(trimmed, "[") {
		return strings.Contains(trimmed, "]:")
	}
	if strings.HasPrefix(trimmed, "tag:") || strings.HasPrefix(trimmed, "group:") || strings.HasPrefix(trimmed, "autogroup:") {
		first := strings.IndexByte(trimmed, ':')
		return first != -1 && strings.IndexByte(trimmed[first+1:], ':') != -1
	}
	if _, err := netip.ParseAddr(trimmed); err == nil {
		return false
	}
	return strings.Contains(trimmed, ":")
}

func splitACLTargetAndPorts(dstExpr string) (string, []string) {
	trimmed := strings.TrimSpace(dstExpr)
	if strings.HasPrefix(trimmed, "[") {
		if closeIdx := strings.IndexByte(trimmed, ']'); closeIdx != -1 {
			target := trimmed[1:closeIdx]
			rest := trimmed[closeIdx+1:]
			if strings.HasPrefix(rest, ":") {
				return target, splitTrimmedCSV(rest[1:])
			}
			return target, []string{"*"}
		}
	}

	if strings.HasPrefix(trimmed, "tag:") || strings.HasPrefix(trimmed, "group:") || strings.HasPrefix(trimmed, "autogroup:") {
		first := strings.IndexByte(trimmed, ':')
		if first != -1 {
			if rel := strings.IndexByte(trimmed[first+1:], ':'); rel != -1 {
				second := first + 1 + rel
				return trimmed[:second], splitTrimmedCSV(trimmed[second+1:])
			}
		}
		return trimmed, []string{"*"}
	}

	if _, err := netip.ParseAddr(trimmed); err != nil {
		if last := strings.LastIndexByte(trimmed, ':'); last != -1 {
			return trimmed[:last], splitTrimmedCSV(trimmed[last+1:])
		}
	}
	return trimmed, []string{"*"}
}

func splitTrimmedCSV(s string) []string {
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func appendUnique(dst []string, val string) []string {
	if val == "" || slices.Contains(dst, val) {
		return dst
	}
	return append(dst, val)
}

func isModeledAutogroup(sel string) bool {
	switch sel {
	case "autogroup:internet", "autogroup:tagged", "autogroup:member", "autogroup:self", "autogroup:admin":
		return true
	default:
		return false
	}
}

func unmodeledSelectorReason(raw string) string {
	sel := strings.TrimSpace(raw)
	if sel == "" {
		return ""
	}
	if strings.HasPrefix(sel, "autogroup:") && !isModeledAutogroup(sel) {
		return fmt.Sprintf("unmodeled selector %q", sel)
	}
	if strings.HasPrefix(sel, "svc:") {
		return fmt.Sprintf("unmodeled service selector %q", sel)
	}
	if strings.HasPrefix(sel, "cap:") {
		return fmt.Sprintf("unmodeled capability selector %q", sel)
	}
	if strings.HasPrefix(sel, "ipset:") {
		return fmt.Sprintf("unmodeled ipset selector %q", sel)
	}
	return ""
}

func normalizeModeledProto(proto string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(proto)) {
	case "*":
		return "*", true
	case "tcp", "6":
		return "tcp", true
	case "udp", "17":
		return "udp", true
	case "icmp", "icmpv4", "icmpv6", "1", "58":
		return "icmp", true
	default:
		return "", false
	}
}

func isValidPortSpanToken(tok string) bool {
	t := strings.TrimSpace(tok)
	if t == "*" {
		return true
	}
	if dash := strings.IndexByte(t, '-'); dash != -1 {
		if strings.IndexByte(t[dash+1:], '-') != -1 {
			return false
		}
		first, err1 := strconv.Atoi(t[:dash])
		last, err2 := strconv.Atoi(t[dash+1:])
		return err1 == nil && err2 == nil && first >= 1 && last <= 65535 && first <= last
	}
	n, err := strconv.Atoi(t)
	return err == nil && n >= 1 && n <= 65535
}

func normalizeGrantIPPortsChecked(ipSpec []string) ([]string, []string) {
	if len(ipSpec) == 0 {
		// App-only capability grants confer zero L3/L4 network port access.
		return []string{}, nil
	}
	out := make([]string, 0, len(ipSpec))
	var unmodeled []string
	for _, entry := range ipSpec {
		trimmed := strings.ToLower(strings.TrimSpace(entry))
		if trimmed == "" {
			continue
		}
		if trimmed == "*" {
			out = append(out, "*")
			continue
		}
		if proto, ok := normalizeModeledProto(trimmed); ok && proto == "icmp" {
			out = append(out, "icmp")
			continue
		}
		if colon := strings.IndexByte(trimmed, ':'); colon != -1 {
			if strings.IndexByte(trimmed[colon+1:], ':') != -1 {
				unmodeled = appendUnique(unmodeled, fmt.Sprintf("unmodeled grant ip %q", entry))
				continue
			}
			rawProto := trimmed[:colon]
			portSpan := trimmed[colon+1:]
			normProto, ok := normalizeModeledProto(rawProto)
			if !ok {
				unmodeled = appendUnique(unmodeled, fmt.Sprintf("unmodeled protocol %q in grant ip %q", rawProto, entry))
				continue
			}
			if normProto == "icmp" {
				if portSpan != "*" {
					unmodeled = appendUnique(unmodeled, fmt.Sprintf("unmodeled icmp selector %q", entry))
					continue
				}
				out = append(out, "icmp")
				continue
			}
			if !isValidPortSpanToken(portSpan) {
				unmodeled = appendUnique(unmodeled, fmt.Sprintf("unmodeled port spec %q", entry))
				continue
			}
			if normProto == "*" && portSpan == "*" {
				out = append(out, "*")
			} else {
				out = append(out, normProto+":"+portSpan)
			}
			continue
		}
		if isValidPortSpanToken(trimmed) {
			out = append(out, trimmed)
			continue
		}
		unmodeled = appendUnique(unmodeled, fmt.Sprintf("unmodeled grant ip %q", entry))
	}
	return out, unmodeled
}

func applyACLProto(ports []string, proto string) []string {
	p := strings.ToLower(strings.TrimSpace(proto))
	if p == "" {
		return ports
	}
	norm, ok := normalizeModeledProto(p)
	if !ok {
		norm = p
	}
	if norm == "icmp" {
		return []string{"icmp"}
	}
	if norm == "*" {
		return ports
	}
	out := make([]string, len(ports))
	for i, port := range ports {
		if strings.Contains(port, ":") {
			out[i] = port
		} else {
			out[i] = norm + ":" + port
		}
	}
	return out
}
