package policy

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/hardiksethi22/tailmesh/internal/config"
)

// DiffStatus classifies how reachability changed between two policies.
// "unverified" is always kept distinct from "newly_closed" so CI never mistakes
// an unmodeled construct (e.g. via, srcPosture, ipset:) for removed access.
type DiffStatus string

const (
	DiffNewlyOpened            DiffStatus = "newly_opened"
	DiffNewlyClosed            DiffStatus = "newly_closed"
	DiffPortsChanged           DiffStatus = "ports_changed"
	DiffBecameUnverified       DiffStatus = "became_unverified"
	DiffDeniedFromUnverified   DiffStatus = "denied_from_unverified"
)

// ReachabilityChange describes one changed (src, dst) pair between old and new policies.
type ReachabilityChange struct {
	SrcID        string     `json:"srcId"`
	DstID        string     `json:"dstId"`
	Status       DiffStatus `json:"status"`
	OldAccess    string     `json:"oldAccess"`
	NewAccess    string     `json:"newAccess"`
	AddedPorts   []string   `json:"addedPorts,omitempty"`
	RemovedPorts []string   `json:"removedPorts,omitempty"`
	Detail       string     `json:"detail,omitempty"`
}

// StructuralDiff summarizes policy-document section changes independent of peer topology.
type StructuralDiff struct {
	GroupsAdded    []string `json:"groupsAdded,omitempty"`
	GroupsRemoved  []string `json:"groupsRemoved,omitempty"`
	GroupsChanged  []string `json:"groupsChanged,omitempty"`
	HostsAdded     []string `json:"hostsAdded,omitempty"`
	HostsRemoved   []string `json:"hostsRemoved,omitempty"`
	HostsChanged   []string `json:"hostsChanged,omitempty"`
	TagsAdded      []string `json:"tagsAdded,omitempty"`
	TagsRemoved    []string `json:"tagsRemoved,omitempty"`
	TagsChanged    []string `json:"tagsChanged,omitempty"`
	RulesDelta     int      `json:"rulesDelta"`
	SSHRulesDelta  int      `json:"sshRulesDelta"`
	PosturesDelta  int      `json:"posturesDelta"`
	NodeAttrsDelta int      `json:"nodeAttrsDelta"`
}

// DiffSummary aggregates reachability and assertion counts for CI decisions.
type DiffSummary struct {
	NewlyOpened      int `json:"newlyOpened"`
	NewlyClosed      int `json:"newlyClosed"`
	PortsExpanded    int `json:"portsExpanded"`
	PortsNarrowed    int `json:"portsNarrowed"`
	Unverified       int `json:"unverified"`
	IsolationFailing int `json:"isolationFailing"`
}

// PolicyDiffResult is the structured output of DiffPolicies.
type PolicyDiffResult struct {
	PeerMode        string                 `json:"peerMode"` // "supplied" | "synthetic"
	PeersEvaluated  int                    `json:"peersEvaluated"`
	Structural      StructuralDiff         `json:"structural"`
	Changes         []ReachabilityChange   `json:"changes"`
	IsolationChecks []IsolationCheckResult `json:"isolationChecks,omitempty"`
	Summary         DiffSummary            `json:"summary"`
	Notes           []string               `json:"notes,omitempty"`
}

// RequiresReview reports whether CI should exit non-zero for this diff.
// Newly opened access, expanded ports, any unverified transition, or any
// non-passing isolation check all require review.
func (r PolicyDiffResult) RequiresReview() bool {
	return r.Summary.NewlyOpened > 0 ||
		r.Summary.PortsExpanded > 0 ||
		r.Summary.Unverified > 0 ||
		r.Summary.IsolationFailing > 0
}

// DiffPolicies compares two parsed Tailscale HuJSON policies using either caller-supplied
// peers or synthetic peers derived from selectors referenced in both policies.
func DiffPolicies(oldP, newP *ParsedPolicy, peers []PeerInput, isolationRules []config.ExpectedIsolationRule) PolicyDiffResult {
	peerMode := "supplied"
	var notes []string
	if len(peers) == 0 {
		peerMode = "synthetic"
		peers = synthesizePeers(oldP, newP)
		notes = append(notes,
			"No --peers file supplied; reachability was evaluated against synthetic peers derived from policy selectors.",
			"Real device tags, autogroup:admin/member/tagged/self membership, approved subnet routes, and runtime srcPosture require --peers or live /acl/preview.",
		)
	}

	oldEval := Evaluate(oldP, SourceLocalFile, peers, EvaluateOptions{})
	newEval := Evaluate(newP, SourceLocalFile, peers, EvaluateOptions{})

	res := PolicyDiffResult{
		PeerMode:       peerMode,
		PeersEvaluated: len(peers),
		Structural:     diffStructure(oldP, newP),
		Changes:        []ReachabilityChange{},
		Notes:          notes,
	}

	for i := range peers {
		for j := range peers {
			if i == j {
				continue
			}
			oldCell := oldEval.Cells[i][j]
			newCell := newEval.Cells[i][j]
			if change, ok := classifyCellDiff(oldCell, newCell); ok {
				res.Changes = append(res.Changes, change)
				switch change.Status {
				case DiffNewlyOpened:
					res.Summary.NewlyOpened++
				case DiffNewlyClosed:
					res.Summary.NewlyClosed++
				case DiffPortsChanged:
					if len(change.AddedPorts) > 0 {
						res.Summary.PortsExpanded++
					}
					if len(change.RemovedPorts) > 0 {
						res.Summary.PortsNarrowed++
					}
				case DiffBecameUnverified, DiffDeniedFromUnverified:
					res.Summary.Unverified++
				}
			}
		}
	}

	sort.Slice(res.Changes, func(i, j int) bool {
		a, b := res.Changes[i], res.Changes[j]
		if a.SrcID != b.SrcID {
			return a.SrcID < b.SrcID
		}
		return a.DstID < b.DstID
	})

	if len(isolationRules) > 0 {
		checks := EvaluateIsolationChecks(isolationRules, newEval, peers, nil, time.Now().UTC())
		res.IsolationChecks = checks
		for _, c := range checks {
			if c.Status != "pass" {
				res.Summary.IsolationFailing++
			}
		}
	}

	return res
}

func cellState(c ReachabilityCell) string {
	if c.Verification == VerificationUnverified || c.Access == "unknown" {
		return "unverified"
	}
	if c.Access == "full" || c.Access == "scoped" {
		return "allowed"
	}
	return "denied"
}

func normalizedCellPorts(c ReachabilityCell) []string {
	if c.Access == "full" {
		return []string{"*:*"}
	}
	out := append([]string(nil), c.Ports...)
	sort.Strings(out)
	return slices.Compact(out)
}

func classifyCellDiff(oldCell, newCell ReachabilityCell) (ReachabilityChange, bool) {
	oldState := cellState(oldCell)
	newState := cellState(newCell)

	base := ReachabilityChange{
		SrcID:     oldCell.SrcPeerID,
		DstID:     oldCell.DstPeerID,
		OldAccess: oldState,
		NewAccess: newState,
	}

	switch {
	case oldState == "unverified" && newState == "unverified":
		return ReachabilityChange{}, false
	case oldState == newState && oldState == "denied":
		return ReachabilityChange{}, false
	case oldState != "unverified" && newState == "unverified":
		base.Status = DiffBecameUnverified
		base.Detail = firstNonEmpty(newCell.VerificationDetail, "new policy depends on unmodeled constructs; not treated as closed")
		return base, true
	case oldState == "unverified" && newState == "denied":
		base.Status = DiffDeniedFromUnverified
		base.Detail = firstNonEmpty(oldCell.VerificationDetail, "old policy was unverified; verify closure against /acl/preview")
		return base, true
	case (oldState == "denied" || oldState == "unverified") && newState == "allowed":
		base.Status = DiffNewlyOpened
		base.AddedPorts = normalizedCellPorts(newCell)
		return base, true
	case oldState == "allowed" && newState == "denied":
		base.Status = DiffNewlyClosed
		base.RemovedPorts = normalizedCellPorts(oldCell)
		return base, true
	default:
		// Both allowed: compare canonical port sets.
		oldPorts := normalizedCellPorts(oldCell)
		newPorts := normalizedCellPorts(newCell)
		added, removed := diffStrings(oldPorts, newPorts)
		if len(added) == 0 && len(removed) == 0 {
			return ReachabilityChange{}, false
		}
		base.Status = DiffPortsChanged
		base.AddedPorts = added
		base.RemovedPorts = removed
		return base, true
	}
}

func diffStrings(oldVals, newVals []string) (added, removed []string) {
	for _, v := range newVals {
		if !slices.Contains(oldVals, v) {
			added = append(added, v)
		}
	}
	for _, v := range oldVals {
		if !slices.Contains(newVals, v) {
			removed = append(removed, v)
		}
	}
	sort.Strings(added)
	sort.Strings(removed)
	return added, removed
}

func diffMapKeys[V any](oldM, newM map[string]V) (added, removed, changed []string) {
	for k, ov := range oldM {
		nv, ok := newM[k]
		if !ok {
			removed = append(removed, k)
			continue
		}
		ob, _ := json.Marshal(ov)
		nb, _ := json.Marshal(nv)
		if string(ob) != string(nb) {
			changed = append(changed, k)
		}
	}
	for k := range newM {
		if _, ok := oldM[k]; !ok {
			added = append(added, k)
		}
	}
	sort.Strings(added)
	sort.Strings(removed)
	sort.Strings(changed)
	return added, removed, changed
}

func diffStructure(oldP, newP *ParsedPolicy) StructuralDiff {
	ga, gr, gc := diffMapKeys(oldP.Groups, newP.Groups)
	ha, hr, hc := diffMapKeys(oldP.Hosts, newP.Hosts)
	ta, tr, tc := diffMapKeys(oldP.TagOwners, newP.TagOwners)
	return StructuralDiff{
		GroupsAdded:    ga,
		GroupsRemoved:  gr,
		GroupsChanged:  gc,
		HostsAdded:     ha,
		HostsRemoved:   hr,
		HostsChanged:   hc,
		TagsAdded:      ta,
		TagsRemoved:    tr,
		TagsChanged:    tc,
		RulesDelta:     len(newP.Rules) - len(oldP.Rules),
		SSHRulesDelta:  len(newP.SSHRules) - len(oldP.SSHRules),
		PosturesDelta:  len(newP.Postures) - len(oldP.Postures),
		NodeAttrsDelta: len(newP.NodeAttrs) - len(oldP.NodeAttrs),
	}
}

// synthesizePeers constructs deterministic placeholder peers for every concrete
// tag, user email, host alias, or single IP referenced in either policy.
func synthesizePeers(oldP, newP *ParsedPolicy) []PeerInput {
	tags := map[string]bool{}
	users := map[string]bool{}
	hosts := map[string]string{}

	collectSel := func(raw string) {
		sel := strings.TrimSpace(raw)
		if sel == "" || sel == "*" || strings.HasPrefix(sel, "autogroup:") || strings.HasPrefix(sel, "group:") || strings.HasPrefix(sel, "svc:") || strings.HasPrefix(sel, "cap:") || strings.HasPrefix(sel, "ipset:") {
			return
		}
		if strings.HasPrefix(sel, "tag:") {
			tags[sel] = true
			return
		}
		if strings.Contains(sel, "@") {
			users[strings.ToLower(sel)] = true
			return
		}
		if addr, err := netip.ParseAddr(sel); err == nil {
			hosts["ip:"+addr.String()] = addr.String()
		}
	}

	for _, p := range []*ParsedPolicy{oldP, newP} {
		if p == nil {
			continue
		}
		for tag := range p.TagOwners {
			if strings.HasPrefix(tag, "tag:") {
				tags[tag] = true
			}
		}
		for _, members := range p.Groups {
			for _, m := range members {
				collectSel(m)
			}
		}
		for name, val := range p.Hosts {
			if addr, err := netip.ParseAddr(strings.TrimSpace(val)); err == nil {
				hosts["host:"+name] = addr.String()
			}
		}
		for _, r := range p.Rules {
			for _, s := range r.Src {
				collectSel(s)
			}
			for _, d := range r.Dst {
				if r.RuleType == "acl" {
					hostPart, _ := splitACLTargetAndPorts(d)
					collectSel(hostPart)
				} else {
					collectSel(d)
				}
			}
		}
	}

	var peers []PeerInput
	octet := 1
	nextIP := func() string {
		ip := fmt.Sprintf("100.64.0.%d", octet)
		octet++
		return ip
	}

	for _, u := range sortedKeys(users) {
		peers = append(peers, PeerInput{
			ID:          "user:" + u,
			NodeID:      "user:" + u,
			HostName:    u,
			TailscaleIP: nextIP(),
			UserLogin:   u,
		})
	}
	for _, tag := range sortedKeys(tags) {
		peers = append(peers, PeerInput{
			ID:          tag,
			NodeID:      tag,
			HostName:    tag,
			TailscaleIP: nextIP(),
			Tags:        []string{tag},
		})
	}
	hostKeys := make([]string, 0, len(hosts))
	for k := range hosts {
		hostKeys = append(hostKeys, k)
	}
	sort.Strings(hostKeys)
	for _, k := range hostKeys {
		ip := hosts[k]
		peers = append(peers, PeerInput{
			ID:          k,
			NodeID:      k,
			HostName:    k,
			TailscaleIP: ip,
		})
	}
	return peers
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func firstNonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}
