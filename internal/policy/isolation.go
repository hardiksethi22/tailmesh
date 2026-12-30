package policy

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/hardiksethi22/tailmesh/internal/config"
)

// EvaluateIsolationChecks checks declared expectedIsolation assertions against
// the evaluated policy reachability matrix and subnet zones. It never fakes green:
// missing nodes, unknown policies, conditional unverified rules, and drift are
// reported explicitly as "unverified" or "drift".
func EvaluateIsolationChecks(
	rules []config.ExpectedIsolationRule,
	eval *EvaluationResult,
	peers []PeerInput,
	subnetZones []SubnetZoneInput,
	checkedAt time.Time,
) []IsolationCheckResult {
	ts := checkedAt.UTC().Format(time.RFC3339)
	results := make([]IsolationCheckResult, 0, len(rules))

	peerIdxByID := make(map[string]int, len(peers))
	for i, p := range peers {
		peerIdxByID[p.ID] = i
	}

	findPeerIdx := func(id string) int {
		for i, p := range peers {
			if (p.NodeID != "" && p.NodeID == id) || p.ID == id {
				return i
			}
		}
		return -1
	}

	findTargetPeerIdx := func(host string) int {
		for i, p := range peers {
			if slices.Contains(peerIPs(p), host) {
				return i
			}
		}
		return -1
	}

	findTargetSubnet := func(host string) (SubnetZoneInput, bool) {
		for _, z := range subnetZones {
			if IPInCIDR(host, z.CIDR) {
				return z, true
			}
		}
		return SubnetZoneInput{}, false
	}

	for _, rule := range rules {
		res := IsolationCheckResult{
			ID:          rule.ID,
			Name:        rule.Name,
			FromNodeID:  rule.FromNodeID,
			TargetHost:  rule.TargetHost,
			Port:        rule.Port,
			Expect:      rule.Expect,
			Status:      "unverified",
			CheckedAt:   ts,
			Description: rule.Description,
		}

		if eval == nil {
			res.Detail = "No policy evaluation available."
			results = append(results, res)
			continue
		}

		fromIdx := findPeerIdx(rule.FromNodeID)
		if fromIdx < 0 {
			res.Detail = fmt.Sprintf("Source node %q not found in tailnet peers.", rule.FromNodeID)
			results = append(results, res)
			continue
		}
		fromPeer := peers[fromIdx]

		if dstIdx := findTargetPeerIdx(rule.TargetHost); dstIdx >= 0 {
			cell := eval.Cells[fromIdx][dstIdx]
			if cell.Access == "unknown" || cell.Verification == VerificationUnverified {
				res.Status = "unverified"
				res.Detail = "No policy or PacketFilter data available to verify this path."
			} else if cell.Verification == VerificationDrift {
				res.Status = "drift"
				if cell.Drift != "" {
					res.Detail = cell.Drift
				} else {
					res.Detail = "Evaluated policy disagrees with enforced PacketFilter or /acl/preview."
				}
			} else if cell.Conditional && !cell.VerifiedByPacketFilter && cell.Verification != VerificationACLPreview {
				res.Status = "unverified"
				res.Detail = "Path depends on runtime conditions (" + strings.Join(cell.Conditions, "; ") + ")."
			} else {
				allowed := (cell.Access == "full" || cell.Access == "scoped") && portAllowedBySet(cell.Ports, rule.Port)
				if (rule.Expect == "allowed" && allowed) || (rule.Expect == "blocked" && !allowed) {
					res.Status = "pass"
				} else {
					res.Status = "fail"
				}
				res.Detail = formatIsolationDetail(rule.Expect, rule.Port, allowed, cell.Verification, cell.Ports)
			}

			// Attach back onto the corresponding matrix cell for inline inspection.
			eval.Cells[fromIdx][dstIdx].IsolationChecks = append(eval.Cells[fromIdx][dstIdx].IsolationChecks, res)
			results = append(results, res)
			continue
		}

		if zone, ok := findTargetSubnet(rule.TargetHost); ok {
			if !zone.Approved {
				if rule.Expect == "blocked" {
					res.Status = "pass"
					res.Detail = fmt.Sprintf("Subnet route %s is not approved; traffic cannot traverse router.", zone.CIDR)
				} else {
					res.Status = "fail"
					res.Detail = fmt.Sprintf("Subnet route %s is advertised but not approved.", zone.CIDR)
				}
				results = append(results, res)
				continue
			}

			sa, hasSA := eval.SubnetAccess[zone.ID]
			if !eval.PolicySummary.Loaded || !hasSA {
				res.Status = "unverified"
				res.Detail = fmt.Sprintf("No policy loaded to evaluate subnet %s.", zone.CIDR)
				results = append(results, res)
				continue
			}
			if reasons := eval.SubnetUnverified[zone.ID][fromPeer.ID]; len(reasons) > 0 {
				res.Status = "unverified"
				res.Detail = fmt.Sprintf("Subnet %s path depends on unmodeled policy constructs (%s).", zone.CIDR, strings.Join(reasons, "; "))
				results = append(results, res)
				continue
			}

			ports := sa.AccessByPeer[fromPeer.ID]
			allowed := portAllowedBySet(ports, rule.Port)
			if (rule.Expect == "allowed" && allowed) || (rule.Expect == "blocked" && !allowed) {
				res.Status = "pass"
			} else {
				res.Status = "fail"
			}
			sourceLabel := VerificationHuJSONEstimate
			if len(eval.PolicySummary.PacketFilterNodes) > 0 {
				if routerIdx, ok := peerIdxByID[zone.RouterPeerID]; ok {
					routerPeer := peers[routerIdx]
					if slices.Contains(eval.PolicySummary.PacketFilterNodes, routerPeer.NodeID) || slices.Contains(eval.PolicySummary.PacketFilterNodes, routerPeer.ID) {
						sourceLabel = VerificationPacketFilter
					}
				}
			}
			res.Detail = formatIsolationDetail(rule.Expect, rule.Port, allowed, sourceLabel, ports)
			results = append(results, res)
			continue
		}

		res.Detail = fmt.Sprintf("Target host %q does not match any tailnet peer IP or advertised subnet.", rule.TargetHost)
		results = append(results, res)
	}

	return results
}

func formatIsolationDetail(expect string, port int, allowed bool, verification VerificationStatus, ports []string) string {
	state := "blocked"
	if allowed {
		state = "allowed"
	}
	suffix := fmt.Sprintf("per %s", verification)
	if allowed && len(ports) > 0 {
		return fmt.Sprintf("Port :%d is %s (expected %s; permitted ports: %s) %s.", port, state, expect, strings.Join(ports, ", "), suffix)
	}
	return fmt.Sprintf("Port :%d is %s (expected %s) %s.", port, state, expect, suffix)
}

func portAllowedBySet(ports []string, targetPort int) bool {
	if targetPort < 1 || targetPort > 65535 {
		return false
	}
	for _, raw := range ports {
		tok := strings.ToLower(strings.TrimSpace(raw))
		if tok == "" || tok == "icmp" {
			continue
		}
		if tok == "*" || tok == "*:*" || tok == "tcp:*" {
			return true
		}
		if colon := strings.IndexByte(tok, ':'); colon > 0 {
			proto := tok[:colon]
			if proto != "tcp" && proto != "6" && proto != "*" {
				continue
			}
			tok = tok[colon+1:]
		}
		if tok == "*" {
			return true
		}
		if dash := strings.IndexByte(tok, '-'); dash > 0 {
			first, err1 := strconv.Atoi(tok[:dash])
			last, err2 := strconv.Atoi(tok[dash+1:])
			if err1 == nil && err2 == nil && targetPort >= first && targetPort <= last {
				return true
			}
			continue
		}
		if n, err := strconv.Atoi(tok); err == nil && n == targetPort {
			return true
		}
	}
	return false
}
