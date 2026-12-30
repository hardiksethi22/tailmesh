package policy

import (
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
)

// ReconcileACLPreview cross-checks an EvaluationResult against read-only Tailscale
// /acl/preview responses and updates cell/edge verification badges honestly.
func ReconcileACLPreview(eval *EvaluationResult, parsed *ParsedPolicy, peers []PeerInput, previews []ACLPreviewResult) {
	if eval == nil || len(previews) == 0 {
		return
	}

	var groups map[string][]string
	var hosts map[string]string
	if parsed != nil {
		groups = parsed.Groups
		hosts = parsed.Hosts
	} else {
		groups = map[string][]string{}
		hosts = map[string]string{}
	}

	checkedCells := make(map[string]struct{})
	for _, preview := range previews {
		switch preview.Type {
		case "ipport":
			reconcileIPPortPreview(eval, groups, hosts, peers, preview, checkedCells)
		case "user":
			reconcileUserPreview(eval, groups, hosts, peers, preview, checkedCells)
		}
	}

	if len(checkedCells) > 0 {
		verified := true
		count := len(checkedCells)
		eval.PolicySummary.PreviewVerified = &verified
		eval.PolicySummary.ACLPreviewCheckedCount = &count
		syncPolicyEdgesFromCells(eval)
	}
}

func reconcileIPPortPreview(
	eval *EvaluationResult,
	groups map[string][]string,
	hosts map[string]string,
	peers []PeerInput,
	preview ACLPreviewResult,
	checkedCells map[string]struct{},
) {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(preview.PreviewFor))
	if err != nil {
		return
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum < 1 || portNum > 65535 {
		return
	}

	for j, dstPeer := range peers {
		if !slices.Contains(peerIPs(dstPeer), host) && !strings.EqualFold(dstPeer.HostName, host) {
			continue
		}
		for i, srcPeer := range peers {
			if i == j {
				continue
			}
			previewAllowed := false
			for _, m := range preview.Matches {
				if slices.ContainsFunc(m.Users, func(u string) bool {
					return matchesSelector(u, srcPeer, groups, hosts, &dstPeer)
				}) {
					previewAllowed = true
					break
				}
			}

			cell := &eval.Cells[i][j]
			checkedCells[srcPeer.ID+"->"+dstPeer.ID] = struct{}{}
			cellAllowed := (cell.Access == "full" || cell.Access == "scoped") && portAllowedBySet(cell.Ports, portNum)
			if previewAllowed != cellAllowed {
				msg := fmt.Sprintf("Drift vs /acl/preview (%s): preview %s port %d, evaluated cell %s.",
					preview.PreviewFor, allowWord(previewAllowed), portNum, allowWord(cellAllowed))
				cell.Verification = VerificationDrift
				if cell.Drift == "" {
					cell.Drift = msg
				} else if !strings.Contains(cell.Drift, msg) {
					cell.Drift = cell.Drift + " " + msg
				}
				cell.VerificationDetail = cell.Drift
				eval.PolicySummary.Warnings = append(eval.PolicySummary.Warnings, PolicyWarning{
					ID:       fmt.Sprintf("acl-preview-drift:%s->%s:%d", srcPeer.ID, dstPeer.ID, portNum),
					Severity: "warn",
					Title:    fmt.Sprintf("/acl/preview drift: %s -> %s:%d", srcPeer.HostName, dstPeer.HostName, portNum),
					Detail:   msg,
				})
				continue
			}

			if cell.Verification == VerificationDrift {
				cell.VerificationDetail = cell.Drift
				continue
			}
			detail := fmt.Sprintf("Confirmed by Tailscale /acl/preview for %s (%s port %d).", preview.PreviewFor, allowWord(previewAllowed), portNum)
			if cell.Access == "scoped" && len(cell.Ports) > 1 {
				detail = fmt.Sprintf("Tailscale /acl/preview confirmed port %d (%s); other ports not individually queried.", portNum, allowWord(previewAllowed))
			}
			if cell.Verification != VerificationPacketFilter {
				cell.Verification = VerificationACLPreview
			}
			cell.VerificationDetail = detail
		}
	}
}

func reconcileUserPreview(
	eval *EvaluationResult,
	groups map[string][]string,
	hosts map[string]string,
	peers []PeerInput,
	preview ACLPreviewResult,
	checkedCells map[string]struct{},
) {
	user := strings.TrimSpace(preview.PreviewFor)
	if user == "" {
		return
	}

	for i, srcPeer := range peers {
		if len(srcPeer.Tags) > 0 || !strings.EqualFold(srcPeer.UserLogin, user) {
			continue
		}
		for j, dstPeer := range peers {
			if i == j {
				continue
			}
			var previewPorts []string
			for _, m := range preview.Matches {
				for _, dstExpr := range m.Ports {
					target, dstPorts := splitACLTargetAndPorts(dstExpr)
					if matchesSelector(target, dstPeer, groups, hosts, &srcPeer) {
						previewPorts = append(previewPorts, dstPorts...)
					}
				}
			}
			collapsed := collapsePortSet(previewPorts)
			previewEval := CompiledAccessEvaluation{
				Allowed:    len(collapsed) > 0,
				FullAccess: slices.Contains(collapsed, "*"),
				Ports:      collapsed,
			}

			cell := &eval.Cells[i][j]
			checkedCells[srcPeer.ID+"->"+dstPeer.ID] = struct{}{}
			if diff := DiffAccessAgainstPacketFilter(cell.Access, cell.Ports, previewEval); diff != "" {
				msg := strings.Replace(diff, "PacketFilter", "/acl/preview", 1)
				cell.Verification = VerificationDrift
				if cell.Drift == "" {
					cell.Drift = msg
				} else if !strings.Contains(cell.Drift, msg) {
					cell.Drift = cell.Drift + " " + msg
				}
				cell.VerificationDetail = cell.Drift
				eval.PolicySummary.Warnings = append(eval.PolicySummary.Warnings, PolicyWarning{
					ID:       fmt.Sprintf("acl-preview-drift:%s->%s", srcPeer.ID, dstPeer.ID),
					Severity: "warn",
					Title:    fmt.Sprintf("/acl/preview drift: %s -> %s", srcPeer.HostName, dstPeer.HostName),
					Detail:   msg,
				})
				continue
			}

			if cell.Verification == VerificationDrift {
				continue
			}
			if cell.Verification != VerificationPacketFilter {
				cell.Verification = VerificationACLPreview
			}
			cell.VerificationDetail = fmt.Sprintf("Confirmed by Tailscale /acl/preview (user %s).", user)
		}
	}
}

func syncPolicyEdgesFromCells(eval *EvaluationResult) {
	cellByPair := make(map[string]ReachabilityCell)
	for _, row := range eval.Cells {
		for _, cell := range row {
			cellByPair[cell.SrcPeerID+"->"+cell.DstPeerID] = cell
		}
	}
	for idx := range eval.PolicyEdges {
		edge := &eval.PolicyEdges[idx]
		if cell, ok := cellByPair[edge.SourcePeerID+"->"+edge.TargetPeerID]; ok {
			edge.Verification = cell.Verification
			edge.Drift = cell.Drift
			edge.Via = append([]string(nil), cell.Via...)
		}
	}
}

func allowWord(allowed bool) string {
	if allowed {
		return "allows"
	}
	return "denies"
}
