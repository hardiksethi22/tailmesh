package policy

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hardiksethi22/tailmesh/internal/config"
	"tailscale.com/tailcfg"
)

func TestParseHuJSONLegacyACLsGrantsViaAndCycles(t *testing.T) {
	raw := `{
		// Comments and trailing commas allowed
		"groups": {
			"group:a": ["group:b", "alice@example.com",],
			"group:b": ["group:a", "bob@example.com"],
		},
		"tagOwners": {
			"tag:self": ["tag:self"],
			"tag:x": ["tag:y"],
			"tag:y": ["tag:x"],
			"tag:edge": ["group:a"],
			"tag:home": ["group:a"],
		},
		"acls": [
			{"action": "accept", "src": ["autogroup:self"], "dst": ["tag:home:443"]},
			{"action": "accept", "src": ["group:a"], "dst": ["[fd7a:115c:a1e0::1]:22"], "proto": "tcp"},
			{"action": "accept", "src": ["tag:edge"], "dst": ["tag:home"]},
		],
		"grants": [
			{
				// App-only grant: zero L3/L4 port access
				"src": ["tag:edge"],
				"dst": ["tag:home"],
				"app": {"example.com/cap/metrics": [{"ro": true}]},
			},
			{
				"src": ["tag:edge"],
				"dst": ["tag:home"],
				"ip": ["tcp:22000"],
				"via": ["tag:relay"],
				"srcPosture": ["posture:secure"],
			},
		],
	}`

	p, err := ParseHuJSON(raw)
	if err != nil {
		t.Fatalf("ParseHuJSON failed: %v", err)
	}
	if p.ACLsCount != 3 || p.GrantsCount != 2 {
		t.Fatalf("unexpected counts: acls=%d grants=%d", p.ACLsCount, p.GrantsCount)
	}

	warningIDs := make([]string, len(p.Warnings))
	for i, w := range p.Warnings {
		warningIDs[i] = w.ID
	}
	for _, want := range []string{
		"autogroup-self-src",
		"acl-dst-missing-port:2:tag:home",
		"tag-self-owner:tag:self",
		"tag-cycle:tag:x",
		"grant-via:4",
	} {
		if !slices.Contains(warningIDs, want) {
			t.Errorf("expected warning %q, got %v", want, warningIDs)
		}
	}

	// Ensure app-only grant has empty Ports slice.
	appOnly := p.Rules[3]
	if appOnly.RuleType != "grant" || len(appOnly.Ports) != 0 {
		t.Fatalf("expected app-only grant to confer zero ports, got %+v", appOnly)
	}
	viaRule := p.Rules[4]
	if !slices.Equal(viaRule.Via, []string{"tag:relay"}) {
		t.Fatalf("expected via [tag:relay], got %v", viaRule.Via)
	}

	// Group cycle guard must terminate and resolve both alice and bob.
	members := expandGroupMembers("group:a", p.Groups, make(map[string]bool))
	if !slices.Contains(members, "alice@example.com") || !slices.Contains(members, "bob@example.com") {
		t.Fatalf("expected cyclic group expansion to include alice and bob, got %v", members)
	}
}

func TestAppOnlyGrantConfersZeroAccessAndViaPostureAdminAreConditional(t *testing.T) {
	raw := `{
		"grants": [
			{
				"src": ["tag:app"],
				"dst": ["tag:db"],
				"app": {"example.com/cap/db-viewer": [{}]},
			},
			{
				"src": ["tag:edge"],
				"dst": ["tag:db"],
				"ip": ["tcp:5432"],
				"via": ["tag:router"],
				"srcPosture": ["posture:managed"],
			},
		],
		"acls": [
			{
				"action": "accept",
				"src": ["autogroup:admin"],
				"dst": ["tag:db:22"],
			},
		],
	}`
	parsed, err := ParseHuJSON(raw)
	if err != nil {
		t.Fatalf("ParseHuJSON: %v", err)
	}

	peers := []PeerInput{
		{ID: "app", HostName: "app", TailscaleIP: "100.64.0.1", Tags: []string{"tag:app"}},
		{ID: "edge", HostName: "edge", TailscaleIP: "100.64.0.2", Tags: []string{"tag:edge"}},
		{ID: "admin", HostName: "admin", TailscaleIP: "100.64.0.3", UserLogin: "ops@example.com"},
		{ID: "db", HostName: "db", TailscaleIP: "100.64.0.4", Tags: []string{"tag:db"}},
	}

	eval := Evaluate(parsed, SourceLocalFile, peers, EvaluateOptions{})

	// app -> db: app-only grant gives zero L3/L4 access!
	appCell := eval.Cells[0][3]
	if appCell.Access != "denied" || len(appCell.Ports) != 0 {
		t.Fatalf("app-only grant should deny L3/L4 access, got %+v", appCell)
	}

	// edge -> db: via + srcPosture => unverified (never allowed) + unknown + via populated
	edgeCell := eval.Cells[1][3]
	if edgeCell.Access != "unknown" || !edgeCell.Conditional || edgeCell.Verification != VerificationUnverified {
		t.Fatalf("expected unverified/unknown for via+posture grant, got %+v", edgeCell)
	}
	if !slices.Equal(edgeCell.Via, []string{"tag:router"}) {
		t.Fatalf("expected via [tag:router], got %v", edgeCell.Via)
	}

	// admin -> db: autogroup:admin inferred => unverified (never allowed) + unknown
	adminCell := eval.Cells[2][3]
	if adminCell.Access != "unknown" || !adminCell.Conditional || adminCell.Verification != VerificationUnverified {
		t.Fatalf("expected unverified/unknown for inferred autogroup:admin, got %+v", adminCell)
	}
	if len(eval.PolicyEdges) != 0 {
		t.Fatalf("unmodeled rules must not emit allowed policy edges, got %+v", eval.PolicyEdges)
	}
}

func TestCompiledPacketFilterDriftAndPreviewReconciliation(t *testing.T) {
	raw := `{
		"acls": [
			{"action": "accept", "src": ["tag:cloud"], "dst": ["tag:home:443"]},
			{"action": "accept", "src": ["tag:edge"], "dst": ["tag:cloud:8080"]},
		],
	}`
	parsed, err := ParseHuJSON(raw)
	if err != nil {
		t.Fatalf("ParseHuJSON: %v", err)
	}

	peers := []PeerInput{
		{ID: "cloud", NodeID: "cloud", HostName: "cloud", TailscaleIP: "100.64.0.10", Tags: []string{"tag:cloud"}},
		{ID: "home", NodeID: "home", HostName: "home", TailscaleIP: "100.64.0.20", Tags: []string{"tag:home"}},
		{ID: "edge", NodeID: "edge", HostName: "edge", TailscaleIP: "100.64.0.30", Tags: []string{"tag:edge"}},
	}

	// PacketFilter on home adds unexpected port 22 (drift!), plus a CapGrant-only rule that must be ignored.
	pf := CompiledNodePacketFilter{
		NodeID:  "home",
		SelfIPs: []string{"100.64.0.20"},
		Rules: []tailcfg.FilterRule{
			{
				SrcIPs:  []string{"100.64.0.10"},
				IPProto: []int{6},
				DstPorts: []tailcfg.NetPortRange{
					{IP: "100.64.0.20", Ports: tailcfg.PortRange{First: 443, Last: 443}},
					{IP: "100.64.0.20", Ports: tailcfg.PortRange{First: 22, Last: 22}},
				},
			},
			{
				SrcIPs:   []string{"100.64.0.30"},
				CapGrant: []tailcfg.CapGrant{{Caps: []tailcfg.PeerCapability{"example.com/cap/foo"}}},
			},
		},
	}

	eval := Evaluate(parsed, SourceLocalFile, peers, EvaluateOptions{
		CompiledFilters: map[string]CompiledNodePacketFilter{"home": pf},
	})

	cloudToHome := eval.Cells[0][1]
	if cloudToHome.Verification != VerificationDrift || cloudToHome.Drift == "" {
		t.Fatalf("expected drift on cloud->home, got %+v", cloudToHome)
	}
	if !strings.Contains(cloudToHome.Drift, "22") {
		t.Fatalf("expected drift to mention port 22, got %q", cloudToHome.Drift)
	}

	// CapGrant-only rule for edge -> home must remain denied (verified by PF).
	edgeToHome := eval.Cells[2][1]
	if edgeToHome.Access != "denied" || edgeToHome.Verification != VerificationPacketFilter {
		t.Fatalf("expected edge->home denied by packet-filter, got %+v", edgeToHome)
	}

	// Reconcile /acl/preview confirming edge -> cloud:8080.
	ReconcileACLPreview(eval, parsed, peers, []ACLPreviewResult{
		{
			Type:       "ipport",
			PreviewFor: "100.64.0.10:8080",
			Matches: []ACLPreviewMatch{
				{Users: []string{"tag:edge"}, Ports: []string{"100.64.0.10:8080"}, LineNumber: 3},
			},
		},
	})
	edgeToCloud := eval.Cells[2][0]
	if edgeToCloud.Verification != VerificationACLPreview {
		t.Fatalf("expected edge->cloud to be verified by acl-preview, got %+v", edgeToCloud)
	}
	if eval.PolicySummary.PreviewVerified == nil || !*eval.PolicySummary.PreviewVerified {
		t.Fatalf("expected PreviewVerified=true")
	}

	// Evaluate expectedIsolation covering pass, fail, drift, and unverified.
	results := EvaluateIsolationChecks([]config.ExpectedIsolationRule{
		{ID: "iso-pass", Name: "pass", FromNodeID: "edge", TargetHost: "100.64.0.10", Port: 8080, Expect: "allowed"},
		{ID: "iso-fail", Name: "fail", FromNodeID: "edge", TargetHost: "100.64.0.10", Port: 8080, Expect: "blocked"},
		{ID: "iso-drift", Name: "drift", FromNodeID: "cloud", TargetHost: "100.64.0.20", Port: 22, Expect: "blocked"},
		{ID: "iso-unv", Name: "unverified", FromNodeID: "missing", TargetHost: "100.64.0.20", Port: 22, Expect: "blocked"},
	}, eval, peers, nil, time.Now())

	want := map[string]string{
		"iso-pass":  "pass",
		"iso-fail":  "fail",
		"iso-drift": "drift",
		"iso-unv":   "unverified",
	}
	for _, r := range results {
		if want[r.ID] != r.Status {
			t.Errorf("rule %s: want status %q, got %q (detail: %s)", r.ID, want[r.ID], r.Status, r.Detail)
		}
	}
}

func TestFilterExprMatchesTargetRangesAndIPv6(t *testing.T) {
	cases := []struct {
		expr   string
		target string
		want   bool
	}{
		{"*", "100.64.0.1", true},
		{"cap:foo", "100.64.0.1", false},
		{"100.64.0.0/24", "100.64.0.42", true},
		{"100.64.0.0/24", "100.64.1.42", false},
		{"192.168.1.10-192.168.1.20", "192.168.1.15", true},
		{"192.168.1.10-192.168.1.20", "192.168.1.25", false},
		{"fd7a:115c:a1e0::/48", "fd7a:115c:a1e0::1234", true},
		{"2eff::1-2eff::0800", "2eff::00ff", true},
		{"2eff::1-2eff::0800", "2eff::0900", false},
		{"100.64.0.0/10", "fd7a:115c:a1e0::1", false},
	}
	for _, tc := range cases {
		if got := FilterExprMatchesTarget(tc.expr, tc.target); got != tc.want {
			t.Errorf("FilterExprMatchesTarget(%q, %q) = %v, want %v", tc.expr, tc.target, got, tc.want)
		}
	}
}
