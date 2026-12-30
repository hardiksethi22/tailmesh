package policy

import (
	"slices"
	"testing"
	"time"

	"github.com/hardiksethi22/tailmesh/internal/config"
)

// TestTailscaleConformanceFixtures verifies ACL and grant evaluation against
// documented Tailscale semantics, citing the official documentation URL for each case.
// Any construct the evaluator does not model MUST produce "unverified" (and never "allowed").
func TestTailscaleConformanceFixtures(t *testing.T) {
	now := time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)

	alice := PeerInput{ID: "alice-laptop", NodeID: "nAlice", HostName: "alice-laptop", TailscaleIP: "100.64.0.1", UserLogin: "alice@example.com"}
	alicePhone := PeerInput{ID: "alice-phone", NodeID: "nAlicePhone", HostName: "alice-phone", TailscaleIP: "100.64.0.2", UserLogin: "alice@example.com"}
	bob := PeerInput{ID: "bob-laptop", NodeID: "nBob", HostName: "bob-laptop", TailscaleIP: "100.64.0.3", UserLogin: "bob@example.com"}
	web := PeerInput{ID: "web-01", NodeID: "nWeb", HostName: "web-01", TailscaleIP: "100.64.0.10", TailscaleIPs: []string{"100.64.0.10", "fd7a:115c:a1e0::10"}, Tags: []string{"tag:web"}}
	db := PeerInput{ID: "db-01", NodeID: "nDB", HostName: "db-01", TailscaleIP: "100.64.0.20", Tags: []string{"tag:db"}}
	router := PeerInput{ID: "router-01", NodeID: "nRouter", HostName: "router-01", TailscaleIP: "100.64.0.30", Tags: []string{"tag:router"}}
	peers := []PeerInput{alice, alicePhone, bob, web, db, router}

	zones := []SubnetZoneInput{
		{ID: "subnet:router-01:192.168.10.0/24", CIDR: "192.168.10.0/24", RouterPeerID: "router-01", Approved: true},
	}

	type expectation struct {
		srcID            string
		dstID            string
		wantAccess       string
		wantVerification VerificationStatus
		wantPorts        []string
	}

	cases := []struct {
		name   string
		docURL string
		policy string
		checks []expectation
		iso    []config.ExpectedIsolationRule
		wantIs map[string]string
	}{
		{
			name:   "groups flat and nested",
			docURL: "https://tailscale.com/kb/1337/policy-syntax",
			policy: `{
				"groups": {
					"group:admins": ["alice@example.com"],
					"group:eng": ["group:admins", "bob@example.com"],
				},
				"acls": [
					{"action": "accept", "src": ["group:eng"], "dst": ["tag:web:443"]},
					{"action": "accept", "src": ["group:admins"], "dst": ["tag:db:5432"]},
				],
			}`,
			checks: []expectation{
				{srcID: "alice-laptop", dstID: "web-01", wantAccess: "scoped", wantVerification: VerificationHuJSONEstimate, wantPorts: []string{"443"}},
				{srcID: "bob-laptop", dstID: "web-01", wantAccess: "scoped", wantVerification: VerificationHuJSONEstimate, wantPorts: []string{"443"}},
				{srcID: "alice-laptop", dstID: "db-01", wantAccess: "scoped", wantVerification: VerificationHuJSONEstimate, wantPorts: []string{"5432"}},
				{srcID: "bob-laptop", dstID: "db-01", wantAccess: "denied", wantVerification: VerificationHuJSONEstimate},
			},
		},
		{
			name:   "tags strip user identity",
			docURL: "https://tailscale.com/kb/1068/tags",
			policy: `{
				"tagOwners": {"tag:web": ["alice@example.com"]},
				"acls": [
					{"action": "accept", "src": ["autogroup:member"], "dst": ["tag:db:5432"]},
					{"action": "accept", "src": ["alice@example.com"], "dst": ["tag:db:22"]},
					{"action": "accept", "src": ["autogroup:tagged"], "dst": ["tag:db:9090"]},
				],
			}`,
			checks: []expectation{
				{srcID: "alice-laptop", dstID: "db-01", wantAccess: "scoped", wantVerification: VerificationHuJSONEstimate, wantPorts: []string{"22", "5432"}},
				{srcID: "web-01", dstID: "db-01", wantAccess: "scoped", wantVerification: VerificationHuJSONEstimate, wantPorts: []string{"9090"}},
			},
		},
		{
			name:   "autogroup:self matches same user non-tagged devices only",
			docURL: "https://tailscale.com/kb/1324/grants",
			policy: `{
				"grants": [
					{"src": ["autogroup:member"], "dst": ["autogroup:self"], "ip": ["*"]},
				],
			}`,
			checks: []expectation{
				{srcID: "alice-laptop", dstID: "alice-phone", wantAccess: "full", wantVerification: VerificationHuJSONEstimate, wantPorts: []string{"*"}},
				{srcID: "alice-laptop", dstID: "bob-laptop", wantAccess: "denied", wantVerification: VerificationHuJSONEstimate},
				{srcID: "alice-laptop", dstID: "web-01", wantAccess: "denied", wantVerification: VerificationHuJSONEstimate},
				{srcID: "web-01", dstID: "alice-laptop", wantAccess: "denied", wantVerification: VerificationHuJSONEstimate},
			},
		},
		{
			name:   "autogroup:admin is unverified without PacketFilter or preview",
			docURL: "https://tailscale.com/kb/1337/policy-syntax",
			policy: `{
				"acls": [
					{"action": "accept", "src": ["autogroup:admin"], "dst": ["tag:db:22"]},
				],
			}`,
			checks: []expectation{
				{srcID: "alice-laptop", dstID: "db-01", wantAccess: "unknown", wantVerification: VerificationUnverified},
				{srcID: "web-01", dstID: "db-01", wantAccess: "denied", wantVerification: VerificationHuJSONEstimate},
			},
			iso: []config.ExpectedIsolationRule{
				{ID: "admin-ssh", Name: "admin ssh", FromNodeID: "alice-laptop", TargetHost: "100.64.0.20", Port: 22, Expect: "allowed"},
			},
			wantIs: map[string]string{"admin-ssh": "unverified"},
		},
		{
			name:   "unmodeled autogroups (shared, owner) produce unverified never allowed or falsely blocked",
			docURL: "https://tailscale.com/kb/1337/policy-syntax",
			policy: `{
				"grants": [
					{"src": ["autogroup:shared"], "dst": ["tag:web"], "ip": ["tcp:443"]},
					{"src": ["autogroup:owner"], "dst": ["tag:db"], "ip": ["tcp:5432"]},
				],
			}`,
			checks: []expectation{
				{srcID: "alice-laptop", dstID: "web-01", wantAccess: "unknown", wantVerification: VerificationUnverified},
				{srcID: "bob-laptop", dstID: "db-01", wantAccess: "unknown", wantVerification: VerificationUnverified},
			},
			iso: []config.ExpectedIsolationRule{
				{ID: "shared-web", Name: "shared web", FromNodeID: "alice-laptop", TargetHost: "100.64.0.10", Port: 443, Expect: "blocked"},
				{ID: "owner-db", Name: "owner db", FromNodeID: "bob-laptop", TargetHost: "100.64.0.20", Port: 5432, Expect: "allowed"},
			},
			wantIs: map[string]string{"shared-web": "unverified", "owner-db": "unverified"},
		},
		{
			name:   "autogroup:internet does not grant peer-to-peer tailnet access",
			docURL: "https://tailscale.com/kb/1337/policy-syntax",
			policy: `{
				"acls": [
					{"action": "accept", "src": ["autogroup:member"], "dst": ["autogroup:internet:*"]},
				],
			}`,
			checks: []expectation{
				{srcID: "alice-laptop", dstID: "web-01", wantAccess: "denied", wantVerification: VerificationHuJSONEstimate},
				{srcID: "alice-laptop", dstID: "bob-laptop", wantAccess: "denied", wantVerification: VerificationHuJSONEstimate},
			},
		},
		{
			name:   "hosts aliases for IPv4 IPv6 and subnet CIDR",
			docURL: "https://tailscale.com/kb/1337/policy-syntax",
			policy: `{
				"hosts": {
					"web-v4": "100.64.0.10",
					"web-v6": "fd7a:115c:a1e0::10",
					"office-lan": "192.168.10.0/24",
				},
				"acls": [
					{"action": "accept", "src": ["alice@example.com"], "dst": ["web-v4:80", "office-lan:8443"]},
					{"action": "accept", "src": ["bob@example.com"], "dst": ["web-v6:443"]},
				],
			}`,
			checks: []expectation{
				{srcID: "alice-laptop", dstID: "web-01", wantAccess: "scoped", wantVerification: VerificationHuJSONEstimate, wantPorts: []string{"80"}},
				{srcID: "bob-laptop", dstID: "web-01", wantAccess: "scoped", wantVerification: VerificationHuJSONEstimate, wantPorts: []string{"443"}},
			},
			iso: []config.ExpectedIsolationRule{
				{ID: "alice-lan", Name: "alice lan", FromNodeID: "alice-laptop", TargetHost: "192.168.10.50", Port: 8443, Expect: "allowed"},
				{ID: "bob-lan", Name: "bob lan", FromNodeID: "bob-laptop", TargetHost: "192.168.10.50", Port: 8443, Expect: "blocked"},
			},
			wantIs: map[string]string{"alice-lan": "pass", "bob-lan": "pass"},
		},
		{
			name:   "port ranges and wildcard proto-port",
			docURL: "https://tailscale.com/kb/1337/policy-syntax",
			policy: `{
				"acls": [
					{"action": "accept", "src": ["alice@example.com"], "dst": ["tag:web:80-90,443"]},
				],
				"grants": [
					{"src": ["bob@example.com"], "dst": ["tag:web"], "ip": ["tcp:8000-8080", "*:9443"]},
				],
			}`,
			checks: []expectation{
				{srcID: "alice-laptop", dstID: "web-01", wantAccess: "scoped", wantVerification: VerificationHuJSONEstimate, wantPorts: []string{"80-90", "443"}},
				{srcID: "bob-laptop", dstID: "web-01", wantAccess: "scoped", wantVerification: VerificationHuJSONEstimate, wantPorts: []string{"tcp:8000-8080", "*:9443"}},
			},
			iso: []config.ExpectedIsolationRule{
				{ID: "alice-85", Name: "range hit", FromNodeID: "alice-laptop", TargetHost: "100.64.0.10", Port: 85, Expect: "allowed"},
				{ID: "alice-91", Name: "range miss", FromNodeID: "alice-laptop", TargetHost: "100.64.0.10", Port: 91, Expect: "blocked"},
				{ID: "bob-8050", Name: "grant range hit", FromNodeID: "bob-laptop", TargetHost: "100.64.0.10", Port: 8050, Expect: "allowed"},
				{ID: "bob-9443", Name: "wildcard proto hit", FromNodeID: "bob-laptop", TargetHost: "100.64.0.10", Port: 9443, Expect: "allowed"},
			},
			wantIs: map[string]string{"alice-85": "pass", "alice-91": "pass", "bob-8050": "pass", "bob-9443": "pass"},
		},
		{
			name:   "protocols tcp udp icmp numeric and unmodeled sctp/gre",
			docURL: "https://tailscale.com/kb/1324/grants",
			policy: `{
				"acls": [
					{"action": "accept", "proto": "6", "src": ["alice@example.com"], "dst": ["tag:web:443"]},
					{"action": "accept", "proto": "icmp", "src": ["alice@example.com"], "dst": ["tag:db:*"]},
					{"action": "accept", "proto": "sctp", "src": ["bob@example.com"], "dst": ["tag:web:3868"]},
				],
				"grants": [
					{"src": ["bob@example.com"], "dst": ["tag:db"], "ip": ["17:53", "47:*"]},
				],
			}`,
			checks: []expectation{
				{srcID: "alice-laptop", dstID: "web-01", wantAccess: "scoped", wantVerification: VerificationHuJSONEstimate, wantPorts: []string{"tcp:443"}},
				{srcID: "alice-laptop", dstID: "db-01", wantAccess: "scoped", wantVerification: VerificationHuJSONEstimate, wantPorts: []string{"icmp"}},
				{srcID: "bob-laptop", dstID: "web-01", wantAccess: "unknown", wantVerification: VerificationUnverified},
				{srcID: "bob-laptop", dstID: "db-01", wantAccess: "unknown", wantVerification: VerificationUnverified},
			},
		},
		{
			name:   "device posture srcPosture defaultSrcPosture and empty exemption",
			docURL: "https://tailscale.com/kb/1288/device-posture",
			policy: `{
				"postures": {
					"posture:managed": ["node:os == 'macos'"],
				},
				"defaultSrcPosture": ["posture:managed"],
				"grants": [
					{"src": ["alice@example.com"], "dst": ["tag:web"], "ip": ["tcp:443"]},
					{"src": ["alice@example.com"], "dst": ["tag:db"], "ip": ["tcp:5432"], "srcPosture": []},
					{"src": ["bob@example.com"], "dst": ["tag:db"], "ip": ["tcp:5432"], "srcPosture": ["posture:managed"]},
				],
			}`,
			checks: []expectation{
				{srcID: "alice-laptop", dstID: "web-01", wantAccess: "unknown", wantVerification: VerificationUnverified},
				{srcID: "alice-laptop", dstID: "db-01", wantAccess: "scoped", wantVerification: VerificationHuJSONEstimate, wantPorts: []string{"tcp:5432"}},
				{srcID: "bob-laptop", dstID: "db-01", wantAccess: "unknown", wantVerification: VerificationUnverified},
			},
			iso: []config.ExpectedIsolationRule{
				{ID: "inherited-posture", Name: "inherited", FromNodeID: "alice-laptop", TargetHost: "100.64.0.10", Port: 443, Expect: "allowed"},
				{ID: "exempt-posture", Name: "exempt", FromNodeID: "alice-laptop", TargetHost: "100.64.0.20", Port: 5432, Expect: "allowed"},
				{ID: "explicit-posture", Name: "explicit", FromNodeID: "bob-laptop", TargetHost: "100.64.0.20", Port: 5432, Expect: "blocked"},
			},
			wantIs: map[string]string{"inherited-posture": "unverified", "exempt-posture": "pass", "explicit-posture": "unverified"},
		},
		{
			name:   "grant via on peer and subnet router produces unverified",
			docURL: "https://tailscale.com/kb/1324/grants",
			policy: `{
				"grants": [
					{"src": ["alice@example.com"], "dst": ["tag:db"], "ip": ["tcp:5432"], "via": ["tag:router"]},
					{"src": ["alice@example.com"], "dst": ["192.168.10.0/24"], "ip": ["tcp:443"], "via": ["tag:router"]},
				],
			}`,
			checks: []expectation{
				{srcID: "alice-laptop", dstID: "db-01", wantAccess: "unknown", wantVerification: VerificationUnverified},
			},
			iso: []config.ExpectedIsolationRule{
				{ID: "via-peer", Name: "via peer", FromNodeID: "alice-laptop", TargetHost: "100.64.0.20", Port: 5432, Expect: "allowed"},
				{ID: "via-subnet", Name: "via subnet", FromNodeID: "alice-laptop", TargetHost: "192.168.10.10", Port: 443, Expect: "allowed"},
			},
			wantIs: map[string]string{"via-peer": "unverified", "via-subnet": "unverified"},
		},
		{
			name:   "app-only grant grants zero network access",
			docURL: "https://tailscale.com/kb/1324/grants",
			policy: `{
				"grants": [
					{"src": ["alice@example.com"], "dst": ["tag:db"], "app": {"example.com/cap/ro": [{}]}},
				],
			}`,
			checks: []expectation{
				{srcID: "alice-laptop", dstID: "db-01", wantAccess: "denied", wantVerification: VerificationHuJSONEstimate},
			},
		},
	}

	idxByID := make(map[string]int, len(peers))
	for i, p := range peers {
		idxByID[p.ID] = i
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			parsed, err := ParseHuJSON(tc.policy)
			if err != nil {
				t.Fatalf("ParseHuJSON (%s): %v", tc.docURL, err)
			}
			eval := Evaluate(parsed, SourceLocalFile, peers, EvaluateOptions{SubnetZones: zones})

			for _, ch := range tc.checks {
				si, di := idxByID[ch.srcID], idxByID[ch.dstID]
				cell := eval.Cells[si][di]
				if cell.Access != ch.wantAccess || cell.Verification != ch.wantVerification {
					t.Errorf("(%s) %s -> %s: got access=%q verification=%q (detail=%q), want access=%q verification=%q",
						tc.docURL, ch.srcID, ch.dstID, cell.Access, cell.Verification, cell.VerificationDetail, ch.wantAccess, ch.wantVerification)
				}
				if ch.wantPorts != nil && !slices.Equal(cell.Ports, ch.wantPorts) {
					t.Errorf("(%s) %s -> %s: got ports=%v, want %v", tc.docURL, ch.srcID, ch.dstID, cell.Ports, ch.wantPorts)
				}
				if ch.wantVerification == VerificationUnverified && (cell.Access == "full" || cell.Access == "scoped") {
					t.Errorf("(%s) %s -> %s: unverified cell must never report allowed access (%q)", tc.docURL, ch.srcID, ch.dstID, cell.Access)
				}
			}

			if len(tc.iso) > 0 {
				results := EvaluateIsolationChecks(tc.iso, eval, peers, zones, now)
				for _, r := range results {
					if want := tc.wantIs[r.ID]; r.Status != want {
						t.Errorf("(%s) isolation %s: got %q, want %q (detail=%q)", tc.docURL, r.ID, r.Status, want, r.Detail)
					}
				}
			}
		})
	}
}
