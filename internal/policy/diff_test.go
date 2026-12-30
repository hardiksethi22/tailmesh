package policy

import (
	"testing"

	"github.com/hardiksethi22/tailmesh/internal/config"
)

func TestDiffPoliciesReportsOpenedClosedAndUnverifiedSeparately(t *testing.T) {
	oldRaw := `{
		"acls": [
			{"action": "accept", "src": ["alice@example.com"], "dst": ["tag:db:5432"]},
			{"action": "accept", "src": ["alice@example.com"], "dst": ["tag:web:443"]},
			{"action": "accept", "src": ["bob@example.com"], "dst": ["tag:app:8080"]}
		]
	}`
	newRaw := `{
		"acls": [
			{"action": "accept", "src": ["alice@example.com"], "dst": ["tag:web:443"]},
			{"action": "accept", "src": ["bob@example.com"], "dst": ["tag:db:5432"]}
		],
		"grants": [
			{"src": ["bob@example.com"], "dst": ["tag:app"], "ip": ["tcp:8080"], "via": ["tag:router"]}
		]
	}`
	oldP, err := ParseHuJSON(oldRaw)
	if err != nil {
		t.Fatalf("parse old: %v", err)
	}
	newP, err := ParseHuJSON(newRaw)
	if err != nil {
		t.Fatalf("parse new: %v", err)
	}

	peers := []PeerInput{
		{ID: "alice", HostName: "alice", TailscaleIP: "100.64.0.1", UserLogin: "alice@example.com"},
		{ID: "bob", HostName: "bob", TailscaleIP: "100.64.0.2", UserLogin: "bob@example.com"},
		{ID: "db", HostName: "db", TailscaleIP: "100.64.0.10", Tags: []string{"tag:db"}},
		{ID: "web", HostName: "web", TailscaleIP: "100.64.0.11", Tags: []string{"tag:web"}},
		{ID: "app", HostName: "app", TailscaleIP: "100.64.0.12", Tags: []string{"tag:app"}},
	}

	diff := DiffPolicies(oldP, newP, peers, nil)
	if diff.Summary.NewlyOpened != 1 {
		t.Fatalf("want 1 newly opened (bob->db), got %+v (changes=%+v)", diff.Summary, diff.Changes)
	}
	if diff.Summary.NewlyClosed != 1 {
		t.Fatalf("want 1 newly closed (alice->db), got %+v (changes=%+v)", diff.Summary, diff.Changes)
	}
	if diff.Summary.Unverified != 1 {
		t.Fatalf("want 1 unverified (bob->app via grant, never closed), got %+v (changes=%+v)", diff.Summary, diff.Changes)
	}
	if !diff.RequiresReview() {
		t.Fatal("expected RequiresReview() == true")
	}
}

func TestDiffPoliciesPureTighteningDoesNotRequireReview(t *testing.T) {
	oldRaw := `{"acls": [
		{"action": "accept", "src": ["alice@example.com"], "dst": ["tag:web:443,8443"]},
		{"action": "accept", "src": ["bob@example.com"], "dst": ["tag:web:443"]}
	]}`
	newRaw := `{"acls": [
		{"action": "accept", "src": ["alice@example.com"], "dst": ["tag:web:443"]}
	]}`
	oldP, _ := ParseHuJSON(oldRaw)
	newP, _ := ParseHuJSON(newRaw)

	diff := DiffPolicies(oldP, newP, nil, nil)
	if diff.PeerMode != "synthetic" {
		t.Fatalf("expected synthetic peer mode, got %q", diff.PeerMode)
	}
	if diff.Summary.NewlyClosed != 1 || diff.Summary.PortsNarrowed != 1 {
		t.Fatalf("unexpected tightening summary: %+v", diff.Summary)
	}
	if diff.RequiresReview() {
		t.Fatalf("pure tightening should not require review: %+v", diff)
	}
}

func TestDiffPoliciesEvaluatesIsolationRules(t *testing.T) {
	oldRaw := `{"acls": [{"action": "accept", "src": ["tag:iot"], "dst": ["tag:web:443"]}]}`
	newRaw := `{"acls": [{"action": "accept", "src": ["tag:iot"], "dst": ["tag:web:443", "tag:db:5432"]}]}`
	oldP, _ := ParseHuJSON(oldRaw)
	newP, _ := ParseHuJSON(newRaw)
	peers := []PeerInput{
		{ID: "iot", NodeID: "iot", TailscaleIP: "100.64.0.1", Tags: []string{"tag:iot"}},
		{ID: "web", NodeID: "web", TailscaleIP: "100.64.0.2", Tags: []string{"tag:web"}},
		{ID: "db", NodeID: "db", TailscaleIP: "100.64.0.3", Tags: []string{"tag:db"}},
	}
	rules := []config.ExpectedIsolationRule{
		{ID: "iot-no-db", Name: "IoT cannot reach DB", FromNodeID: "iot", TargetHost: "100.64.0.3", Port: 5432, Expect: "blocked"},
	}
	diff := DiffPolicies(oldP, newP, peers, rules)
	if diff.Summary.IsolationFailing != 1 {
		t.Fatalf("expected 1 failing isolation check, got %+v", diff.IsolationChecks)
	}
	if !diff.RequiresReview() {
		t.Fatal("expected RequiresReview() == true when isolation fails")
	}
}
