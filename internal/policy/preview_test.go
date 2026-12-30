package policy

import (
	"strings"
	"testing"
)

func TestReconcileUserPreviewConfirmsAndDetectsDrift(t *testing.T) {
	raw := `{
		"acls": [
			{"action": "accept", "src": ["alice@example.com"], "dst": ["tag:web:443"]}
		]
	}`
	parsed, err := ParseHuJSON(raw)
	if err != nil {
		t.Fatalf("ParseHuJSON: %v", err)
	}
	peers := []PeerInput{
		{ID: "alice", HostName: "alice-laptop", TailscaleIP: "100.64.0.10", UserLogin: "alice@example.com"},
		{ID: "tagged", HostName: "ci-runner", TailscaleIP: "100.64.0.11", UserLogin: "alice@example.com", Tags: []string{"tag:ci"}},
		{ID: "web", HostName: "web", TailscaleIP: "100.64.0.20", Tags: []string{"tag:web"}},
	}

	t.Run("confirms matching user preview and skips tagged peer", func(t *testing.T) {
		eval := Evaluate(parsed, SourceLocalFile, peers, EvaluateOptions{})
		ReconcileACLPreview(eval, parsed, peers, []ACLPreviewResult{
			{
				Type:       "user",
				PreviewFor: "alice@example.com",
				Matches: []ACLPreviewMatch{
					{Ports: []string{"tag:web:443"}},
				},
			},
		})
		if eval.PolicySummary.PreviewVerified == nil || !*eval.PolicySummary.PreviewVerified {
			t.Fatalf("expected PreviewVerified=true, got %+v", eval.PolicySummary)
		}
		if got := eval.Cells[0][2].Verification; got != VerificationACLPreview {
			t.Fatalf("alice->web verification got %q, want %q", got, VerificationACLPreview)
		}
		// Tagged peer owned by alice must NOT be rewritten by user preview.
		if got := eval.Cells[1][2].Verification; got == VerificationACLPreview {
			t.Fatalf("tagged peer should be skipped by reconcileUserPreview, got %q", got)
		}
	})

	t.Run("detects drift when preview allows extra port", func(t *testing.T) {
		eval := Evaluate(parsed, SourceLocalFile, peers, EvaluateOptions{})
		ReconcileACLPreview(eval, parsed, peers, []ACLPreviewResult{
			{
				Type:       "user",
				PreviewFor: "alice@example.com",
				Matches: []ACLPreviewMatch{
					{Ports: []string{"tag:web:443,22"}},
				},
			},
		})
		cell := eval.Cells[0][2]
		if cell.Verification != VerificationDrift || !strings.Contains(cell.Drift, "/acl/preview") {
			t.Fatalf("expected drift against /acl/preview, got verification=%q drift=%q", cell.Verification, cell.Drift)
		}
		if len(eval.PolicySummary.Warnings) == 0 {
			t.Fatal("expected warning appended for /acl/preview drift")
		}
		// Synced edge carries drift status.
		var found bool
		for _, e := range eval.PolicyEdges {
			if e.SourcePeerID == "alice" && e.TargetPeerID == "web" {
				found = true
				if e.Verification != VerificationDrift {
					t.Fatalf("expected synced edge verification=drift, got %q", e.Verification)
				}
			}
		}
		if !found {
			t.Fatal("expected policy edge alice->web")
		}
	})

	t.Run("preserves existing drift and handles empty previewFor/nil eval", func(t *testing.T) {
		ReconcileACLPreview(nil, parsed, peers, []ACLPreviewResult{{Type: "user", PreviewFor: "alice@example.com"}})
		eval := Evaluate(parsed, SourceLocalFile, peers, EvaluateOptions{})
		eval.Cells[0][2].Verification = VerificationDrift
		eval.Cells[0][2].Drift = "existing PF drift"
		ReconcileACLPreview(eval, nil, peers, []ACLPreviewResult{
			{Type: "user", PreviewFor: "   "},
			{Type: "user", PreviewFor: "alice@example.com", Matches: []ACLPreviewMatch{{Ports: []string{"100.64.0.20:443"}}}},
		})
		if eval.Cells[0][2].Verification != VerificationDrift {
			t.Fatalf("existing drift should be preserved, got %q", eval.Cells[0][2].Verification)
		}
	})
}
