package redact

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/hardiksethi22/tailmesh/internal/collector"
)

func TestRedactSnapshotDeterministicAndNoLeaks(t *testing.T) {
	snap := collector.DemoSnapshot()
	// Replace generic demo hostnames/emails/domains with unmistakable secrets.
	snap.TailnetName = "acme-corp.ts.net"
	snap.Peers[0].HostName = "macbook-alice"
	snap.Peers[0].DNSName = "macbook-alice.acme-corp.ts.net"
	snap.Peers[0].UserLogin = "alice.secret@acme.io"
	snap.Peers[1].HostName = "prod-bastion"
	snap.Peers[1].DNSName = "prod-bastion.acme-corp.ts.net"
	snap.Peers[1].CurAddr = "8.8.8.8:41641"
	snap.Peers[2].AdvertisedRoutes = []string{"192.168.42.0/24"}
	snap.Peers[2].ApprovedRoutes = []string{"192.168.42.0/24"}
	snap.Peers[4].Relay = "sin"
	snap.Exposures[0].HostName = "public-webhook.acme-corp.ts.net"
	snap.Exposures[0].Target = "https://internal-app.corp.local:8443/secret-hook?token=abc"
	snap.Self = &snap.Peers[0]
	snap.Warnings = append(snap.Warnings, "Peer macbook-alice (alice.secret@acme.io) reached prod-bastion via DERP(sin) at 8.8.8.8 from 192.168.42.10")

	r1 := RedactSnapshot(&snap)
	r2 := RedactSnapshot(&snap)

	b1, err := json.Marshal(r1)
	if err != nil {
		t.Fatalf("marshal r1: %v", err)
	}
	b2, err := json.Marshal(r2)
	if err != nil {
		t.Fatalf("marshal r2: %v", err)
	}
	if string(b1) != string(b2) {
		t.Fatalf("redaction must be deterministic across calls")
	}

	out := string(b1)
	forbidden := []string{
		"acme-corp.ts.net",
		"macbook-alice",
		"alice.secret@acme.io",
		"prod-bastion",
		"8.8.8.8",
		"192.168.42.",
		"public-webhook",
		"internal-app.corp.local",
		"secret-hook",
		"token=abc",
		"DERP(sin)",
		"\"sin\"",
	}
	for _, needle := range forbidden {
		if strings.Contains(out, needle) {
			t.Errorf("redacted snapshot leaked %q", needle)
		}
	}

	if !strings.Contains(out, "example.ts.net") {
		t.Errorf("expected redacted tailnet domain example.ts.net")
	}
	if !strings.Contains(out, "@example.test") {
		t.Errorf("expected redacted email @example.test")
	}
	if !strings.Contains(out, "node-01") {
		t.Errorf("expected node-01 placeholder hostname")
	}
	if !strings.Contains(out, "100.64.0.") {
		t.Errorf("expected 100.64.0.x placeholder Tailscale IP")
	}

	// Ensure original snapshot was not mutated.
	if snap.TailnetName != "acme-corp.ts.net" || snap.Peers[0].HostName != "macbook-alice" {
		t.Fatalf("RedactSnapshot mutated input snapshot")
	}
}

func TestRedactTextPreservesPlaceholders(t *testing.T) {
	r := New()
	first := r.RedactText("alice@corp.com connected to box.myorg.ts.net via DERP(fra) from 10.20.30.40")
	second := r.RedactText(first)
	if first != second {
		t.Fatalf("expected idempotent redaction:\nfirst:  %s\nsecond: %s", first, second)
	}
}

func TestRedactNilSnapshot(t *testing.T) {
	if got := RedactSnapshot(nil); got != nil {
		t.Fatalf("expected nil, got %+v", got)
	}
}
