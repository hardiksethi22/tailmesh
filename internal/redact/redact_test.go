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

func TestRedactTextNodePrefixDoesNotRewritePlaceholder(t *testing.T) {
	r := New()
	input := "00000000000000000 node.ts.net"
	first := r.RedactText(input)
	second := r.RedactText(first)
	if first != second {
		t.Fatalf("expected idempotent redaction:\nfirst:  %s\nsecond: %s", first, second)
	}
	if strings.Contains(first, "node-01-01") {
		t.Fatalf("placeholder was rewritten recursively: %q", first)
	}
	// Invalid UTF-8 bytes must not panic replaceHostToken.
	badUTF8 := "000.ts.net 0000\xe3000"
	got1 := r.RedactText(badUTF8)
	got2 := r.RedactText(got1)
	if got1 != got2 {
		t.Fatalf("invalid UTF-8 redaction not idempotent:\nfirst:  %q\nsecond: %q", got1, got2)
	}
	// Adjacent email-like text without separator must stay idempotent.
	adj := "0@0.AA0@0.AA"
	if a1, a2 := r.RedactText(adj), r.RedactText(r.RedactText(adj)); a1 != a2 {
		t.Fatalf("adjacent email text not idempotent: %q vs %q", a1, a2)
	}
	// Invalid CIDR prefixes must not trigger infinite recursion via CIDR -> RedactText.
	badCIDR := "2.8.1.0/41 999.999.999.999/99"
	c1 := r.RedactText(badCIDR)
	if strings.Contains(c1, "2.8.1.0") {
		t.Fatalf("expected IP part of invalid CIDR to be redacted, got %q", c1)
	}
	if c2 := r.RedactText(c1); c1 != c2 {
		t.Fatalf("invalid CIDR redaction not idempotent: %q vs %q", c1, c2)
	}
}

func TestRedactNilSnapshot(t *testing.T) {
	if got := RedactSnapshot(nil); got != nil {
		t.Fatalf("expected nil, got %+v", got)
	}
}
