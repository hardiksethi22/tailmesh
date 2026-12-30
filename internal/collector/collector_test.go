package collector

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/hardiksethi22/tailmesh/internal/config"
	"github.com/hardiksethi22/tailmesh/internal/policy"
	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/types/dnstype"
)

type fakeLocalAPI struct {
	status      *ipnstate.Status
	serveCfg    *ipn.ServeConfig
	filterRules []tailcfg.FilterRule
	services    map[tailcfg.ServiceName]tailcfg.ServiceDetails
	pingRes     *ipnstate.PingResult
	pingErr     error
	pingCalls   int
	lastPingTyp tailcfg.PingType
}

func (f *fakeLocalAPI) Status(context.Context) (*ipnstate.Status, error) { return f.status, nil }
func (f *fakeLocalAPI) Ping(_ context.Context, _ netip.Addr, pingType tailcfg.PingType) (*ipnstate.PingResult, error) {
	f.pingCalls++
	f.lastPingTyp = pingType
	return f.pingRes, f.pingErr
}
func (f *fakeLocalAPI) GetServeConfig(context.Context) (*ipn.ServeConfig, error) {
	return f.serveCfg, nil
}
func (f *fakeLocalAPI) DebugPacketFilterRules(context.Context) ([]tailcfg.FilterRule, error) {
	return f.filterRules, nil
}
func (f *fakeLocalAPI) GetServices(context.Context) (map[tailcfg.ServiceName]tailcfg.ServiceDetails, error) {
	return f.services, nil
}
func (f *fakeLocalAPI) CurrentDERPMap(context.Context) (*tailcfg.DERPMap, error) { return nil, nil }
func (f *fakeLocalAPI) GetPrefs(context.Context) (*ipn.Prefs, error)             { return nil, nil }
func (f *fakeLocalAPI) CheckIPForwarding(context.Context) error                  { return nil }
func (f *fakeLocalAPI) CheckUDPGROForwarding(context.Context) error              { return nil }
func (f *fakeLocalAPI) GetDNSOSConfig(context.Context) (*apitype.DNSOSConfig, error) {
	return nil, nil
}
func (f *fakeLocalAPI) QueryDNS(context.Context, string, string) ([]byte, []*dnstype.Resolver, error) {
	return nil, nil, nil
}
func (f *fakeLocalAPI) CheckUpdate(context.Context) (*tailcfg.ClientVersion, error) { return nil, nil }

func TestParseServeConfigFunnelServeServicesForeground(t *testing.T) {
	cfg := &ipn.ServeConfig{
		AllowFunnel: map[ipn.HostPort]bool{
			"edge.example.ts.net:443": true,
		},
		TCP: map[uint16]*ipn.TCPPortHandler{
			443:  {HTTPS: true},
			8443: {HTTPS: true},
			5432: {TCPForward: "127.0.0.1:5432", TerminateTLS: "db.example.ts.net"},
		},
		Web: map[ipn.HostPort]*ipn.WebServerConfig{
			"edge.example.ts.net:443": {
				Handlers: map[string]*ipn.HTTPHandler{
					"/": {Proxy: "http://127.0.0.1:8080"},
				},
			},
			"edge.example.ts.net:8443": {
				Handlers: map[string]*ipn.HTTPHandler{
					"/metrics": {Proxy: "http://127.0.0.1:9090"},
				},
			},
		},
		Services: map[tailcfg.ServiceName]*ipn.ServiceConfig{
			"svc:media": {
				TCP: map[uint16]*ipn.TCPPortHandler{443: {HTTPS: true}},
				Web: map[ipn.HostPort]*ipn.WebServerConfig{
					"svc:media:443": {
						Handlers: map[string]*ipn.HTTPHandler{
							"/": {Proxy: "http://127.0.0.1:8096"},
						},
					},
				},
			},
		},
		Foreground: map[string]*ipn.ServeConfig{
			"sess1": {
				TCP: map[uint16]*ipn.TCPPortHandler{
					9999: {TCPForward: "127.0.0.1:9999"},
				},
			},
		},
	}

	exposures := ParseServeConfig(cfg, "edge", "edge")
	if len(exposures) != 5 {
		t.Fatalf("expected 5 exposures, got %d: %+v", len(exposures), exposures)
	}

	var sawFunnel, sawServe, sawTLSTCP, sawService, sawFG bool
	for _, ex := range exposures {
		switch {
		case ex.Kind == "funnel" && ex.Port == 443 && ex.Protocol == "https":
			sawFunnel = true
		case ex.Kind == "serve" && ex.Port == 8443 && ex.Path == "/metrics":
			sawServe = true
		case ex.Kind == "serve" && ex.Protocol == "tls-tcp" && ex.Port == 5432:
			sawTLSTCP = true
		case ex.Source == "tailnet-service" && ex.HostName == "svc:media":
			sawService = true
		case ex.Protocol == "tcp" && ex.Port == 9999:
			sawFG = true
		}
	}
	if !sawFunnel || !sawServe || !sawTLSTCP || !sawService || !sawFG {
		t.Fatalf("missing exposure variant: funnel=%v serve=%v tlstcp=%v svc=%v fg=%v",
			sawFunnel, sawServe, sawTLSTCP, sawService, sawFG)
	}
}

func TestPingerAllowListAndCooldown(t *testing.T) {
	fake := &fakeLocalAPI{
		pingRes: &ipnstate.PingResult{
			NodeName:       "peer-a",
			Endpoint:       "203.0.113.10:41641",
			LatencySeconds: 0.0142,
		},
	}
	p := NewPinger(fake)
	now := time.Now()
	p.now = func() time.Time { return now }

	allowed := map[string]bool{"100.64.0.10": true}

	if _, err := p.Ping(context.Background(), "not-an-ip", allowed); !errors.Is(err, ErrInvalidPingIP) {
		t.Fatalf("expected ErrInvalidPingIP, got %v", err)
	}
	if _, err := p.Ping(context.Background(), "8.8.8.8", allowed); !errors.Is(err, ErrUnknownPeerIP) {
		t.Fatalf("expected ErrUnknownPeerIP for arbitrary IP, got %v", err)
	}

	res, err := p.Ping(context.Background(), "100.64.0.10", allowed)
	if err != nil {
		t.Fatalf("unexpected ping error: %v", err)
	}
	if !res.Reachable || res.ConnectionType != "direct" || fake.lastPingTyp != tailcfg.PingDisco {
		t.Fatalf("unexpected ping result: %+v type=%s", res, fake.lastPingTyp)
	}
	if res.LatencyMs == nil || *res.LatencyMs != 14.2 {
		t.Fatalf("expected latency 14.2ms, got %v", res.LatencyMs)
	}

	// Second call within 2s cooldown must be rate limited without invoking LocalAPI again.
	now = now.Add(500 * time.Millisecond)
	if _, err := p.Ping(context.Background(), "100.64.0.10", allowed); !errors.Is(err, ErrPingRateLimited) {
		t.Fatalf("expected ErrPingRateLimited, got %v", err)
	}
	if fake.pingCalls != 1 {
		t.Fatalf("expected 1 ping call during cooldown, got %d", fake.pingCalls)
	}

	// After cooldown elapses, ping succeeds again.
	now = now.Add(2 * time.Second)
	if _, err := p.Ping(context.Background(), "100.64.0.10", allowed); err != nil {
		t.Fatalf("expected ping after cooldown to succeed, got %v", err)
	}
	if fake.pingCalls != 2 {
		t.Fatalf("expected 2 ping calls after cooldown, got %d", fake.pingCalls)
	}
}

func TestDemoSnapshotContractAndHonesty(t *testing.T) {
	snap := DemoSnapshot()
	if snap.Source != "demo" {
		t.Fatalf("expected source demo, got %q", snap.Source)
	}
	if snap.Self == nil || len(snap.Peers) < 5 {
		t.Fatalf("expected self and >=5 demo peers")
	}

	var hasFunnel, hasServe, hasDERPPhone, hasSubnet, hasExitNode bool
	for _, ex := range snap.Exposures {
		if ex.Kind == "funnel" {
			hasFunnel = true
		}
		if ex.Kind == "serve" {
			hasServe = true
		}
	}
	for _, p := range snap.Peers {
		if p.OS == "android" && p.ConnectionType == "derp" && p.Relay != "" {
			hasDERPPhone = true
		}
		if p.ExitNodeOption {
			hasExitNode = true
		}
		if len(p.ApprovedRoutes) > 0 {
			hasSubnet = true
		}
	}
	if !hasFunnel || !hasServe || !hasDERPPhone || !hasSubnet || !hasExitNode {
		t.Fatalf("demo missing expected features: funnel=%v serve=%v derpPhone=%v subnet=%v exit=%v",
			hasFunnel, hasServe, hasDERPPhone, hasSubnet, hasExitNode)
	}

	var hasDriftCell bool
	for _, row := range snap.ReachabilityMatrix.Cells {
		for _, cell := range row {
			if cell.Verification == policy.VerificationDrift && cell.Drift != "" {
				hasDriftCell = true
			}
		}
	}
	if !hasDriftCell {
		t.Fatalf("demo snapshot must include a PacketFilter drift cell")
	}

	var passCount, failCount int
	for _, chk := range snap.IsolationChecks {
		if chk.Status == "pass" {
			passCount++
		}
		if chk.Status == "fail" {
			failCount++
		}
	}
	if failCount != 1 || passCount < 2 {
		t.Fatalf("expected 1 failing and >=2 passing isolation checks in demo, got pass=%d fail=%d", passCount, failCount)
	}

	// Verify camelCase JSON contract serializes cleanly.
	raw, err := json.Marshal(snap)
	if err != nil {
		t.Fatalf("marshal demo snapshot: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("unmarshal demo snapshot: %v", err)
	}
	for _, key := range []string{"self", "peers", "subnetZones", "edges", "exposures", "policySummary", "reachabilityMatrix", "isolationChecks", "collectedAt", "source", "warnings"} {
		if _, ok := m[key]; !ok {
			t.Errorf("missing required JSON key %q", key)
		}
	}
}

func TestCollectorLocalAPIOnly(t *testing.T) {
	fake := &fakeLocalAPI{
		status: &ipnstate.Status{
			Self: &ipnstate.PeerStatus{
				ID:           "node-self",
				HostName:     "laptop",
				DNSName:      "laptop.example.ts.net.",
				TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.2")},
				OS:           "macOS",
				Online:       true,
			},
			CurrentTailnet: &ipnstate.TailnetStatus{MagicDNSSuffix: "example.ts.net"},
		},
		filterRules: []tailcfg.FilterRule{
			{
				SrcIPs:   []string{"*"},
				DstPorts: []tailcfg.NetPortRange{{IP: "100.64.0.2", Ports: tailcfg.PortRange{First: 443, Last: 443}}},
			},
		},
	}

	col := New(fake, nil, config.Config{})
	snap, err := col.Collect(context.Background(), true)
	if err != nil {
		t.Fatalf("Collect failed: %v", err)
	}
	if snap.Source != "local-api" || snap.Self == nil || snap.TailnetName != "example.ts.net" {
		t.Fatalf("unexpected snapshot: source=%s tailnet=%s self=%+v", snap.Source, snap.TailnetName, snap.Self)
	}
}
