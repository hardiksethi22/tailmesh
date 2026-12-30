package doctor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"tailscale.com/client/local"
	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/types/dnstype"
	"tailscale.com/types/key"
	"tailscale.com/types/views"
)

type mockClient struct {
	statusFn      func(ctx context.Context) (*ipnstate.Status, error)
	prefsFn       func(ctx context.Context) (*ipn.Prefs, error)
	checkUpdateFn func(ctx context.Context) (*tailcfg.ClientVersion, error)
	derpMapFn     func(ctx context.Context) (*tailcfg.DERPMap, error)
	dnsConfigFn   func(ctx context.Context) (*tailcfg.DNSConfig, error)
	dnsOSConfigFn func(ctx context.Context) (*apitype.DNSOSConfig, error)
	queryDNSFn    func(ctx context.Context, name, qtype string) ([]byte, []*dnstype.Resolver, error)
	checkIPFwdFn  func(ctx context.Context) error
	checkUDPGROFn func(ctx context.Context) error
	pingFn        func(ctx context.Context, ip netip.Addr, pingtype tailcfg.PingType) (*ipnstate.PingResult, error)
	serveConfigFn func(ctx context.Context) (*ipn.ServeConfig, error)
}

func (m *mockClient) Status(ctx context.Context) (*ipnstate.Status, error) {
	if m.statusFn != nil {
		return m.statusFn(ctx)
	}
	return healthyStatus(fixedNow), nil
}

func (m *mockClient) GetPrefs(ctx context.Context) (*ipn.Prefs, error) {
	if m.prefsFn != nil {
		return m.prefsFn(ctx)
	}
	return &ipn.Prefs{CorpDNS: true, ControlURL: "https://controlplane.tailscale.com"}, nil
}

func (m *mockClient) CheckUpdate(ctx context.Context) (*tailcfg.ClientVersion, error) {
	if m.checkUpdateFn != nil {
		return m.checkUpdateFn(ctx)
	}
	return nil, nil
}

func (m *mockClient) CurrentDERPMap(ctx context.Context) (*tailcfg.DERPMap, error) {
	if m.derpMapFn != nil {
		return m.derpMapFn(ctx)
	}
	return &tailcfg.DERPMap{
		Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{
			1: {
				RegionID:   1,
				RegionCode: "nyc",
				RegionName: "New York City",
				Nodes:      []*tailcfg.DERPNode{{Name: "1a"}},
			},
		},
	}, nil
}

func (m *mockClient) DNSConfig(ctx context.Context) (*tailcfg.DNSConfig, error) {
	if m.dnsConfigFn != nil {
		return m.dnsConfigFn(ctx)
	}
	return &tailcfg.DNSConfig{Proxied: true}, nil
}

func (m *mockClient) GetDNSOSConfig(ctx context.Context) (*apitype.DNSOSConfig, error) {
	if m.dnsOSConfigFn != nil {
		return m.dnsOSConfigFn(ctx)
	}
	return &apitype.DNSOSConfig{
		Nameservers:   []string{"100.100.100.100"},
		SearchDomains: []string{"myhomelab.ts.net"},
	}, nil
}

func (m *mockClient) QueryDNS(ctx context.Context, name, qtype string) ([]byte, []*dnstype.Resolver, error) {
	if m.queryDNSFn != nil {
		return m.queryDNSFn(ctx, name, qtype)
	}
	return []byte{0x01, 0x02, 0x03}, []*dnstype.Resolver{{Addr: "100.100.100.100"}}, nil
}

func (m *mockClient) CheckIPForwarding(ctx context.Context) error {
	if m.checkIPFwdFn != nil {
		return m.checkIPFwdFn(ctx)
	}
	return nil
}

func (m *mockClient) CheckUDPGROForwarding(ctx context.Context) error {
	if m.checkUDPGROFn != nil {
		return m.checkUDPGROFn(ctx)
	}
	return nil
}

func (m *mockClient) Ping(ctx context.Context, ip netip.Addr, pingtype tailcfg.PingType) (*ipnstate.PingResult, error) {
	if m.pingFn != nil {
		return m.pingFn(ctx, ip, pingtype)
	}
	return &ipnstate.PingResult{
		IP:             ip.String(),
		Endpoint:       "198.51.100.10:41641",
		LatencySeconds: 0.0124,
	}, nil
}

func (m *mockClient) GetServeConfig(ctx context.Context) (*ipn.ServeConfig, error) {
	if m.serveConfigFn != nil {
		return m.serveConfigFn(ctx)
	}
	return &ipn.ServeConfig{}, nil
}

type mockProbe struct {
	goos       string
	now        time.Time
	files      map[string]string
	fileErr    map[string]error
	lookupFn   func(ctx context.Context, host string) ([]string, error)
	serverTime func(ctx context.Context, url string) (time.Time, error)
}

func newMockProbe(goos string) *mockProbe {
	return &mockProbe{
		goos:    goos,
		now:     fixedNow,
		files:   map[string]string{},
		fileErr: map[string]error{},
	}
}

func (p *mockProbe) GOOS() string   { return p.goos }
func (p *mockProbe) Now() time.Time { return p.now }

func (p *mockProbe) ReadFile(path string) ([]byte, error) {
	if err, ok := p.fileErr[path]; ok {
		return nil, err
	}
	data, ok := p.files[path]
	if !ok {
		return nil, errors.New("file not found: " + path)
	}
	return []byte(data), nil
}

func (p *mockProbe) LookupHost(ctx context.Context, host string) ([]string, error) {
	if p.lookupFn != nil {
		return p.lookupFn(ctx, host)
	}
	return []string{"192.0.2.1"}, nil
}

func (p *mockProbe) FetchServerTime(ctx context.Context, url string) (time.Time, error) {
	if p.serverTime != nil {
		return p.serverTime(ctx, url)
	}
	return p.now.Add(-2 * time.Second), nil
}

var fixedNow = time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)

func healthyStatus(now time.Time) *ipnstate.Status {
	future := now.Add(90 * 24 * time.Hour)
	k1 := key.NewNode().Public()
	return &ipnstate.Status{
		Version:      "1.106.8",
		TUN:          true,
		BackendState: "Running",
		CurrentTailnet: &ipnstate.TailnetStatus{
			Name:            "alice@example.com",
			MagicDNSSuffix:  "myhomelab.ts.net",
			MagicDNSEnabled: true,
		},
		ClientVersion: &tailcfg.ClientVersion{RunningLatest: true},
		Self: &ipnstate.PeerStatus{
			HostName:     "workstation",
			DNSName:      "workstation.myhomelab.ts.net.",
			Relay:        "nyc",
			TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.70.1.10"), netip.MustParseAddr("fd7a:115c:a1e0::10")},
			KeyExpiry:    &future,
		},
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			k1: {
				PublicKey:    k1,
				HostName:     "nas-box",
				DNSName:      "nas-box.myhomelab.ts.net.",
				Online:       true,
				Active:       true,
				CurAddr:      "198.51.100.44:41641",
				Relay:        "nyc",
				TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.70.2.20")},
				KeyExpiry:    &future,
			},
		},
		User: map[tailcfg.UserID]tailcfg.UserProfile{
			1: {ID: 1, LoginName: "alice@example.com", DisplayName: "Alice Secret"},
		},
	}
}

func findCheck(t *testing.T, r *Report, id string) CheckResult {
	t.Helper()
	for _, c := range r.Checks {
		if c.ID == id {
			return c
		}
	}
	t.Fatalf("check %q not found in report (%d checks)", id, len(r.Checks))
	return CheckResult{}
}

func TestHealthyRunExitCodeZero(t *testing.T) {
	probe := newMockProbe("linux")
	probe.files["/etc/resolv.conf"] = "nameserver 100.100.100.100\nsearch myhomelab.ts.net\n"

	rep := Run(context.Background(), &mockClient{}, Options{SysProbe: probe})
	if got := ExitCode(rep); got != 0 {
		t.Fatalf("expected exit code 0, got %d; checks=%+v", got, rep.Checks)
	}
	if rep.Summary.FAIL != 0 || rep.Summary.WARN != 0 {
		t.Fatalf("unexpected warn/fail summary: %+v", rep.Summary)
	}
	if got := findCheck(t, rep, "ping.probe").Status; got != StatusSKIP {
		t.Fatalf("expected ping.probe SKIP, got %s", got)
	}
	if got := findCheck(t, rep, "policy.assertions").Status; got != StatusSKIP {
		t.Fatalf("expected policy.assertions SKIP, got %s", got)
	}
}

func TestDaemonChecks(t *testing.T) {
	t.Run("nil client", func(t *testing.T) {
		rep := Run(context.Background(), nil, Options{SysProbe: newMockProbe("darwin")})
		if ExitCode(rep) != 2 {
			t.Fatalf("expected exit 2, got %d", ExitCode(rep))
		}
		if findCheck(t, rep, "daemon.localapi").Status != StatusFAIL {
			t.Fatalf("expected daemon.localapi FAIL")
		}
	})

	t.Run("socket missing", func(t *testing.T) {
		mc := &mockClient{
			statusFn: func(context.Context) (*ipnstate.Status, error) {
				return nil, errors.New("dial unix /var/run/tailscale/tailscaled.sock: no such file or directory")
			},
		}
		rep := Run(context.Background(), mc, Options{SysProbe: newMockProbe("linux")})
		c := findCheck(t, rep, "daemon.localapi")
		if c.Status != StatusFAIL || !strings.Contains(c.FixCommand, "tailscaled") {
			t.Fatalf("unexpected daemon.localapi: %+v", c)
		}
		if findCheck(t, rep, "daemon.version").Status != StatusSKIP {
			t.Fatalf("expected daemon.version SKIP")
		}
		if findCheck(t, rep, "daemon.health").Status != StatusSKIP {
			t.Fatalf("expected daemon.health SKIP")
		}
		if ExitCode(rep) != 2 {
			t.Fatalf("expected exit 2, got %d", ExitCode(rep))
		}
	})

	t.Run("access denied", func(t *testing.T) {
		mc := &mockClient{
			statusFn: func(context.Context) (*ipnstate.Status, error) {
				return nil, &local.AccessDeniedError{}
			},
		}
		rep := Run(context.Background(), mc, Options{SysProbe: newMockProbe("darwin")})
		c := findCheck(t, rep, "daemon.localapi")
		if c.Status != StatusFAIL || !strings.Contains(c.Summary, "access denied") {
			t.Fatalf("unexpected access denied check: %+v", c)
		}
	})

	t.Run("needs login, urgent update, health warnings", func(t *testing.T) {
		st := healthyStatus(fixedNow)
		st.BackendState = "NeedsLogin"
		st.AuthURL = "https://login.tailscale.com/a/abc123secret"
		st.ClientVersion = nil
		st.Health = []string{
			"Unable to connect to the Tailscale coordination server to synchronize the state of your tailnet.",
			"Tailscale failed to set the DNS configuration of your device.",
		}
		mc := &mockClient{
			statusFn: func(context.Context) (*ipnstate.Status, error) { return st, nil },
			checkUpdateFn: func(context.Context) (*tailcfg.ClientVersion, error) {
				return &tailcfg.ClientVersion{
					RunningLatest:        false,
					LatestVersion:        "1.108.0",
					UrgentSecurityUpdate: true,
				}, nil
			},
		}
		rep := Run(context.Background(), mc, Options{SysProbe: newMockProbe("linux")})
		if findCheck(t, rep, "daemon.localapi").Status != StatusFAIL {
			t.Fatalf("expected NeedsLogin FAIL")
		}
		if findCheck(t, rep, "daemon.version").Status != StatusFAIL {
			t.Fatalf("expected urgent update FAIL")
		}
		h := findCheck(t, rep, "daemon.health")
		if h.Status != StatusWARN || !strings.Contains(h.Detail, "Control plane unreachable") || !strings.Contains(h.Detail, "DNS subsystem issue") {
			t.Fatalf("unexpected health warning check: %+v", h)
		}
	})

	t.Run("stopped, starting, non-urgent update, unavailable update", func(t *testing.T) {
		st := healthyStatus(fixedNow)
		st.BackendState = "Stopped"
		st.ClientVersion = &tailcfg.ClientVersion{RunningLatest: false, LatestVersion: "1.107.0"}
		mc := &mockClient{statusFn: func(context.Context) (*ipnstate.Status, error) { return st, nil }}
		rep := Run(context.Background(), mc, Options{SysProbe: newMockProbe("darwin")})
		if findCheck(t, rep, "daemon.localapi").Status != StatusFAIL {
			t.Fatalf("expected Stopped FAIL")
		}
		if findCheck(t, rep, "daemon.version").Status != StatusWARN {
			t.Fatalf("expected update WARN")
		}

		st2 := healthyStatus(fixedNow)
		st2.BackendState = "Starting"
		st2.ClientVersion = nil
		mc2 := &mockClient{statusFn: func(context.Context) (*ipnstate.Status, error) { return st2, nil }}
		rep2 := Run(context.Background(), mc2, Options{SysProbe: newMockProbe("darwin")})
		if findCheck(t, rep2, "daemon.localapi").Status != StatusWARN {
			t.Fatalf("expected Starting WARN")
		}
		if findCheck(t, rep2, "daemon.version").Status != StatusSKIP {
			t.Fatalf("expected update SKIP when unavailable")
		}
	})
}

func TestExpiryChecks(t *testing.T) {
	t.Run("self expiring soon and tagged peer expired", func(t *testing.T) {
		st := healthyStatus(fixedNow)
		soon := fixedNow.Add(5 * 24 * time.Hour)
		past := fixedNow.Add(-2 * 24 * time.Hour)
		st.Self.KeyExpiry = &soon
		kTag := key.NewNode().Public()
		kOffline := key.NewNode().Public()
		routerTags := views.SliceOf([]string{"tag:router"})
		st.Peer = map[key.NodePublic]*ipnstate.PeerStatus{
			kTag: {
				PublicKey: kTag,
				HostName:  "edge-router",
				DNSName:   "edge-router.myhomelab.ts.net.",
				Online:    false,
				Active:    false,
				Tags:      &routerTags,
				KeyExpiry: &past,
			},
			kOffline: {
				PublicKey: kOffline,
				HostName:  "old-laptop",
				Online:    false,
				Active:    false,
				KeyExpiry: &past,
			},
		}
		res := runExpiryChecks(st, nil, newMockProbe("linux"))
		if res[0].Status != StatusWARN {
			t.Fatalf("expected self WARN, got %+v", res[0])
		}
		if res[1].Status != StatusFAIL || !strings.Contains(res[1].Detail, "edge-router") || strings.Contains(res[1].Detail, "old-laptop") {
			t.Fatalf("expected tagged peer FAIL and offline untagged ignored, got %+v", res[1])
		}
	})

	t.Run("self expired and no expiry", func(t *testing.T) {
		st := healthyStatus(fixedNow)
		st.Self.Expired = true
		st.Peer = nil
		res := runExpiryChecks(st, nil, newMockProbe("linux"))
		if res[0].Status != StatusFAIL {
			t.Fatalf("expected self FAIL, got %+v", res[0])
		}
		if res[1].Status != StatusSKIP {
			t.Fatalf("expected peers SKIP, got %+v", res[1])
		}

		st.Self.Expired = false
		st.Self.KeyExpiry = nil
		res2 := runExpiryChecks(st, nil, newMockProbe("linux"))
		if res2[0].Status != StatusOK {
			t.Fatalf("expected self OK when expiry disabled, got %+v", res2[0])
		}
	})

	t.Run("active peer expiring within 14d", func(t *testing.T) {
		st := healthyStatus(fixedNow)
		tenDays := fixedNow.Add(10 * 24 * time.Hour)
		for _, p := range st.Peer {
			p.KeyExpiry = &tenDays
		}
		res := runExpiryChecks(st, nil, newMockProbe("linux"))
		if res[1].Status != StatusWARN {
			t.Fatalf("expected peers WARN, got %+v", res[1])
		}
	})
}

func TestDERPChecks(t *testing.T) {
	t.Run("empty map FAIL and no active peers SKIP", func(t *testing.T) {
		st := healthyStatus(fixedNow)
		for _, p := range st.Peer {
			p.Active = false
		}
		mc := &mockClient{
			derpMapFn: func(context.Context) (*tailcfg.DERPMap, error) { return &tailcfg.DERPMap{}, nil },
		}
		res := runDERPChecks(context.Background(), mc, st, nil, newMockProbe("linux"))
		if res[0].Status != StatusFAIL {
			t.Fatalf("expected derp.map FAIL, got %+v", res[0])
		}
		if res[1].Status != StatusSKIP {
			t.Fatalf("expected derp.ratio SKIP, got %+v", res[1])
		}
	})

	t.Run("mixed direct and DERP warns with UDP 41641 explanation", func(t *testing.T) {
		st := healthyStatus(fixedNow)
		st.Self.Relay = ""
		k2 := key.NewNode().Public()
		st.Peer[k2] = &ipnstate.PeerStatus{
			PublicKey: k2,
			HostName:  "relayed-pi",
			DNSName:   "relayed-pi.myhomelab.ts.net.",
			Active:    true,
			Online:    true,
			CurAddr:   "",
			Relay:     "sfo",
		}
		mc := &mockClient{
			derpMapFn: func(context.Context) (*tailcfg.DERPMap, error) {
				return &tailcfg.DERPMap{
					Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{
						1:   {RegionID: 1, RegionCode: "nyc", RegionName: "New York"},
						900: {RegionID: 900, RegionCode: "home", RegionName: "Home DERP"},
					},
				}, nil
			},
		}
		res := runDERPChecks(context.Background(), mc, st, nil, newMockProbe("linux"))
		if res[0].Status != StatusWARN {
			t.Fatalf("expected missing home relay WARN, got %+v", res[0])
		}
		if res[1].Status != StatusWARN || !strings.Contains(res[1].Detail, "UDP 41641") || !strings.Contains(res[1].Summary, "1/2 direct, 1/2 relayed via DERP") {
			t.Fatalf("unexpected derp.ratio: %+v", res[1])
		}
	})
}

func TestDNSChecks(t *testing.T) {
	t.Run("accept-dns false and external DNS fail", func(t *testing.T) {
		probe := newMockProbe("linux")
		probe.files["/etc/resolv.conf"] = "nameserver 1.1.1.1\n"
		probe.lookupFn = func(context.Context, string) ([]string, error) { return nil, errors.New("SERVFAIL") }
		prefs := &ipn.Prefs{CorpDNS: false}
		res := runDNSChecks(context.Background(), &mockClient{}, healthyStatus(fixedNow), nil, prefs, probe)
		if res[0].Status != StatusWARN || !strings.Contains(res[0].FixCommand, "--accept-dns=true") {
			t.Fatalf("expected dns.config WARN, got %+v", res[0])
		}
		if res[1].Status != StatusSKIP {
			t.Fatalf("expected dns.tailnet_lookup SKIP, got %+v", res[1])
		}
		if res[2].Status != StatusFAIL {
			t.Fatalf("expected dns.external_lookup FAIL, got %+v", res[2])
		}
	})

	t.Run("linux resolv conflicts and query failures", func(t *testing.T) {
		probe := newMockProbe("linux")
		probe.files["/etc/resolv.conf"] = "nameserver 100.100.100.100\nnameserver 127.0.0.53\n"
		mc := &mockClient{
			queryDNSFn: func(context.Context, string, string) ([]byte, []*dnstype.Resolver, error) {
				return nil, nil, errors.New("dns timeout")
			},
		}
		res := runDNSChecks(context.Background(), mc, healthyStatus(fixedNow), nil, &ipn.Prefs{CorpDNS: true}, probe)
		if res[1].Status != StatusFAIL {
			t.Fatalf("expected dns.tailnet_lookup FAIL, got %+v", res[1])
		}
		if res[3].Status != StatusWARN || !strings.Contains(res[3].Summary, "both 100.100.100.100 and systemd-resolved") {
			t.Fatalf("expected mixed resolv WARN, got %+v", res[3])
		}

		// Non-Linux skips resolv.conf check.
		macRes := runDNSChecks(context.Background(), &mockClient{}, healthyStatus(fixedNow), nil, &ipn.Prefs{CorpDNS: true}, newMockProbe("darwin"))
		if macRes[3].Status != StatusSKIP {
			t.Fatalf("expected darwin resolv SKIP, got %+v", macRes[3])
		}
	})

	t.Run("missing magicdns and stub on linux warns", func(t *testing.T) {
		probe := newMockProbe("linux")
		probe.files["/etc/resolv.conf"] = "nameserver 8.8.8.8\n"
		res := runDNSChecks(context.Background(), &mockClient{}, healthyStatus(fixedNow), nil, &ipn.Prefs{CorpDNS: true}, probe)
		if res[3].Status != StatusWARN {
			t.Fatalf("expected overwrite WARN, got %+v", res[3])
		}

		// systemd-resolved missing tailnet domain.
		probe.files["/etc/resolv.conf"] = "nameserver 127.0.0.53\n"
		mc := &mockClient{
			dnsOSConfigFn: func(context.Context) (*apitype.DNSOSConfig, error) {
				return &apitype.DNSOSConfig{Nameservers: []string{"127.0.0.53"}, SearchDomains: []string{"lan"}}, nil
			},
		}
		res2 := runDNSChecks(context.Background(), mc, healthyStatus(fixedNow), nil, &ipn.Prefs{CorpDNS: true}, probe)
		if res2[3].Status != StatusWARN || !strings.Contains(res2[3].Summary, "systemd-resolved stub detected") {
			t.Fatalf("expected systemd-resolved WARN, got %+v", res2[3])
		}
	})
}

func TestRoutingChecks(t *testing.T) {
	t.Run("linux router UDP GRO WARN, IP fwd FAIL, accept-routes WARN, exit offline FAIL", func(t *testing.T) {
		probe := newMockProbe("linux")
		probe.files["/proc/sys/net/ipv4/ip_forward"] = "0\n"
		probe.files["/proc/sys/net/ipv6/conf/all/forwarding"] = "0\n"
		st := healthyStatus(fixedNow)
		st.ExitNodeStatus = &ipnstate.ExitNodeStatus{ID: "n1234", Online: false}
		prefs := &ipn.Prefs{
			RouteAll:        true,
			ExitNodeID:      "n1234",
			AdvertiseRoutes: []netip.Prefix{netip.MustParsePrefix("192.168.10.0/24"), netip.MustParsePrefix("::/0")},
		}
		mc := &mockClient{
			checkIPFwdFn: func(context.Context) error { return errors.New("IP forwarding disabled") },
			checkUDPGROFn: func(context.Context) error {
				return errors.New("UDP GRO forwarding is suboptimally configured on eth0, UDP forwarding throughput capability will increase with a configuration change")
			},
		}
		res := runRoutingChecks(context.Background(), mc, st, nil, prefs, probe)
		if res[0].Status != StatusFAIL || !strings.Contains(res[0].FixCommand, "net.ipv6.conf.all.forwarding = 1") {
			t.Fatalf("expected IP fwd FAIL with v6 fix, got %+v", res[0])
		}
		if res[1].Status != StatusWARN || res[1].FixCommand != "sudo ethtool -K eth0 rx-udp-gro-forwarding on rx-gro-list off" {
			t.Fatalf("expected exact ethtool fix, got %+v", res[1])
		}
		if res[2].Status != StatusWARN {
			t.Fatalf("expected accept-routes WARN, got %+v", res[2])
		}
		if res[3].Status != StatusFAIL {
			t.Fatalf("expected offline exit node FAIL, got %+v", res[3])
		}
	})

	t.Run("linux healthy router OK", func(t *testing.T) {
		probe := newMockProbe("linux")
		probe.files["/proc/sys/net/ipv4/ip_forward"] = "1\n"
		prefs := &ipn.Prefs{
			RouteAll:        false,
			AdvertiseRoutes: []netip.Prefix{netip.MustParsePrefix("10.20.0.0/16")},
		}
		res := runRoutingChecks(context.Background(), &mockClient{}, healthyStatus(fixedNow), nil, prefs, probe)
		if res[0].Status != StatusOK || res[1].Status != StatusOK || res[2].Status != StatusOK || res[3].Status != StatusSKIP {
			t.Fatalf("unexpected healthy router results: %+v", res)
		}
	})

	t.Run("non-linux non-router skips", func(t *testing.T) {
		res := runRoutingChecks(context.Background(), &mockClient{}, healthyStatus(fixedNow), nil, &ipn.Prefs{}, newMockProbe("darwin"))
		for _, c := range res {
			if c.Status != StatusSKIP {
				t.Fatalf("expected SKIP on darwin non-router, got %+v", c)
			}
		}
	})
}

func TestPingChecks(t *testing.T) {
	st := healthyStatus(fixedNow)

	t.Run("skipped by default", func(t *testing.T) {
		res := runPingChecks(context.Background(), &mockClient{}, st, nil, Options{}, newMockProbe("linux"))
		if len(res) != 1 || res[0].Status != StatusSKIP {
			t.Fatalf("expected SKIP, got %+v", res)
		}
	})

	t.Run("direct ping OK", func(t *testing.T) {
		var gotType tailcfg.PingType
		mc := &mockClient{
			pingFn: func(_ context.Context, ip netip.Addr, pt tailcfg.PingType) (*ipnstate.PingResult, error) {
				gotType = pt
				return &ipnstate.PingResult{IP: ip.String(), Endpoint: "198.51.100.2:41641", LatencySeconds: 0.0085}, nil
			},
		}
		res := runPingChecks(context.Background(), mc, st, nil, Options{Peer: "nas-box"}, newMockProbe("linux"))
		if gotType != tailcfg.PingDisco {
			t.Fatalf("expected PingDisco, got %s", gotType)
		}
		if res[0].Status != StatusOK || !strings.Contains(res[0].Summary, "direct via") {
			t.Fatalf("unexpected direct ping result: %+v", res[0])
		}
	})

	t.Run("DERP ping WARN and missing peer FAIL", func(t *testing.T) {
		mc := &mockClient{
			pingFn: func(_ context.Context, ip netip.Addr, _ tailcfg.PingType) (*ipnstate.PingResult, error) {
				return &ipnstate.PingResult{IP: ip.String(), DERPRegionID: 2, DERPRegionCode: "sfo", LatencySeconds: 0.042}, nil
			},
		}
		res := runPingChecks(context.Background(), mc, st, nil, Options{Ping: true}, newMockProbe("linux"))
		if res[0].Status != StatusWARN || !strings.Contains(res[0].Summary, "DERP(sfo)") {
			t.Fatalf("unexpected DERP ping result: %+v", res[0])
		}

		res2 := runPingChecks(context.Background(), mc, st, nil, Options{Peer: "does-not-exist"}, newMockProbe("linux"))
		if res2[0].Status != StatusFAIL {
			t.Fatalf("expected missing peer FAIL, got %+v", res2[0])
		}
	})

	t.Run("ping error FAIL", func(t *testing.T) {
		mc := &mockClient{
			pingFn: func(_ context.Context, _ netip.Addr, _ tailcfg.PingType) (*ipnstate.PingResult, error) {
				return nil, errors.New("timeout")
			},
		}
		res := runPingChecks(context.Background(), mc, st, nil, Options{Peer: "100.70.2.20"}, newMockProbe("linux"))
		if res[0].Status != StatusFAIL {
			t.Fatalf("expected ping error FAIL, got %+v", res[0])
		}
	})
}

func TestExposureChecks(t *testing.T) {
	t.Run("funnel WARN and serve OK including foreground", func(t *testing.T) {
		cfg := &ipn.ServeConfig{
			AllowFunnel: map[ipn.HostPort]bool{
				"web.myhomelab.ts.net:443": true,
			},
			Web: map[ipn.HostPort]*ipn.WebServerConfig{
				"web.myhomelab.ts.net:443": {
					Handlers: map[string]*ipn.HTTPHandler{"/hook": {Proxy: "http://127.0.0.1:9000"}},
				},
				"nas-box.myhomelab.ts.net:8443": {
					Handlers: map[string]*ipn.HTTPHandler{"/": {Proxy: "http://127.0.0.1:5000"}},
				},
			},
			TCP: map[uint16]*ipn.TCPPortHandler{
				5432: {TCPForward: "127.0.0.1:5432"},
			},
			Foreground: map[string]*ipn.ServeConfig{
				"sess1": {
					AllowFunnel: map[ipn.HostPort]bool{"dev.myhomelab.ts.net:10000": true},
				},
			},
		}
		mc := &mockClient{serveConfigFn: func(context.Context) (*ipn.ServeConfig, error) { return cfg, nil }}
		res, _ := runExposureChecks(context.Background(), mc, nil, newMockProbe("linux"))
		if res[0].Status != StatusWARN || !strings.Contains(res[0].Detail, "web.myhomelab.ts.net:443/hook") || !strings.Contains(res[0].Detail, "(foreground)") {
			t.Fatalf("unexpected funnel result: %+v", res[0])
		}
		if res[1].Status != StatusOK || !strings.Contains(res[1].Detail, "nas-box.myhomelab.ts.net:8443/") || !strings.Contains(res[1].Detail, "tcp:5432") {
			t.Fatalf("unexpected serve result: %+v", res[1])
		}
	})

	t.Run("access denied SKIP", func(t *testing.T) {
		mc := &mockClient{serveConfigFn: func(context.Context) (*ipn.ServeConfig, error) { return nil, &local.AccessDeniedError{} }}
		res, _ := runExposureChecks(context.Background(), mc, nil, newMockProbe("linux"))
		if res[0].Status != StatusSKIP {
			t.Fatalf("expected SKIP on access denied, got %+v", res[0])
		}
	})
}

func TestClockCheck(t *testing.T) {
	probe := newMockProbe("linux")

	probe.serverTime = func(context.Context, string) (time.Time, error) { return fixedNow.Add(-5 * time.Second), nil }
	if c := runClockCheck(context.Background(), nil, Options{}, probe); c.Status != StatusOK {
		t.Fatalf("expected OK, got %+v", c)
	}

	probe.serverTime = func(context.Context, string) (time.Time, error) { return fixedNow.Add(-45 * time.Second), nil }
	if c := runClockCheck(context.Background(), nil, Options{}, probe); c.Status != StatusWARN {
		t.Fatalf("expected WARN, got %+v", c)
	}

	probe.serverTime = func(context.Context, string) (time.Time, error) { return fixedNow.Add(10 * time.Minute), nil }
	if c := runClockCheck(context.Background(), nil, Options{}, probe); c.Status != StatusFAIL {
		t.Fatalf("expected FAIL, got %+v", c)
	}

	probe.serverTime = func(context.Context, string) (time.Time, error) { return time.Time{}, errors.New("network unreachable") }
	if c := runClockCheck(context.Background(), nil, Options{}, probe); c.Status != StatusSKIP {
		t.Fatalf("expected SKIP when offline, got %+v", c)
	}

	// Verify real HTTP Date header parsing via httptest server.
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Date", fixedNow.UTC().Format(http.TimeFormat))
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()
	got, err := DefaultSysProbe().FetchServerTime(context.Background(), ts.URL)
	if err != nil {
		t.Fatalf("FetchServerTime failed: %v", err)
	}
	if !got.Equal(fixedNow) {
		t.Fatalf("expected %v, got %v", fixedNow, got)
	}
}

func TestPolicyChecks(t *testing.T) {
	probe := newMockProbe("linux")
	if c := runPolicyChecks(context.Background(), nil, Options{}, probe); c[0].Status != StatusSKIP {
		t.Fatalf("expected SKIP")
	}
	okRes := runPolicyChecks(context.Background(), nil, Options{
		PolicyCheck: func(context.Context, *ipnstate.Status) ([]CheckResult, error) { return nil, nil },
	}, probe)
	if okRes[0].Status != StatusOK {
		t.Fatalf("expected OK")
	}
	warnRes := runPolicyChecks(context.Background(), nil, Options{
		PolicyCheck: func(context.Context, *ipnstate.Status) ([]CheckResult, error) {
			return []CheckResult{{ID: "policy.isolation", Status: StatusWARN, Summary: "guest can reach prod"}}, nil
		},
	}, probe)
	if warnRes[0].Status != StatusWARN || warnRes[0].Category != CategoryPolicy {
		t.Fatalf("unexpected policy finding: %+v", warnRes[0])
	}
	errRes := runPolicyChecks(context.Background(), nil, Options{
		PolicyCheck: func(context.Context, *ipnstate.Status) ([]CheckResult, error) {
			return nil, errors.New("policy file invalid")
		},
	}, probe)
	if errRes[0].Status != StatusFAIL {
		t.Fatalf("expected FAIL on error")
	}
}

func TestRedactionDeterminismAndPreservation(t *testing.T) {
	st := healthyStatus(fixedNow)
	st.Health = []string{"node dns check issue"}
	kDNS := key.NewNode().Public()
	st.Peer[kDNS] = &ipnstate.PeerStatus{
		PublicKey: kDNS,
		HostName:  "dns",
		DNSName:   "dns.myhomelab.ts.net.",
	}
	serveCfg := &ipn.ServeConfig{
		AllowFunnel: map[ipn.HostPort]bool{"web.myhomelab.ts.net:443": true},
	}

	r1 := NewRedactor(st, serveCfg)
	r2 := NewRedactor(st, serveCfg)

	sample := strings.Join([]string{
		"User alice@example.com on workstation.myhomelab.ts.net. (100.70.1.10, fd7a:115c:a1e0::10)",
		"Peer nas-box (100.70.2.20) direct 198.51.100.44:41641 v6 2606:4700:4700::1111",
		"Auth https://login.tailscale.com/a/secret12345 token",
		"Funnel web.myhomelab.ts.net:443",
		"MagicDNS resolver 100.100.100.100 localhost 127.0.0.1 subnet 192.168.1.0/24 default 0.0.0.0/0",
	}, "\n")

	out1 := r1.Text(sample)
	out2 := r2.Text(sample)
	if out1 != out2 {
		t.Fatalf("redaction is not deterministic:\n%s\n---\n%s", out1, out2)
	}
	for _, secret := range []string{
		"alice@example.com",
		"myhomelab.ts.net",
		"workstation",
		"nas-box",
		"100.70.1.10",
		"100.70.2.20",
		"fd7a:115c:a1e0::10",
		"198.51.100.44",
		"2606:4700:4700::1111",
		"secret12345",
		"web.myhomelab.ts.net",
	} {
		if strings.Contains(out1, secret) {
			t.Errorf("secret %q leaked in redacted output:\n%s", secret, out1)
		}
	}
	for _, keep := range []string{"MagicDNS", "100.100.100.100", "127.0.0.1", "192.168.1.0/24", "0.0.0.0/0"} {
		if !strings.Contains(out1, keep) {
			t.Errorf("expected diagnostic token %q preserved in redacted output:\n%s", keep, out1)
		}
	}
}

func TestFormattingAndJSONAndTopFixes(t *testing.T) {
	st := healthyStatus(fixedNow)
	st.Health = []string{"DERP relay nyc unreachable"}
	mc := &mockClient{
		statusFn: func(context.Context) (*ipnstate.Status, error) { return st, nil },
		serveConfigFn: func(context.Context) (*ipn.ServeConfig, error) {
			return &ipn.ServeConfig{AllowFunnel: map[ipn.HostPort]bool{"web.myhomelab.ts.net:443": true}}, nil
		},
	}
	probe := newMockProbe("linux")
	probe.files["/etc/resolv.conf"] = "nameserver 100.100.100.100\n"
	probe.lookupFn = func(context.Context, string) ([]string, error) { return nil, errors.New("dns down") }

	opts := Options{Redact: true, Verbose: true, SysProbe: probe}
	rep := Run(context.Background(), mc, opts)
	if rep.ExitCode != 2 {
		t.Fatalf("expected exit 2, got %d", rep.ExitCode)
	}
	if !rep.Redacted {
		t.Fatalf("expected Redacted=true")
	}

	var textBuf bytes.Buffer
	if err := Format(&textBuf, rep, opts); err != nil {
		t.Fatalf("Format text failed: %v", err)
	}
	txt := textBuf.String()
	for _, want := range []string{"tailmesh doctor (redacted)", "[OK]  ", "[WARN]", "[FAIL]", "[SKIP]", "Top Fixes", "Summary:"} {
		if !strings.Contains(txt, want) {
			t.Errorf("expected %q in text output:\n%s", want, txt)
		}
	}
	if strings.Contains(txt, "myhomelab.ts.net") || strings.Contains(txt, "100.70.1.10") {
		t.Errorf("expected redacted text output, got:\n%s", txt)
	}
	if len(rep.TopFixes) == 0 || rep.TopFixes[0].Status != StatusFAIL {
		t.Fatalf("expected FAIL prioritized first in TopFixes, got %+v", rep.TopFixes)
	}

	var jsonBuf bytes.Buffer
	jsonOpts := opts
	jsonOpts.JSON = true
	if err := Format(&jsonBuf, rep, jsonOpts); err != nil {
		t.Fatalf("Format JSON failed: %v", err)
	}
	var decoded Report
	if err := json.Unmarshal(jsonBuf.Bytes(), &decoded); err != nil {
		t.Fatalf("invalid JSON output: %v\n%s", err, jsonBuf.String())
	}
	if decoded.ExitCode != 2 || !decoded.Redacted || len(decoded.Checks) != len(rep.Checks) {
		t.Fatalf("round-tripped JSON mismatch: %+v", decoded.Summary)
	}
}

func TestExitCodeWarnOnly(t *testing.T) {
	rep := &Report{Summary: Summary{OK: 3, SKIP: 2, WARN: 1, FAIL: 0}}
	if got := ExitCode(rep); got != 1 {
		t.Fatalf("expected exit 1, got %d", got)
	}
	if got := ExitCode(nil); got != 0 {
		t.Fatalf("expected exit 0 for nil report, got %d", got)
	}
}

func TestTimeoutBoundsOfflineHang(t *testing.T) {
	slowClient := &mockClient{
		statusFn: func(ctx context.Context) (*ipnstate.Status, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		},
	}
	probe := newMockProbe("linux")
	probe.now = time.Now()
	probe.serverTime = func(ctx context.Context, _ string) (time.Time, error) {
		<-ctx.Done()
		return time.Time{}, ctx.Err()
	}
	probe.lookupFn = func(ctx context.Context, _ string) ([]string, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}

	start := time.Now()
	rep := Run(context.Background(), slowClient, Options{
		Timeout:  120 * time.Millisecond,
		SysProbe: probe,
	})
	elapsed := time.Since(start)
	if elapsed > time.Second {
		t.Fatalf("expected bounded run under 1s, took %s", elapsed)
	}
	if findCheck(t, rep, "daemon.localapi").Status != StatusFAIL {
		t.Fatalf("expected daemon.localapi FAIL on timeout")
	}
	if findCheck(t, rep, "clock.skew").Status != StatusSKIP {
		t.Fatalf("expected clock.skew SKIP on timeout")
	}
	if _, err := json.Marshal(rep); err != nil {
		t.Fatalf("report must be JSON marshallable: %v", err)
	}
	_ = fmt.Sprintf("%v", rep.Summary)
}
