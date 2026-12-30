package collector

import (
	"fmt"
	"time"

	"github.com/hardiksethi22/tailmesh/internal/config"
	"github.com/hardiksethi22/tailmesh/internal/policy"
	"tailscale.com/tailcfg"
)

const demoPolicyHuJSON = `{
  // Synthetic Tailmesh demo policy showcasing ACLs, Grants, via, srcPosture, and cap-only grants
  "groups": {
    "group:admins": ["ops@example.com"],
  },
  "hosts": {
    "home-lan": "192.168.1.0/24",
    "core-server": "100.64.0.20",
  },
  "tagOwners": {
    "tag:cloud": ["autogroup:admin", "group:admins"],
    "tag:homeserver": ["autogroup:admin"],
    "tag:edge": ["group:admins"],
  },
  "postures": {
    "posture:stableClient": [
      "node:tsReleaseTrack == 'stable'",
    ],
  },
  "acls": [
    {
      "action": "accept",
      "src": ["autogroup:member"],
      "dst": ["*:*"],
    },
    {
      "action": "accept",
      "src": ["tag:cloud"],
      "dst": ["tag:homeserver:443,8080,9090,3100"],
    },
    {
      "action": "accept",
      "src": ["tag:edge"],
      "dst": ["tag:cloud:443,8384"],
    },
  ],
  "grants": [
    {
      "src": ["tag:cloud"],
      "dst": ["tag:homeserver"],
      "ip": ["tcp:443", "tcp:8080", "tcp:9090", "tcp:3100"],
      "app": {
        "tailscale.com/cap/drive": [{ "shares": ["media-ro"], "access": "ro" }],
      },
    },
    {
      // App-only capability grant: confers zero L3/L4 port access.
      "src": ["tag:edge"],
      "dst": ["tag:cloud"],
      "app": {
        "example.com/cap/sync-metrics": [{ "readOnly": true }],
      },
    },
    {
      // Grant routed via tag:cloud with posture check -> conditional until verified.
      "src": ["tag:edge"],
      "dst": ["tag:homeserver"],
      "ip": ["tcp:22000"],
      "via": ["tag:cloud"],
      "srcPosture": ["posture:stableClient"],
    },
  ],
  "ssh": [
    {
      "action": "check",
      "src": ["group:admins"],
      "dst": ["tag:homeserver", "tag:cloud"],
      "users": ["autogroup:nonroot", "root"],
      "checkPeriod": "12h",
    },
  ],
  "autoApprovers": {
    "routes": {
      "192.168.1.0/24": ["tag:homeserver"],
    },
    "exitNode": ["tag:cloud", "tag:homeserver"],
  },
  "nodeAttrs": [
    {
      "target": ["tag:cloud"],
      "attr": ["funnel"],
    },
  ],
  "tests": [
    {
      "src": "tag:cloud",
      "accept": ["tag:homeserver:443", "tag:homeserver:9090"],
      "deny": ["tag:homeserver:22", "home-lan:22"],
    },
    {
      "src": "tag:edge",
      "accept": ["tag:cloud:443", "tag:cloud:8384"],
      "deny": ["tag:homeserver:443"],
    },
  ],
}`

// DemoSnapshot returns a rich synthetic TailmeshSnapshot for --demo mode.
// It includes direct peers, a DERP-relayed phone, a subnet router, exit nodes,
// Funnel + Serve + tailnet-service exposures, mixed ACLs/Grants/via/srcPosture,
// one PacketFilter drift cell, passing isolation checks, and one intentionally
// failing expectedIsolation check.
func DemoSnapshot() TailmeshSnapshot {
	now := time.Now().UTC()
	nowStr := now.Format(time.RFC3339)
	tailnetName := "example.ts.net"

	boolTrue := true
	boolFalse := false
	latSelf := 0.2
	latCloud := 14.2
	latHome := 28.6
	latNas := 46.8
	latPhone := 62.4
	txWork, rxWork := int64(142_800_000), int64(389_100_000)
	txCloud, rxCloud := int64(512_400_000), int64(842_900_000)
	txHome, rxHome := int64(1_240_000_000), int64(420_500_000)
	txNas, rxNas := int64(64_100_000), int64(192_300_000)
	txPhone, rxPhone := int64(18_400_000), int64(54_200_000)

	funnelExposure := TailmeshExposure{
		ID:       "serve-config:funnel:edge-proxy-01.example.ts.net:443:/",
		PeerID:   "edge-proxy-01",
		PeerName: "edge-proxy-01",
		Kind:     "funnel",
		Protocol: "https",
		HostName: "edge-proxy-01." + tailnetName,
		Port:     443,
		Path:     "/",
		Target:   "http://127.0.0.1:8080",
		Source:   "serve-config",
	}
	serveExposure := TailmeshExposure{
		ID:       "serve-config:serve:core-server-01.example.ts.net:8443:/metrics",
		PeerID:   "core-server-01",
		PeerName: "core-server-01",
		Kind:     "serve",
		Protocol: "https",
		HostName: "core-server-01." + tailnetName,
		Port:     8443,
		Path:     "/metrics",
		Target:   "http://127.0.0.1:9090",
		Source:   "serve-config",
	}
	svcExposure := TailmeshExposure{
		ID:       "svc:svc:media:tailnet-service:serve:svc:media:443:/",
		PeerID:   "core-server-01",
		PeerName: "core-server-01",
		Kind:     "serve",
		Protocol: "https",
		HostName: "svc:media",
		Port:     443,
		Path:     "/",
		Target:   "http://127.0.0.1:8096",
		Source:   "tailnet-service",
	}

	mediaService := TailmeshService{
		Name:        "svc:media",
		DisplayName: "Media Library",
		Addrs:       []string{"100.64.0.200"},
		Ports:       []string{"tcp:443"},
	}

	peers := []TailmeshPeer{
		{
			ID:               "workstation",
			NodeID:           "workstation",
			HostName:         "workstation",
			DNSName:          "workstation." + tailnetName,
			TailscaleIP:      "100.64.0.2",
			TailscaleIPs:     []string{"100.64.0.2"},
			OS:               "macOS",
			Role:             "Admin Workstation",
			ConnectionType:   "self",
			Tags:             []string{},
			UserLogin:        "ops@example.com",
			ExpiryDisabled:   &boolFalse,
			KeyExpiry:        now.Add(92 * 24 * time.Hour).Format(time.RFC3339),
			AdvertisedRoutes: []string{},
			ApprovedRoutes:   []string{},
			TxBytes:          &txWork,
			RxBytes:          &rxWork,
			Online:           true,
			Active:           &boolTrue,
			LatencyMs:        &latSelf,
			Zone:             "admin",
		},
		{
			ID:               "edge-proxy-01",
			NodeID:           "edge-proxy-01",
			HostName:         "edge-proxy-01",
			DNSName:          "edge-proxy-01." + tailnetName,
			TailscaleIP:      "100.64.0.10",
			TailscaleIPs:     []string{"100.64.0.10"},
			OS:               "linux",
			Role:             "Edge Reverse Proxy & Exit Node",
			ConnectionType:   "direct",
			CurAddr:          "198.51.100.10:41641",
			Tags:             []string{"tag:cloud"},
			ExpiryDisabled:   &boolTrue,
			AdvertisedRoutes: []string{},
			ApprovedRoutes:   []string{},
			ExitNodeOption:   true,
			TxBytes:          &txCloud,
			RxBytes:          &rxCloud,
			Online:           true,
			Active:           &boolTrue,
			LatencyMs:        &latCloud,
			Zone:             "cloud-edge",
			ExposedPorts:     []string{"443 Funnel", "8080 Proxy"},
			Exposures:        []TailmeshExposure{funnelExposure},
		},
		{
			ID:               "core-server-01",
			NodeID:           "core-server-01",
			HostName:         "core-server-01",
			DNSName:          "core-server-01." + tailnetName,
			TailscaleIP:      "100.64.0.20",
			TailscaleIPs:     []string{"100.64.0.20"},
			OS:               "linux",
			Role:             "Subnet Router & Compute Node",
			ConnectionType:   "direct",
			CurAddr:          "203.0.113.42:41641",
			Tags:             []string{"tag:homeserver"},
			ExpiryDisabled:   &boolTrue,
			AdvertisedRoutes: []string{"192.168.1.0/24"},
			ApprovedRoutes:   []string{"192.168.1.0/24"},
			ExitNodeOption:   true,
			TxBytes:          &txHome,
			RxBytes:          &rxHome,
			Online:           true,
			Active:           &boolTrue,
			LatencyMs:        &latHome,
			Zone:             "homeserver",
			ExposedPorts:     []string{"8443 Serve /metrics", "8096 Media"},
			Exposures:        []TailmeshExposure{serveExposure, svcExposure},
			Services:         []TailmeshService{mediaService},
		},
		{
			ID:               "backup-nas-01",
			NodeID:           "backup-nas-01",
			HostName:         "backup-nas-01",
			DNSName:          "backup-nas-01." + tailnetName,
			TailscaleIP:      "100.64.0.30",
			TailscaleIPs:     []string{"100.64.0.30"},
			OS:               "linux",
			Role:             "Offsite Backup Node",
			ConnectionType:   "derp",
			Relay:            "ord",
			Tags:             []string{"tag:edge"},
			ExpiryDisabled:   &boolTrue,
			AdvertisedRoutes: []string{},
			ApprovedRoutes:   []string{},
			TxBytes:          &txNas,
			RxBytes:          &rxNas,
			Online:           true,
			Active:           &boolFalse,
			LatencyMs:        &latNas,
			Zone:             "cloud-edge",
			ExposedPorts:     []string{"8384 Syncthing"},
		},
		{
			ID:               "pixel-phone",
			NodeID:           "pixel-phone",
			HostName:         "pixel-phone",
			DNSName:          "pixel-phone." + tailnetName,
			TailscaleIP:      "100.64.0.45",
			TailscaleIPs:     []string{"100.64.0.45"},
			OS:               "android",
			Role:             "Mobile Client (DERP Relayed)",
			ConnectionType:   "derp",
			Relay:            "nyc",
			Tags:             []string{},
			UserLogin:        "ops@example.com",
			ExpiryDisabled:   &boolFalse,
			KeyExpiry:        now.Add(140 * 24 * time.Hour).Format(time.RFC3339),
			AdvertisedRoutes: []string{},
			ApprovedRoutes:   []string{},
			TxBytes:          &txPhone,
			RxBytes:          &rxPhone,
			Online:           true,
			Active:           &boolTrue,
			LatencyMs:        &latPhone,
			Zone:             "admin",
		},
	}

	subnetZones := []TailmeshSubnetZone{
		{
			ID:           "subnet:core-server-01:192.168.1.0/24",
			CIDR:         "192.168.1.0/24",
			RouterPeerID: "core-server-01",
			RouterNodeID: "core-server-01",
			RouterName:   "core-server-01",
			Approved:     true,
		},
	}

	// Compiled PacketFilter on core-server-01:
	// - Matches HuJSON for workstation, pixel-phone (*:*), and edge-proxy-01 (tcp:443,8080,9090,3100).
	// - Intentionally DRIFTS for backup-nas-01 (100.64.0.30): enforces tcp:22000 AND unexpected tcp:9100!
	coreCompiledPF := policy.CompiledNodePacketFilter{
		NodeID:  "core-server-01",
		SelfIPs: []string{"100.64.0.20"},
		Rules: []tailcfg.FilterRule{
			{
				SrcIPs: []string{"100.64.0.2", "100.64.0.45"},
				DstPorts: []tailcfg.NetPortRange{
					{IP: "100.64.0.20", Ports: tailcfg.PortRange{First: 0, Last: 65535}},
					{IP: "192.168.1.0/24", Ports: tailcfg.PortRange{First: 0, Last: 65535}},
				},
			},
			{
				SrcIPs:  []string{"100.64.0.10"},
				IPProto: []int{6},
				DstPorts: []tailcfg.NetPortRange{
					{IP: "100.64.0.20", Ports: tailcfg.PortRange{First: 443, Last: 443}},
					{IP: "100.64.0.20", Ports: tailcfg.PortRange{First: 8080, Last: 8080}},
					{IP: "100.64.0.20", Ports: tailcfg.PortRange{First: 9090, Last: 9090}},
					{IP: "100.64.0.20", Ports: tailcfg.PortRange{First: 3100, Last: 3100}},
				},
			},
			{
				SrcIPs:  []string{"100.64.0.30"},
				IPProto: []int{6},
				DstPorts: []tailcfg.NetPortRange{
					{IP: "100.64.0.20", Ports: tailcfg.PortRange{First: 22000, Last: 22000}},
					{IP: "100.64.0.20", Ports: tailcfg.PortRange{First: 9100, Last: 9100}},
				},
			},
		},
		CollectedAt: nowStr,
	}

	parsed, err := policy.ParseHuJSON(demoPolicyHuJSON)
	if err != nil {
		// Static literal should never fail; guard loudly if edited.
		panic(fmt.Sprintf("collector: invalid demo HuJSON policy: %v", err))
	}

	peerInputs := toPeerInputs(peers)
	zoneInputs := toSubnetZoneInputs(subnetZones)
	eval := policy.Evaluate(parsed, policy.SourceDemo, peerInputs, policy.EvaluateOptions{
		SubnetZones: zoneInputs,
		CompiledFilters: map[string]policy.CompiledNodePacketFilter{
			"core-server-01": coreCompiledPF,
		},
	})

	demoIsolationRules := []config.ExpectedIsolationRule{
		{
			ID:          "demo-cloud-to-home-ssh-blocked",
			Name:        "Edge Proxy -> Core SSH (:22)",
			FromNodeID:  "edge-proxy-01",
			TargetHost:  "100.64.0.20",
			Port:        22,
			Protocol:    "tcp",
			Expect:      "blocked",
			Description: "Edge proxy must not reach SSH on core-server-01",
		},
		{
			ID:          "demo-cloud-to-lan-blocked",
			Name:        "Edge Proxy -> Home LAN (192.168.1.0/24:22)",
			FromNodeID:  "edge-proxy-01",
			TargetHost:  "192.168.1.1",
			Port:        22,
			Protocol:    "tcp",
			Expect:      "blocked",
			Description: "Tagged edge proxy cannot traverse core subnet router into private LAN",
		},
		{
			ID:          "demo-cloud-to-home-metrics-allowed",
			Name:        "Edge Proxy -> Core Metrics (:9090)",
			FromNodeID:  "edge-proxy-01",
			TargetHost:  "100.64.0.20",
			Port:        9090,
			Protocol:    "tcp",
			Expect:      "allowed",
			Description: "Prometheus scrape endpoint permitted by ACL and grant",
		},
		{
			ID:          "demo-cloud-to-home-admin-api-blocked",
			Name:        "Edge Proxy -> Core Internal Admin (:8080)",
			FromNodeID:  "edge-proxy-01",
			TargetHost:  "100.64.0.20",
			Port:        8080,
			Protocol:    "tcp",
			Expect:      "blocked",
			Description: "Intentionally failing assertion: :8080 is currently allowed by policy and PacketFilter",
		},
	}

	isolationChecks := policy.EvaluateIsolationChecks(demoIsolationRules, eval, peerInputs, zoneInputs, now)
	applySubnetAccess(subnetZones, eval.SubnetAccess)

	edges := buildSnapshotEdges(eval, peers, subnetZones, isolationChecks, true)

	return TailmeshSnapshot{
		Self:        &peers[0],
		Peers:       peers,
		SubnetZones: subnetZones,
		Edges:       edges,
		Exposures:   []TailmeshExposure{funnelExposure, serveExposure, svcExposure},
		Services:    []TailmeshService{mediaService},
		PolicySummary: eval.PolicySummary,
		ReachabilityMatrix: TailmeshReachabilityMatrix{
			PeerIDs: eval.PeerIDs,
			Cells:   eval.Cells,
		},
		IsolationChecks: isolationChecks,
		CollectedAt:     nowStr,
		Source:          "demo",
		TailnetName:     tailnetName,
		Warnings: []string{
			"Demo mode active: displaying synthetic tailnet topology, PacketFilter drift, and one intentionally failing isolation check.",
		},
	}
}
