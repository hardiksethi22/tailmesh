package policy

import (
	"context"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hardiksethi22/tailmesh/internal/cloudapi"
)

func TestUnmodeledIPSetReportsUnverifiedNotDenied(t *testing.T) {
	raw := `{
		"ipsets": {
			"ipset:corp": ["100.64.0.0/10"]
		},
		"acls": [
			{"action": "accept", "src": ["ipset:corp"], "dst": ["tag:server:443"]}
		]
	}`
	parsed, err := ParseHuJSON(raw)
	if err != nil {
		t.Fatalf("ParseHuJSON: %v", err)
	}
	peers := []PeerInput{
		{ID: "laptop", HostName: "laptop", TailscaleIP: "100.64.0.10", UserLogin: "alice@example.com"},
		{ID: "srv", HostName: "srv", TailscaleIP: "100.64.0.20", Tags: []string{"tag:server"}},
	}
	res := Evaluate(parsed, SourceLocalFile, peers, EvaluateOptions{})
	cell := res.Cells[0][1]
	if cell.Access != "unknown" || cell.Verification != VerificationUnverified {
		t.Fatalf("ipset: rule evaluated to access=%q verification=%q; want access=\"unknown\" verification=\"unverified\"", cell.Access, cell.Verification)
	}
}

type diffExpectation struct {
	name      string
	rawPolicy string
	peers     []PeerInput
	// preview represents recorded /acl/preview responses (ipport & user).
	previews []ACLPreviewResult
	// wantStatus records expected differential outcome per (src,dst) pair.
	srcID      string
	dstID      string
	wantBucket string // "agreed" | "disagreed" | "unverified"
	// allowDisagreed is strictly for documenting known limitations where local is NOT a false allow.
	note string
}

type diffCounts struct {
	agreed     int
	disagreed  int
	unverified int
	falseAllow int
}

// compareCellWithPreview enforces the release-blocking invariant:
// any local "full"/"scoped" verdict where /acl/preview denies access is a falseAllow.
func compareCellWithPreview(cell ReachabilityCell, previewAllows bool) (bucket string, falseAllow bool) {
	if cell.Verification == VerificationUnverified || cell.Access == "unknown" {
		return "unverified", false
	}
	localAllows := cell.Access == "full" || cell.Access == "scoped"
	if localAllows == previewAllows {
		return "agreed", false
	}
	if localAllows && !previewAllows {
		return "disagreed", true
	}
	return "disagreed", false
}

func TestDifferentialAgainstRecordedACLPreviewFixtures(t *testing.T) {
	cases := []diffExpectation{
		{
			name: "basic_acl_tcp_443_allowed",
			rawPolicy: `{
				"acls": [{"action": "accept", "src": ["alice@example.com"], "dst": ["tag:web:443"]}]
			}`,
			peers: []PeerInput{
				{ID: "a", HostName: "alice-laptop", TailscaleIP: "100.64.0.10", UserLogin: "alice@example.com"},
				{ID: "w", HostName: "web", TailscaleIP: "100.64.0.20", Tags: []string{"tag:web"}},
			},
			previews: []ACLPreviewResult{
				{Type: "ipport", PreviewFor: "100.64.0.20:443", Matches: []ACLPreviewMatch{{Users: []string{"alice@example.com"}, Ports: []string{"100.64.0.20:443"}}}},
			},
			srcID: "a", dstID: "w", wantBucket: "agreed",
		},
		{
			name: "implicit_default_deny",
			rawPolicy: `{
				"acls": [{"action": "accept", "src": ["bob@example.com"], "dst": ["tag:web:443"]}]
			}`,
			peers: []PeerInput{
				{ID: "a", HostName: "alice-laptop", TailscaleIP: "100.64.0.10", UserLogin: "alice@example.com"},
				{ID: "w", HostName: "web", TailscaleIP: "100.64.0.20", Tags: []string{"tag:web"}},
			},
			previews: []ACLPreviewResult{
				{Type: "ipport", PreviewFor: "100.64.0.20:443", Matches: []ACLPreviewMatch{{Users: []string{"bob@example.com"}, Ports: []string{"100.64.0.20:443"}}}},
			},
			srcID: "a", dstID: "w", wantBucket: "agreed",
		},
		{
			name: "app_only_grant_confers_no_l3_access",
			rawPolicy: `{
				"grants": [{"src": ["alice@example.com"], "dst": ["tag:web"], "app": {"example.com/cap": [{}]}}]
			}`,
			peers: []PeerInput{
				{ID: "a", HostName: "alice-laptop", TailscaleIP: "100.64.0.10", UserLogin: "alice@example.com"},
				{ID: "w", HostName: "web", TailscaleIP: "100.64.0.20", Tags: []string{"tag:web"}},
			},
			previews: []ACLPreviewResult{
				{Type: "ipport", PreviewFor: "100.64.0.20:443", Matches: nil},
			},
			srcID: "a", dstID: "w", wantBucket: "agreed",
		},
		{
			name: "via_grant_stays_unverified",
			rawPolicy: `{
				"grants": [{"src": ["alice@example.com"], "dst": ["tag:web"], "ip": ["tcp:443"], "via": ["tag:router"]}]
			}`,
			peers: []PeerInput{
				{ID: "a", HostName: "alice-laptop", TailscaleIP: "100.64.0.10", UserLogin: "alice@example.com"},
				{ID: "w", HostName: "web", TailscaleIP: "100.64.0.20", Tags: []string{"tag:web"}},
			},
			previews: []ACLPreviewResult{
				{Type: "ipport", PreviewFor: "100.64.0.20:443", Matches: []ACLPreviewMatch{{Users: []string{"alice@example.com"}, Ports: []string{"100.64.0.20:443"}}}},
			},
			srcID: "a", dstID: "w", wantBucket: "unverified",
		},
		{
			name: "posture_grant_stays_unverified",
			rawPolicy: `{
				"postures": {"posture:managed": ["node:os == 'macOS'"]},
				"grants": [{"src": ["alice@example.com"], "dst": ["tag:web"], "ip": ["tcp:443"], "srcPosture": ["posture:managed"]}]
			}`,
			peers: []PeerInput{
				{ID: "a", HostName: "alice-laptop", TailscaleIP: "100.64.0.10", UserLogin: "alice@example.com"},
				{ID: "w", HostName: "web", TailscaleIP: "100.64.0.20", Tags: []string{"tag:web"}},
			},
			previews:   nil,
			srcID:      "a",
			dstID:      "w",
			wantBucket: "unverified",
		},
		{
			name: "ipset_stays_unverified",
			rawPolicy: `{
				"ipsets": {"ipset:office": ["100.64.0.0/10"]},
				"acls": [{"action": "accept", "src": ["ipset:office"], "dst": ["tag:web:443"]}]
			}`,
			peers: []PeerInput{
				{ID: "a", HostName: "alice-laptop", TailscaleIP: "100.64.0.10", UserLogin: "alice@example.com"},
				{ID: "w", HostName: "web", TailscaleIP: "100.64.0.20", Tags: []string{"tag:web"}},
			},
			previews:   nil,
			srcID:      "a",
			dstID:      "w",
			wantBucket: "unverified",
		},
		{
			name: "unmodeled_protocol_sctp_stays_unverified",
			rawPolicy: `{
				"grants": [{"src": ["alice@example.com"], "dst": ["tag:web"], "ip": ["sctp:9999"]}]
			}`,
			peers: []PeerInput{
				{ID: "a", HostName: "alice-laptop", TailscaleIP: "100.64.0.10", UserLogin: "alice@example.com"},
				{ID: "w", HostName: "web", TailscaleIP: "100.64.0.20", Tags: []string{"tag:web"}},
			},
			previews:   nil,
			srcID:      "a",
			dstID:      "w",
			wantBucket: "unverified",
		},
	}

	var counts diffCounts
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			parsed, err := ParseHuJSON(tc.rawPolicy)
			if err != nil {
				t.Fatalf("ParseHuJSON: %v", err)
			}
			eval := Evaluate(parsed, SourceLocalFile, tc.peers, EvaluateOptions{})
			srcIdx := slices.Index(eval.PeerIDs, tc.srcID)
			dstIdx := slices.Index(eval.PeerIDs, tc.dstID)
			cell := eval.Cells[srcIdx][dstIdx]

			// Determine whether recorded /acl/preview allows src -> dst.
			previewAllows := false
			srcUser := strings.ToLower(tc.peers[srcIdx].UserLogin)
			dstIP := tc.peers[dstIdx].TailscaleIP
			for _, pr := range tc.previews {
				if pr.Type == "ipport" && strings.HasPrefix(pr.PreviewFor, dstIP+":") {
					for _, m := range pr.Matches {
						for _, u := range m.Users {
							if strings.ToLower(u) == srcUser {
								previewAllows = true
							}
						}
					}
				}
			}

			bucket, falseAllow := compareCellWithPreview(cell, previewAllows)
			switch bucket {
			case "agreed":
				counts.agreed++
			case "disagreed":
				counts.disagreed++
			case "unverified":
				counts.unverified++
			}
			if falseAllow {
				counts.falseAllow++
				t.Fatalf("RELEASE-BLOCKING FALSE ALLOW for %s: local=%q/%q previewAllows=%v", tc.name, cell.Access, cell.Verification, previewAllows)
			}
			if bucket != tc.wantBucket {
				t.Fatalf("%s: got bucket=%q (access=%q verification=%q previewAllows=%v), want %q", tc.name, bucket, cell.Access, cell.Verification, previewAllows, tc.wantBucket)
			}
		})
	}
	t.Logf("recorded fixture differential counts: agreed=%d disagreed=%d unverified=%d false_allow=%d", counts.agreed, counts.disagreed, counts.unverified, counts.falseAllow)
}

func TestCompareCellWithPreviewFlagsFalseAllow(t *testing.T) {
	bucket, falseAllow := compareCellWithPreview(ReachabilityCell{
		Access:       "scoped",
		Verification: VerificationHuJSONEstimate,
	}, false)
	if bucket != "disagreed" || !falseAllow {
		t.Fatalf("expected disagreed + falseAllow=true, got bucket=%q falseAllow=%v", bucket, falseAllow)
	}
}

// TestLiveDifferentialAgainstACLPreview runs only when TAILMESH_DIFF_POLICY_FILE
// and TS_API_KEY (or TS_OAUTH_CLIENT_ID + TS_OAUTH_CLIENT_SECRET) are set.
// It queries a real test tailnet's read-only /acl/preview endpoint and fails
// immediately on any false "allowed" verdict.
func TestLiveDifferentialAgainstACLPreview(t *testing.T) {
	policyPath := strings.TrimSpace(os.Getenv("TAILMESH_DIFF_POLICY_FILE"))
	apiKey := strings.TrimSpace(os.Getenv("TS_API_KEY"))
	oauthID := strings.TrimSpace(os.Getenv("TS_OAUTH_CLIENT_ID"))
	oauthSecret := strings.TrimSpace(os.Getenv("TS_OAUTH_CLIENT_SECRET"))
	if policyPath == "" || (apiKey == "" && (oauthID == "" || oauthSecret == "")) {
		t.Skip("set TAILMESH_DIFF_POLICY_FILE and TS_API_KEY (or TS_OAUTH_CLIENT_ID + TS_OAUTH_CLIENT_SECRET) to run live differential test against Tailscale /acl/preview")
	}

	raw, err := os.ReadFile(policyPath)
	if err != nil {
		t.Fatalf("read policy file: %v", err)
	}
	parsed, err := ParseHuJSON(string(raw))
	if err != nil {
		t.Fatalf("ParseHuJSON: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	client := cloudapi.New(cloudapi.Options{
		Tailnet:           strings.TrimSpace(os.Getenv("TS_TAILNET")),
		APIKey:            apiKey,
		OAuthClientID:     oauthID,
		OAuthClientSecret: oauthSecret,
	})
	devices, err := client.ListDevices(ctx)
	if err != nil {
		t.Fatalf("ListDevices: %v", err)
	}

	peers := make([]PeerInput, 0, len(devices))
	for _, d := range devices {
		if d.IsExternal || len(d.Addresses) == 0 {
			continue
		}
		peers = append(peers, PeerInput{
			ID:           d.ID,
			NodeID:       d.NodeID,
			HostName:     d.Hostname,
			TailscaleIP:  d.Addresses[0],
			TailscaleIPs: d.Addresses,
			Tags:         d.Tags,
			UserLogin:    d.User,
		})
	}
	eval := Evaluate(parsed, SourceTailscaleAPI, peers, EvaluateOptions{})

	var counts diffCounts
	for i, src := range peers {
		if src.UserLogin == "" || len(src.Tags) > 0 {
			continue
		}
		res, err := client.PreviewACL(ctx, string(raw), cloudapi.PreviewTypeUser, src.UserLogin)
		if err != nil {
			t.Fatalf("PreviewACL(user=%s): %v", src.UserLogin, err)
		}
		for j, dst := range peers {
			if i == j {
				continue
			}
			cell := eval.Cells[i][j]
			previewAllows := false
			for _, m := range res.Matches {
				for _, p := range m.Ports {
					if strings.HasPrefix(p, dst.TailscaleIP+":") {
						previewAllows = true
					}
				}
			}
			bucket, falseAllow := compareCellWithPreview(cell, previewAllows)
			switch bucket {
			case "agreed":
				counts.agreed++
			case "disagreed":
				counts.disagreed++
			case "unverified":
				counts.unverified++
			}
			if falseAllow {
				counts.falseAllow++
				t.Errorf("RELEASE-BLOCKING FALSE ALLOW: %s -> %s (local=%s/%s, previewAllows=false)", src.HostName, dst.HostName, cell.Access, cell.Verification)
			}
		}
	}
	t.Logf("live /acl/preview differential counts: agreed=%d disagreed=%d unverified=%d false_allow=%d", counts.agreed, counts.disagreed, counts.unverified, counts.falseAllow)
}
