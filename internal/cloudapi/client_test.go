package cloudapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestClientOAuthCachingSingleFlightAndReadOnlyEndpoints(t *testing.T) {
	var tokenCalls, deviceCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v2/oauth/token":
			tokenCalls.Add(1)
			if r.Method != http.MethodPost {
				t.Errorf("oauth expected POST, got %s", r.Method)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "tok-super-secret",
				"expires_in":   3600,
			})
		case "/api/v2/tailnet/my.ts.net/devices":
			deviceCalls.Add(1)
			time.Sleep(30 * time.Millisecond)
			if r.Header.Get("Authorization") != "Bearer tok-super-secret" {
				t.Errorf("missing bearer token header")
			}
			if r.URL.Query().Get("fields") != "all" {
				t.Errorf("expected fields=all query")
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"devices": []map[string]any{
					{"id": "123", "name": "box.my.ts.net", "hostname": "box", "addresses": []string{"100.64.0.10"}, "os": "linux", "connectedToControl": true, "nodeKey": "must-be-dropped"},
				},
			})
		case "/api/v2/tailnet/my.ts.net/acl":
			if !strings.Contains(r.Header.Get("Accept"), "application/hujson") {
				t.Errorf("expected hujson Accept header, got %q", r.Header.Get("Accept"))
			}
			_, _ = w.Write([]byte(`{"acls": []}`))
		case "/api/v2/tailnet/my.ts.net/services":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"vipServices": []map[string]any{
					{"name": "svc:web", "addrs": []string{"100.64.0.200"}, "ports": []string{"tcp:443"}},
				},
			})
		case "/api/v2/tailnet/my.ts.net/acl/preview":
			if r.Method != http.MethodPost || r.URL.Query().Get("type") != "user" || r.URL.Query().Get("previewFor") != "alice@example.com" {
				t.Errorf("unexpected preview request: %s %s", r.Method, r.URL.RawQuery)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"type":       "user",
				"previewFor": "alice@example.com",
				"matches":    []map[string]any{{"users": []string{"alice@example.com"}, "ports": []string{"*:*"}, "lineNumber": 2}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client := New(Options{
		BaseURL:           srv.URL,
		Tailnet:           "my.ts.net",
		OAuthClientID:     "cid",
		OAuthClientSecret: "csecret",
		CacheTTL:          5 * time.Second,
	})

	// Fire 6 concurrent ListDevices calls — single-flight + token cache must coalesce to 1 call each.
	var wg sync.WaitGroup
	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			devs, err := client.ListDevices(context.Background())
			if err != nil {
				t.Errorf("ListDevices error: %v", err)
			}
			if len(devs) != 1 || devs[0].Hostname != "box" {
				t.Errorf("unexpected devices: %+v", devs)
			}
		}()
	}
	wg.Wait()

	if tokenCalls.Load() != 1 || deviceCalls.Load() != 1 {
		t.Fatalf("expected 1 token call and 1 device call via single-flight, got token=%d device=%d", tokenCalls.Load(), deviceCalls.Load())
	}

	// Second call hits TTL cache.
	if _, err := client.ListDevices(context.Background()); err != nil {
		t.Fatalf("cached ListDevices: %v", err)
	}
	if deviceCalls.Load() != 1 {
		t.Fatalf("expected cache hit, got deviceCalls=%d", deviceCalls.Load())
	}

	if acl, err := client.GetACL(context.Background()); err != nil || acl == "" {
		t.Fatalf("GetACL failed: %q err=%v", acl, err)
	}
	if svcs, err := client.ListServices(context.Background()); err != nil || len(svcs) != 1 {
		t.Fatalf("ListServices failed: %+v err=%v", svcs, err)
	}
	if prev, err := client.PreviewACL(context.Background(), `{}`, PreviewTypeUser, "alice@example.com"); err != nil || len(prev.Matches) != 1 {
		t.Fatalf("PreviewACL failed: %+v err=%v", prev, err)
	}
}

func TestClientResponseSizeCapAndSecretScrubbing(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("x", 1024)))
	}))
	defer srv.Close()

	client := New(Options{
		BaseURL:          srv.URL,
		Tailnet:          "-",
		APIKey:           "tskey-super-secret",
		MaxResponseBytes: 128,
	})
	_, err := client.GetACL(context.Background())
	if !errors.Is(err, ErrResponseTooLarge) {
		t.Fatalf("expected ErrResponseTooLarge, got %v", err)
	}
	if strings.Contains(err.Error(), "tskey-super-secret") {
		t.Fatalf("error leaked API key")
	}
}
