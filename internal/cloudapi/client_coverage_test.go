package cloudapi

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestClientNotConfiguredAndSanitizeError(t *testing.T) {
	c := New(Options{})
	if _, err := c.ListDevices(context.Background()); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("expected ErrNotConfigured, got %v", err)
	}

	c2 := New(Options{APIKey: "secret-api-key", OAuthClientSecret: "secret-oauth"})
	cleaned := c2.sanitizeError(errors.New("boom token=tok-123 key=secret-api-key sec=secret-oauth"), "tok-123")
	for _, leak := range []string{"tok-123", "secret-api-key", "secret-oauth"} {
		if strings.Contains(cleaned.Error(), leak) {
			t.Fatalf("sanitizeError leaked %q: %v", leak, cleaned)
		}
	}
	if c2.sanitizeError(nil, "tok") != nil {
		t.Fatal("expected nil error for nil input")
	}
}

func TestClientOAuthPrecedenceNon2xxServicesAndPreviewValidation(t *testing.T) {
	var tokenCalls atomic.Int32
	var seenAuth atomic.Value
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v2/oauth/token":
			tokenCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"oauth-tok-xyz","expires_in":3600}`))
		case "/api/v2/tailnet/-/services":
			seenAuth.Store(r.Header.Get("Authorization"))
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"vipServices":[{"name":"svc:web","addrs":["100.64.0.99"]}]}`))
		case "/api/v2/tailnet/-/devices":
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"message":"denied"}`))
		case "/api/v2/tailnet/-/acl/preview":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"type":"ipport","previewFor":"100.64.0.2:443","matches":[{"users":["alice@example.com"],"ports":["100.64.0.2:443"]}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	c := New(Options{
		BaseURL:           ts.URL,
		APIKey:            "fallback-key",
		OAuthClientID:     "cid",
		OAuthClientSecret: "csecret",
	})

	svcs, err := c.ListServices(context.Background())
	if err != nil {
		t.Fatalf("ListServices: %v", err)
	}
	if len(svcs) != 1 || svcs[0].Name != "svc:web" {
		t.Fatalf("unexpected services: %+v", svcs)
	}
	if got := seenAuth.Load().(string); got != "Bearer oauth-tok-xyz" {
		t.Fatalf("expected OAuth token precedence over APIKey, got %q", got)
	}

	if _, err := c.ListDevices(context.Background()); err == nil || !strings.Contains(err.Error(), "HTTP 403") {
		t.Fatalf("expected HTTP 403 error, got %v", err)
	}
	if _, err := c.PreviewACL(context.Background(), `{}`, PreviewType("bogus"), "x"); err == nil {
		t.Fatal("expected error for unsupported previewType")
	}
	if _, err := c.PreviewACL(context.Background(), `{}`, PreviewTypeUser, "  "); err == nil {
		t.Fatal("expected error for empty previewFor")
	}
	if _, err := c.PreviewACL(context.Background(), `{}`, PreviewTypeIPPort, "100.64.0.2:443"); err != nil {
		t.Fatalf("PreviewACL(ipport): %v", err)
	}
	// Cached hit should reuse the single OAuth token fetch.
	if _, err := c.PreviewACL(context.Background(), `{}`, PreviewTypeIPPort, "100.64.0.2:443"); err != nil {
		t.Fatalf("cached PreviewACL(ipport): %v", err)
	}
	if tokenCalls.Load() != 1 {
		t.Fatalf("expected 1 cached OAuth token call, got %d", tokenCalls.Load())
	}
}
