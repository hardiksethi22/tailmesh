package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/hardiksethi22/tailmesh/internal/collector"
)

func newTestServer(t *testing.T, opts Options) *Server {
	t.Helper()
	if opts.StaticFS == nil {
		opts.StaticFS = fstest.MapFS{
			"index.html":        {Data: []byte("<!doctype html><html><body>tailmesh</body></html>")},
			"assets/app.js":     {Data: []byte("console.log('ok');")},
			"assets/styles.css": {Data: []byte("body{color:#fff}")},
		}
	}
	s, err := New(nil, opts)
	if err != nil {
		t.Fatalf("server.New failed: %v", err)
	}
	return s
}

func TestReadOnlySurfaceAndSecurityHeaders(t *testing.T) {
	s := newTestServer(t, Options{Demo: true})

	for _, tc := range []struct {
		method string
		path   string
		want   int
	}{
		{http.MethodGet, "/api/healthz", http.StatusOK},
		{http.MethodHead, "/api/healthz", http.StatusOK},
		{http.MethodGet, "/api/tailmesh", http.StatusOK},
		{http.MethodGet, "/graph", http.StatusOK},
		{http.MethodGet, "/assets/app.js", http.StatusOK},
		{http.MethodGet, "/assets/missing.js", http.StatusNotFound},
		{http.MethodPost, "/api/tailmesh", http.StatusMethodNotAllowed},
		{http.MethodPut, "/api/tailmesh", http.StatusMethodNotAllowed},
		{http.MethodDelete, "/api/tailmesh", http.StatusMethodNotAllowed},
		{http.MethodPost, "/api/policy", http.StatusMethodNotAllowed},
		{http.MethodPut, "/api/devices/123", http.StatusMethodNotAllowed},
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(tc.method, "http://127.0.0.1:8080"+tc.path, nil)
		s.Handler().ServeHTTP(rec, req)
		if rec.Code != tc.want {
			t.Errorf("%s %s: got %d, want %d (body=%s)", tc.method, tc.path, rec.Code, tc.want, rec.Body.String())
		}
		if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'self'") {
			t.Errorf("%s %s: missing strict CSP, got %q", tc.method, tc.path, csp)
		}
		if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s %s: missing nosniff header", tc.method, tc.path)
		}
	}
}

func TestDemoSnapshotAndRedaction(t *testing.T) {
	s := newTestServer(t, Options{Demo: true, Redact: true})
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/tailmesh", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/tailmesh got %d: %s", rec.Code, rec.Body.String())
	}
	var snap collector.TailmeshSnapshot
	if err := json.Unmarshal(rec.Body.Bytes(), &snap); err != nil {
		t.Fatalf("unmarshal snapshot: %v", err)
	}
	if snap.Source != "demo" {
		t.Fatalf("got source %q, want demo", snap.Source)
	}
	if len(snap.Exposures) == 0 {
		t.Fatal("expected demo snapshot to include Serve/Funnel exposures")
	}
	raw := rec.Body.String()
	if strings.Contains(raw, "ops@example.com") {
		t.Fatalf("expected email to be redacted in snapshot: %s", raw)
	}
}

func TestPingValidationRateLimitAndOrigin(t *testing.T) {
	s := newTestServer(t, Options{Demo: true})
	demo := collector.DemoSnapshot()
	var targetIP string
	for _, p := range demo.Peers {
		if p.Online && p.ConnectionType != "self" && p.TailscaleIP != "" {
			targetIP = p.TailscaleIP
			break
		}
	}
	if targetIP == "" {
		t.Fatal("no online non-self peer in demo snapshot")
	}

	// Cross-origin rejected.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/ping", bytes.NewBufferString(`{"targetIp":"`+targetIP+`"}`))
	req.Host = "127.0.0.1:8080"
	req.Header.Set("Origin", "https://evil.example")
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-origin ping got %d, want 403", rec.Code)
	}

	// Unknown IP rejected.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/ping", bytes.NewBufferString(`{"targetIp":"8.8.8.8"}`))
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("unknown IP ping got %d, want 403", rec.Code)
	}

	// Malformed IP rejected.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/ping", bytes.NewBufferString(`{"targetIp":"not-an-ip"}`))
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("malformed IP ping got %d, want 400", rec.Code)
	}

	// Oversized body rejected.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/ping", bytes.NewBufferString(`{"targetIp":"`+strings.Repeat("1", 5000)+`"}`))
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized ping got %d, want 413", rec.Code)
	}

	// Valid ping succeeds.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/ping", bytes.NewBufferString(`{"targetIp":"`+targetIP+`"}`))
	req.Host = "127.0.0.1:8080"
	req.Header.Set("Origin", "http://127.0.0.1:8080")
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid ping got %d: %s", rec.Code, rec.Body.String())
	}

	// Immediate repeat hits rate limit.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/ping", bytes.NewBufferString(`{"targetIp":"`+targetIP+`"}`))
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("rapid repeat ping got %d, want 429", rec.Code)
	}
}

func TestSSEStreamEmitsInitialSnapshot(t *testing.T) {
	s := newTestServer(t, Options{Demo: true, PollInterval: 50 * time.Millisecond})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ts := httptest.NewServer(s.Handler())
	defer ts.Close()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/tailmesh/stream", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET stream: %v", err)
	}
	defer resp.Body.Close()

	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Fatalf("got Content-Type %q, want text/event-stream", ct)
	}
	buf := make([]byte, 4096)
	n, _ := resp.Body.Read(buf)
	if !strings.Contains(string(buf[:n]), "data: {") {
		t.Fatalf("expected SSE data frame, got %q", string(buf[:n]))
	}
	cancel()
}

func TestEmbeddedDistContainsNoExternalCDN(t *testing.T) {
	dist, err := DistFS()
	if err != nil {
		t.Fatalf("DistFS: %v", err)
	}
	indexBytes, err := fs.ReadFile(dist, "index.html")
	if err != nil {
		t.Fatalf("read embedded index.html: %v", err)
	}
	extAttr := regexp.MustCompile(`(?i)(?:src|href)=["']https?://`)
	if extAttr.Match(indexBytes) {
		t.Fatalf("embedded index.html contains external URL: %s", string(indexBytes))
	}
}
