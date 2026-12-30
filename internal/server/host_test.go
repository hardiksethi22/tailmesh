package server

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestHostHeaderValidationRejectsUntrustedOnAllRoutes(t *testing.T) {
	s := newTestServer(t, Options{Demo: true})

	routes := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/", ""},
		{http.MethodGet, "/graph", ""},
		{http.MethodGet, "/assets/app.js", ""},
		{http.MethodGet, "/api/healthz", ""},
		{http.MethodGet, "/api/tailmesh", ""},
		{http.MethodGet, "/api/tailmesh/stream", ""},
		{http.MethodPost, "/api/ping", `{"targetIp":"100.64.0.2"}`},
	}

	for _, rt := range routes {
		var body *bytes.Buffer
		if rt.body != "" {
			body = bytes.NewBufferString(rt.body)
		} else {
			body = &bytes.Buffer{}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
		req := httptest.NewRequest(rt.method, rt.path, body).WithContext(ctx)
		req.Host = "attacker.example"
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		cancel()
		if rec.Code != http.StatusMisdirectedRequest {
			t.Errorf("%s %s with Host=attacker.example: got %d, want 421", rt.method, rt.path, rec.Code)
		}
		if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'self'") {
			t.Errorf("%s %s 421 response missing strict CSP, got %q", rt.method, rt.path, csp)
		}
		if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s %s 421 response missing nosniff", rt.method, rt.path)
		}
	}
}

func TestHostHeaderValidationLoopbackAndMalformed(t *testing.T) {
	s := newTestServer(t, Options{Demo: true})

	allowed := []string{
		"localhost",
		"localhost:8080",
		"LOCALHOST:8080",
		"localhost.",
		"LOCALHOST.:8080",
		"127.0.0.1",
		"127.0.0.1:8080",
		"[::1]",
		"[::1]:8080",
	}
	for _, host := range allowed {
		req := httptest.NewRequest(http.MethodGet, "/api/healthz", nil)
		req.Host = host
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Errorf("Host=%q: got %d, want 200 (body=%s)", host, rec.Code, rec.Body.String())
		}
	}

	rejected := []string{
		"",
		"attacker.example",
		"localhost.evil.com",
		"127.0.0.1.nip.io",
		"127.0.0.2:8080",
		"localhost..",
		"localhost..:8080",
		".localhost",
		"localhost:",
		"localhost:abc",
		"localhost:0",
		"localhost:70000",
		"localhost:80:80",
		"::1",
		"::1:8080",
		"[::1]:",
		"[::1",
		"[localhost]:8080",
		"user@localhost:8080",
		"localhost/foo",
		"localhost?a=1",
		"localhost,attacker.example",
		"localhost\r\nX-Injected: 1",
		" localhost:8080",
		"localhost:8080 ",
	}
	for _, host := range rejected {
		req := httptest.NewRequest(http.MethodGet, "/api/healthz", nil)
		req.Host = host
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusMisdirectedRequest {
			t.Errorf("Host=%q: got %d, want 421 (body=%s)", host, rec.Code, rec.Body.String())
		}
	}

	// Repeated Host header must be rejected with 421.
	req := httptest.NewRequest(http.MethodGet, "/api/healthz", nil)
	req.Host = "localhost:8080"
	req.Header.Add("Host", "localhost:8080")
	req.Header.Add("Host", "attacker.example")
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusMisdirectedRequest {
		t.Errorf("repeated Host header: got %d, want 421 (body=%s)", rec.Code, rec.Body.String())
	}

	// Mismatched r.Host vs r.Header Host must be rejected with 421.
	req2 := httptest.NewRequest(http.MethodGet, "/api/healthz", nil)
	req2.Host = "localhost:8080"
	req2.Header.Set("Host", "attacker.example")
	rec2 := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusMisdirectedRequest {
		t.Errorf("mismatched r.Host and Header Host: got %d, want 421 (body=%s)", rec2.Code, rec2.Body.String())
	}
}

func TestHostHeaderValidationAllowedHostsAndDynamicTSNet(t *testing.T) {
	s := newTestServer(t, Options{
		Demo:         true,
		AllowedHosts: []string{"Tailmesh.Example.com:8443", "VIEW.INTERNAL."},
		AllowedHostsFunc: func() []string {
			return []string{"tailmesh", "tailmesh.example.ts.net.", "100.64.0.99", "fd7a:115c:a1e0::99"}
		},
	})

	allowed := []string{
		"localhost:8080",
		"127.0.0.1:8080",
		"[::1]:8080",
		"tailmesh.example.com",
		"TAILMESH.EXAMPLE.COM.:443",
		"view.internal:9000",
		"tailmesh",
		"TAILMESH:80",
		"tailmesh.",
		"tailmesh.example.ts.net",
		"tailmesh.example.ts.net.:443",
		"100.64.0.99:80",
		"[fd7a:115c:a1e0::99]:443",
	}
	for _, host := range allowed {
		req := httptest.NewRequest(http.MethodGet, "/api/healthz", nil)
		req.Host = host
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Errorf("Host=%q: got %d, want 200 (body=%s)", host, rec.Code, rec.Body.String())
		}
	}

	denied := []string{
		"other.example.ts.net",
		"100.64.0.100",
		"tailmesh.evil.com",
	}
	for _, host := range denied {
		req := httptest.NewRequest(http.MethodGet, "/api/healthz", nil)
		req.Host = host
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusMisdirectedRequest {
			t.Errorf("Host=%q: got %d, want 421", host, rec.Code)
		}
	}
}

