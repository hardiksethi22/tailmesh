package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
)

func TestTSNetAuthEdgeCases(t *testing.T) {
	t.Run("nil WhoIs or SelfStatus fails closed", func(t *testing.T) {
		s := newTestServer(t, Options{
			Demo:      true,
			TSNetAuth: &TSNetAuth{},
		})
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/healthz", nil))
		if rec.Code != http.StatusForbidden {
			t.Fatalf("got %d, want 403", rec.Code)
		}
	})

	t.Run("empty RemoteAddr fails closed", func(t *testing.T) {
		s := newTestServer(t, Options{
			Demo: true,
			TSNetAuth: &TSNetAuth{
				WhoIs: func(context.Context, string) (*apitype.WhoIsResponse, error) {
					t.Fatal("WhoIs should not be called on empty RemoteAddr")
					return nil, nil
				},
				SelfStatus: func(context.Context) (*ipnstate.Status, error) { return nil, nil },
			},
		})
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/healthz", nil)
		req.RemoteAddr = "   "
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("got %d, want 403", rec.Code)
		}
	})

	t.Run("zero UserID fails closed in owner-only mode", func(t *testing.T) {
		s := newTestServer(t, Options{
			Demo: true,
			TSNetAuth: &TSNetAuth{
				WhoIs: func(context.Context, string) (*apitype.WhoIsResponse, error) {
					return &apitype.WhoIsResponse{
						Node:        &tailcfg.Node{Name: "peer.example.ts.net."},
						UserProfile: &tailcfg.UserProfile{ID: 0, LoginName: "alice@example.com"},
					}, nil
				},
				SelfStatus: func(context.Context) (*ipnstate.Status, error) {
					return &ipnstate.Status{
						Self: &ipnstate.PeerStatus{DNSName: "self.example.ts.net.", UserID: 0},
					}, nil
				},
			},
		})
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/healthz", nil))
		if rec.Code != http.StatusForbidden {
			t.Fatalf("got %d, want 403", rec.Code)
		}
	})

	t.Run("CurrentTailnet nil falls back to Self DNSName suffix for shared check", func(t *testing.T) {
		s := newTestServer(t, Options{
			Demo: true,
			TSNetAuth: &TSNetAuth{
				WhoIs: func(context.Context, string) (*apitype.WhoIsResponse, error) {
					return &apitype.WhoIsResponse{
						Node:        &tailcfg.Node{Name: "peer.other.ts.net."},
						UserProfile: &tailcfg.UserProfile{ID: 7, LoginName: "alice@example.com"},
					}, nil
				},
				SelfStatus: func(context.Context) (*ipnstate.Status, error) {
					return &ipnstate.Status{
						Self: &ipnstate.PeerStatus{DNSName: "self.home.ts.net.", UserID: 7},
					}, nil
				},
			},
		})
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/healthz", nil))
		if rec.Code != http.StatusForbidden {
			t.Fatalf("cross-tailnet fallback should deny with 403, got %d", rec.Code)
		}
	})

	t.Run("parseAllowList ignores empty, bare tag:, and tagged-devices", func(t *testing.T) {
		list := parseAllowList([]string{"", " ", "tagged-devices", "tag:", "tag:Ops", "Alice@Example.com"})
		if !list.configured || !list.tags["tag:ops"] || !list.logins["alice@example.com"] {
			t.Fatalf("unexpected allowlist: %+v", list)
		}
		if len(list.tags) != 1 || len(list.logins) != 1 {
			t.Fatalf("expected only 1 tag and 1 login, got %+v", list)
		}
	})
}
