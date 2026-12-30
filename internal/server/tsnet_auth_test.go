package server

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/types/views"
)

func testSelfStatus(userID tailcfg.UserID, suffix string, tags []string) *ipnstate.Status {
	st := &ipnstate.Status{
		CurrentTailnet: &ipnstate.TailnetStatus{MagicDNSSuffix: suffix},
		Self: &ipnstate.PeerStatus{
			UserID:  userID,
			DNSName: "tailmesh." + suffix + ".",
		},
	}
	if len(tags) > 0 {
		v := views.SliceOf(tags)
		st.Self.Tags = &v
	}
	return st
}

func TestTSNetAuthDefaultOwnerOnlyAndFailClosed(t *testing.T) {
	ownerStatus := testSelfStatus(100, "example.ts.net", nil)

	cases := []struct {
		name       string
		selfStatus *ipnstate.Status
		selfErr    error
		whoIs      *apitype.WhoIsResponse
		whoIsErr   error
		wantStatus int
	}{
		{
			name:       "owner allowed",
			selfStatus: ownerStatus,
			whoIs: &apitype.WhoIsResponse{
				Node:        &tailcfg.Node{Name: "laptop.example.ts.net.", User: 100},
				UserProfile: &tailcfg.UserProfile{ID: 100, LoginName: "alice@example.com"},
			},
			wantStatus: http.StatusOK,
		},
		{
			name:       "different user denied",
			selfStatus: ownerStatus,
			whoIs: &apitype.WhoIsResponse{
				Node:        &tailcfg.Node{Name: "bob.example.ts.net.", User: 200},
				UserProfile: &tailcfg.UserProfile{ID: 200, LoginName: "bob@example.com"},
			},
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "tagged caller denied in default mode",
			selfStatus: ownerStatus,
			whoIs: &apitype.WhoIsResponse{
				Node:        &tailcfg.Node{Name: "srv.example.ts.net.", User: 100, Tags: []string{"tag:server"}},
				UserProfile: &tailcfg.UserProfile{ID: 100, LoginName: "tagged-devices"},
			},
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "shared node via Sharer denied",
			selfStatus: ownerStatus,
			whoIs: &apitype.WhoIsResponse{
				Node:        &tailcfg.Node{Name: "shared.example.ts.net.", User: 100, Sharer: 999},
				UserProfile: &tailcfg.UserProfile{ID: 100, LoginName: "alice@example.com"},
			},
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "shared node via foreign MagicDNS suffix denied",
			selfStatus: ownerStatus,
			whoIs: &apitype.WhoIsResponse{
				Node:        &tailcfg.Node{Name: "laptop.other.ts.net.", User: 100},
				UserProfile: &tailcfg.UserProfile{ID: 100, LoginName: "alice@example.com"},
			},
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "whois error denied",
			selfStatus: ownerStatus,
			whoIsErr:   errors.New("secret-peer-lookup-failed"),
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "nil whois denied",
			selfStatus: ownerStatus,
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "nil node denied",
			selfStatus: ownerStatus,
			whoIs:      &apitype.WhoIsResponse{UserProfile: &tailcfg.UserProfile{ID: 100}},
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "nil user profile denied",
			selfStatus: ownerStatus,
			whoIs:      &apitype.WhoIsResponse{Node: &tailcfg.Node{Name: "laptop.example.ts.net."}},
			wantStatus: http.StatusForbidden,
		},
		{
			name:    "self status error denied",
			selfErr: errors.New("status unavailable"),
			whoIs: &apitype.WhoIsResponse{
				Node:        &tailcfg.Node{Name: "laptop.example.ts.net.", User: 100},
				UserProfile: &tailcfg.UserProfile{ID: 100, LoginName: "alice@example.com"},
			},
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "tagged self node without allow-user fails closed",
			selfStatus: testSelfStatus(100, "example.ts.net", []string{"tag:tailmesh"}),
			whoIs: &apitype.WhoIsResponse{
				Node:        &tailcfg.Node{Name: "laptop.example.ts.net.", User: 100},
				UserProfile: &tailcfg.UserProfile{ID: 100, LoginName: "alice@example.com"},
			},
			wantStatus: http.StatusForbidden,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := newTestServer(t, Options{
				Demo: true,
				TSNetAuth: &TSNetAuth{
					WhoIs: func(context.Context, string) (*apitype.WhoIsResponse, error) {
						return tc.whoIs, tc.whoIsErr
					},
					SelfStatus: func(context.Context) (*ipnstate.Status, error) {
						return tc.selfStatus, tc.selfErr
					},
				},
			})

			req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/healthz", nil)
			req.RemoteAddr = "100.64.0.10:12345"
			rec := httptest.NewRecorder()
			s.Handler().ServeHTTP(rec, req)
			if rec.Code != tc.wantStatus {
				t.Errorf("got %d, want %d (body=%s)", rec.Code, tc.wantStatus, rec.Body.String())
			}
			if tc.wantStatus == http.StatusForbidden {
				body := rec.Body.String()
				if strings.Contains(body, "secret-peer-lookup-failed") || strings.Contains(body, "alice@example.com") || strings.Contains(body, "bob@example.com") {
					t.Errorf("403 body leaked sensitive detail: %s", body)
				}
				if !strings.Contains(rec.Header().Get("Content-Security-Policy"), "default-src 'self'") {
					t.Errorf("403 response missing CSP")
				}
			}
		})
	}
}

func TestTSNetAuthAllowUsersAndTags(t *testing.T) {
	taggedSelf := testSelfStatus(0, "example.ts.net", []string{"tag:tailmesh"})

	cases := []struct {
		name       string
		whoIs      *apitype.WhoIsResponse
		wantStatus int
	}{
		{
			name: "allowed login case-insensitive",
			whoIs: &apitype.WhoIsResponse{
				Node:        &tailcfg.Node{Name: "laptop.example.ts.net.", User: 101},
				UserProfile: &tailcfg.UserProfile{ID: 101, LoginName: "alice@example.com"},
			},
			wantStatus: http.StatusOK,
		},
		{
			name: "unlisted login denied",
			whoIs: &apitype.WhoIsResponse{
				Node:        &tailcfg.Node{Name: "bob.example.ts.net.", User: 202},
				UserProfile: &tailcfg.UserProfile{ID: 202, LoginName: "bob@example.com"},
			},
			wantStatus: http.StatusForbidden,
		},
		{
			name: "same-tailnet allowed tag",
			whoIs: &apitype.WhoIsResponse{
				Node:        &tailcfg.Node{Name: "ops.example.ts.net.", Tags: []string{"tag:ops"}},
				UserProfile: &tailcfg.UserProfile{ID: 1, LoginName: "tagged-devices"},
			},
			wantStatus: http.StatusOK,
		},
		{
			name: "same-tailnet unlisted tag denied",
			whoIs: &apitype.WhoIsResponse{
				Node:        &tailcfg.Node{Name: "dev.example.ts.net.", Tags: []string{"tag:dev"}},
				UserProfile: &tailcfg.UserProfile{ID: 1, LoginName: "tagged-devices"},
			},
			wantStatus: http.StatusForbidden,
		},
		{
			name: "cross-tailnet shared tagged node denied even with matching tag",
			whoIs: &apitype.WhoIsResponse{
				Node:        &tailcfg.Node{Name: "ops.other.ts.net.", Tags: []string{"tag:ops"}},
				UserProfile: &tailcfg.UserProfile{ID: 1, LoginName: "tagged-devices"},
			},
			wantStatus: http.StatusForbidden,
		},
		{
			name: "shared node with Sharer and matching tag denied",
			whoIs: &apitype.WhoIsResponse{
				Node:        &tailcfg.Node{Name: "ops.example.ts.net.", Sharer: 99, Tags: []string{"tag:ops"}},
				UserProfile: &tailcfg.UserProfile{ID: 1, LoginName: "tagged-devices"},
			},
			wantStatus: http.StatusForbidden,
		},
		{
			name: "shared user node with explicitly allowed login allowed",
			whoIs: &apitype.WhoIsResponse{
				Node:        &tailcfg.Node{Name: "alice.other.ts.net.", Sharer: 99, User: 101},
				UserProfile: &tailcfg.UserProfile{ID: 101, LoginName: "alice@example.com"},
			},
			wantStatus: http.StatusOK,
		},
		{
			name: "sentinel tagged-devices login denied",
			whoIs: &apitype.WhoIsResponse{
				Node:        &tailcfg.Node{Name: "weird.example.ts.net.", User: 101},
				UserProfile: &tailcfg.UserProfile{ID: 101, LoginName: "tagged-devices"},
			},
			wantStatus: http.StatusForbidden,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := newTestServer(t, Options{
				Demo: true,
				TSNetAuth: &TSNetAuth{
					AllowUsers: []string{"Alice@Example.com", "tag:ops", "tagged-devices"},
					WhoIs: func(context.Context, string) (*apitype.WhoIsResponse, error) {
						return tc.whoIs, nil
					},
					SelfStatus: func(context.Context) (*ipnstate.Status, error) {
						return taggedSelf, nil
					},
				},
			})

			req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/tailmesh", nil)
			req.RemoteAddr = "100.64.0.11:5555"
			rec := httptest.NewRecorder()
			s.Handler().ServeHTTP(rec, req)
			if rec.Code != tc.wantStatus {
				t.Errorf("got %d, want %d (body=%s)", rec.Code, tc.wantStatus, rec.Body.String())
			}
		})
	}
}

func TestTSNetAuthProtectsAllRoutes(t *testing.T) {
	s := newTestServer(t, Options{
		Demo: true,
		TSNetAuth: &TSNetAuth{
			WhoIs: func(context.Context, string) (*apitype.WhoIsResponse, error) {
				return nil, errors.New("not found")
			},
			SelfStatus: func(context.Context) (*ipnstate.Status, error) {
				return testSelfStatus(100, "example.ts.net", nil), nil
			},
		},
	})

	for _, rt := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/", ""},
		{http.MethodGet, "/assets/app.js", ""},
		{http.MethodGet, "/api/healthz", ""},
		{http.MethodGet, "/api/tailmesh", ""},
		{http.MethodGet, "/api/tailmesh/stream", ""},
		{http.MethodPost, "/api/ping", `{"targetIp":"100.64.0.2"}`},
	} {
		req := httptest.NewRequest(rt.method, "http://127.0.0.1:8080"+rt.path, bytes.NewBufferString(rt.body))
		req.RemoteAddr = "100.64.0.99:4444"
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("%s %s: got %d, want 403", rt.method, rt.path, rec.Code)
		}
	}
}
