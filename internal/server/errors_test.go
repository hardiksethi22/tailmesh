package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hardiksethi22/tailmesh/internal/collector"
)

func TestTailmeshErrorSanitizedAndLoggedServerSide(t *testing.T) {
	rawErr := errors.New("dial unix /run/secret-box.sock: private-nas.internal (100.99.88.77) owned by alice@secret.corp failed")

	for _, tc := range []struct {
		name   string
		redact bool
		query  string
	}{
		{name: "default mode", redact: false, query: ""},
		{name: "server redact mode", redact: true, query: ""},
		{name: "query redact mode", redact: false, query: "?redact=1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logBuf bytes.Buffer
			s := newTestServer(t, Options{
				Redact: tc.redact,
				Logger: log.New(&logBuf, "", 0),
				SnapshotFunc: func(context.Context, bool) (collector.TailmeshSnapshot, error) {
					return collector.TailmeshSnapshot{}, rawErr
				},
			})

			req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/tailmesh"+tc.query, nil)
			rec := httptest.NewRecorder()
			s.Handler().ServeHTTP(rec, req)

			if rec.Code != http.StatusBadGateway {
				t.Fatalf("got %d, want 502 (body=%s)", rec.Code, rec.Body.String())
			}
			body := rec.Body.String()
			for _, secret := range []string{"secret-box.sock", "private-nas.internal", "100.99.88.77", "alice@secret.corp"} {
				if strings.Contains(body, secret) {
					t.Errorf("HTTP error body leaked %q: %s", secret, body)
				}
			}
			if !strings.Contains(logBuf.String(), "private-nas.internal") {
				t.Errorf("expected server log to record raw error detail, got %q", logBuf.String())
			}
		})
	}
}

func TestPingErrorsSanitizedInRedactAndDefaultModes(t *testing.T) {
	t.Run("unexpected ping error sanitized and logged", func(t *testing.T) {
		var logBuf bytes.Buffer
		s := newTestServer(t, Options{
			Redact: true,
			Logger: log.New(&logBuf, "", 0),
			PingFunc: func(context.Context, string) (collector.TailmeshPingResult, error) {
				return collector.TailmeshPingResult{}, errors.New("failed to reach secret-host (100.88.77.66)")
			},
		})
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/ping", bytes.NewBufferString(`{"targetIp":"100.88.77.66"}`))
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusBadGateway {
			t.Fatalf("got %d, want 502", rec.Code)
		}
		body := rec.Body.String()
		if strings.Contains(body, "secret-host") || strings.Contains(body, "100.88.77.66") {
			t.Errorf("ping 502 body leaked detail: %s", body)
		}
		if !strings.Contains(logBuf.String(), "secret-host") {
			t.Errorf("expected server log to include raw ping error, got %q", logBuf.String())
		}
	})

	t.Run("unknown peer error omits IP", func(t *testing.T) {
		s := newTestServer(t, Options{
			Redact: true,
			PingFunc: func(context.Context, string) (collector.TailmeshPingResult, error) {
				return collector.TailmeshPingResult{}, fmt.Errorf("%w: 100.77.66.55", collector.ErrUnknownPeerIP)
			},
		})
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/ping", bytes.NewBufferString(`{"targetIp":"100.77.66.55"}`))
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("got %d, want 403", rec.Code)
		}
		if strings.Contains(rec.Body.String(), "100.77.66.55") {
			t.Errorf("unknown peer 403 body leaked IP: %s", rec.Body.String())
		}
	})

	t.Run("ping result Error and RawOutput sanitized in redact mode", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			redact bool
			query  string
		}{
			{name: "server redact", redact: true, query: ""},
			{name: "query redact", redact: false, query: "?redact=1"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var logBuf bytes.Buffer
				s := newTestServer(t, Options{
					Redact: tc.redact,
					Logger: log.New(&logBuf, "", 0),
					PingFunc: func(context.Context, string) (collector.TailmeshPingResult, error) {
						return collector.TailmeshPingResult{
							TargetIP:       "100.99.88.77",
							Reachable:      false,
							ConnectionType: "unreachable",
							Error:          "dial secret-nas via /home/alice/tailscaled.sock failed for 100.99.88.77",
							RawOutput:      "timeout talking to secret-nas (100.99.88.77)",
							Samples:        []collector.TailmeshPingSample{},
						}, nil
					},
				})
				req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/ping"+tc.query, bytes.NewBufferString(`{"targetIp":"100.99.88.77"}`))
				rec := httptest.NewRecorder()
				s.Handler().ServeHTTP(rec, req)
				if rec.Code != http.StatusOK {
					t.Fatalf("got %d, want 200", rec.Code)
				}
				body := rec.Body.String()
				for _, secret := range []string{"secret-nas", "/home/alice/tailscaled.sock", "100.99.88.77"} {
					if strings.Contains(body, secret) {
						t.Errorf("ping result body leaked %q: %s", secret, body)
					}
				}
				if !strings.Contains(logBuf.String(), "secret-nas") {
					t.Errorf("expected server log to record raw ping result error, got %q", logBuf.String())
				}
			})
		}
	})
}
