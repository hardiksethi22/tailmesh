package server

import (
	"bufio"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hardiksethi22/tailmesh/internal/collector"
)

func TestSSEConcurrentClientCap(t *testing.T) {
	const limit = 16
	s := newTestServer(t, Options{Demo: true, PollInterval: 200 * time.Millisecond})
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()

	cancels := make([]context.CancelFunc, 0, limit)
	bodies := make([]*http.Response, 0, limit)
	defer func() {
		for _, c := range cancels {
			c()
		}
		for _, resp := range bodies {
			_ = resp.Body.Close()
		}
	}()

	for i := range limit {
		ctx, cancel := context.WithCancel(context.Background())
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/tailmesh/stream", nil)
		if err != nil {
			cancel()
			t.Fatalf("client %d new request: %v", i, err)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			cancel()
			t.Fatalf("client %d connect: %v", i, err)
		}
		if resp.StatusCode != http.StatusOK {
			cancel()
			_ = resp.Body.Close()
			t.Fatalf("client %d: got %d, want 200", i, resp.StatusCode)
		}
		line, err := bufio.NewReader(resp.Body).ReadString('\n')
		if err != nil || !strings.HasPrefix(line, "data: ") {
			cancel()
			_ = resp.Body.Close()
			t.Fatalf("client %d expected SSE data line, got %q err=%v", i, line, err)
		}
		cancels = append(cancels, cancel)
		bodies = append(bodies, resp)
	}

	// Next client beyond cap must be rejected with 503.
	ctxExtra, cancelExtra := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancelExtra()
	reqExtra, err := http.NewRequestWithContext(ctxExtra, http.MethodGet, ts.URL+"/api/tailmesh/stream", nil)
	if err != nil {
		t.Fatal(err)
	}
	respExtra, err := http.DefaultClient.Do(reqExtra)
	if err != nil {
		t.Fatalf("extra client request failed: %v", err)
	}
	defer respExtra.Body.Close()
	if respExtra.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("SSE client %d: got %d, want 503", limit+1, respExtra.StatusCode)
	}

	// Releasing one slot must allow a new client to connect.
	cancels[0]()
	_ = bodies[0].Body.Close()
	deadline := time.Now().Add(2 * time.Second)
	for {
		ctxNew, cancelNew := context.WithCancel(context.Background())
		reqNew, _ := http.NewRequestWithContext(ctxNew, http.MethodGet, ts.URL+"/api/tailmesh/stream", nil)
		respNew, err := http.DefaultClient.Do(reqNew)
		if err == nil && respNew.StatusCode == http.StatusOK {
			cancelNew()
			_ = respNew.Body.Close()
			break
		}
		cancelNew()
		if respNew != nil {
			_ = respNew.Body.Close()
		}
		if time.Now().After(deadline) {
			t.Fatalf("slot was not released after closing SSE client")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestForceRefreshRateLimited(t *testing.T) {
	var calls atomic.Int32
	s := newTestServer(t, Options{
		SnapshotFunc: func(context.Context, bool) (collector.TailmeshSnapshot, error) {
			calls.Add(1)
			return collector.DemoSnapshot(), nil
		},
	})

	req1 := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/tailmesh?force=1", nil)
	rec1 := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusOK {
		t.Fatalf("first force=1 got %d, want 200", rec1.Code)
	}

	req2 := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/tailmesh?force=1", nil)
	rec2 := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusTooManyRequests {
		t.Fatalf("second immediate force=1 got %d, want 429", rec2.Code)
	}
	if calls.Load() != 1 {
		t.Fatalf("expected SnapshotFunc called once, got %d", calls.Load())
	}

	// Non-force request remains allowed.
	req3 := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/tailmesh", nil)
	rec3 := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusOK {
		t.Fatalf("non-force request during cooldown got %d, want 200", rec3.Code)
	}
}
