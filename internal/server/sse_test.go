package server

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hardiksethi22/tailmesh/internal/collector"
	"github.com/hardiksethi22/tailmesh/internal/policy"
)

type sseFrame struct {
	event string
	data  string
}

func readSSEFrames(t *testing.T, ctx context.Context, body *bufio.Reader) <-chan sseFrame {
	t.Helper()
	ch := make(chan sseFrame, 32)
	go func() {
		defer close(ch)
		var ev string
		var dataLines []string
		for {
			line, err := body.ReadString('\n')
			if err != nil {
				return
			}
			line = strings.TrimRight(line, "\r\n")
			if line == "" {
				if ev != "" || len(dataLines) > 0 {
					ch <- sseFrame{event: ev, data: strings.Join(dataLines, "\n")}
					ev = ""
					dataLines = nil
				}
				continue
			}
			if strings.HasPrefix(line, ":") {
				continue
			}
			if strings.HasPrefix(line, "event:") {
				ev = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
			} else if strings.HasPrefix(line, "data:") {
				dataLines = append(dataLines, strings.TrimSpace(strings.TrimPrefix(line, "data:")))
			}
			if ctx.Err() != nil {
				return
			}
		}
	}()
	return ch
}

func cloneBaseSnapshot(t *testing.T) collector.TailmeshSnapshot {
	t.Helper()
	snap := collector.DemoSnapshot()
	return snap
}

func cloneSnapshot(t *testing.T, src collector.TailmeshSnapshot) collector.TailmeshSnapshot {
	t.Helper()
	b, err := json.Marshal(src)
	if err != nil {
		t.Fatalf("marshal base snapshot: %v", err)
	}
	var out collector.TailmeshSnapshot
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatalf("unmarshal snapshot copy: %v", err)
	}
	return out
}

func TestSnapshotSignatureDetectsNonPeerChangesAndIgnoresVolatileFields(t *testing.T) {
	base := cloneBaseSnapshot(t)
	baseSig := snapshotSignature(base)

	t.Run("no change produces identical signature", func(t *testing.T) {
		same := cloneSnapshot(t, base)
		if got := snapshotSignature(same); got != baseSig {
			t.Fatalf("expected identical signature, got %s vs %s", got, baseSig)
		}
	})

	t.Run("volatile fields produce identical signature", func(t *testing.T) {
		noisy := cloneSnapshot(t, base)
		noisy.CollectedAt = "2099-01-01T00:00:00Z"
		tx, rx := int64(999999), int64(888888)
		active := true
		noisy.Peers[0].TxBytes = &tx
		noisy.Peers[0].RxBytes = &rx
		noisy.Peers[0].LastSeen = "2099-01-01T00:00:00Z"
		noisy.Peers[0].Active = &active
		if noisy.Self != nil {
			noisy.Self.TxBytes = &tx
			noisy.Self.RxBytes = &rx
			noisy.Self.LastSeen = "2099-01-01T00:00:00Z"
			noisy.Self.Active = &active
		}
		if len(noisy.IsolationChecks) > 0 {
			noisy.IsolationChecks[0].CheckedAt = "2099-01-01T00:00:00Z"
		}
		for r := range noisy.ReachabilityMatrix.Cells {
			for c := range noisy.ReachabilityMatrix.Cells[r] {
				for k := range noisy.ReachabilityMatrix.Cells[r][c].IsolationChecks {
					noisy.ReachabilityMatrix.Cells[r][c].IsolationChecks[k].CheckedAt = "2099-01-01T00:00:00Z"
				}
			}
		}
		if got := snapshotSignature(noisy); got != baseSig {
			t.Fatalf("volatile fields changed signature: %s vs %s", got, baseSig)
		}
	})

	t.Run("reordered peers produce identical signature", func(t *testing.T) {
		reordered := cloneSnapshot(t, base)
		if len(reordered.Peers) >= 2 {
			// Copy before swapping because DemoSnapshot points Self at &peers[0].
			peers := append([]collector.TailmeshPeer(nil), reordered.Peers...)
			peers[0], peers[1] = peers[1], peers[0]
			reordered.Peers = peers
		}
		if got := snapshotSignature(reordered); got != baseSig {
			t.Fatalf("reordered peers changed signature: %s vs %s", got, baseSig)
		}
	})

	t.Run("isolation check flipping pass to fail changes signature", func(t *testing.T) {
		flipped := cloneSnapshot(t, base)
		if len(flipped.IsolationChecks) == 0 {
			t.Fatal("demo snapshot has no isolation checks")
		}
		flipped.IsolationChecks[0].Status = "fail"
		if got := snapshotSignature(flipped); got == baseSig {
			t.Fatalf("isolation check status flip was missed by snapshotSignature (%s)", got)
		}
	})

	t.Run("policy-only edit changes signature", func(t *testing.T) {
		edited := cloneSnapshot(t, base)
		edited.PolicySummary.Warnings = append(edited.PolicySummary.Warnings, policy.PolicyWarning{
			ID:       "test-warning",
			Severity: "warn",
			Title:    "ACL changed",
			Detail:   "acl changed",
		})
		if got := snapshotSignature(edited); got == baseSig {
			t.Fatalf("policy-only edit was missed by snapshotSignature (%s)", got)
		}
	})

	t.Run("exposure content flip at same count changes signature", func(t *testing.T) {
		edited := cloneSnapshot(t, base)
		if len(edited.Exposures) == 0 {
			t.Fatal("demo snapshot has no exposures")
		}
		if edited.Exposures[0].Kind == "funnel" {
			edited.Exposures[0].Kind = "serve"
		} else {
			edited.Exposures[0].Kind = "funnel"
		}
		if got := snapshotSignature(edited); got == baseSig {
			t.Fatalf("exposure kind flip at equal length was missed by snapshotSignature (%s)", got)
		}
	})
}

func TestSSEStreamStreamsPolicyChangeOnceAndEmitsHeartbeatEvent(t *testing.T) {
	var phase atomic.Int32
	base := cloneBaseSnapshot(t)
	s := newTestServer(t, Options{
		PollInterval:      25 * time.Millisecond,
		KeepaliveInterval: 60 * time.Millisecond,
		SnapshotFunc: func(_ context.Context, _ bool) (collector.TailmeshSnapshot, error) {
			snap := base
			snap.CollectedAt = time.Now().UTC().Format(time.RFC3339Nano)
			peers := append([]collector.TailmeshPeer(nil), base.Peers...)
			tx := int64(phase.Load()*100 + 1)
			peers[0].TxBytes = &tx
			snap.Peers = peers
			snap.PolicySummary.Rules = append([]policy.PolicyRuleSummary(nil), base.PolicySummary.Rules...)
			if phase.Load() == 1 {
				snap.PolicySummary.Rules = append(snap.PolicySummary.Rules, policy.PolicyRuleSummary{
					Index:    99,
					RuleType: "acl",
					Action:   "accept",
				})
			}
			return snap, nil
		},
	})

	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/tailmesh/stream", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET stream: %v", err)
	}
	defer resp.Body.Close()

	frames := readSSEFrames(t, ctx, bufio.NewReader(resp.Body))

	// 1. Initial snapshot.
	select {
	case f := <-frames:
		if f.event != "" || !strings.HasPrefix(f.data, "{") {
			t.Fatalf("expected initial data frame, got event=%q data=%.40s", f.event, f.data)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for initial SSE frame")
	}

	// 2. Expect named heartbeat event (not comment) with no policy change.
	select {
	case f := <-frames:
		if f.event != "heartbeat" {
			t.Fatalf("expected named heartbeat event when unchanged, got event=%q data=%.60s", f.event, f.data)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for heartbeat SSE event")
	}

	// 3. Flip policy only and verify exactly one data event arrives.
	phase.Store(1)
	dataEvents := 0
	deadline := time.After(220 * time.Millisecond)
	for {
		select {
		case f := <-frames:
			if f.event == "" && strings.HasPrefix(f.data, "{") {
				dataEvents++
			}
		case <-deadline:
			if dataEvents != 1 {
				t.Fatalf("expected exactly 1 data event for policy-only change, got %d", dataEvents)
			}
			return
		}
	}
}
