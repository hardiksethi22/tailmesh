package collector

import (
	"context"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hardiksethi22/tailmesh/internal/config"
	"tailscale.com/ipn/ipnstate"
)

type blockingStatusLocalAPI struct {
	fakeLocalAPI
	calls   atomic.Int32
	entered chan struct{}
	release chan struct{}
}

func (b *blockingStatusLocalAPI) Status(ctx context.Context) (*ipnstate.Status, error) {
	if b.calls.Add(1) == 1 {
		close(b.entered)
	}
	select {
	case <-b.release:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	return b.status, nil
}

func TestCollectorCoalescesConcurrentCacheMisses(t *testing.T) {
	fake := &blockingStatusLocalAPI{
		fakeLocalAPI: fakeLocalAPI{
			status: &ipnstate.Status{
				Self: &ipnstate.PeerStatus{
					ID:           "node-self",
					HostName:     "laptop",
					DNSName:      "laptop.example.ts.net.",
					TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.2")},
					OS:           "linux",
					Online:       true,
				},
			},
		},
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}

	col := New(fake, nil, config.Config{})

	const n = 10
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := col.Collect(context.Background(), false)
			errs <- err
		}()
	}

	<-fake.entered
	time.Sleep(50 * time.Millisecond)
	close(fake.release)
	wg.Wait()
	close(errs)

	for err := range errs {
		if err != nil {
			t.Fatalf("Collect returned error: %v", err)
		}
	}
	if got := fake.calls.Load(); got != 1 {
		t.Fatalf("concurrent cold cache misses triggered %d Status calls, want 1", got)
	}

	// Concurrent force refreshes should also coalesce to one collection.
	fake.calls.Store(0)
	fake.entered = make(chan struct{})
	fake.release = make(chan struct{})
	errs2 := make(chan error, n)
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := col.Collect(context.Background(), true)
			errs2 <- err
		}()
	}
	<-fake.entered
	time.Sleep(50 * time.Millisecond)
	close(fake.release)
	wg.Wait()
	close(errs2)
	for err := range errs2 {
		if err != nil {
			t.Fatalf("force Collect returned error: %v", err)
		}
	}
	if got := fake.calls.Load(); got != 1 {
		t.Fatalf("concurrent force refreshes triggered %d Status calls, want 1", got)
	}
}
