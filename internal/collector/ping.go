package collector

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/hardiksethi22/tailmesh/internal/localapi"
	"tailscale.com/tailcfg"
)

const (
	defaultPingCooldown = 2 * time.Second
	defaultPingMaxCache = 512
)

var (
	// ErrInvalidPingIP indicates the requested target IP is malformed.
	ErrInvalidPingIP = errors.New("collector: invalid target IP address")
	// ErrUnknownPeerIP indicates the requested IP is not a known tailnet peer.
	ErrUnknownPeerIP = errors.New("collector: target IP does not belong to any known tailnet peer")
	// ErrPingRateLimited indicates the per-IP ping cooldown has not elapsed yet.
	ErrPingRateLimited = errors.New("collector: ping rate limited; retry after cooldown")
)

type pingCacheEntry struct {
	ip         string
	lastPingAt time.Time
	result     TailmeshPingResult
}

// Pinger performs rate-limited, allow-listed disco pings over the read-only LocalAPI.
type Pinger struct {
	local    localapi.Client
	cooldown time.Duration
	maxCache int
	now      func() time.Time

	mu      sync.Mutex
	entries map[string]*pingCacheEntry
	order   []string // oldest first
}

// NewPinger constructs a rate-limited Pinger backed by a read-only LocalAPI client.
func NewPinger(local localapi.Client) *Pinger {
	return &Pinger{
		local:    local,
		cooldown: defaultPingCooldown,
		maxCache: defaultPingMaxCache,
		now:      time.Now,
		entries:  make(map[string]*pingCacheEntry),
	}
}

// Ping validates targetIP against allowedPeerIPs, enforces the per-IP 2s cooldown
// (bounded cache max 512), and invokes LocalAPI Ping with tailcfg.PingDisco.
func (p *Pinger) Ping(ctx context.Context, targetIP string, allowedPeerIPs map[string]bool) (TailmeshPingResult, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(targetIP))
	if err != nil {
		return TailmeshPingResult{}, fmt.Errorf("%w: %q", ErrInvalidPingIP, targetIP)
	}
	normIP := addr.Unmap().String()
	if !allowedPeerIPs[normIP] && !allowedPeerIPs[addr.String()] {
		return TailmeshPingResult{}, fmt.Errorf("%w: %s", ErrUnknownPeerIP, normIP)
	}

	now := p.now()
	p.mu.Lock()
	if existing, ok := p.entries[normIP]; ok && now.Sub(existing.lastPingAt) < p.cooldown {
		cached := existing.result
		p.mu.Unlock()
		return cached, ErrPingRateLimited
	}
	// Reserve the cooldown slot immediately to avoid concurrent burst pings to the same IP.
	p.recordLocked(normIP, now, TailmeshPingResult{
		TargetIP:       normIP,
		ConnectionType: "unreachable",
		Samples:        []TailmeshPingSample{},
		CheckedAt:      now.UTC().Format(time.RFC3339),
	})
	p.mu.Unlock()

	if p.local == nil {
		return TailmeshPingResult{}, errors.New("collector: localapi client unavailable for ping")
	}

	res, err := p.local.Ping(ctx, addr, tailcfg.PingDisco)
	checkedAt := p.now().UTC().Format(time.RFC3339)
	if err != nil {
		out := TailmeshPingResult{
			TargetIP:       normIP,
			Reachable:      false,
			ConnectionType: "unreachable",
			Samples:        []TailmeshPingSample{},
			Error:          err.Error(),
			CheckedAt:      checkedAt,
		}
		p.mu.Lock()
		p.recordLocked(normIP, p.now(), out)
		p.mu.Unlock()
		return out, nil
	}

	out := TailmeshPingResult{
		TargetIP:       normIP,
		Reachable:      false,
		ConnectionType: "unreachable",
		Samples:        []TailmeshPingSample{},
		CheckedAt:      checkedAt,
	}

	switch {
	case res.IsLocalIP:
		rtt := 0.1
		out.Reachable = true
		out.ConnectionType = "local"
		out.LatencyMs = &rtt
		out.Samples = []TailmeshPingSample{{LatencyMs: rtt, Via: "local"}}
		out.RawOutput = fmt.Sprintf("%s is local Tailscale IP", normIP)
	case res.Err != "":
		out.Error = res.Err
		out.RawOutput = res.Err
	case res.Endpoint != "":
		rtt := roundTenths(res.LatencySeconds * 1000)
		out.Reachable = true
		out.ConnectionType = "direct"
		out.LatencyMs = &rtt
		out.Endpoint = res.Endpoint
		out.Samples = []TailmeshPingSample{{LatencyMs: rtt, Via: res.Endpoint}}
		out.RawOutput = fmt.Sprintf("pong from %s (%s) via %s in %.1fms", res.NodeName, normIP, res.Endpoint, rtt)
	case res.DERPRegionCode != "" || res.DERPRegionID != 0:
		relay := res.DERPRegionCode
		if relay == "" {
			relay = fmt.Sprintf("derp-%d", res.DERPRegionID)
		}
		via := fmt.Sprintf("DERP(%s)", relay)
		rtt := roundTenths(res.LatencySeconds * 1000)
		out.Reachable = true
		out.ConnectionType = "derp"
		out.LatencyMs = &rtt
		out.Relay = relay
		out.Samples = []TailmeshPingSample{{LatencyMs: rtt, Via: via}}
		out.RawOutput = fmt.Sprintf("pong from %s (%s) via %s in %.1fms", res.NodeName, normIP, via, rtt)
	default:
		out.Error = "ping returned no direct or DERP path"
	}

	p.mu.Lock()
	p.recordLocked(normIP, p.now(), out)
	p.mu.Unlock()
	return out, nil
}

func (p *Pinger) recordLocked(ip string, at time.Time, res TailmeshPingResult) {
	if existing, ok := p.entries[ip]; ok {
		existing.lastPingAt = at
		existing.result = res
		// Move ip to the tail (most recent).
		for i, k := range p.order {
			if k == ip {
				p.order = append(p.order[:i], p.order[i+1:]...)
				break
			}
		}
		p.order = append(p.order, ip)
		return
	}
	p.entries[ip] = &pingCacheEntry{ip: ip, lastPingAt: at, result: res}
	p.order = append(p.order, ip)
	for len(p.order) > p.maxCache {
		oldest := p.order[0]
		p.order = p.order[1:]
		delete(p.entries, oldest)
	}
}

func roundTenths(ms float64) float64 {
	if ms < 0 {
		return 0
	}
	return math.Round(ms*10) / 10
}
