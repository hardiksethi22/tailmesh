// Package localapi exposes a strictly read-only, mockable interface over
// Tailscale's LocalAPI client. Mutating methods (EditPrefs, SetServeConfig,
// Logout, etc.) are intentionally absent from the interface and wrapper.
package localapi

import (
	"context"
	"net/netip"
	"strings"

	"tailscale.com/client/local"
	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/types/dnstype"
)

// Client is the strictly read-only subset of tailscale.com/client/local.Client
// used by Tailmesh collectors and diagnostics.
type Client interface {
	Status(ctx context.Context) (*ipnstate.Status, error)
	Ping(ctx context.Context, ip netip.Addr, pingType tailcfg.PingType) (*ipnstate.PingResult, error)
	GetServeConfig(ctx context.Context) (*ipn.ServeConfig, error)
	DebugPacketFilterRules(ctx context.Context) ([]tailcfg.FilterRule, error)
	GetServices(ctx context.Context) (map[tailcfg.ServiceName]tailcfg.ServiceDetails, error)
	CurrentDERPMap(ctx context.Context) (*tailcfg.DERPMap, error)
	GetPrefs(ctx context.Context) (*ipn.Prefs, error)
	CheckIPForwarding(ctx context.Context) error
	CheckUDPGROForwarding(ctx context.Context) error
	GetDNSOSConfig(ctx context.Context) (*apitype.DNSOSConfig, error)
	QueryDNS(ctx context.Context, name, queryType string) ([]byte, []*dnstype.Resolver, error)
	CheckUpdate(ctx context.Context) (*tailcfg.ClientVersion, error)
}

type realClient struct {
	lc *local.Client
}

// New returns a read-only LocalAPI client using default daemon discovery, or
// an explicit Unix socket path when socketPath is non-empty (e.g. TAILSCALE_SOCKET).
func New(socketPath string) Client {
	lc := &local.Client{}
	if sock := strings.TrimSpace(socketPath); sock != "" {
		lc.Socket = sock
	}
	return &realClient{lc: lc}
}

func (r *realClient) Status(ctx context.Context) (*ipnstate.Status, error) {
	return r.lc.Status(ctx)
}

func (r *realClient) Ping(ctx context.Context, ip netip.Addr, pingType tailcfg.PingType) (*ipnstate.PingResult, error) {
	return r.lc.Ping(ctx, ip, pingType)
}

func (r *realClient) GetServeConfig(ctx context.Context) (*ipn.ServeConfig, error) {
	return r.lc.GetServeConfig(ctx)
}

func (r *realClient) DebugPacketFilterRules(ctx context.Context) ([]tailcfg.FilterRule, error) {
	return r.lc.DebugPacketFilterRules(ctx)
}

func (r *realClient) GetServices(ctx context.Context) (map[tailcfg.ServiceName]tailcfg.ServiceDetails, error) {
	return r.lc.GetServices(ctx)
}

func (r *realClient) CurrentDERPMap(ctx context.Context) (*tailcfg.DERPMap, error) {
	return r.lc.CurrentDERPMap(ctx)
}

func (r *realClient) GetPrefs(ctx context.Context) (*ipn.Prefs, error) {
	return r.lc.GetPrefs(ctx)
}

func (r *realClient) CheckIPForwarding(ctx context.Context) error {
	return r.lc.CheckIPForwarding(ctx)
}

func (r *realClient) CheckUDPGROForwarding(ctx context.Context) error {
	return r.lc.CheckUDPGROForwarding(ctx)
}

func (r *realClient) GetDNSOSConfig(ctx context.Context) (*apitype.DNSOSConfig, error) {
	return r.lc.GetDNSOSConfig(ctx)
}

func (r *realClient) QueryDNS(ctx context.Context, name, queryType string) ([]byte, []*dnstype.Resolver, error) {
	return r.lc.QueryDNS(ctx, name, queryType)
}

func (r *realClient) CheckUpdate(ctx context.Context) (*tailcfg.ClientVersion, error) {
	return r.lc.CheckUpdate(ctx)
}
