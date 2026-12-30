// Package doctor runs read-only local diagnostics against tailscaled's LocalAPI
// and host OS state to produce structured, redactable health reports.
package doctor

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"runtime"
	"time"

	"tailscale.com/client/local"
	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/types/dnstype"
)

// Status represents the outcome of a single diagnostic check.
type Status string

const (
	StatusOK   Status = "OK"
	StatusWARN Status = "WARN"
	StatusFAIL Status = "FAIL"
	StatusSKIP Status = "SKIP"
)

const (
	CategoryDaemon   = "Daemon & Control Plane"
	CategoryExpiry   = "Auth & Key Expiry"
	CategoryDERP     = "DERP Relay & NAT Traversal"
	CategoryDNS      = "MagicDNS & Split DNS"
	CategoryRouting  = "Host Routing & Performance"
	CategoryPing     = "Active Packet Probes"
	CategoryExposure = "Serve & Funnel Exposure"
	CategoryClock    = "Clock Skew"
	CategoryPolicy   = "Policy Assertions"
)

// DefaultTimeout bounds the overall diagnostic run when Options.Timeout is zero.
const DefaultTimeout = 15 * time.Second

// perCheckMaxTimeout caps any single check so a slow subsystem cannot starve the rest.
const perCheckMaxTimeout = 5 * time.Second

// perPingMaxTimeout caps each individual disco ping probe.
const perPingMaxTimeout = 3 * time.Second

// LocalClient is the minimal read-only LocalAPI subset required by doctor.
// *tailscale.com/client/local.Client satisfies this interface directly.
type LocalClient interface {
	Status(ctx context.Context) (*ipnstate.Status, error)
	GetPrefs(ctx context.Context) (*ipn.Prefs, error)
	CheckUpdate(ctx context.Context) (*tailcfg.ClientVersion, error)
	CurrentDERPMap(ctx context.Context) (*tailcfg.DERPMap, error)
	DNSConfig(ctx context.Context) (*tailcfg.DNSConfig, error)
	GetDNSOSConfig(ctx context.Context) (*apitype.DNSOSConfig, error)
	QueryDNS(ctx context.Context, name string, queryType string) (bytes []byte, resolvers []*dnstype.Resolver, err error)
	CheckIPForwarding(ctx context.Context) error
	CheckUDPGROForwarding(ctx context.Context) error
	Ping(ctx context.Context, ip netip.Addr, pingtype tailcfg.PingType) (*ipnstate.PingResult, error)
	GetServeConfig(ctx context.Context) (*ipn.ServeConfig, error)
}

var _ LocalClient = (*local.Client)(nil)

// SysProbe abstracts read-only host OS and network probes for deterministic testing.
type SysProbe interface {
	GOOS() string
	Now() time.Time
	ReadFile(path string) ([]byte, error)
	LookupHost(ctx context.Context, host string) ([]string, error)
	FetchServerTime(ctx context.Context, url string) (time.Time, error)
}

// PolicyCheckFn evaluates optional read-only policy and isolation assertions.
type PolicyCheckFn func(ctx context.Context, st *ipnstate.Status) ([]CheckResult, error)

// Options configures a doctor diagnostic run and its output rendering.
type Options struct {
	JSON        bool
	Redact      bool
	Ping        bool
	Peer        string
	Timeout     time.Duration
	Verbose     bool
	ClockURL    string
	SysProbe    SysProbe
	PolicyCheck PolicyCheckFn
}

// CheckResult is the structured output of a single diagnostic check.
type CheckResult struct {
	ID         string        `json:"id"`
	Category   string        `json:"category"`
	Status     Status        `json:"status"`
	Summary    string        `json:"summary"`
	Detail     string        `json:"detail,omitempty"`
	FixCommand string        `json:"fix_command,omitempty"`
	DocURL     string        `json:"doc_url,omitempty"`
	Duration   time.Duration `json:"duration_ns"`
}

// Summary counts check outcomes across a report.
type Summary struct {
	OK   int `json:"ok"`
	WARN int `json:"warn"`
	FAIL int `json:"fail"`
	SKIP int `json:"skip"`
}

// FixItem captures a prioritized, copy-pasteable remediation item for the footer.
type FixItem struct {
	CheckID    string `json:"check_id"`
	Status     Status `json:"status"`
	Summary    string `json:"summary"`
	FixCommand string `json:"fix_command,omitempty"`
	DocURL     string `json:"doc_url,omitempty"`
}

// Report aggregates all check results and summary metadata for a diagnostic run.
type Report struct {
	Timestamp time.Time     `json:"timestamp"`
	Redacted  bool          `json:"redacted"`
	Duration  time.Duration `json:"duration_ns"`
	ExitCode  int           `json:"exit_code"`
	Summary   Summary       `json:"summary"`
	Checks    []CheckResult `json:"checks"`
	TopFixes  []FixItem     `json:"top_fixes,omitempty"`
}

type defaultSysProbe struct{}

// DefaultSysProbe returns a read-only SysProbe backed by the local OS and net/http.
func DefaultSysProbe() SysProbe {
	return defaultSysProbe{}
}

func (defaultSysProbe) GOOS() string { return runtime.GOOS }

func (defaultSysProbe) Now() time.Time { return time.Now() }

func (defaultSysProbe) ReadFile(path string) ([]byte, error) {
	return os.ReadFile(path)
}

func (defaultSysProbe) LookupHost(ctx context.Context, host string) ([]string, error) {
	return net.DefaultResolver.LookupHost(ctx, host)
}

func (defaultSysProbe) FetchServerTime(ctx context.Context, url string) (time.Time, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, url, nil)
	if err != nil {
		return time.Time{}, err
	}
	transport := &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		TLSHandshakeTimeout: 3 * time.Second,
	}
	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return time.Time{}, err
	}
	defer resp.Body.Close()

	dateHdr := resp.Header.Get("Date")
	if dateHdr == "" {
		return time.Time{}, fmt.Errorf("missing HTTP Date header from %s", url)
	}
	return http.ParseTime(dateHdr)
}

func withSubTimeout(ctx context.Context, max time.Duration) (context.Context, context.CancelFunc) {
	if max <= 0 {
		return context.WithCancel(ctx)
	}
	if deadline, ok := ctx.Deadline(); ok {
		remaining := time.Until(deadline)
		if remaining > 0 && remaining < max {
			max = remaining
		}
	}
	return context.WithTimeout(ctx, max)
}
