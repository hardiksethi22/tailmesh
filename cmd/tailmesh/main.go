package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/hardiksethi22/tailmesh/internal/brand"
	"github.com/hardiksethi22/tailmesh/internal/cloudapi"
	"github.com/hardiksethi22/tailmesh/internal/collector"
	"github.com/hardiksethi22/tailmesh/internal/config"
	"github.com/hardiksethi22/tailmesh/internal/doctor"
	"github.com/hardiksethi22/tailmesh/internal/localapi"
	"github.com/hardiksethi22/tailmesh/internal/server"
	"tailscale.com/client/local"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tsnet"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 {
		printUsage()
		return 2
	}
	switch args[0] {
	case "serve":
		return runServe(args[1:])
	case "doctor":
		return runDoctor(args[1:])
	case "diff":
		return runDiff(args[1:])
	case "version", "--version", "-v":
		fmt.Printf("%s %s (%s)\n", brand.BinaryName, brand.Version, brand.ModulePath)
		return 0
	case "help", "--help", "-h":
		printUsage()
		return 0
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", args[0])
		printUsage()
		return 2
	}
}

func printUsage() {
	fmt.Fprintf(os.Stderr, `%s — strictly read-only Tailscale visibility UI & diagnostic CLI

Usage:
  %s serve  [flags]   Start read-only web UI (default 127.0.0.1:8080)
  %s doctor [flags]   Run local Tailscale diagnostics (no web server or API keys required)
  %s diff   [flags]   Diff two HuJSON policy files for CI reachability review
  %s version          Print version and module path
`, brand.DisplayName, brand.CLIName, brand.CLIName, brand.CLIName, brand.CLIName)
}

func runServe(args []string) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	cfg := config.LoadFromEnv()
	cfg.RegisterFlags(fs)

	listenAddr := fs.String("listen", "127.0.0.1:8080", "HTTP listen address")
	demo := fs.Bool("demo", false, "Serve built-in synthetic demo tailnet (no Tailscale required)")
	redactMode := fs.Bool("redact", false, "Deterministically redact identifiers in API/SSE responses")
	useTSNet := fs.Bool("tsnet", false, "Serve directly on the tailnet via embedded tsnet instead of --listen")
	tsnetHostname := fs.String("tsnet-hostname", brand.BinaryName, "MagicDNS hostname when --tsnet is enabled")
	tsnetDir := fs.String("tsnet-dir", defaultTSNetDir(), "State directory when --tsnet is enabled")
	tsnetTLS := fs.Bool("tsnet-tls", false, "Serve HTTPS on :443 via Tailscale TLS when --tsnet is enabled")
	allowedHostsFlag := &stringSliceFlag{values: cfg.AllowedHosts}
	fs.Var(allowedHostsFlag, "allowed-host", "Additional allowed Host header value (repeatable; env: TAILMESH_ALLOWED_HOSTS)")
	allowUsersFlag := &stringSliceFlag{values: cfg.AllowUsers}
	fs.Var(allowUsersFlag, "allow-user", "Allowed Tailscale login or tag: entry in --tsnet mode (repeatable; env: TAILMESH_ALLOW_USERS)")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if err := cfg.LoadFiles(); err != nil {
		fmt.Fprintf(os.Stderr, "config error: %v\n", err)
		return 2
	}

	var col *collector.Collector
	if !*demo {
		lc := localapi.New(cfg.TailscaleSocket)
		var cc *cloudapi.Client
		if cfg.HasCloudAuth() {
			cc = cloudapi.New(cloudapi.Options{
				Tailnet:           cfg.Tailnet,
				OAuthClientID:     cfg.OAuthClientID,
				OAuthClientSecret: cfg.OAuthClientSecret,
				APIKey:            cfg.APIKey,
			})
		}
		col = collector.New(lc, cc, cfg)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	var (
		ln               net.Listener
		tsNode           *tsnet.Server
		allowedHostsFunc func() []string
		tsnetAuth        *server.TSNetAuth
	)
	if *useTSNet {
		tsNode = &tsnet.Server{
			Hostname: strings.TrimSpace(*tsnetHostname),
			Dir:      *tsnetDir,
		}
		defer tsNode.Close()
		var err error
		if *tsnetTLS {
			ln, err = tsNode.ListenTLS("tcp", ":443")
		} else {
			ln, err = tsNode.Listen("tcp", ":80")
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "tsnet listen error: %v\n", err)
			return 1
		}
		tsLC, err := tsNode.LocalClient()
		if err != nil {
			fmt.Fprintf(os.Stderr, "tsnet local client error: %v\n", err)
			return 1
		}
		if st, err := tsLC.StatusWithoutPeers(ctx); err == nil && st != nil && st.Self != nil && st.Self.IsTagged() && len(allowUsersFlag.values) == 0 {
			fmt.Fprintf(os.Stderr, "WARNING: --tsnet node is tagged and has no owner; all requests will return 403 until --allow-user or TAILMESH_ALLOW_USERS is set.\n")
		}
		allowedHostsFunc = cachedTSNetAllowedHosts(tsNode, tsLC)
		tsnetAuth = &server.TSNetAuth{
			WhoIs:      tsLC.WhoIs,
			SelfStatus: tsLC.StatusWithoutPeers,
			AllowUsers: allowUsersFlag.values,
		}
	}

	srv, err := server.New(col, server.Options{
		Demo:             *demo,
		Redact:           *redactMode,
		AllowedHosts:     allowedHostsFlag.values,
		AllowedHostsFunc: allowedHostsFunc,
		TSNetAuth:        tsnetAuth,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "server init error: %v\n", err)
		return 1
	}

	httpSrv := &http.Server{
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	if *useTSNet {
		scheme := "http"
		if *tsnetTLS {
			scheme = "https"
		}
		fmt.Fprintf(os.Stderr, "%s %s listening via tsnet at %s://%s/ (read-only, demo=%t)\n",
			brand.DisplayName, brand.Version, scheme, tsNode.Hostname, *demo)
	} else {
		ln, err = net.Listen("tcp", *listenAddr)
		if err != nil {
			fmt.Fprintf(os.Stderr, "listen %s: %v\n", *listenAddr, err)
			return 1
		}
		if warn := nonLoopbackListenWarning(*listenAddr, ln.Addr().String()); warn != "" {
			fmt.Fprintln(os.Stderr, warn)
		}
		fmt.Fprintf(os.Stderr, "%s %s listening at http://%s/ (read-only, demo=%t)\n",
			brand.DisplayName, brand.Version, ln.Addr().String(), *demo)
	}

	errCh := make(chan error, 1)
	go func() {
		errCh <- httpSrv.Serve(ln)
	}()

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutCtx)
		return 0
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			fmt.Fprintf(os.Stderr, "server error: %v\n", err)
			return 1
		}
		return 0
	}
}

func runDoctor(args []string) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	cfg := config.LoadFromEnv()
	cfg.RegisterFlags(fs)

	jsonOut := fs.Bool("json", false, "Output structured JSON report")
	redactOut := fs.Bool("redact", false, "Deterministically scrub hostnames, IPs, emails, and tailnet domains")
	ping := fs.Bool("ping", false, "Run active tailscale disco pings against online peers")
	peer := fs.String("peer", "", "Ping a specific peer by hostname, DNS name, or IP")
	timeout := fs.Duration("timeout", 15*time.Second, "Overall diagnostic timeout")
	verbose := fs.Bool("verbose", false, "Show detailed diagnostic output")
	clockURL := fs.String("clock-url", "", "Optional HTTPS URL for clock skew comparison (default control plane)")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if err := cfg.LoadFiles(); err != nil {
		fmt.Fprintf(os.Stderr, "config error: %v\n", err)
		return 2
	}

	rawLocal := &local.Client{}
	if sock := strings.TrimSpace(cfg.TailscaleSocket); sock != "" {
		rawLocal.Socket = sock
	}

	var policyCheck doctor.PolicyCheckFn
	if len(cfg.ExpectedIsolation) > 0 || cfg.PolicyFile != "" || cfg.HasCloudAuth() {
		lc := localapi.New(cfg.TailscaleSocket)
		var cc *cloudapi.Client
		if cfg.HasCloudAuth() {
			cc = cloudapi.New(cloudapi.Options{
				Tailnet:           cfg.Tailnet,
				OAuthClientID:     cfg.OAuthClientID,
				OAuthClientSecret: cfg.OAuthClientSecret,
				APIKey:            cfg.APIKey,
			})
		}
		col := collector.New(lc, cc, cfg)
		policyCheck = func(ctx context.Context, _ *ipnstate.Status) ([]doctor.CheckResult, error) {
			snap, err := col.Collect(ctx, true)
			if err != nil {
				return nil, err
			}
			results := make([]doctor.CheckResult, 0, len(snap.IsolationChecks)+1)
			if len(snap.IsolationChecks) == 0 {
				results = append(results, doctor.CheckResult{
					ID:       "policy-assertions",
					Category: "Policy & Isolation",
					Status:   doctor.StatusSKIP,
					Summary:  "No expectedIsolation rules configured",
					Detail:   "Supply --isolation-file or TAILMESH_ISOLATION_FILE to assert isolation boundaries.",
				})
				return results, nil
			}
			for _, chk := range snap.IsolationChecks {
				status := doctor.StatusSKIP
				switch chk.Status {
				case "pass":
					status = doctor.StatusOK
				case "fail":
					status = doctor.StatusFAIL
				case "drift", "unverified":
					status = doctor.StatusWARN
				}
				results = append(results, doctor.CheckResult{
					ID:       "isolation:" + chk.ID,
					Category: "Policy & Isolation",
					Status:   status,
					Summary:  fmt.Sprintf("%s (%s)", chk.Name, strings.ToUpper(chk.Status)),
					Detail:   chk.Detail,
				})
			}
			return results, nil
		}
	}

	opts := doctor.Options{
		JSON:        *jsonOut,
		Redact:      *redactOut,
		Ping:        *ping,
		Peer:        strings.TrimSpace(*peer),
		Timeout:     *timeout,
		Verbose:     *verbose,
		ClockURL:    strings.TrimSpace(*clockURL),
		PolicyCheck: policyCheck,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	report := doctor.Run(ctx, rawLocal, opts)
	if err := doctor.Format(os.Stdout, report, opts); err != nil {
		fmt.Fprintf(os.Stderr, "format error: %v\n", err)
		return 2
	}
	return doctor.ExitCode(report)
}

func defaultTSNetDir() string {
	dir, err := os.UserConfigDir()
	if err != nil || dir == "" {
		return "." + brand.BinaryName + "-tsnet"
	}
	return filepath.Join(dir, brand.BinaryName+"-tsnet")
}

func isLoopbackListenAddr(addr string) bool {
	trimmed := strings.TrimSpace(addr)
	if trimmed == "" {
		return false
	}
	host, _, err := net.SplitHostPort(trimmed)
	if err != nil {
		return false
	}
	host = strings.TrimSpace(host)
	if host == "" {
		return false
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Unmap().IsLoopback()
	}
	clean := strings.ToLower(strings.TrimSuffix(host, "."))
	return clean == "localhost"
}

func nonLoopbackListenWarning(configuredAddr, boundAddr string) string {
	if isLoopbackListenAddr(configuredAddr) && isLoopbackListenAddr(boundAddr) {
		return ""
	}
	return fmt.Sprintf("WARNING: %s is listening on non-loopback address %s (configured %q) without built-in authentication. Prefer 127.0.0.1, --tsnet, or a tailnet-only reverse proxy (for example tailscale serve), and set --allowed-host only for trusted hostnames.",
		brand.BinaryName, boundAddr, configuredAddr)
}

type stringSliceFlag struct {
	values []string
	set    bool
}

func (f *stringSliceFlag) String() string {
	return strings.Join(f.values, ",")
}

func (f *stringSliceFlag) Set(val string) error {
	if !f.set {
		f.values = nil
		f.set = true
	}
	if t := strings.TrimSpace(val); t != "" {
		f.values = append(f.values, t)
	}
	return nil
}

func tsnetAllowedHosts(hostname string, status *ipnstate.Status, certDomains []string) []string {
	var hosts []string
	add := func(h string) {
		if t := strings.TrimSpace(h); t != "" {
			hosts = append(hosts, t)
		}
	}
	add(hostname)
	for _, d := range certDomains {
		add(d)
		if short, _, ok := strings.Cut(strings.TrimSuffix(d, "."), "."); ok {
			add(short)
		}
	}
	if status != nil {
		for _, ip := range status.TailscaleIPs {
			add(ip.String())
		}
		if status.Self != nil {
			for _, ip := range status.Self.TailscaleIPs {
				add(ip.String())
			}
			if dns := strings.TrimSuffix(status.Self.DNSName, "."); dns != "" {
				add(dns)
				if short, _, ok := strings.Cut(dns, "."); ok {
					add(short)
				}
			}
		}
	}
	return hosts
}

func cachedTSNetAllowedHosts(tsNode *tsnet.Server, lc *local.Client) func() []string {
	var (
		mu      sync.Mutex
		cached  []string
		expires time.Time
	)
	return func() []string {
		now := time.Now()
		mu.Lock()
		if now.Before(expires) && len(cached) > 0 {
			out := append([]string(nil), cached...)
			mu.Unlock()
			return out
		}
		mu.Unlock()

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		status, _ := lc.StatusWithoutPeers(ctx)
		hosts := tsnetAllowedHosts(tsNode.Hostname, status, tsNode.CertDomains())

		mu.Lock()
		cached = hosts
		if status != nil {
			expires = now.Add(5 * time.Second)
		}
		mu.Unlock()
		return hosts
	}
}
