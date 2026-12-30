// Package server provides the strictly read-only HTTP server and SSE stream
// for Tailmesh, exposing GET/HEAD routes plus a bounded, peer-validated,
// rate-limited POST /api/ping endpoint.
package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/hardiksethi22/tailmesh/internal/brand"
	"github.com/hardiksethi22/tailmesh/internal/collector"
	"github.com/hardiksethi22/tailmesh/internal/redact"
)

const (
	maxPingBodyBytes            = 4096
	ssePollInterval             = 3500 * time.Millisecond
	sseKeepaliveInterval        = 15 * time.Second
	demoPingCooldown            = 2 * time.Second
	defaultMaxSSEClients        = 16
	defaultForceRefreshCooldown = 2 * time.Second
)

// Options configures the read-only Tailmesh HTTP server.
type Options struct {
	Demo     bool
	Redact   bool
	StaticFS fs.FS
	// SnapshotFunc overrides snapshot loading in tests.
	SnapshotFunc func(ctx context.Context, force bool) (collector.TailmeshSnapshot, error)
	// PingFunc overrides ping execution in tests.
	PingFunc func(ctx context.Context, targetIP string) (collector.TailmeshPingResult, error)
	// AllowedHosts lists extra Host header values (in addition to loopback) allowed by the server.
	AllowedHosts []string
	// AllowedHostsFunc returns dynamic allowed hosts (for example tsnet MagicDNS names and IPs).
	AllowedHostsFunc func() []string
	// TSNetAuth enables Tailscale WhoIs authentication when serving over --tsnet.
	TSNetAuth *TSNetAuth
	// Logger receives server-side diagnostic and error details omitted from HTTP responses.
	Logger *log.Logger
	// PollInterval overrides SSE polling cadence in tests.
	PollInterval time.Duration
	// KeepaliveInterval overrides SSE keepalive cadence in tests.
	KeepaliveInterval time.Duration
	// MaxSSEClients caps concurrent /api/tailmesh/stream connections (default 16).
	MaxSSEClients int
	// ForceRefreshCooldown rate-limits ?force=1 on /api/tailmesh (default 2s).
	ForceRefreshCooldown time.Duration
}

// Server holds the read-only Tailmesh HTTP handler state.
type Server struct {
	col                *collector.Collector
	opts               Options
	handler            http.Handler
	staticAllowedHosts map[string]bool
	sseSem             chan struct{}
	forceMu            sync.Mutex
	lastForceAt        time.Time
	demoMu             sync.Mutex
	demoLastPingByIP   map[string]time.Time
	demoPingOverrides  map[string]collector.TailmeshPingResult
}

// New constructs a read-only Tailmesh HTTP server.
func New(col *collector.Collector, opts Options) (*Server, error) {
	staticFS := opts.StaticFS
	if staticFS == nil {
		sub, err := DistFS()
		if err != nil {
			return nil, fmt.Errorf("load embedded dist: %w", err)
		}
		staticFS = sub
	}
	opts.StaticFS = staticFS
	if opts.PollInterval <= 0 {
		opts.PollInterval = ssePollInterval
	}
	if opts.KeepaliveInterval <= 0 {
		opts.KeepaliveInterval = sseKeepaliveInterval
	}
	if opts.MaxSSEClients <= 0 {
		opts.MaxSSEClients = defaultMaxSSEClients
	}
	if opts.ForceRefreshCooldown <= 0 {
		opts.ForceRefreshCooldown = defaultForceRefreshCooldown
	}

	s := &Server{
		col:                col,
		opts:               opts,
		staticAllowedHosts: buildAllowedHostSet(opts.AllowedHosts),
		sseSem:             make(chan struct{}, opts.MaxSSEClients),
		demoLastPingByIP:   make(map[string]time.Time),
		demoPingOverrides:  make(map[string]collector.TailmeshPingResult),
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/api/healthz", s.handleHealthz)
	mux.HandleFunc("/api/tailmesh", s.handleTailmesh)
	mux.HandleFunc("/api/tailmesh/stream", s.handleStream)
	mux.HandleFunc("/api/ping", s.handlePing)
	mux.HandleFunc("/api/", s.handleUnknownAPI)
	mux.HandleFunc("/", s.handleStatic)

	s.handler = s.withSecurityHeaders(s.withHostValidation(s.withTSNetAuth(mux)))
	return s, nil
}

// Handler returns the configured http.Handler.
func (s *Server) Handler() http.Handler {
	return s.handler
}

func (s *Server) withSecurityHeaders(next http.Handler) http.Handler {
	const csp = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", csp)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) requireReadMethod(w http.ResponseWriter, r *http.Request) bool {
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		return true
	}
	w.Header().Set("Allow", "GET, HEAD")
	writeJSONError(w, http.StatusMethodNotAllowed, "read-only endpoint accepts GET or HEAD only")
	return false
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if !s.requireReadMethod(w, r) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":   "ok",
		"name":     brand.BinaryName,
		"version":  brand.Version,
		"readOnly": true,
		"demo":     s.opts.Demo,
	})
}

func (s *Server) loadSnapshot(ctx context.Context, force, redactResp bool) (collector.TailmeshSnapshot, error) {
	var (
		snap collector.TailmeshSnapshot
		err  error
	)
	switch {
	case s.opts.SnapshotFunc != nil:
		snap, err = s.opts.SnapshotFunc(ctx, force)
	case s.opts.Demo:
		snap = s.buildDemoSnapshot()
	default:
		if s.col == nil {
			return collector.TailmeshSnapshot{}, errors.New("collector is not initialized")
		}
		snap, err = s.col.Collect(ctx, force)
	}
	if err != nil {
		return collector.TailmeshSnapshot{}, err
	}
	if s.opts.Redact || redactResp {
		if snap.PolicySummary.Error != "" {
			s.logf("policy error (redacted from response): %s", snap.PolicySummary.Error)
			snap.PolicySummary.Error = "policy could not be loaded or parsed"
		}
		if redacted := redact.RedactSnapshot(&snap); redacted != nil {
			return *redacted, nil
		}
	}
	return snap, nil
}

func (s *Server) handleTailmesh(w http.ResponseWriter, r *http.Request) {
	if !s.requireReadMethod(w, r) {
		return
	}
	force := r.URL.Query().Get("force") == "1"
	if force && !s.allowForceRefresh(time.Now()) {
		w.Header().Set("Retry-After", fmt.Sprintf("%d", int(s.opts.ForceRefreshCooldown.Seconds()+0.999)))
		writeJSONError(w, http.StatusTooManyRequests, "force refresh rate limited; retry after cooldown")
		return
	}
	redactResp := r.URL.Query().Get("redact") == "1"
	snap, err := s.loadSnapshot(r.Context(), force, redactResp)
	if err != nil {
		s.logf("snapshot error: %v", err)
		writeJSONError(w, http.StatusBadGateway, "failed to collect tailnet snapshot")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, snap)
}

func (s *Server) allowForceRefresh(now time.Time) bool {
	s.forceMu.Lock()
	defer s.forceMu.Unlock()
	if !s.lastForceAt.IsZero() && now.Sub(s.lastForceAt) < s.opts.ForceRefreshCooldown {
		return false
	}
	s.lastForceAt = now
	return true
}

func (s *Server) handleUnknownAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writeJSONError(w, http.StatusMethodNotAllowed, "mutating API endpoints are not available in read-only mode")
		return
	}
	writeJSONError(w, http.StatusNotFound, "API endpoint not found")
}

type pingRequest struct {
	TargetIP string `json:"targetIp"`
}

func (s *Server) handlePing(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeJSONError(w, http.StatusMethodNotAllowed, "use POST with {\"targetIp\":\"...\"} to ping a known peer")
		return
	}
	if !checkSameOrigin(r) {
		writeJSONError(w, http.StatusForbidden, "cross-origin ping request rejected")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxPingBodyBytes)
	defer r.Body.Close()

	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	var req pingRequest
	if err := dec.Decode(&req); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeJSONError(w, http.StatusRequestEntityTooLarge, "ping request body too large")
			return
		}
		writeJSONError(w, http.StatusBadRequest, "invalid JSON ping request")
		return
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		writeJSONError(w, http.StatusBadRequest, "unexpected trailing data in ping request")
		return
	}

	target := strings.TrimSpace(req.TargetIP)
	if target == "" {
		writeJSONError(w, http.StatusBadRequest, "targetIp is required")
		return
	}

	// Reject malformed IP syntax early when not redacted; in redacted mode,
	// we still reject unknown IPs cleanly.
	if _, err := netip.ParseAddr(target); err != nil {
		writeJSONError(w, http.StatusBadRequest, "targetIp must be a valid IP address")
		return
	}

	var (
		res collector.TailmeshPingResult
		err error
	)
	switch {
	case s.opts.PingFunc != nil:
		res, err = s.opts.PingFunc(r.Context(), target)
	case s.opts.Demo:
		res, err = s.handleDemoPing(target)
	default:
		if s.col == nil {
			writeJSONError(w, http.StatusBadGateway, "collector is not initialized")
			return
		}
		res, err = s.col.Ping(r.Context(), target)
	}
	if err != nil {
		switch {
		case errors.Is(err, collector.ErrInvalidPingIP):
			writeJSONError(w, http.StatusBadRequest, "invalid target IP address")
		case errors.Is(err, collector.ErrUnknownPeerIP):
			writeJSONError(w, http.StatusForbidden, "target IP does not belong to a known peer")
		case errors.Is(err, collector.ErrPingRateLimited):
			writeJSONError(w, http.StatusTooManyRequests, "ping rate limited; retry after cooldown")
		default:
			s.logf("ping error: %v", err)
			writeJSONError(w, http.StatusBadGateway, "ping request failed")
		}
		return
	}

	redactResp := s.opts.Redact || r.URL.Query().Get("redact") == "1"
	if redactResp {
		rd := redact.New()
		res.TargetIP = rd.IP(res.TargetIP)
		res.Endpoint = rd.Endpoint(res.Endpoint)
		res.Relay = rd.DERP(res.Relay)
		if res.Error != "" {
			if res.Error != "demo peer is offline" {
				s.logf("ping result error (redacted from response): %s", res.Error)
				res.Error = "ping failed"
			}
			res.RawOutput = ""
		} else if res.RawOutput != "" {
			res.RawOutput = redactedPingSummary(res)
		}
		for i := range res.Samples {
			res.Samples[i].Via = rd.RedactText(res.Samples[i].Via)
		}
	}

	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) buildDemoSnapshot() collector.TailmeshSnapshot {
	snap := collector.DemoSnapshot()
	s.demoMu.Lock()
	defer s.demoMu.Unlock()
	if len(s.demoPingOverrides) == 0 {
		return snap
	}
	for i := range snap.Peers {
		p := &snap.Peers[i]
		if res, ok := s.demoPingOverrides[p.TailscaleIP]; ok && res.Reachable {
			if res.ConnectionType == "direct" || res.ConnectionType == "derp" {
				p.ConnectionType = res.ConnectionType
			}
			if res.LatencyMs != nil {
				lat := *res.LatencyMs
				p.LatencyMs = &lat
			}
			if res.Endpoint != "" {
				p.CurAddr = res.Endpoint
			}
			if res.Relay != "" {
				p.Relay = res.Relay
			}
		}
	}
	return snap
}

func (s *Server) handleDemoPing(targetIP string) (collector.TailmeshPingResult, error) {
	snap := collector.DemoSnapshot()
	var matched *collector.TailmeshPeer
	for i := range snap.Peers {
		if snap.Peers[i].TailscaleIP == targetIP {
			matched = &snap.Peers[i]
			break
		}
		for _, ip := range snap.Peers[i].TailscaleIPs {
			if ip == targetIP {
				matched = &snap.Peers[i]
				break
			}
		}
		if matched != nil {
			break
		}
	}
	if matched == nil {
		return collector.TailmeshPingResult{}, collector.ErrUnknownPeerIP
	}

	now := time.Now().UTC()
	s.demoMu.Lock()
	defer s.demoMu.Unlock()
	if last, ok := s.demoLastPingByIP[targetIP]; ok && now.Sub(last) < demoPingCooldown {
		return collector.TailmeshPingResult{}, collector.ErrPingRateLimited
	}
	s.demoLastPingByIP[targetIP] = now

	checked := now.Format(time.RFC3339)
	if !matched.Online {
		res := collector.TailmeshPingResult{
			TargetIP:       targetIP,
			Reachable:      false,
			ConnectionType: "unreachable",
			Samples:        []collector.TailmeshPingSample{},
			Error:          "demo peer is offline",
			CheckedAt:      checked,
		}
		s.demoPingOverrides[targetIP] = res
		return res, nil
	}
	if matched.ConnectionType == "self" {
		lat := 0.1
		res := collector.TailmeshPingResult{
			TargetIP:       targetIP,
			Reachable:      true,
			ConnectionType: "local",
			LatencyMs:      &lat,
			Samples:        []collector.TailmeshPingSample{{LatencyMs: lat, Via: "local"}},
			RawOutput:      fmt.Sprintf("%s is local Tailscale IP", targetIP),
			CheckedAt:      checked,
		}
		s.demoPingOverrides[targetIP] = res
		return res, nil
	}

	base := 18.4
	if matched.LatencyMs != nil {
		base = *matched.LatencyMs
	}
	via := matched.CurAddr
	relay := ""
	endpoint := matched.CurAddr
	conn := "direct"
	if matched.ConnectionType == "derp" {
		conn = "derp"
		relay = matched.Relay
		if relay == "" {
			relay = "nyc"
		}
		endpoint = ""
		via = fmt.Sprintf("DERP(%s)", relay)
	} else if via == "" {
		via = targetIP + ":41641"
		endpoint = via
	}
	s1 := base
	s2 := base + 0.4
	avg := (s1 + s2) / 2
	res := collector.TailmeshPingResult{
		TargetIP:       targetIP,
		Reachable:      true,
		ConnectionType: conn,
		LatencyMs:      &avg,
		Endpoint:       endpoint,
		Relay:          relay,
		Samples: []collector.TailmeshPingSample{
			{LatencyMs: s1, Via: via},
			{LatencyMs: s2, Via: via},
		},
		RawOutput: fmt.Sprintf(
			"pong from %s (%s) via %s in %.1fms\npong from %s (%s) via %s in %.1fms",
			matched.HostName, targetIP, via, s1, matched.HostName, targetIP, via, s2,
		),
		CheckedAt: checked,
	}
	s.demoPingOverrides[targetIP] = res
	return res, nil
}

func (s *Server) handleStatic(w http.ResponseWriter, r *http.Request) {
	if !s.requireReadMethod(w, r) {
		return
	}
	clean := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
	if clean == "" {
		clean = "index.html"
	}

	if data, ok := readStaticFile(s.opts.StaticFS, clean); ok {
		serveBytes(w, r, clean, data)
		return
	}

	// Only fall back to index.html for extension-less SPA routes.
	if path.Ext(clean) == "" {
		if data, ok := readStaticFile(s.opts.StaticFS, "index.html"); ok {
			serveBytes(w, r, "index.html", data)
			return
		}
	}
	http.NotFound(w, r)
}

func readStaticFile(fsys fs.FS, name string) ([]byte, bool) {
	f, err := fsys.Open(name)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.IsDir() {
		return nil, false
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, false
	}
	return data, true
}

func serveBytes(w http.ResponseWriter, r *http.Request, name string, data []byte) {
	ext := strings.ToLower(path.Ext(name))
	if ct := mime.TypeByExtension(ext); ct != "" {
		w.Header().Set("Content-Type", ct)
	} else {
		switch ext {
		case ".js", ".mjs":
			w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		case ".css":
			w.Header().Set("Content-Type", "text/css; charset=utf-8")
		case ".woff2":
			w.Header().Set("Content-Type", "font/woff2")
		case ".svg":
			w.Header().Set("Content-Type", "image/svg+xml")
		case ".html":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
		}
	}
	if strings.HasPrefix(name, "assets/") {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	} else if name == "index.html" {
		w.Header().Set("Cache-Control", "no-cache")
	}
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(data)
	}
}

func checkSameOrigin(r *http.Request) bool {
	if sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); sfs != "" {
		if sfs != "same-origin" && sfs != "none" {
			return false
		}
	}
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false
	}
	return strings.EqualFold(u.Host, r.Host)
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func redactedPingSummary(res collector.TailmeshPingResult) string {
	if !res.Reachable {
		return ""
	}
	if res.ConnectionType == "local" {
		return fmt.Sprintf("%s is local Tailscale IP", res.TargetIP)
	}
	via := res.Endpoint
	if res.Relay != "" {
		via = fmt.Sprintf("DERP(%s)", res.Relay)
	}
	if res.LatencyMs != nil {
		return fmt.Sprintf("pong from %s via %s in %.1fms", res.TargetIP, via, *res.LatencyMs)
	}
	return fmt.Sprintf("pong from %s via %s", res.TargetIP, via)
}

func normalizePeerForSignature(p collector.TailmeshPeer) collector.TailmeshPeer {
	cp := p
	cp.TxBytes = nil
	cp.RxBytes = nil
	cp.LastSeen = ""
	cp.Active = nil
	if len(p.TailscaleIPs) > 0 {
		cp.TailscaleIPs = append([]string(nil), p.TailscaleIPs...)
		sort.Strings(cp.TailscaleIPs)
	}
	if len(p.Tags) > 0 {
		cp.Tags = append([]string(nil), p.Tags...)
		sort.Strings(cp.Tags)
	}
	if len(p.AdvertisedRoutes) > 0 {
		cp.AdvertisedRoutes = append([]string(nil), p.AdvertisedRoutes...)
		sort.Strings(cp.AdvertisedRoutes)
	}
	if len(p.ApprovedRoutes) > 0 {
		cp.ApprovedRoutes = append([]string(nil), p.ApprovedRoutes...)
		sort.Strings(cp.ApprovedRoutes)
	}
	if len(p.ExposedPorts) > 0 {
		cp.ExposedPorts = append([]string(nil), p.ExposedPorts...)
		sort.Strings(cp.ExposedPorts)
	}
	if len(p.Exposures) > 0 {
		cp.Exposures = append([]collector.TailmeshExposure(nil), p.Exposures...)
		sort.Slice(cp.Exposures, func(i, j int) bool { return cp.Exposures[i].ID < cp.Exposures[j].ID })
	}
	if len(p.Services) > 0 {
		cp.Services = append([]collector.TailmeshService(nil), p.Services...)
		sort.Slice(cp.Services, func(i, j int) bool { return cp.Services[i].Name < cp.Services[j].Name })
	}
	return cp
}

// snapshotSignature returns a deterministic SHA-256 hex digest of the meaningful
// snapshot state, omitting volatile telemetry fields (CollectedAt, CheckedAt,
// TxBytes, RxBytes, LastSeen, Active) and normalizing slice order.
func snapshotSignature(snap collector.TailmeshSnapshot) string {
	norm := snap
	norm.CollectedAt = ""

	if snap.Self != nil {
		self := normalizePeerForSignature(*snap.Self)
		norm.Self = &self
	}
	if len(snap.Peers) > 0 {
		norm.Peers = make([]collector.TailmeshPeer, len(snap.Peers))
		for i, p := range snap.Peers {
			norm.Peers[i] = normalizePeerForSignature(p)
		}
		sort.Slice(norm.Peers, func(i, j int) bool { return norm.Peers[i].ID < norm.Peers[j].ID })
	}
	if len(snap.Exposures) > 0 {
		norm.Exposures = append([]collector.TailmeshExposure(nil), snap.Exposures...)
		sort.Slice(norm.Exposures, func(i, j int) bool { return norm.Exposures[i].ID < norm.Exposures[j].ID })
	}
	if len(snap.SubnetZones) > 0 {
		norm.SubnetZones = make([]collector.TailmeshSubnetZone, len(snap.SubnetZones))
		for i, z := range snap.SubnetZones {
			cz := z
			if len(z.ReachableFromPeers) > 0 {
				cz.ReachableFromPeers = append([]string(nil), z.ReachableFromPeers...)
				sort.Strings(cz.ReachableFromPeers)
			}
			if len(z.AccessByPeer) > 0 {
				cz.AccessByPeer = make(map[string][]string, len(z.AccessByPeer))
				for k, v := range z.AccessByPeer {
					cv := append([]string(nil), v...)
					sort.Strings(cv)
					cz.AccessByPeer[k] = cv
				}
			}
			norm.SubnetZones[i] = cz
		}
		sort.Slice(norm.SubnetZones, func(i, j int) bool { return norm.SubnetZones[i].ID < norm.SubnetZones[j].ID })
	}
	if len(snap.Edges) > 0 {
		norm.Edges = append([]collector.TailmeshEdge(nil), snap.Edges...)
		sort.Slice(norm.Edges, func(i, j int) bool { return norm.Edges[i].ID < norm.Edges[j].ID })
	}
	if len(snap.Services) > 0 {
		norm.Services = append([]collector.TailmeshService(nil), snap.Services...)
		sort.Slice(norm.Services, func(i, j int) bool { return norm.Services[i].Name < norm.Services[j].Name })
	}
	if len(snap.IsolationChecks) > 0 {
		norm.IsolationChecks = make([]collector.TailmeshIsolationSummary, len(snap.IsolationChecks))
		for i, c := range snap.IsolationChecks {
			cc := c
			cc.CheckedAt = ""
			norm.IsolationChecks[i] = cc
		}
		sort.Slice(norm.IsolationChecks, func(i, j int) bool { return norm.IsolationChecks[i].ID < norm.IsolationChecks[j].ID })
	}
	if len(snap.ReachabilityMatrix.Cells) > 0 {
		norm.ReachabilityMatrix.Cells = make([][]collector.TailmeshReachabilityCell, len(snap.ReachabilityMatrix.Cells))
		for r, row := range snap.ReachabilityMatrix.Cells {
			normRow := make([]collector.TailmeshReachabilityCell, len(row))
			for c, cell := range row {
				if len(cell.IsolationChecks) > 0 {
					checks := make([]collector.TailmeshIsolationSummary, len(cell.IsolationChecks))
					for k, chk := range cell.IsolationChecks {
						chk.CheckedAt = ""
						checks[k] = chk
					}
					sort.Slice(checks, func(i, j int) bool { return checks[i].ID < checks[j].ID })
					cell.IsolationChecks = checks
				}
				normRow[c] = cell
			}
			norm.ReachabilityMatrix.Cells[r] = normRow
		}
	}
	if len(snap.Warnings) > 0 {
		norm.Warnings = append([]string(nil), snap.Warnings...)
		sort.Strings(norm.Warnings)
	}

	b, err := json.Marshal(norm)
	if err != nil {
		return fmt.Sprintf("err:%v", err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
