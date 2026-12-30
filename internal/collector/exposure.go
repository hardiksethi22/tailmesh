package collector

import (
	"cmp"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"

	"tailscale.com/ipn"
	"tailscale.com/tailcfg"
)

// ParseServeConfig extracts Serve (tailnet-only) and Funnel (public) exposures
// from an ipn.ServeConfig, covering AllowFunnel, Web, TCP, Services, and Foreground.
func ParseServeConfig(cfg *ipn.ServeConfig, peerID, peerName string) []TailmeshExposure {
	if cfg == nil {
		return []TailmeshExposure{}
	}
	var out []TailmeshExposure
	parseServeConfigInto(cfg, peerID, peerName, "serve-config", "", &out)

	for sessionID, fg := range cfg.Foreground {
		if fg == nil {
			continue
		}
		parseServeConfigInto(fg, peerID, peerName, "serve-config", "fg:"+sessionID+":", &out)
	}

	// Deduplicate by ID while preserving deterministic ordering.
	seen := make(map[string]struct{}, len(out))
	dedup := make([]TailmeshExposure, 0, len(out))
	for _, ex := range out {
		if _, ok := seen[ex.ID]; ok {
			continue
		}
		seen[ex.ID] = struct{}{}
		dedup = append(dedup, ex)
	}
	slices.SortFunc(dedup, func(a, b TailmeshExposure) int {
		if c := cmp.Compare(a.Kind, b.Kind); c != 0 {
			return c
		}
		if c := cmp.Compare(a.HostName, b.HostName); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Port, b.Port); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Path, b.Path); c != 0 {
			return c
		}
		return cmp.Compare(a.ID, b.ID)
	})
	return dedup
}

func parseServeConfigInto(
	cfg *ipn.ServeConfig,
	peerID, peerName, defaultSource, idPrefix string,
	out *[]TailmeshExposure,
) {
	if cfg == nil {
		return
	}
	appendWebAndTCP(cfg.Web, cfg.TCP, cfg.AllowFunnel, peerID, peerName, "", defaultSource, idPrefix, out)

	for svcName, svcCfg := range cfg.Services {
		if svcCfg == nil {
			continue
		}
		label := string(svcName)
		appendWebAndTCP(svcCfg.Web, svcCfg.TCP, cfg.AllowFunnel, peerID, peerName, label, "tailnet-service", idPrefix+"svc:"+label+":", out)
	}
}

func appendWebAndTCP(
	web map[ipn.HostPort]*ipn.WebServerConfig,
	tcp map[uint16]*ipn.TCPPortHandler,
	allowFunnel map[ipn.HostPort]bool,
	peerID, peerName, defaultHost, source, idPrefix string,
	out *[]TailmeshExposure,
) {
	for hp, webCfg := range web {
		if webCfg == nil {
			continue
		}
		host, port := splitHostPortValue(string(hp))
		if host == "" {
			host = firstNonEmpty(defaultHost, peerName)
		}
		kind := "serve"
		if isFunnelAllowed(allowFunnel, hp, host, port) {
			kind = "funnel"
		}
		proto := "https"
		if h, ok := tcp[uint16(port)]; ok && h != nil {
			if h.HTTP && !h.HTTPS {
				proto = "http"
			} else if h.HTTPS {
				proto = "https"
			}
		} else if port == 80 {
			proto = "http"
		}

		for mountPath, handler := range webCfg.Handlers {
			if handler == nil {
				continue
			}
			target := httpHandlerTarget(handler)
			*out = append(*out, TailmeshExposure{
				ID:       fmt.Sprintf("%s%s:%s:%s:%d:%s", idPrefix, source, kind, host, port, mountPath),
				PeerID:   peerID,
				PeerName: peerName,
				Kind:     kind,
				Protocol: proto,
				HostName: host,
				Port:     port,
				Path:     mountPath,
				Target:   target,
				Source:   source,
			})
		}
	}

	for port16, handler := range tcp {
		if handler == nil || handler.TCPForward == "" {
			continue
		}
		port := int(port16)
		host := firstNonEmpty(handler.TerminateTLS, defaultHost, peerName)
		kind := "serve"
		hp := ipn.HostPort(fmt.Sprintf("%s:%d", host, port))
		if isFunnelAllowed(allowFunnel, hp, host, port) {
			kind = "funnel"
		}
		proto := "tcp"
		if handler.TerminateTLS != "" {
			proto = "tls-tcp"
		}
		*out = append(*out, TailmeshExposure{
			ID:       fmt.Sprintf("%s%s:%s:tcp:%s:%d", idPrefix, source, kind, host, port),
			PeerID:   peerID,
			PeerName: peerName,
			Kind:     kind,
			Protocol: proto,
			HostName: host,
			Port:     port,
			Target:   handler.TCPForward,
			Source:   source,
		})
	}
}

func isFunnelAllowed(allowFunnel map[ipn.HostPort]bool, exact ipn.HostPort, host string, port int) bool {
	if len(allowFunnel) == 0 {
		return false
	}
	if allowFunnel[exact] {
		return true
	}
	portSuffix := ":" + strconv.Itoa(port)
	for hp, allowed := range allowFunnel {
		if !allowed {
			continue
		}
		s := string(hp)
		if host != "" && strings.EqualFold(s, host+portSuffix) {
			return true
		}
		if s == portSuffix || (host == "" && strings.HasSuffix(s, portSuffix)) {
			return true
		}
	}
	return false
}

func splitHostPortValue(raw string) (string, int) {
	trimmed := strings.TrimSpace(raw)
	if host, portStr, err := net.SplitHostPort(trimmed); err == nil {
		if p, err := strconv.Atoi(portStr); err == nil && p >= 0 && p <= 65535 {
			return host, p
		}
		return host, 0
	}
	// Handle Tailscale service HostPort entries such as "svc:media:443".
	if strings.HasPrefix(trimmed, "svc:") {
		if last := strings.LastIndexByte(trimmed, ':'); last > len("svc:") {
			if p, err := strconv.Atoi(trimmed[last+1:]); err == nil && p >= 0 && p <= 65535 {
				return trimmed[:last], p
			}
		}
	}
	return trimmed, 0
}

func httpHandlerTarget(h *ipn.HTTPHandler) string {
	switch {
	case h.Proxy != "":
		return h.Proxy
	case h.Redirect != "":
		return "redirect:" + h.Redirect
	case h.Path != "":
		return "path:" + h.Path
	case h.Text != "":
		return "text"
	default:
		return ""
	}
}

// ServicesFromLocalAPI converts LocalAPI GetServices output into sorted TailmeshService entries.
func ServicesFromLocalAPI(raw map[tailcfg.ServiceName]tailcfg.ServiceDetails) []TailmeshService {
	if len(raw) == 0 {
		return nil
	}
	out := make([]TailmeshService, 0, len(raw))
	for name, det := range raw {
		svcName := string(det.Name)
		if svcName == "" {
			svcName = string(name)
		}
		addrs := make([]string, 0, len(det.Addrs))
		for _, a := range det.Addrs {
			addrs = append(addrs, a.String())
		}
		ports := make([]string, 0, len(det.Ports))
		for _, p := range det.Ports {
			ports = append(ports, p.String())
		}
		out = append(out, TailmeshService{
			Name:        svcName,
			DisplayName: det.DisplayName,
			Addrs:       addrs,
			Ports:       ports,
		})
	}
	slices.SortFunc(out, func(a, b TailmeshService) int {
		return cmp.Compare(a.Name, b.Name)
	})
	return out
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
