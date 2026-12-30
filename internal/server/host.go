package server

import (
	"net/http"
	"net/netip"
	"strconv"
	"strings"
)

var defaultAllowedHosts = []string{"localhost", "127.0.0.1", "::1"}

func (s *Server) withHostValidation(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, ok := extractValidatedHost(r)
		if !ok || !s.isHostAllowed(host) {
			writeJSONError(w, http.StatusMisdirectedRequest, "Host header is not allowed")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) isHostAllowed(normalizedHost string) bool {
	if s.staticAllowedHosts[normalizedHost] {
		return true
	}
	if s.opts.AllowedHostsFunc != nil {
		for _, entry := range s.opts.AllowedHostsFunc() {
			if norm, ok := normalizeAllowedHost(entry); ok && norm == normalizedHost {
				return true
			}
		}
	}
	return false
}

func buildAllowedHostSet(extra []string) map[string]bool {
	set := make(map[string]bool, len(defaultAllowedHosts)+len(extra))
	for _, h := range defaultAllowedHosts {
		if norm, ok := normalizeAllowedHost(h); ok {
			set[norm] = true
		}
	}
	for _, h := range extra {
		if norm, ok := normalizeAllowedHost(h); ok {
			set[norm] = true
		}
	}
	return set
}

// extractValidatedHost enforces a single, unambiguous, syntactically valid Host header
// and returns the canonical host (lowercase, port stripped, single trailing dot removed,
// IPv6 canonicalized without brackets).
func extractValidatedHost(r *http.Request) (string, bool) {
	hdrHosts := r.Header.Values("Host")
	if len(hdrHosts) > 1 {
		return "", false
	}
	raw := r.Host
	if len(hdrHosts) == 1 {
		if raw != "" && raw != hdrHosts[0] {
			return "", false
		}
		raw = hdrHosts[0]
	}
	return parseRequestHost(raw)
}

func parseRequestHost(raw string) (string, bool) {
	if raw == "" || len(raw) > 260 {
		return "", false
	}
	for i := range len(raw) {
		c := raw[i]
		if c <= 0x20 || c >= 0x7f || c == '@' || c == '/' || c == '\\' || c == '?' || c == '#' || c == ',' {
			return "", false
		}
	}

	var host string
	if strings.HasPrefix(raw, "[") {
		end := strings.IndexByte(raw, ']')
		if end <= 1 {
			return "", false
		}
		addrStr := raw[1:end]
		rest := raw[end+1:]
		if rest != "" {
			if !strings.HasPrefix(rest, ":") || !isValidPort(rest[1:]) {
				return "", false
			}
		}
		addr, err := netip.ParseAddr(addrStr)
		if err != nil || !addr.Is6() || addr.Is4In6() || addr.Zone() != "" {
			return "", false
		}
		return addr.String(), true
	}

	// Reject stray brackets or unbracketed IPv6 / multiple colons.
	if strings.ContainsAny(raw, "[]") {
		return "", false
	}
	if colon := strings.IndexByte(raw, ':'); colon != -1 {
		if strings.IndexByte(raw[colon+1:], ':') != -1 {
			return "", false
		}
		host = raw[:colon]
		port := raw[colon+1:]
		if !isValidPort(port) {
			return "", false
		}
	} else {
		host = raw
	}

	if host == "" || strings.HasSuffix(host, "..") {
		return "", false
	}
	host = strings.TrimSuffix(host, ".")
	if host == "" {
		return "", false
	}
	host = strings.ToLower(host)

	if addr, err := netip.ParseAddr(host); err == nil {
		if !addr.Is4() {
			return "", false
		}
		return addr.String(), true
	}
	if !isValidHostname(host) {
		return "", false
	}
	return host, true
}

func normalizeAllowedHost(raw string) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", false
	}
	// Allow bare IPv6 addresses in configuration (e.g. --allowed-host ::1).
	if addr, err := netip.ParseAddr(trimmed); err == nil {
		if addr.Zone() != "" {
			return "", false
		}
		return addr.Unmap().String(), true
	}
	return parseRequestHost(trimmed)
}

func isValidPort(p string) bool {
	if p == "" || len(p) > 5 {
		return false
	}
	for i := range len(p) {
		if p[i] < '0' || p[i] > '9' {
			return false
		}
	}
	n, err := strconv.Atoi(p)
	return err == nil && n >= 1 && n <= 65535
}

func isValidHostname(h string) bool {
	if len(h) == 0 || len(h) > 253 {
		return false
	}
	labels := strings.Split(h, ".")
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 {
			return false
		}
		if lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
			return false
		}
		for i := range len(lbl) {
			c := lbl[i]
			ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'
			if !ok {
				return false
			}
		}
	}
	return true
}
