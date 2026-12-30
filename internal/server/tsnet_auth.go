package server

import (
	"context"
	"log"
	"net/http"
	"strings"

	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/ipn/ipnstate"
)

// TSNetAuth enforces Tailscale WhoIs identity authorization for --tsnet listeners.
type TSNetAuth struct {
	// WhoIs resolves a remote peer address to its Tailscale node and user profile.
	WhoIs func(ctx context.Context, remoteAddr string) (*apitype.WhoIsResponse, error)
	// SelfStatus returns the local tsnet node's status (without peers).
	SelfStatus func(ctx context.Context) (*ipnstate.Status, error)
	// AllowUsers optionally lists allowed user logins and tag: entries.
	// When empty, only the owner of a non-tagged node (same tailnet, non-shared) is allowed;
	// on a tagged node, an empty list fails closed and denies all requests.
	AllowUsers []string
}

type parsedAllowList struct {
	configured bool
	logins     map[string]bool
	tags       map[string]bool
}

func parseAllowList(entries []string) parsedAllowList {
	if len(entries) == 0 {
		return parsedAllowList{}
	}
	list := parsedAllowList{
		configured: true,
		logins:     make(map[string]bool),
		tags:       make(map[string]bool),
	}
	for _, raw := range entries {
		entry := strings.ToLower(strings.TrimSpace(raw))
		if entry == "" || entry == "tagged-devices" {
			continue
		}
		if strings.HasPrefix(entry, "tag:") {
			if len(entry) > len("tag:") {
				list.tags[entry] = true
			}
			continue
		}
		list.logins[entry] = true
	}
	return list
}

func magicDNSSuffix(fqdn string) string {
	trimmed := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(fqdn), "."))
	if trimmed == "" {
		return ""
	}
	_, suffix, ok := strings.Cut(trimmed, ".")
	if !ok {
		return ""
	}
	return suffix
}

func (s *Server) withTSNetAuth(next http.Handler) http.Handler {
	auth := s.opts.TSNetAuth
	if auth == nil {
		return next
	}
	allowList := parseAllowList(auth.AllowUsers)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if auth.WhoIs == nil || auth.SelfStatus == nil {
			s.logf("tsnet auth misconfigured: WhoIs or SelfStatus is nil")
			writeJSONError(w, http.StatusForbidden, "tailnet identity could not be verified")
			return
		}
		if strings.TrimSpace(r.RemoteAddr) == "" {
			s.logf("tsnet auth denied: empty RemoteAddr")
			writeJSONError(w, http.StatusForbidden, "tailnet identity could not be verified")
			return
		}

		whoIs, err := auth.WhoIs(r.Context(), r.RemoteAddr)
		if err != nil || whoIs == nil || whoIs.Node == nil || whoIs.UserProfile == nil {
			if err != nil {
				s.logf("tsnet auth WhoIs failed: %v", err)
			} else {
				s.logf("tsnet auth WhoIs returned incomplete identity")
			}
			writeJSONError(w, http.StatusForbidden, "tailnet identity could not be verified")
			return
		}

		status, err := auth.SelfStatus(r.Context())
		if err != nil || status == nil || status.Self == nil {
			if err != nil {
				s.logf("tsnet auth SelfStatus failed: %v", err)
			} else {
				s.logf("tsnet auth SelfStatus missing self node")
			}
			writeJSONError(w, http.StatusForbidden, "tailnet identity could not be verified")
			return
		}

		selfSuffix := ""
		if status.CurrentTailnet != nil {
			selfSuffix = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(status.CurrentTailnet.MagicDNSSuffix), "."))
		}
		if selfSuffix == "" {
			selfSuffix = magicDNSSuffix(status.Self.DNSName)
		}
		peerSuffix := magicDNSSuffix(whoIs.Node.Name)
		isShared := whoIs.Node.Sharer != 0 || (selfSuffix != "" && peerSuffix != "" && selfSuffix != peerSuffix)

		if !allowList.configured {
			if status.Self.IsTagged() {
				s.logf("tsnet auth denied: tagged node has no owner and --allow-user is empty")
				writeJSONError(w, http.StatusForbidden, "access denied: tagged node requires --allow-user")
				return
			}
			if isShared {
				s.logf("tsnet auth denied: cross-tailnet shared node rejected by default")
				writeJSONError(w, http.StatusForbidden, "access denied")
				return
			}
			if whoIs.Node.IsTagged() {
				s.logf("tsnet auth denied: tagged caller rejected in owner-only mode")
				writeJSONError(w, http.StatusForbidden, "access denied")
				return
			}
			if status.Self.UserID == 0 || whoIs.UserProfile.ID == 0 || whoIs.UserProfile.ID != status.Self.UserID {
				s.logf("tsnet auth denied: caller is not node owner")
				writeJSONError(w, http.StatusForbidden, "access denied")
				return
			}
			next.ServeHTTP(w, r)
			return
		}

		if whoIs.Node.IsTagged() {
			if isShared {
				s.logf("tsnet auth denied: foreign tailnet tags are not trusted")
				writeJSONError(w, http.StatusForbidden, "access denied")
				return
			}
			for _, tag := range whoIs.Node.Tags {
				if allowList.tags[strings.ToLower(strings.TrimSpace(tag))] {
					next.ServeHTTP(w, r)
					return
				}
			}
			s.logf("tsnet auth denied: caller tags not in allow-user list")
			writeJSONError(w, http.StatusForbidden, "access denied")
			return
		}

		login := strings.ToLower(strings.TrimSpace(whoIs.UserProfile.LoginName))
		if login != "" && login != "tagged-devices" && allowList.logins[login] {
			next.ServeHTTP(w, r)
			return
		}
		s.logf("tsnet auth denied: caller login not in allow-user list")
		writeJSONError(w, http.StatusForbidden, "access denied")
	})
}

func (s *Server) logf(format string, args ...any) {
	if s.opts.Logger != nil {
		s.opts.Logger.Printf(format, args...)
		return
	}
	log.Printf(format, args...)
}
