// Package cloudapi provides an optional, strictly read-only client for the
// Tailscale v2 Control Plane API. Cryptographic keys and secrets are never
// retained or logged.
package cloudapi

import "time"

// PreviewType selects the Tailscale /acl/preview query mode.
type PreviewType string

const (
	PreviewTypeUser   PreviewType = "user"
	PreviewTypeIPPort PreviewType = "ipport"
)

// Options configures a read-only Tailscale Cloud API client.
type Options struct {
	BaseURL           string // defaults to https://api.tailscale.com
	Tailnet           string // defaults to "-" (authenticated tailnet)
	OAuthClientID     string
	OAuthClientSecret string
	APIKey            string
	Timeout           time.Duration // per-request HTTP timeout; defaults to 10s
	CacheTTL          time.Duration // read cache TTL; defaults to 30s
	MaxResponseBytes  int64         // hard response cap; defaults to 8 MiB
}

// Device holds non-sensitive metadata returned by GET /devices?fields=all.
// Cryptographic fields (nodeKey, machineKey) are intentionally omitted.
type Device struct {
	ID                        string   `json:"id"`
	NodeID                    string   `json:"nodeId,omitempty"`
	Name                      string   `json:"name"`
	Hostname                  string   `json:"hostname"`
	Addresses                 []string `json:"addresses"`
	OS                        string   `json:"os"`
	User                      string   `json:"user,omitempty"`
	Tags                      []string `json:"tags,omitempty"`
	ConnectedToControl        bool     `json:"connectedToControl"`
	Online                    bool     `json:"online,omitempty"`
	Active                    bool     `json:"active,omitempty"`
	LastSeen                  string   `json:"lastSeen,omitempty"`
	KeyExpiryDisabled         bool     `json:"keyExpiryDisabled,omitempty"`
	Expires                   string   `json:"expires,omitempty"`
	AdvertisedRoutes          []string `json:"advertisedRoutes,omitempty"`
	EnabledRoutes             []string `json:"enabledRoutes,omitempty"`
	ClientVersion             string   `json:"clientVersion,omitempty"`
	IsExternal                bool     `json:"isExternal,omitempty"`
	BlocksIncomingConnections bool     `json:"blocksIncomingConnections,omitempty"`
}

// Service describes a Tailnet VIP service returned by GET /services.
type Service struct {
	Name        string            `json:"name"`
	DisplayName string            `json:"displayName,omitempty"`
	Addrs       []string          `json:"addrs,omitempty"`
	Ports       []string          `json:"ports,omitempty"`
	Tags        []string          `json:"tags,omitempty"`
	Comment     string            `json:"comment,omitempty"`
	Annotations map[string]string `json:"annotations,omitempty"`
}

// ACLPreviewMatch describes a single rule match returned by POST /acl/preview.
type ACLPreviewMatch struct {
	Users      []string `json:"users"`
	Ports      []string `json:"ports"`
	LineNumber int      `json:"lineNumber"`
}

// ACLPreviewResult is the parsed response of read-only POST /acl/preview.
type ACLPreviewResult struct {
	Type       string              `json:"type"`
	PreviewFor string              `json:"previewFor"`
	Matches    []ACLPreviewMatch   `json:"matches"`
	Postures   map[string][]string `json:"postures,omitempty"`
}
