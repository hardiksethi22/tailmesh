// Package collector gathers strictly read-only Tailscale mesh snapshots from
// LocalAPI, optional Cloud API, and HuJSON policy files, plus synthetic demo data.
package collector

import "github.com/hardiksethi22/tailmesh/internal/policy"

// Type aliases reuse policy types directly so JSON contracts never drift.
type (
	TailmeshPolicyRuleSummary = policy.PolicyRuleSummary
	TailmeshSSHRuleSummary    = policy.SSHRuleSummary
	TailmeshPolicyTestCase    = policy.PolicyTestCase
	TailmeshNodeAttrSummary   = policy.NodeAttrSummary
	TailmeshAutoApprovers     = policy.AutoApproversSummary
	TailmeshPolicyWarning     = policy.PolicyWarning
	TailmeshPolicySummary     = policy.PolicySummary
	TailmeshIsolationSummary  = policy.IsolationCheckResult
	TailmeshReachabilityCell  = policy.ReachabilityCell
	Snapshot                  = TailmeshSnapshot
)

// TailmeshService describes a Tailnet VIP service visible to this node.
type TailmeshService struct {
	Name        string   `json:"name"`
	DisplayName string   `json:"displayName,omitempty"`
	Addrs       []string `json:"addrs,omitempty"`
	Ports       []string `json:"ports,omitempty"`
}

// TailmeshExposure describes a Serve (tailnet-only) or Funnel (public) endpoint.
type TailmeshExposure struct {
	ID       string `json:"id"`
	PeerID   string `json:"peerId"`
	PeerName string `json:"peerName"`
	Kind     string `json:"kind"`     // "funnel" | "serve"
	Protocol string `json:"protocol"` // "https" | "http" | "tcp" | "tls-tcp"
	HostName string `json:"hostName"`
	Port     int    `json:"port"`
	Path     string `json:"path,omitempty"`
	Target   string `json:"target,omitempty"`
	Source   string `json:"source"` // "serve-config" | "tailnet-service"
}

// TailmeshPeer matches the frontend TailmeshPeer contract.
type TailmeshPeer struct {
	ID               string             `json:"id"`
	NodeID           string             `json:"nodeId,omitempty"`
	HostName         string             `json:"hostName"`
	DNSName          string             `json:"dnsName"`
	TailscaleIP      string             `json:"tailscaleIp"`
	TailscaleIPs     []string           `json:"tailscaleIps,omitempty"`
	OS               string             `json:"os"`
	Role             string             `json:"role,omitempty"`
	ConnectionType   string             `json:"connectionType"` // "self" | "direct" | "derp" | "offline"
	Relay            string             `json:"relay,omitempty"`
	CurAddr          string             `json:"curAddr,omitempty"`
	Tags             []string           `json:"tags"`
	UserLogin        string             `json:"userLogin,omitempty"`
	ExpiryDisabled   *bool              `json:"expiryDisabled,omitempty"`
	KeyExpiry        string             `json:"keyExpiry,omitempty"`
	AdvertisedRoutes []string           `json:"advertisedRoutes"`
	ApprovedRoutes   []string           `json:"approvedRoutes"`
	ExitNode         bool               `json:"exitNode,omitempty"`
	ExitNodeOption   bool               `json:"exitNodeOption,omitempty"`
	TxBytes          *int64             `json:"txBytes,omitempty"`
	RxBytes          *int64             `json:"rxBytes,omitempty"`
	Online           bool               `json:"online"`
	Active           *bool              `json:"active,omitempty"`
	LastSeen         string             `json:"lastSeen,omitempty"`
	LatencyMs        *float64           `json:"latencyMs,omitempty"`
	Zone             string             `json:"zone"` // "admin" | "cloud-edge" | "homeserver"
	ExposedPorts     []string           `json:"exposedPorts,omitempty"`
	Exposures        []TailmeshExposure `json:"exposures,omitempty"`
	Services         []TailmeshService  `json:"services,omitempty"`
}

// TailmeshSubnetZone matches the frontend TailmeshSubnetZone contract.
type TailmeshSubnetZone struct {
	ID                 string              `json:"id"`
	CIDR               string              `json:"cidr"`
	RouterPeerID       string              `json:"routerPeerId"`
	RouterNodeID       string              `json:"routerNodeId,omitempty"`
	RouterName         string              `json:"routerName"`
	Approved           bool                `json:"approved"`
	ReachableFromPeers []string            `json:"reachableFromPeers,omitempty"`
	AccessByPeer       map[string][]string `json:"accessByPeer,omitempty"`
}

// TailmeshEdge matches the frontend TailmeshEdge contract.
type TailmeshEdge struct {
	ID                     string                    `json:"id"`
	SourcePeerID           string                    `json:"sourcePeerId"`
	TargetPeerID           string                    `json:"targetPeerId"`
	Kind                   string                    `json:"kind"` // "transport" | "policy" | "isolation-blocked" | "isolation-allowed" | "subnet"
	ConnectionType         string                    `json:"connectionType,omitempty"`
	Ports                  []string                  `json:"ports"`
	RuleType               string                    `json:"ruleType,omitempty"` // "acl" | "grant" | "isolation"
	FullAccess             *bool                     `json:"fullAccess,omitempty"`
	Allowed                bool                      `json:"allowed"`
	Conditional            bool                      `json:"conditional,omitempty"`
	VerifiedByPacketFilter bool                      `json:"verifiedByPacketFilter,omitempty"`
	Verification           policy.VerificationStatus `json:"verification,omitempty"`
	Via                    []string                  `json:"via,omitempty"`
	Drift                  string                    `json:"drift,omitempty"`
	LatencyMs              *float64                  `json:"latencyMs,omitempty"`
	Relay                  string                    `json:"relay,omitempty"`
	Label                  string                    `json:"label"`
	IsolationRuleID        string                    `json:"isolationRuleId,omitempty"`
	IsolationStatus        string                    `json:"isolationStatus,omitempty"`
	Description            string                    `json:"description,omitempty"`
}

// TailmeshReachabilityMatrix holds the peer IDs and 2D cell matrix.
type TailmeshReachabilityMatrix struct {
	PeerIDs []string                     `json:"peerIds"`
	Cells   [][]TailmeshReachabilityCell `json:"cells"`
}

// TailmeshSnapshot matches the frontend TailmeshSnapshot contract.
type TailmeshSnapshot struct {
	Self               *TailmeshPeer              `json:"self,omitempty"`
	Peers              []TailmeshPeer             `json:"peers"`
	SubnetZones        []TailmeshSubnetZone       `json:"subnetZones"`
	Edges              []TailmeshEdge             `json:"edges"`
	Exposures          []TailmeshExposure         `json:"exposures"`
	Services           []TailmeshService          `json:"services,omitempty"`
	PolicySummary      TailmeshPolicySummary      `json:"policySummary"`
	ReachabilityMatrix TailmeshReachabilityMatrix `json:"reachabilityMatrix"`
	IsolationChecks    []TailmeshIsolationSummary `json:"isolationChecks"`
	CollectedAt        string                     `json:"collectedAt"`
	Source             string                     `json:"source"` // "local-api" | "cloud-api" | "local-api+cloud-api" | "demo"
	TailnetName        string                     `json:"tailnetName,omitempty"`
	Warnings           []string                   `json:"warnings"`
}

// TailmeshPingSample holds one RTT sample from a disco ping.
type TailmeshPingSample struct {
	LatencyMs float64 `json:"latencyMs"`
	Via       string  `json:"via"`
}

// TailmeshPingResult matches the frontend TailmeshPingResult contract.
type TailmeshPingResult struct {
	TargetIP       string               `json:"targetIp"`
	FromNodeID     string               `json:"fromNodeId,omitempty"`
	Reachable      bool                 `json:"reachable"`
	ConnectionType string               `json:"connectionType"` // "direct" | "derp" | "local" | "unreachable"
	LatencyMs      *float64             `json:"latencyMs,omitempty"`
	Endpoint       string               `json:"endpoint,omitempty"`
	Relay          string               `json:"relay,omitempty"`
	Samples        []TailmeshPingSample `json:"samples"`
	RawOutput      string               `json:"rawOutput,omitempty"`
	Error          string               `json:"error,omitempty"`
	CheckedAt      string               `json:"checkedAt"`
}
