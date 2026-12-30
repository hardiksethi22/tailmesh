// Package policy parses Tailscale HuJSON policies, evaluates ACLs and grants,
// reconciles compiled PacketFilter rules and /acl/preview responses, and checks
// expectedIsolation assertions honestly.
package policy

import "tailscale.com/tailcfg"

// PolicySource identifies where a policy document was loaded from.
type PolicySource string

const (
	SourceNone         PolicySource = "none"
	SourceLocalFile    PolicySource = "local-file"
	SourceTailscaleAPI PolicySource = "tailscale-api"
	SourceDemo         PolicySource = "demo"
)

// VerificationStatus communicates how trustworthy a reachability cell or edge is.
type VerificationStatus string

const (
	VerificationACLPreview     VerificationStatus = "acl-preview"
	VerificationPacketFilter   VerificationStatus = "packet-filter"
	VerificationHuJSONEstimate VerificationStatus = "hujson-estimate"
	VerificationDrift          VerificationStatus = "drift"
	VerificationUnverified     VerificationStatus = "unverified"
)

// PolicyRuleSummary summarizes a single parsed ACL or grant rule.
type PolicyRuleSummary struct {
	Index       int            `json:"index"`
	RuleType    string         `json:"ruleType"` // "acl" | "grant"
	Action      string         `json:"action"`   // "accept"
	Src         []string       `json:"src"`
	Dst         []string       `json:"dst"`
	Ports       []string       `json:"ports"`
	IPProto     []string       `json:"ipProto,omitempty"`
	GrantApps   map[string]any `json:"grantApps,omitempty"`
	Via                []string       `json:"via,omitempty"`
	SrcPosture         []string       `json:"srcPosture,omitempty"`
	SkipDefaultPosture bool           `json:"skipDefaultPosture,omitempty"`
	UnmodeledReasons   []string       `json:"unmodeledReasons,omitempty"`
	Description        string         `json:"description,omitempty"`
}

// SSHRuleSummary summarizes a Tailscale SSH policy rule.
type SSHRuleSummary struct {
	Index       int      `json:"index"`
	Action      string   `json:"action"` // "accept" | "check"
	Src         []string `json:"src"`
	Dst         []string `json:"dst"`
	Users       []string `json:"users"`
	CheckPeriod string   `json:"checkPeriod,omitempty"`
	Recorder    []string `json:"recorder,omitempty"`
}

// PolicyTestCase summarizes a policy `tests` entry.
type PolicyTestCase struct {
	Index      int      `json:"index"`
	Src        string   `json:"src"`
	Accept     []string `json:"accept,omitempty"`
	Deny       []string `json:"deny,omitempty"`
	SrcPosture []string `json:"srcPosture,omitempty"`
}

// NodeAttrSummary summarizes a `nodeAttrs` entry.
type NodeAttrSummary struct {
	Target []string       `json:"target"`
	Attr   []string       `json:"attr"`
	App    map[string]any `json:"app,omitempty"`
}

// AutoApproversSummary summarizes `autoApprovers`.
type AutoApproversSummary struct {
	Routes   map[string][]string `json:"routes,omitempty"`
	ExitNode []string            `json:"exitNode,omitempty"`
}

// PolicyWarning represents a static hygiene or drift warning.
type PolicyWarning struct {
	ID       string `json:"id"`
	Severity string `json:"severity"` // "warn" | "info"
	Title    string `json:"title"`
	Detail   string `json:"detail"`
}

// ParsedPolicy holds the normalized contents of a Tailscale HuJSON policy document.
type ParsedPolicy struct {
	Groups            map[string][]string
	Hosts             map[string]string
	TagOwners         map[string][]string
	Rules             []PolicyRuleSummary
	SSHRules          []SSHRuleSummary
	AutoApprovers     *AutoApproversSummary
	NodeAttrs         []NodeAttrSummary
	Postures          map[string][]string
	DefaultSrcPosture []string
	PolicyTests       []PolicyTestCase
	Warnings          []PolicyWarning
	ACLsCount         int
	GrantsCount       int
	RawHuJSON         string
}

// PolicySummary matches the frontend TailmeshPolicySummary contract.
type PolicySummary struct {
	Loaded                 bool                  `json:"loaded"`
	Source                 PolicySource          `json:"source"`
	GroupsCount            int                   `json:"groupsCount"`
	HostsCount             int                   `json:"hostsCount"`
	TagOwnersCount         int                   `json:"tagOwnersCount"`
	ACLsCount              int                   `json:"aclsCount"`
	GrantsCount            int                   `json:"grantsCount"`
	SSHCount               *int                  `json:"sshCount,omitempty"`
	TestsCount             *int                  `json:"testsCount,omitempty"`
	Tags                   []string              `json:"tags"`
	TagOwners              map[string][]string   `json:"tagOwners"`
	Groups                 map[string][]string   `json:"groups,omitempty"`
	Hosts                  map[string]string     `json:"hosts,omitempty"`
	Rules                  []PolicyRuleSummary   `json:"rules"`
	SSHRules               []SSHRuleSummary      `json:"sshRules,omitempty"`
	AutoApprovers          *AutoApproversSummary `json:"autoApprovers,omitempty"`
	NodeAttrs              []NodeAttrSummary     `json:"nodeAttrs,omitempty"`
	Postures               map[string][]string   `json:"postures,omitempty"`
	PolicyTests            []PolicyTestCase      `json:"policyTests,omitempty"`
	PacketFilterNodes      []string              `json:"packetFilterNodes,omitempty"`
	PreviewVerified        *bool                 `json:"previewVerified,omitempty"`
	ACLPreviewCheckedCount *int                  `json:"aclPreviewCheckedCount,omitempty"`
	Warnings               []PolicyWarning       `json:"warnings"`
	Error                  string                `json:"error,omitempty"`
}

// IsolationCheckResult represents an evaluated expectedIsolation assertion.
type IsolationCheckResult struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	FromNodeID  string `json:"fromNodeId"`
	TargetHost  string `json:"targetHost"`
	Port        int    `json:"port"`
	Expect      string `json:"expect"` // "allowed" | "blocked"
	Status      string `json:"status"` // "pass" | "fail" | "unverified" | "drift"
	Detail      string `json:"detail,omitempty"`
	CheckedAt   string `json:"checkedAt,omitempty"`
	Description string `json:"description,omitempty"`
}

// ReachabilityCell matches the frontend TailmeshReachabilityCell contract.
type ReachabilityCell struct {
	SrcPeerID              string                 `json:"srcPeerId"`
	DstPeerID              string                 `json:"dstPeerId"`
	Access                 string                 `json:"access"` // "full" | "scoped" | "denied" | "unknown" | "self"
	Ports                  []string               `json:"ports"`
	RuleTypes              []string               `json:"ruleTypes"`
	MatchingRules          []PolicyRuleSummary    `json:"matchingRules"`
	IsolationChecks        []IsolationCheckResult `json:"isolationChecks"`
	Conditional            bool                   `json:"conditional,omitempty"`
	Conditions             []string               `json:"conditions,omitempty"`
	VerifiedByPacketFilter bool                   `json:"verifiedByPacketFilter,omitempty"`
	Verification           VerificationStatus     `json:"verification"`
	VerificationDetail     string                 `json:"verificationDetail,omitempty"`
	Via                    []string               `json:"via,omitempty"`
	Drift                  string                 `json:"drift,omitempty"`
}

// PolicyEdge represents a policy-derived graph edge returned by Evaluate.
type PolicyEdge struct {
	ID                     string
	SourcePeerID           string
	TargetPeerID           string
	ConnectionType         string
	Ports                  []string
	RuleType               string // "acl" | "grant"
	FullAccess             bool
	Allowed                bool
	Conditional            bool
	VerifiedByPacketFilter bool
	Verification           VerificationStatus
	Via                    []string
	Drift                  string
	LatencyMs              *float64
	Relay                  string
	Label                  string
}

// PeerInput supplies minimal peer identity fields for policy evaluation.
type PeerInput struct {
	ID             string
	NodeID         string
	HostName       string
	TailscaleIP    string
	TailscaleIPs   []string
	Tags           []string
	UserLogin      string
	ConnectionType string
	LatencyMs      *float64
	Relay          string
}

// SubnetZoneInput describes an advertised subnet route evaluated separately from router host IPs.
type SubnetZoneInput struct {
	ID           string
	CIDR         string
	RouterPeerID string
	Approved     bool
}

// SubnetAccessResult holds the evaluated source-peer reachability for one subnet zone.
type SubnetAccessResult struct {
	ZoneID             string
	ReachableFromPeers []string
	AccessByPeer       map[string][]string
}

// CompiledNodePacketFilter stores compiled rules returned by LocalAPI DebugPacketFilterRules.
type CompiledNodePacketFilter struct {
	NodeID        string
	SelfIPs       []string
	PrimaryRoutes []string
	Rules         []tailcfg.FilterRule
	CollectedAt   string
}

// EvaluateOptions supplies optional subnet zones and compiled PacketFilters.
type EvaluateOptions struct {
	SubnetZones     []SubnetZoneInput
	CompiledFilters map[string]CompiledNodePacketFilter
}

// EvaluationResult bundles the evaluated summary, matrix, policy edges, and subnet access maps.
type EvaluationResult struct {
	PolicySummary    PolicySummary
	PeerIDs          []string
	Cells            [][]ReachabilityCell
	PolicyEdges      []PolicyEdge
	SubnetAccess     map[string]SubnetAccessResult
	SubnetUnverified map[string]map[string][]string
}

// ACLPreviewMatch mirrors a single match entry from Tailscale /acl/preview.
type ACLPreviewMatch struct {
	Users      []string
	Ports      []string
	LineNumber int
}

// ACLPreviewResult mirrors a Tailscale /acl/preview response for reconciliation.
type ACLPreviewResult struct {
	Type       string // "user" | "ipport"
	PreviewFor string
	Matches    []ACLPreviewMatch
	Postures   map[string][]string
}
