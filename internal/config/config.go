// Package config loads read-only runtime configuration from flags, environment
// variables, and optional policy/expected-isolation files.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

const maxConfigFileBytes = 1 << 20 // 1 MiB

// ExpectedIsolationRule declares a read-only policy reachability assertion.
type ExpectedIsolationRule struct {
	ID          string `json:"id" yaml:"id"`
	Name        string `json:"name" yaml:"name"`
	FromNodeID  string `json:"fromNodeId" yaml:"fromNodeId"`
	TargetHost  string `json:"targetHost" yaml:"targetHost"`
	Port        int    `json:"port" yaml:"port"`
	Protocol    string `json:"protocol,omitempty" yaml:"protocol,omitempty"`
	Expect      string `json:"expect" yaml:"expect"`
	Description string `json:"description,omitempty" yaml:"description,omitempty"`
}

// Config holds Tailmesh's read-only configuration.
type Config struct {
	TailscaleSocket   string
	OAuthClientID     string
	OAuthClientSecret string
	APIKey            string
	Tailnet           string
	PolicyFile        string
	IsolationFile     string
	AllowedHosts      []string
	AllowUsers        []string
	ExpectedIsolation []ExpectedIsolationRule
}

// LoadFromEnv populates a Config from standard Tailmesh/Tailscale environment variables.
func LoadFromEnv() Config {
	return Config{
		TailscaleSocket:   strings.TrimSpace(os.Getenv("TAILSCALE_SOCKET")),
		OAuthClientID:     strings.TrimSpace(os.Getenv("TS_OAUTH_CLIENT_ID")),
		OAuthClientSecret: strings.TrimSpace(os.Getenv("TS_OAUTH_CLIENT_SECRET")),
		APIKey:            strings.TrimSpace(os.Getenv("TS_API_KEY")),
		Tailnet:           strings.TrimSpace(os.Getenv("TS_TAILNET")),
		PolicyFile:        strings.TrimSpace(os.Getenv("TAILMESH_POLICY_FILE")),
		IsolationFile:     strings.TrimSpace(os.Getenv("TAILMESH_ISOLATION_FILE")),
		AllowedHosts:      SplitCSVEnv(os.Getenv("TAILMESH_ALLOWED_HOSTS")),
		AllowUsers:        SplitCSVEnv(os.Getenv("TAILMESH_ALLOW_USERS")),
	}
}

// SplitCSVEnv splits a comma-separated env var value, trimming whitespace and dropping empty items.
func SplitCSVEnv(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// RegisterFlags binds Tailmesh's configuration fields to a FlagSet, preserving
// any values already populated (for example via LoadFromEnv).
func (c *Config) RegisterFlags(fs *flag.FlagSet) {
	fs.StringVar(&c.TailscaleSocket, "tailscale-socket", c.TailscaleSocket, "Override path to tailscaled Unix socket (env: TAILSCALE_SOCKET)")
	fs.StringVar(&c.Tailnet, "tailnet", c.Tailnet, "Tailnet name or '-' for default authenticated tailnet (env: TS_TAILNET)")
	fs.StringVar(&c.PolicyFile, "policy-file", c.PolicyFile, "Optional read-only HuJSON ACL policy file (env: TAILMESH_POLICY_FILE)")
	fs.StringVar(&c.IsolationFile, "isolation-file", c.IsolationFile, "Optional read-only YAML/JSON expectedIsolation file (env: TAILMESH_ISOLATION_FILE)")
}

// HasOAuth reports whether both OAuth client credentials are configured.
func (c Config) HasOAuth() bool {
	return c.OAuthClientID != "" && c.OAuthClientSecret != ""
}

// HasCloudAuth reports whether read-only Tailscale Cloud API credentials exist.
func (c Config) HasCloudAuth() bool {
	return c.HasOAuth() || c.APIKey != ""
}

// LoadFiles reads optional configured files (currently IsolationFile).
// Missing optional paths are ignored when empty.
func (c *Config) LoadFiles() error {
	if strings.TrimSpace(c.IsolationFile) == "" {
		return nil
	}
	rules, err := LoadIsolationFile(c.IsolationFile)
	if err != nil {
		return err
	}
	c.ExpectedIsolation = rules
	return nil
}

// String redacts secrets so accidental logging never exposes credentials.
func (c Config) String() string {
	return fmt.Sprintf(
		"Config{socket:%q tailnet:%q policyFile:%q isolationFile:%q oauthConfigured:%t apiKeyConfigured:%t isolationRules:%d}",
		c.TailscaleSocket,
		c.Tailnet,
		c.PolicyFile,
		c.IsolationFile,
		c.HasOAuth(),
		c.APIKey != "",
		len(c.ExpectedIsolation),
	)
}

type isolationFileEnvelope struct {
	ExpectedIsolation []ExpectedIsolationRule `json:"expectedIsolation" yaml:"expectedIsolation"`
}

// LoadIsolationFile reads and validates a YAML or JSON expectedIsolation file.
// It accepts either a top-level list of rules or an object with an expectedIsolation key.
func LoadIsolationFile(path string) ([]ExpectedIsolationRule, error) {
	clean := filepath.Clean(strings.TrimSpace(path))
	if clean == "" || clean == "." {
		return nil, errors.New("isolation file path is empty")
	}

	f, err := os.Open(clean)
	if err != nil {
		return nil, fmt.Errorf("open isolation file: %w", err)
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, maxConfigFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read isolation file: %w", err)
	}
	if len(data) > maxConfigFileBytes {
		return nil, fmt.Errorf("isolation file exceeds %d byte limit", maxConfigFileBytes)
	}

	rules, err := parseIsolationBytes(data, strings.ToLower(filepath.Ext(clean)))
	if err != nil {
		return nil, fmt.Errorf("parse isolation file %s: %w", filepath.Base(clean), err)
	}

	if err := validateIsolationRules(rules); err != nil {
		return nil, fmt.Errorf("validate isolation file %s: %w", filepath.Base(clean), err)
	}
	return rules, nil
}

func parseIsolationBytes(data []byte, ext string) ([]ExpectedIsolationRule, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return []ExpectedIsolationRule{}, nil
	}

	isJSON := ext == ".json" || trimmed[0] == '{' || trimmed[0] == '['
	if isJSON {
		if trimmed[0] == '[' {
			var list []ExpectedIsolationRule
			if err := json.Unmarshal(trimmed, &list); err != nil {
				return nil, err
			}
			return list, nil
		}
		var env isolationFileEnvelope
		if err := json.Unmarshal(trimmed, &env); err != nil {
			return nil, err
		}
		if env.ExpectedIsolation == nil {
			return nil, errors.New("missing expectedIsolation array")
		}
		return env.ExpectedIsolation, nil
	}

	// YAML: try envelope first if mapping, otherwise list.
	var node yaml.Node
	if err := yaml.Unmarshal(trimmed, &node); err != nil {
		return nil, err
	}
	if len(node.Content) == 0 {
		return []ExpectedIsolationRule{}, nil
	}
	switch node.Content[0].Kind {
	case yaml.SequenceNode:
		var list []ExpectedIsolationRule
		if err := node.Decode(&list); err != nil {
			return nil, err
		}
		return list, nil
	case yaml.MappingNode:
		var env isolationFileEnvelope
		if err := node.Decode(&env); err != nil {
			return nil, err
		}
		if env.ExpectedIsolation == nil {
			return nil, errors.New("missing expectedIsolation list")
		}
		return env.ExpectedIsolation, nil
	default:
		return nil, errors.New("expected YAML list or mapping with expectedIsolation")
	}
}

func validateIsolationRules(rules []ExpectedIsolationRule) error {
	seen := make(map[string]struct{}, len(rules))
	for i := range rules {
		r := &rules[i]
		r.ID = strings.TrimSpace(r.ID)
		r.Name = strings.TrimSpace(r.Name)
		r.FromNodeID = strings.TrimSpace(r.FromNodeID)
		r.TargetHost = strings.TrimSpace(r.TargetHost)
		r.Expect = strings.ToLower(strings.TrimSpace(r.Expect))
		if r.Protocol == "" {
			r.Protocol = "tcp"
		} else {
			r.Protocol = strings.ToLower(strings.TrimSpace(r.Protocol))
		}

		if r.ID == "" {
			return fmt.Errorf("rule[%d]: id is required", i)
		}
		if _, dup := seen[r.ID]; dup {
			return fmt.Errorf("rule[%d]: duplicate id %q", i, r.ID)
		}
		seen[r.ID] = struct{}{}
		if r.Name == "" {
			r.Name = r.ID
		}
		if r.FromNodeID == "" {
			return fmt.Errorf("rule %q: fromNodeId is required", r.ID)
		}
		if r.TargetHost == "" {
			return fmt.Errorf("rule %q: targetHost is required", r.ID)
		}
		if r.Port < 1 || r.Port > 65535 {
			return fmt.Errorf("rule %q: port %d out of range 1..65535", r.ID, r.Port)
		}
		if r.Expect != "allowed" && r.Expect != "blocked" {
			return fmt.Errorf("rule %q: expect must be \"allowed\" or \"blocked\", got %q", r.ID, r.Expect)
		}
		if r.Protocol != "tcp" {
			return fmt.Errorf("rule %q: unsupported protocol %q (only \"tcp\" supported)", r.ID, r.Protocol)
		}
	}
	return nil
}
