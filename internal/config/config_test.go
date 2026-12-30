package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadIsolationFileYAMLAndJSON(t *testing.T) {
	dir := t.TempDir()

	yamlPath := filepath.Join(dir, "iso.yaml")
	yamlContent := `expectedIsolation:
  - id: r1
    name: Block SSH
    fromNodeId: edge
    targetHost: 100.64.0.20
    port: 22
    expect: blocked
`
	if err := os.WriteFile(yamlPath, []byte(yamlContent), 0o600); err != nil {
		t.Fatal(err)
	}
	rules, err := LoadIsolationFile(yamlPath)
	if err != nil || len(rules) != 1 || rules[0].Protocol != "tcp" {
		t.Fatalf("YAML parse failed: rules=%+v err=%v", rules, err)
	}

	jsonPath := filepath.Join(dir, "iso.json")
	jsonContent := `[{"id":"r2","name":"Allow Metrics","fromNodeId":"edge","targetHost":"100.64.0.20","port":9090,"expect":"allowed"}]`
	if err := os.WriteFile(jsonPath, []byte(jsonContent), 0o600); err != nil {
		t.Fatal(err)
	}
	rules, err = LoadIsolationFile(jsonPath)
	if err != nil || len(rules) != 1 || rules[0].Expect != "allowed" {
		t.Fatalf("JSON parse failed: rules=%+v err=%v", rules, err)
	}

	cfg := Config{APIKey: "tskey-secret", OAuthClientID: "id", OAuthClientSecret: "sec"}
	if strings.Contains(cfg.String(), "tskey-secret") || strings.Contains(cfg.String(), "sec") {
		t.Fatalf("Config.String leaked secrets: %s", cfg.String())
	}
}

func TestLoadFromEnvAllowedHosts(t *testing.T) {
	t.Setenv("TAILMESH_ALLOWED_HOSTS", " tailmesh.example.com , , view.internal. ")
	t.Setenv("TAILMESH_ALLOW_USERS", " alice@example.com , tag:ops , ")
	cfg := LoadFromEnv()
	if len(cfg.AllowedHosts) != 2 || cfg.AllowedHosts[0] != "tailmesh.example.com" || cfg.AllowedHosts[1] != "view.internal." {
		t.Fatalf("unexpected AllowedHosts: %#v", cfg.AllowedHosts)
	}
	if len(cfg.AllowUsers) != 2 || cfg.AllowUsers[0] != "alice@example.com" || cfg.AllowUsers[1] != "tag:ops" {
		t.Fatalf("unexpected AllowUsers: %#v", cfg.AllowUsers)
	}
}
