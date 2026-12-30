package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hardiksethi22/tailmesh/internal/policy"
)

func TestRunDiffCLIExitCodesAndJSON(t *testing.T) {
	dir := t.TempDir()
	oldFile := filepath.Join(dir, "old.hujson")
	newFile := filepath.Join(dir, "new.hujson")
	tightFile := filepath.Join(dir, "tight.hujson")
	badFile := filepath.Join(dir, "bad.hujson")

	_ = os.WriteFile(oldFile, []byte(`{"acls":[{"action":"accept","src":["alice@example.com"],"dst":["tag:web:443","tag:web:8080"]}]}`), 0o600)
	_ = os.WriteFile(newFile, []byte(`{"acls":[{"action":"accept","src":["alice@example.com"],"dst":["tag:web:443","tag:db:5432"]}]}`), 0o600)
	_ = os.WriteFile(tightFile, []byte(`{"acls":[{"action":"accept","src":["alice@example.com"],"dst":["tag:web:443"]}]}`), 0o600)
	_ = os.WriteFile(badFile, []byte(`{not valid`), 0o600)

	var out, errBuf bytes.Buffer
	if code := runDiffWithWriters([]string{"--json", oldFile, newFile}, &out, &errBuf); code != 1 {
		t.Fatalf("expected exit 1 for newly opened reachability, got %d (stderr=%s)", code, errBuf.String())
	}
	var parsed policy.PolicyDiffResult
	if err := json.Unmarshal(out.Bytes(), &parsed); err != nil {
		t.Fatalf("decode JSON output: %v (%s)", err, out.String())
	}
	if parsed.Summary.NewlyOpened != 1 {
		t.Fatalf("expected 1 newly opened, got %+v", parsed.Summary)
	}

	out.Reset()
	errBuf.Reset()
	if code := runDiffWithWriters([]string{oldFile, tightFile}, &out, &errBuf); code != 0 {
		t.Fatalf("expected exit 0 for pure tightening, got %d (out=%s err=%s)", code, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "Summary:") {
		t.Fatalf("expected text summary, got %q", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := runDiffWithWriters([]string{oldFile, badFile}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 for invalid HuJSON, got %d", code)
	}

	out.Reset()
	errBuf.Reset()
	if code := runDiffWithWriters([]string{oldFile}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 for wrong arg count, got %d", code)
	}
}
