// Package tailmesh_test enforces strict dependency and mutation isolation for
// the read-only Tailmesh binary.
package tailmesh_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

var forbiddenDepPrefixes = []string{
	"golang.org/x/crypto/ssh",
	"github.com/pkg/sftp",
	"github.com/gliderlabs/ssh",
	"github.com/melbahja/goph",
	"github.com/bramvdbogaerde/go-scp",
	"github.com/docker/",
	"github.com/moby/",
	"github.com/opencontainers/",
	"github.com/containerd/",
	"github.com/fsouza/go-dockerclient",
	"tailscale.com/ssh",
}

func TestNoForbiddenSSHOrDockerDependencies(t *testing.T) {
	cmd := exec.Command("go", "list", "-deps", "./cmd/tailmesh")
	cmd.Dir = ".."
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list -deps ./cmd/tailmesh failed: %v\n%s", err, string(out))
	}
	for _, line := range strings.Split(string(out), "\n") {
		pkg := strings.TrimSpace(line)
		if pkg == "" {
			continue
		}
		for _, prefix := range forbiddenDepPrefixes {
			if pkg == prefix || strings.HasPrefix(pkg, prefix) {
				t.Errorf("forbidden privileged dependency %q entered tailmesh build graph (matched %q)", pkg, prefix)
			}
		}
	}
}

func TestNoDirectOSExecOrLocalAPIMutationsInOwnCode(t *testing.T) {
	root := ".."
	fset := token.NewFileSet()
	forbiddenSelectors := map[string]bool{
		"EditPrefs":             true,
		"SetServeConfig":        true,
		"Logout":                true,
		"ShutdownTailscaled":    true,
		"StartLoginInteractive": true,
		"PushFile":              true,
		"DeleteProfile":         true,
		"SwitchProfile":         true,
		"SetUseExitNode":        true,
	}

	for _, dir := range []string{"cmd", "internal"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return nil
			}
			// Note: tailscale.com/client/local transitively imports os/exec, so
			// we verify Tailmesh's own production code never imports os/exec directly.
			file, parseErr := parser.ParseFile(fset, p, nil, 0)
			if parseErr != nil {
				t.Errorf("parse %s: %v", p, parseErr)
				return nil
			}
			for _, imp := range file.Imports {
				impPath := strings.Trim(imp.Path.Value, `"`)
				if impPath == "os/exec" {
					t.Errorf("direct os/exec import found in %s", p)
				}
			}
			ast.Inspect(file, func(n ast.Node) bool {
				if sel, ok := n.(*ast.SelectorExpr); ok && forbiddenSelectors[sel.Sel.Name] {
					t.Errorf("forbidden mutating selector %q called in %s", sel.Sel.Name, p)
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", dir, err)
		}
	}
}
