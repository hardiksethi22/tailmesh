package main

import (
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/hardiksethi22/tailmesh/internal/brand"
	"tailscale.com/ipn/ipnstate"
)

func captureOutput(t *testing.T, fn func() int) (int, string, string) {
	t.Helper()

	origStdout := os.Stdout
	origStderr := os.Stderr

	outR, outW, err := os.Pipe()
	if err != nil {
		t.Fatalf("stdout pipe: %v", err)
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		outR.Close()
		outW.Close()
		t.Fatalf("stderr pipe: %v", err)
	}

	os.Stdout = outW
	os.Stderr = errW
	defer func() {
		os.Stdout = origStdout
		os.Stderr = origStderr
	}()

	code := fn()

	_ = outW.Close()
	_ = errW.Close()

	stdoutBytes, err := io.ReadAll(outR)
	if err != nil {
		t.Fatalf("read stdout: %v", err)
	}
	stderrBytes, err := io.ReadAll(errR)
	if err != nil {
		t.Fatalf("read stderr: %v", err)
	}
	_ = outR.Close()
	_ = errR.Close()

	return code, string(stdoutBytes), string(stderrBytes)
}

func TestRunVersionAndHelp(t *testing.T) {
	code, stdout, _ := captureOutput(t, func() int {
		return run([]string{"version"})
	})
	if code != 0 {
		t.Fatalf("version exit code = %d, want 0", code)
	}
	want := brand.BinaryName + " " + brand.Version + " (" + brand.ModulePath + ")"
	if !strings.Contains(stdout, want) {
		t.Fatalf("version output = %q, want substring %q", stdout, want)
	}

	code, _, stderr := captureOutput(t, func() int {
		return run([]string{"help"})
	})
	if code != 0 {
		t.Fatalf("help exit code = %d, want 0", code)
	}
	if !strings.Contains(stderr, "Usage:") || !strings.Contains(stderr, brand.CLIName+" serve") || !strings.Contains(stderr, brand.CLIName+" doctor") {
		t.Fatalf("help output missing expected usage text: %q", stderr)
	}
}

func TestRunNoArgsAndUnknownCommand(t *testing.T) {
	code, _, stderr := captureOutput(t, func() int {
		return run(nil)
	})
	if code != 2 {
		t.Fatalf("no-args exit code = %d, want 2", code)
	}
	if !strings.Contains(stderr, "Usage:") {
		t.Fatalf("no-args stderr missing usage: %q", stderr)
	}

	code, _, stderr = captureOutput(t, func() int {
		return run([]string{"nonexistent"})
	})
	if code != 2 {
		t.Fatalf("unknown command exit code = %d, want 2", code)
	}
	if !strings.Contains(stderr, `unknown command "nonexistent"`) {
		t.Fatalf("unknown command stderr = %q", stderr)
	}
}

func TestRunInvalidIsolationFile(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing.yaml")
	invalid := filepath.Join(dir, "invalid.yaml")
	if err := os.WriteFile(invalid, []byte("expectedIsolation:\n  - id: bad\n    port: 99999\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name string
		args []string
	}{
		{name: "serve missing isolation file", args: []string{"serve", "--isolation-file", missing}},
		{name: "serve invalid isolation file", args: []string{"serve", "--isolation-file", invalid}},
		{name: "doctor missing isolation file", args: []string{"doctor", "--isolation-file", missing}},
		{name: "doctor invalid isolation file", args: []string{"doctor", "--isolation-file", invalid}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, _, stderr := captureOutput(t, func() int {
				return run(tc.args)
			})
			if code != 2 {
				t.Fatalf("exit code = %d, want 2 (stderr=%q)", code, stderr)
			}
			if !strings.Contains(stderr, "config error:") {
				t.Fatalf("expected config error in stderr, got %q", stderr)
			}
		})
	}
}

func TestRunSubcommandHelp(t *testing.T) {
	for _, tc := range []struct {
		cmd     string
		wantStr string
	}{
		{cmd: "serve", wantStr: "Usage of serve:"},
		{cmd: "doctor", wantStr: "Usage of doctor:"},
	} {
		t.Run(tc.cmd, func(t *testing.T) {
			code, _, stderr := captureOutput(t, func() int {
				return run([]string{tc.cmd, "--help"})
			})
			// flag.FlagSet with ContinueOnError returns flag.ErrHelp, mapped to exit code 2.
			if code != 2 {
				t.Fatalf("%s --help exit code = %d, want 2", tc.cmd, code)
			}
			if !strings.Contains(stderr, tc.wantStr) {
				t.Fatalf("%s --help stderr = %q, want substring %q", tc.cmd, stderr, tc.wantStr)
			}
		})
	}
}

func TestStringSliceFlagOverridesEnv(t *testing.T) {
	f := &stringSliceFlag{values: []string{"env.example"}}
	if err := f.Set("one.example"); err != nil {
		t.Fatal(err)
	}
	if err := f.Set(" two.example "); err != nil {
		t.Fatal(err)
	}
	want := []string{"one.example", "two.example"}
	if !slices.Equal(f.values, want) {
		t.Fatalf("got %v, want %v", f.values, want)
	}
}

func TestTSNetAllowedHosts(t *testing.T) {
	st := &ipnstate.Status{
		TailscaleIPs: []netip.Addr{
			netip.MustParseAddr("100.64.0.42"),
			netip.MustParseAddr("fd7a:115c:a1e0::42"),
		},
		Self: &ipnstate.PeerStatus{
			DNSName: "tailmesh.example.ts.net.",
		},
	}
	got := tsnetAllowedHosts("tailmesh", st, []string{"tailmesh-alt.example.ts.net"})
	for _, want := range []string{
		"tailmesh",
		"tailmesh.example.ts.net",
		"tailmesh-alt.example.ts.net",
		"tailmesh-alt",
		"100.64.0.42",
		"fd7a:115c:a1e0::42",
	} {
		if !slices.Contains(got, want) {
			t.Errorf("tsnetAllowedHosts missing %q in %v", want, got)
		}
	}
}
