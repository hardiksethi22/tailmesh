package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/hardiksethi22/tailmesh/internal/config"
	"github.com/hardiksethi22/tailmesh/internal/policy"
)

const maxDiffFileBytes = 2 << 20 // 2 MiB

func runDiff(args []string) int {
	return runDiffWithWriters(args, os.Stdout, os.Stderr)
}

func runDiffWithWriters(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("diff", flag.ContinueOnError)
	fs.SetOutput(stderr)
	jsonOut := fs.Bool("json", false, "Output structured JSON")
	peersPath := fs.String("peers", "", "Optional JSON file containing []policy.PeerInput for accurate tag/group resolution")
	isolationPath := fs.String("isolation", "", "Optional expectedIsolation YAML file evaluated against the new policy")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 2 {
		fmt.Fprintln(stderr, "usage: tailmesh diff [--peers peers.json] [--isolation isolation.yaml] [--json] <old.hujson> <new.hujson>")
		return 2
	}

	oldRaw, err := readBoundedFile(fs.Arg(0), maxDiffFileBytes)
	if err != nil {
		fmt.Fprintf(stderr, "read old policy: %v\n", err)
		return 2
	}
	newRaw, err := readBoundedFile(fs.Arg(1), maxDiffFileBytes)
	if err != nil {
		fmt.Fprintf(stderr, "read new policy: %v\n", err)
		return 2
	}

	oldPolicy, err := policy.ParseHuJSON(string(oldRaw))
	if err != nil {
		fmt.Fprintf(stderr, "parse old policy: %v\n", err)
		return 2
	}
	newPolicy, err := policy.ParseHuJSON(string(newRaw))
	if err != nil {
		fmt.Fprintf(stderr, "parse new policy: %v\n", err)
		return 2
	}

	var peers []policy.PeerInput
	if strings.TrimSpace(*peersPath) != "" {
		rawPeers, err := readBoundedFile(*peersPath, maxDiffFileBytes)
		if err != nil {
			fmt.Fprintf(stderr, "read peers file: %v\n", err)
			return 2
		}
		if err := json.Unmarshal(rawPeers, &peers); err != nil {
			fmt.Fprintf(stderr, "decode peers file: %v\n", err)
			return 2
		}
	}

	var isolationRules []config.ExpectedIsolationRule
	if strings.TrimSpace(*isolationPath) != "" {
		rules, err := config.LoadIsolationFile(*isolationPath)
		if err != nil {
			fmt.Fprintf(stderr, "load isolation file: %v\n", err)
			return 2
		}
		isolationRules = rules
	}

	diff := policy.DiffPolicies(oldPolicy, newPolicy, peers, isolationRules)

	if *jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(diff); err != nil {
			fmt.Fprintf(stderr, "encode json: %v\n", err)
			return 2
		}
	} else {
		writeDiffText(stdout, diff)
	}

	if diff.RequiresReview() {
		return 1
	}
	return 0
}

func readBoundedFile(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("file %q exceeds %d bytes", path, maxBytes)
	}
	return data, nil
}

func writeDiffText(w io.Writer, d policy.PolicyDiffResult) {
	fmt.Fprintf(w, "Policy diff (%s peers: %d)\n", d.PeerMode, d.PeersEvaluated)
	fmt.Fprintf(w, "Summary: +%d opened, -%d closed, %d expanded, %d narrowed, %d unverified",
		d.Summary.NewlyOpened, d.Summary.NewlyClosed, d.Summary.PortsExpanded, d.Summary.PortsNarrowed, d.Summary.Unverified)
	if len(d.IsolationChecks) > 0 {
		fmt.Fprintf(w, ", %d isolation non-passing", d.Summary.IsolationFailing)
	}
	fmt.Fprintln(w)

	for _, c := range d.Changes {
		switch c.Status {
		case policy.DiffNewlyOpened:
			fmt.Fprintf(w, "  [OPENED]     %s -> %s (%s)\n", c.SrcID, c.DstID, strings.Join(c.AddedPorts, ", "))
		case policy.DiffNewlyClosed:
			fmt.Fprintf(w, "  [CLOSED]     %s -> %s (%s)\n", c.SrcID, c.DstID, strings.Join(c.RemovedPorts, ", "))
		case policy.DiffPortsChanged:
			fmt.Fprintf(w, "  [PORTS]      %s -> %s (+[%s] -[%s])\n", c.SrcID, c.DstID, strings.Join(c.AddedPorts, ", "), strings.Join(c.RemovedPorts, ", "))
		case policy.DiffBecameUnverified:
			fmt.Fprintf(w, "  [UNVERIFIED] %s -> %s (%s)\n", c.SrcID, c.DstID, c.Detail)
		case policy.DiffDeniedFromUnverified:
			fmt.Fprintf(w, "  [CHECK]      %s -> %s (%s)\n", c.SrcID, c.DstID, c.Detail)
		}
	}

	if len(d.IsolationChecks) > 0 {
		fmt.Fprintln(w, "Isolation assertions (new policy):")
		for _, c := range d.IsolationChecks {
			fmt.Fprintf(w, "  [%s] %s (%s)\n", strings.ToUpper(c.Status), c.Name, c.Detail)
		}
	}

	for _, n := range d.Notes {
		fmt.Fprintf(w, "Note: %s\n", n)
	}
}
