# Contributing to tailmesh

Thanks for your interest in contributing to **tailmesh**.

## Core Constraint: Strictly Read-Only

Every contribution must preserve tailmesh's read-only trust boundary:

- **No SSH libraries** (`golang.org/x/crypto/ssh`, `tailscale.com/ssh`, SFTP/SCP clients, etc.).
- **No Docker/container SDKs or sockets** (`github.com/docker/`, `github.com/moby/`, etc.).
- **No direct `os/exec` imports** in `cmd/` or `internal/` production code.
- **No Tailscale mutation calls** (`EditPrefs`, `SetServeConfig`, `Logout`, `ShutdownTailscaled`, `StartLoginInteractive`, `PushFile`, `DeleteProfile`, `SwitchProfile`, `SetUseExitNode`).
- **No external CDN requests** — frontend assets and fonts must remain bundled locally into `internal/server/dist` via `//go:embed`.

These invariants are enforced automatically by [internal/deps_isolation_test.go](internal/deps_isolation_test.go) and CI.

## Local Development

Prerequisites: Go (version from [go.mod](go.mod)) and Node.js 22+.

```bash
# Build embedded frontend + static binary
make build

# Run Go tests with race detector (includes isolation guards) and TypeScript typecheck
make test

# Run go vet (and golangci-lint if installed)
make lint

# Run demo server locally on http://127.0.0.1:8080
make dev
```

When modifying `web/`:

```bash
cd web
npm ci --no-audit --no-fund
npx tsc --noEmit
npm run build
```

Commit the rebuilt `internal/server/dist/` assets only when frontend code changes so `go install` continues to embed the matching UI.

## Submitting Pull Requests

1. Fork `https://github.com/hardiksethi22/tailmesh` and create a focused branch.
2. Add or update unit tests alongside your change (`go test -race -count=1 ./...`).
3. Verify docs match the code (CLI flags, environment variables, schemas, and `doctor` checks).
4. **Scrub private data:** never include real tailnet domains, hostnames, Tailscale/public IPs, emails, or credentials in code, tests, screenshots, or PR descriptions. Use Privacy Mode (`P`) or `tailmesh doctor --redact`.
5. Wait for CI (`web`, `go`, `workflow-lint`, `secret-scan`, `container`) to pass before requesting review from `@hardiksethi22`.

## Reporting Bugs or Ideas

- Use the [issue templates](.github/ISSUE_TEMPLATE/) and attach redacted `tailmesh doctor --redact` output where relevant.
- Do **not** open public issues for security vulnerabilities — see [SECURITY.md](SECURITY.md).
