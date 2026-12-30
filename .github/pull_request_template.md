## Summary

Describe what changed and why.

## Checklist

- [ ] Change stays strictly read-only (no SSH deps, Docker sockets, direct `os/exec`, or Tailscale mutation calls)
- [ ] Zero external CDN URLs introduced in `web/` or `internal/server/dist`
- [ ] `go vet ./...` and `go test -race -count=1 ./...` pass (including `internal/deps_isolation_test.go`)
- [ ] If `web/` changed: `cd web && npx tsc --noEmit && npm run build` ran and updated `internal/server/dist`
- [ ] Docs updated if CLI flags, environment variables, or behavior changed

## Privacy Check

- [ ] Screenshots, logs, and examples contain no real tailnet domains, hostnames, IPs, emails, or secrets (use Privacy Mode `P` or `tailmesh doctor --redact`).
