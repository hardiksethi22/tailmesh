# ADR 0003: Honest `unverified` Policy Verdicts

- **Status:** Accepted
- **Date:** 2026-12-30

## Context
Tailscale policies support evolving constructs (`via`, `srcPosture`, `defaultSrcPosture`, `autogroup:admin`, `svc:*`, `cap:*`, `ipset:`, arbitrary IP protocols). A lightweight local HuJSON evaluator cannot faithfully model all of them. Guessing `allowed` creates false confidence; guessing `denied` hides real exposure.

## Decision
Give reachability cells and isolation checks an explicit `unverified` status (plus `drift` when local evaluation disagrees with compiled `PacketFilter` or `/acl/preview`). Any construct not modeled locally must degrade to `unverified` rather than `allowed` or `denied`.

## Consequences
- Users never mistake an unmodeled rule for a verified green check.
- Some valid policies show `unverified` cells until cross-checked against Tailscale's `/acl/preview` or compiled `PacketFilter`.
