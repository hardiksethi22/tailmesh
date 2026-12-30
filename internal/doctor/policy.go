package doctor

import (
	"context"

	"tailscale.com/ipn/ipnstate"
)

func runPolicyChecks(ctx context.Context, st *ipnstate.Status, opts Options, probe SysProbe) []CheckResult {
	if opts.PolicyCheck == nil {
		return []CheckResult{{
			ID:       "policy.assertions",
			Category: CategoryPolicy,
			Status:   StatusSKIP,
			Summary:  "Policy assertions skipped (no policy evaluator configured)",
		}}
	}

	start := probe.Now()
	pCtx, cancel := withSubTimeout(ctx, perCheckMaxTimeout)
	findings, err := opts.PolicyCheck(pCtx, st)
	cancel()
	elapsed := probe.Now().Sub(start)

	if err != nil {
		return []CheckResult{{
			ID:       "policy.assertions",
			Category: CategoryPolicy,
			Status:   StatusFAIL,
			Summary:  "Policy assertion evaluation failed",
			Detail:   err.Error(),
			Duration: elapsed,
		}}
	}
	if len(findings) == 0 {
		return []CheckResult{{
			ID:       "policy.assertions",
			Category: CategoryPolicy,
			Status:   StatusOK,
			Summary:  "Policy assertions passed",
			Duration: elapsed,
		}}
	}

	out := make([]CheckResult, len(findings))
	copy(out, findings)
	for i := range out {
		if out[i].Category == "" {
			out[i].Category = CategoryPolicy
		}
		if out[i].ID == "" {
			out[i].ID = "policy.assertions"
		}
		if out[i].Duration == 0 {
			out[i].Duration = elapsed
		}
	}
	return out
}
