package doctor

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"tailscale.com/client/local"
	"tailscale.com/ipn"
)

func runExposureChecks(ctx context.Context, client LocalClient, stErr error, probe SysProbe) ([]CheckResult, *ipn.ServeConfig) {
	start := probe.Now()
	if stErr != nil {
		return []CheckResult{{
			ID:       "exposure.funnel",
			Category: CategoryExposure,
			Status:   StatusSKIP,
			Summary:  "Serve & Funnel audit skipped (LocalAPI unavailable)",
		}}, nil
	}

	sCtx, cancel := withSubTimeout(ctx, perCheckMaxTimeout)
	cfg, err := client.GetServeConfig(sCtx)
	cancel()

	if err != nil {
		if local.IsAccessDeniedError(err) {
			return []CheckResult{{
				ID:       "exposure.funnel",
				Category: CategoryExposure,
				Status:   StatusSKIP,
				Summary:  "Access denied reading Serve config (requires operator/root privileges)",
				Detail:   err.Error(),
				Duration: probe.Now().Sub(start),
			}}, nil
		}
		return []CheckResult{{
			ID:       "exposure.funnel",
			Category: CategoryExposure,
			Status:   StatusWARN,
			Summary:  "Could not read Serve/Funnel configuration",
			Detail:   err.Error(),
			Duration: probe.Now().Sub(start),
		}}, nil
	}

	var funnelEndpoints []string
	var serveEndpoints []string
	collectServeEndpoints(cfg, "", &funnelEndpoints, &serveEndpoints)

	sort.Strings(funnelEndpoints)
	sort.Strings(serveEndpoints)

	elapsed := probe.Now().Sub(start)

	funnelRes := CheckResult{
		ID:       "exposure.funnel",
		Category: CategoryExposure,
		DocURL:   "https://tailscale.com/kb/1223/funnel",
		Duration: elapsed,
	}
	if len(funnelEndpoints) > 0 {
		funnelRes.Status = StatusWARN
		funnelRes.Summary = fmt.Sprintf("%d internet-facing Funnel endpoint(s) active", len(funnelEndpoints))
		funnelRes.Detail = strings.Join(funnelEndpoints, "\n")
		funnelRes.FixCommand = "tailscale funnel status"
	} else {
		funnelRes.Status = StatusOK
		funnelRes.Summary = "No internet-facing Funnel endpoints enabled"
	}

	serveRes := CheckResult{
		ID:       "exposure.serve",
		Category: CategoryExposure,
		DocURL:   "https://tailscale.com/kb/1242/tailscale-serve",
		Duration: elapsed,
	}
	if len(serveEndpoints) > 0 {
		serveRes.Status = StatusOK
		serveRes.Summary = fmt.Sprintf("%d tailnet-only Serve endpoint(s) configured", len(serveEndpoints))
		serveRes.Detail = strings.Join(serveEndpoints, "\n")
	} else {
		serveRes.Status = StatusOK
		serveRes.Summary = "No tailnet-only Serve endpoints configured"
	}

	return []CheckResult{funnelRes, serveRes}, cfg
}

func collectServeEndpoints(cfg *ipn.ServeConfig, suffix string, funnelOut, serveOut *[]string) {
	if cfg == nil {
		return
	}

	funnelPorts := make(map[uint16]bool)
	for hp, allowed := range cfg.AllowFunnel {
		if !allowed {
			continue
		}
		if port, err := hp.Port(); err == nil {
			funnelPorts[port] = true
		}
		if web, ok := cfg.Web[hp]; ok && web != nil && len(web.Handlers) > 0 {
			for mount := range web.Handlers {
				*funnelOut = append(*funnelOut, fmt.Sprintf("- %s%s%s", hp, normalizeMount(mount), suffix))
			}
		} else {
			*funnelOut = append(*funnelOut, fmt.Sprintf("- %s%s", hp, suffix))
		}
	}

	for hp, web := range cfg.Web {
		if cfg.AllowFunnel[hp] {
			continue
		}
		if web != nil && len(web.Handlers) > 0 {
			for mount := range web.Handlers {
				*serveOut = append(*serveOut, fmt.Sprintf("- %s%s%s", hp, normalizeMount(mount), suffix))
			}
		} else {
			*serveOut = append(*serveOut, fmt.Sprintf("- %s%s", hp, suffix))
		}
	}

	for port, tcp := range cfg.TCP {
		if tcp == nil {
			continue
		}
		if tcp.TCPForward != "" {
			entry := fmt.Sprintf("- tcp:%d -> %s%s", port, tcp.TCPForward, suffix)
			if funnelPorts[port] {
				*funnelOut = append(*funnelOut, entry)
			} else {
				*serveOut = append(*serveOut, entry)
			}
		}
	}

	for svcName, svc := range cfg.Services {
		if svc == nil {
			continue
		}
		for hp, web := range svc.Web {
			if web != nil && len(web.Handlers) > 0 {
				for mount := range web.Handlers {
					*serveOut = append(*serveOut, fmt.Sprintf("- %s (%s%s)%s", svcName, hp, normalizeMount(mount), suffix))
				}
			} else {
				*serveOut = append(*serveOut, fmt.Sprintf("- %s (%s)%s", svcName, hp, suffix))
			}
		}
		for port, tcp := range svc.TCP {
			if tcp != nil && tcp.TCPForward != "" {
				*serveOut = append(*serveOut, fmt.Sprintf("- %s (tcp:%d -> %s)%s", svcName, port, tcp.TCPForward, suffix))
			}
		}
		if svc.Tun && len(svc.Web) == 0 && len(svc.TCP) == 0 {
			*serveOut = append(*serveOut, fmt.Sprintf("- %s (tun)%s", svcName, suffix))
		}
	}

	for _, fg := range cfg.Foreground {
		collectServeEndpoints(fg, " (foreground)", funnelOut, serveOut)
	}
}

func normalizeMount(m string) string {
	if m == "" {
		return "/"
	}
	if !strings.HasPrefix(m, "/") {
		return "/" + m
	}
	return m
}
