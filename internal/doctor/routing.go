package doctor

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"tailscale.com/client/local"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
)

var groIfacePattern = regexp.MustCompile(`configured on ([A-Za-z0-9._-]+)`)

func runRoutingChecks(ctx context.Context, client LocalClient, st *ipnstate.Status, stErr error, prefs *ipn.Prefs, probe SysProbe) []CheckResult {
	if stErr != nil || st == nil || prefs == nil {
		return []CheckResult{{
			ID:       "routing.ip_forwarding",
			Category: CategoryRouting,
			Status:   StatusSKIP,
			Summary:  "Routing checks skipped (LocalAPI status or prefs unavailable)",
		}}
	}

	var hasExitRoute, hasSubnetRoute, hasIPv6Route bool
	var advertised []string
	for _, p := range prefs.AdvertiseRoutes {
		advertised = append(advertised, p.String())
		if p.Bits() == 0 {
			hasExitRoute = true
		} else {
			hasSubnetRoute = true
		}
		if p.Addr().Is6() {
			hasIPv6Route = true
		}
	}
	isRouter := hasExitRoute || hasSubnetRoute
	isLinux := probe.GOOS() == "linux"

	var results []CheckResult

	// 1. IP forwarding & advertised routes.
	ipStart := probe.Now()
	ipRes := CheckResult{
		ID:       "routing.ip_forwarding",
		Category: CategoryRouting,
		DocURL:   "https://tailscale.com/kb/1019/subnets#enable-ip-forwarding",
	}
	if !isRouter {
		ipRes.Status = StatusSKIP
		ipRes.Summary = "Node is not advertising subnet routes or an exit node"
	} else {
		fCtx, cancel := withSubTimeout(ctx, perCheckMaxTimeout)
		fwdErr := client.CheckIPForwarding(fCtx)
		cancel()

		v4Disabled := false
		v6Disabled := false
		if isLinux {
			if b, err := probe.ReadFile("/proc/sys/net/ipv4/ip_forward"); err == nil {
				if strings.TrimSpace(string(b)) == "0" {
					v4Disabled = true
				}
			}
			if hasIPv6Route {
				if b, err := probe.ReadFile("/proc/sys/net/ipv6/conf/all/forwarding"); err == nil {
					if strings.TrimSpace(string(b)) == "0" {
						v6Disabled = true
					}
				}
			}
		}

		if fwdErr != nil || v4Disabled || v6Disabled {
			ipRes.Status = StatusFAIL
			ipRes.Summary = "IP forwarding is not properly enabled for advertised routes"
			var reasons []string
			if fwdErr != nil {
				reasons = append(reasons, fwdErr.Error())
			}
			if v4Disabled {
				reasons = append(reasons, "/proc/sys/net/ipv4/ip_forward is 0")
			}
			if v6Disabled {
				reasons = append(reasons, "/proc/sys/net/ipv6/conf/all/forwarding is 0")
			}
			reasons = append(reasons, fmt.Sprintf("Advertised routes: %s", strings.Join(advertised, ", ")))
			ipRes.Detail = strings.Join(reasons, "\n")
			if hasIPv6Route {
				ipRes.FixCommand = "printf 'net.ipv4.ip_forward = 1\\nnet.ipv6.conf.all.forwarding = 1\\n' | sudo tee /etc/sysctl.d/99-tailscale.conf && sudo sysctl -p /etc/sysctl.d/99-tailscale.conf"
			} else {
				ipRes.FixCommand = "echo 'net.ipv4.ip_forward = 1' | sudo tee -a /etc/sysctl.d/99-tailscale.conf && sudo sysctl -p /etc/sysctl.d/99-tailscale.conf"
			}
		} else {
			ipRes.Status = StatusOK
			ipRes.Summary = fmt.Sprintf("IP forwarding enabled for advertised routes (%s)", strings.Join(advertised, ", "))
		}
	}
	ipRes.Duration = probe.Now().Sub(ipStart)
	results = append(results, ipRes)

	// 2. Linux UDP GRO forwarding throughput check.
	groStart := probe.Now()
	groRes := CheckResult{
		ID:       "routing.udp_gro",
		Category: CategoryRouting,
		DocURL:   "https://tailscale.com/kb/1320/performance-best-practices#linux-optimizations-for-subnet-routers-and-exit-nodes",
	}
	switch {
	case !isLinux:
		groRes.Status = StatusSKIP
		groRes.Summary = fmt.Sprintf("UDP GRO forwarding check skipped on %s", probe.GOOS())
	case !isRouter:
		groRes.Status = StatusSKIP
		groRes.Summary = "UDP GRO forwarding check skipped (not a subnet router or exit node)"
	default:
		gCtx, cancel := withSubTimeout(ctx, perCheckMaxTimeout)
		groErr := client.CheckUDPGROForwarding(gCtx)
		cancel()
		switch {
		case groErr == nil:
			groRes.Status = StatusOK
			groRes.Summary = "UDP GRO forwarding is optimally configured"
		case local.IsAccessDeniedError(groErr):
			groRes.Status = StatusSKIP
			groRes.Summary = "Access denied checking UDP GRO forwarding (requires elevated privileges)"
			groRes.Detail = groErr.Error()
		default:
			iface := parseGROInterface(groErr.Error())
			groRes.Status = StatusWARN
			groRes.Summary = fmt.Sprintf("UDP GRO forwarding is suboptimally configured on %s", iface)
			groRes.Detail = groErr.Error()
			groRes.FixCommand = fmt.Sprintf("sudo ethtool -K %s rx-udp-gro-forwarding on rx-gro-list off", iface)
		}
	}
	groRes.Duration = probe.Now().Sub(groStart)
	results = append(results, groRes)

	// 3. Linux --accept-routes pitfall check.
	arStart := probe.Now()
	arRes := CheckResult{
		ID:       "routing.accept_routes",
		Category: CategoryRouting,
		DocURL:   "https://tailscale.com/kb/1019/subnets",
	}
	switch {
	case !isLinux:
		arRes.Status = StatusSKIP
		arRes.Summary = fmt.Sprintf("Linux --accept-routes pitfall check skipped on %s", probe.GOOS())
	case prefs.RouteAll:
		arRes.Status = StatusWARN
		arRes.Summary = "--accept-routes is enabled on Linux (watch for LAN/Docker subnet conflicts)"
		detail := "Accepted Tailscale routes can shadow local LAN subnets or Docker bridge networks on Linux hosts."
		if isRouter {
			detail += " This host also advertises routes, increasing asymmetric routing risk."
		}
		arRes.Detail = detail
		arRes.FixCommand = "tailscale set --accept-routes=false  # if this host does not need remote subnet routes"
	default:
		arRes.Status = StatusOK
		arRes.Summary = "--accept-routes is disabled on this Linux host"
	}
	arRes.Duration = probe.Now().Sub(arStart)
	results = append(results, arRes)

	// 4. Exit node health.
	exStart := probe.Now()
	exRes := CheckResult{
		ID:       "routing.exit_node",
		Category: CategoryRouting,
		DocURL:   "https://tailscale.com/kb/1103/exit-nodes",
	}
	configuredExit := prefs.ExitNodeID != "" || prefs.ExitNodeIP.IsValid() || prefs.AutoExitNode != ""
	switch {
	case configuredExit || st.ExitNodeStatus != nil:
		if st.ExitNodeStatus == nil {
			exRes.Status = StatusFAIL
			exRes.Summary = "Exit node is configured but inactive (traffic may be blackholed)"
			exRes.FixCommand = "tailscale set --exit-node="
		} else if !st.ExitNodeStatus.Online {
			exRes.Status = StatusFAIL
			exRes.Summary = fmt.Sprintf("Selected exit node (%s) is offline (traffic may be blackholed)", st.ExitNodeStatus.ID)
			exRes.FixCommand = "tailscale set --exit-node="
		} else {
			exRes.Status = StatusOK
			exRes.Summary = fmt.Sprintf("Exit node %s is online", st.ExitNodeStatus.ID)
			exRes.Detail = fmt.Sprintf("Allow LAN access: %v", prefs.ExitNodeAllowLANAccess)
		}
	case hasExitRoute:
		exRes.Status = StatusOK
		exRes.Summary = "This node advertises itself as an exit node"
	default:
		exRes.Status = StatusSKIP
		exRes.Summary = "No exit node selected or advertised"
	}
	exRes.Duration = probe.Now().Sub(exStart)
	results = append(results, exRes)

	return results
}

func parseGROInterface(errMsg string) string {
	if m := groIfacePattern.FindStringSubmatch(errMsg); len(m) == 2 {
		return m[1]
	}
	return "<iface>"
}
