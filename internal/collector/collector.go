package collector

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/hardiksethi22/tailmesh/internal/cloudapi"
	"github.com/hardiksethi22/tailmesh/internal/config"
	"github.com/hardiksethi22/tailmesh/internal/localapi"
	"github.com/hardiksethi22/tailmesh/internal/policy"
	"tailscale.com/ipn/ipnstate"
)

const (
	defaultSnapshotCacheTTL = 1500 * time.Millisecond
	defaultCollectTimeout   = 30 * time.Second
	maxPolicyFileBytes      = 2 << 20 // 2 MiB
	maxPreviewQueries       = 5
)

type collectFlight struct {
	done chan struct{}
	snap TailmeshSnapshot
	err  error
}

// Collector gathers live read-only Tailmesh snapshots from LocalAPI and optional Cloud API.
type Collector struct {
	local    localapi.Client
	cloud    *cloudapi.Client
	cfg      config.Config
	pinger   *Pinger
	cacheTTL time.Duration
	now      func() time.Time

	cacheMu      sync.Mutex
	cachedSnap   *TailmeshSnapshot
	cachedUntil  time.Time
	normalFlight *collectFlight
	forceFlight  *collectFlight
}

// New constructs a read-only Collector. cloud may be nil when Cloud API credentials are absent.
func New(local localapi.Client, cloud *cloudapi.Client, cfg config.Config) *Collector {
	return &Collector{
		local:    local,
		cloud:    cloud,
		cfg:      cfg,
		pinger:   NewPinger(local),
		cacheTTL: defaultSnapshotCacheTTL,
		now:      time.Now,
	}
}

// InvalidateCache drops any cached snapshot so the next Collect refreshes immediately.
func (c *Collector) InvalidateCache() {
	c.cacheMu.Lock()
	c.cachedSnap = nil
	c.cachedUntil = time.Time{}
	c.cacheMu.Unlock()
}

// Ping validates targetIP against known tailnet peers and executes a rate-limited disco ping.
func (c *Collector) Ping(ctx context.Context, targetIP string) (TailmeshPingResult, error) {
	snap, err := c.Collect(ctx, false)
	if err != nil {
		return TailmeshPingResult{}, err
	}
	allowed := make(map[string]bool, len(snap.Peers)*2)
	for _, peer := range snap.Peers {
		if ip := strings.TrimSpace(peer.TailscaleIP); ip != "" {
			allowed[ip] = true
		}
		for _, ip := range peer.TailscaleIPs {
			if t := strings.TrimSpace(ip); t != "" {
				allowed[t] = true
			}
		}
	}
	return c.pinger.Ping(ctx, targetIP, allowed)
}

// Collect returns a read-only TailmeshSnapshot from LocalAPI and/or Cloud API.
// Concurrent cache misses (and concurrent force refreshes) coalesce onto a single collection.
func (c *Collector) Collect(ctx context.Context, forceRefresh bool) (TailmeshSnapshot, error) {
	now := c.now()
	c.cacheMu.Lock()
	if !forceRefresh && c.cachedSnap != nil && now.Before(c.cachedUntil) {
		snap := *c.cachedSnap
		c.cacheMu.Unlock()
		return snap, nil
	}
	var existing *collectFlight
	if forceRefresh {
		existing = c.forceFlight
	} else {
		existing = c.normalFlight
	}
	if existing != nil {
		c.cacheMu.Unlock()
		select {
		case <-existing.done:
			return existing.snap, existing.err
		case <-ctx.Done():
			return TailmeshSnapshot{}, ctx.Err()
		}
	}
	flight := &collectFlight{done: make(chan struct{})}
	if forceRefresh {
		c.forceFlight = flight
	} else {
		c.normalFlight = flight
	}
	c.cacheMu.Unlock()

	go func() {
		fetchCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), defaultCollectTimeout)
		defer cancel()
		snap, err := c.collectLive(fetchCtx)

		c.cacheMu.Lock()
		flight.snap = snap
		flight.err = err
		if forceRefresh && c.forceFlight == flight {
			c.forceFlight = nil
		} else if !forceRefresh && c.normalFlight == flight {
			c.normalFlight = nil
		}
		close(flight.done)
		c.cacheMu.Unlock()
	}()

	select {
	case <-flight.done:
		return flight.snap, flight.err
	case <-ctx.Done():
		return TailmeshSnapshot{}, ctx.Err()
	}
}

func (c *Collector) collectLive(ctx context.Context) (TailmeshSnapshot, error) {
	now := c.now()

	var warnings []string
	var status *ipnstate.Status
	var localErr error
	hasLocal := false

	if c.local != nil {
		status, localErr = c.local.Status(ctx)
		if localErr != nil {
			warnings = append(warnings, "LocalAPI status unavailable: "+localErr.Error())
		} else if status != nil {
			hasLocal = true
		}
	}

	var cloudDevices []cloudapi.Device
	var cloudACL string
	var cloudServices []cloudapi.Service
	hasCloud := false
	if c.cloud != nil && c.cloud.Configured() {
		devs, err := c.cloud.ListDevices(ctx)
		if err != nil {
			warnings = append(warnings, "Cloud API devices unavailable: "+err.Error())
		} else {
			cloudDevices = devs
			hasCloud = true
		}
		if svcs, err := c.cloud.ListServices(ctx); err == nil {
			cloudServices = svcs
		}
	}

	if !hasLocal && !hasCloud {
		if localErr != nil {
			return TailmeshSnapshot{}, fmt.Errorf("collector: no live tailscale source available: %w", localErr)
		}
		return TailmeshSnapshot{}, errors.New("collector: no live tailscale source available")
	}

	source := "local-api"
	switch {
	case hasLocal && hasCloud:
		source = "local-api+cloud-api"
	case hasCloud:
		source = "cloud-api"
	}

	tailnetName := c.cfg.Tailnet
	if tailnetName == "-" {
		tailnetName = ""
	}
	if hasLocal && status.CurrentTailnet != nil {
		if status.CurrentTailnet.MagicDNSSuffix != "" {
			tailnetName = status.CurrentTailnet.MagicDNSSuffix
		} else if tailnetName == "" && status.CurrentTailnet.Name != "" {
			tailnetName = status.CurrentTailnet.Name
		}
	}

	peers := mergePeers(status, cloudDevices, tailnetName)
	var selfPeerIdx = -1
	for i := range peers {
		if peers[i].ConnectionType == "self" {
			selfPeerIdx = i
			break
		}
	}

	var exposures []TailmeshExposure
	var services []TailmeshService
	compiledFilters := make(map[string]policy.CompiledNodePacketFilter)

	if hasLocal {
		if serveCfg, err := c.local.GetServeConfig(ctx); err == nil && serveCfg != nil {
			peerID, peerName := "self", "self"
			if selfPeerIdx >= 0 {
				peerID = peers[selfPeerIdx].ID
				peerName = peers[selfPeerIdx].HostName
			}
			exposures = ParseServeConfig(serveCfg, peerID, peerName)
			if selfPeerIdx >= 0 {
				peers[selfPeerIdx].Exposures = exposures
			}
		} else if err != nil {
			warnings = append(warnings, "LocalAPI serve config unavailable: "+err.Error())
		}

		if localSvcs, err := c.local.GetServices(ctx); err == nil && len(localSvcs) > 0 {
			services = ServicesFromLocalAPI(localSvcs)
			if selfPeerIdx >= 0 {
				peers[selfPeerIdx].Services = services
			}
		}

		if pfRules, err := c.local.DebugPacketFilterRules(ctx); err == nil && selfPeerIdx >= 0 {
			self := peers[selfPeerIdx]
			pf := policy.CompiledNodePacketFilter{
				NodeID:      self.NodeID,
				SelfIPs:     append([]string(nil), self.TailscaleIPs...),
				Rules:       pfRules,
				CollectedAt: now.UTC().Format(time.RFC3339),
			}
			if self.NodeID != "" {
				compiledFilters[self.NodeID] = pf
			}
			compiledFilters[self.ID] = pf
			for _, ip := range self.TailscaleIPs {
				compiledFilters[ip] = pf
			}
		}
	}

	if exposures == nil {
		exposures = []TailmeshExposure{}
	}
	if len(cloudServices) > 0 {
		seenSvc := make(map[string]bool, len(services))
		for _, s := range services {
			seenSvc[s.Name] = true
		}
		for _, cs := range cloudServices {
			if seenSvc[cs.Name] {
				continue
			}
			services = append(services, TailmeshService{
				Name:        cs.Name,
				DisplayName: cs.DisplayName,
				Addrs:       append([]string(nil), cs.Addrs...),
				Ports:       append([]string(nil), cs.Ports...),
			})
		}
	}

	var parsedPolicy *policy.ParsedPolicy
	policySource := policy.SourceNone
	policyErr := ""

	if strings.TrimSpace(c.cfg.PolicyFile) != "" {
		policySource = policy.SourceLocalFile
		raw, err := readBoundedFile(c.cfg.PolicyFile, maxPolicyFileBytes)
		if err != nil {
			policyErr = err.Error()
			warnings = append(warnings, "Policy file load error: "+policyErr)
		} else {
			parsed, err := policy.ParseHuJSON(raw)
			if err != nil {
				policyErr = err.Error()
				warnings = append(warnings, "Policy file parse error: "+policyErr)
			} else {
				parsedPolicy = parsed
			}
		}
	} else if c.cloud != nil && c.cloud.Configured() {
		raw, err := c.cloud.GetACL(ctx)
		if err != nil {
			warnings = append(warnings, "Cloud API ACL unavailable: "+err.Error())
		} else {
			cloudACL = raw
			policySource = policy.SourceTailscaleAPI
			parsed, err := policy.ParseHuJSON(raw)
			if err != nil {
				policyErr = err.Error()
				warnings = append(warnings, "Cloud API ACL parse error: "+policyErr)
			} else {
				parsedPolicy = parsed
			}
		}
	}

	subnetZones := make([]TailmeshSubnetZone, 0)
	for _, p := range peers {
		for _, cidr := range p.AdvertisedRoutes {
			subnetZones = append(subnetZones, TailmeshSubnetZone{
				ID:           fmt.Sprintf("subnet:%s:%s", p.ID, cidr),
				CIDR:         cidr,
				RouterPeerID: p.ID,
				RouterNodeID: p.NodeID,
				RouterName:   p.HostName,
				Approved:     slices.Contains(p.ApprovedRoutes, cidr),
			})
		}
	}

	peerInputs := toPeerInputs(peers)
	zoneInputs := toSubnetZoneInputs(subnetZones)
	eval := policy.Evaluate(parsedPolicy, policySource, peerInputs, policy.EvaluateOptions{
		SubnetZones:     zoneInputs,
		CompiledFilters: compiledFilters,
	})
	if policyErr != "" {
		eval.PolicySummary.Error = policyErr
	}

	// Best-effort bounded read-only /acl/preview reconciliation when Cloud API + policy exist.
	if c.cloud != nil && c.cloud.Configured() && parsedPolicy != nil {
		rawHuJSON := parsedPolicy.RawHuJSON
		if rawHuJSON == "" {
			rawHuJSON = cloudACL
		}
		previews := c.collectBoundedPreviews(ctx, rawHuJSON, peers)
		if len(previews) > 0 {
			policy.ReconcileACLPreview(eval, parsedPolicy, peerInputs, previews)
		}
	}

	isolationChecks := policy.EvaluateIsolationChecks(c.cfg.ExpectedIsolation, eval, peerInputs, zoneInputs, now)
	applySubnetAccess(subnetZones, eval.SubnetAccess)

	edges := buildSnapshotEdges(eval, peers, subnetZones, isolationChecks, parsedPolicy != nil || len(compiledFilters) > 0)

	var selfPtr *TailmeshPeer
	if selfPeerIdx >= 0 {
		s := peers[selfPeerIdx]
		selfPtr = &s
	}

	snap := TailmeshSnapshot{
		Self:        selfPtr,
		Peers:       peers,
		SubnetZones: subnetZones,
		Edges:       edges,
		Exposures:   exposures,
		Services:    services,
		PolicySummary: eval.PolicySummary,
		ReachabilityMatrix: TailmeshReachabilityMatrix{
			PeerIDs: eval.PeerIDs,
			Cells:   eval.Cells,
		},
		IsolationChecks: isolationChecks,
		CollectedAt:     now.UTC().Format(time.RFC3339),
		Source:          source,
		TailnetName:     tailnetName,
		Warnings:        warnings,
	}

	c.cacheMu.Lock()
	snapCopy := snap
	c.cachedSnap = &snapCopy
	c.cachedUntil = c.now().Add(c.cacheTTL)
	c.cacheMu.Unlock()
	return snap, nil
}

func (c *Collector) collectBoundedPreviews(ctx context.Context, rawHuJSON string, peers []TailmeshPeer) []policy.ACLPreviewResult {
	if rawHuJSON == "" || c.cloud == nil {
		return nil
	}
	var out []policy.ACLPreviewResult
	queried := 0
	seenUsers := make(map[string]bool)
	for _, p := range peers {
		if queried >= maxPreviewQueries {
			break
		}
		if len(p.Tags) > 0 || p.UserLogin == "" || seenUsers[p.UserLogin] {
			continue
		}
		seenUsers[p.UserLogin] = true
		queried++
		res, err := c.cloud.PreviewACL(ctx, rawHuJSON, cloudapi.PreviewTypeUser, p.UserLogin)
		if err != nil || res == nil {
			continue
		}
		matches := make([]policy.ACLPreviewMatch, len(res.Matches))
		for i, m := range res.Matches {
			matches[i] = policy.ACLPreviewMatch{
				Users:      m.Users,
				Ports:      m.Ports,
				LineNumber: m.LineNumber,
			}
		}
		out = append(out, policy.ACLPreviewResult{
			Type:       res.Type,
			PreviewFor: res.PreviewFor,
			Matches:    matches,
			Postures:   res.Postures,
		})
	}
	return out
}

// DeterminePeerZone assigns admin, cloud-edge, or homeserver from tags and routes.
func DeterminePeerZone(tags, approvedRoutes, advertisedRoutes []string) string {
	if len(approvedRoutes) > 0 || len(advertisedRoutes) > 0 {
		return "homeserver"
	}
	for _, t := range tags {
		low := strings.ToLower(t)
		if strings.Contains(low, "home") || strings.Contains(low, "nas") || strings.Contains(low, "vault") || strings.Contains(low, "storage") || strings.Contains(low, "router") {
			return "homeserver"
		}
	}
	for _, t := range tags {
		low := strings.ToLower(t)
		if strings.Contains(low, "cloud") || strings.Contains(low, "edge") || strings.Contains(low, "server") || strings.Contains(low, "oci") || strings.Contains(low, "vps") {
			return "cloud-edge"
		}
	}
	return "admin"
}

func mergePeers(status *ipnstate.Status, cloudDevices []cloudapi.Device, tailnetName string) []TailmeshPeer {
	seenIDs := make(map[string]int)
	peers := make([]TailmeshPeer, 0)
	cloudByIP := make(map[string]cloudapi.Device, len(cloudDevices)*2)
	cloudByNodeID := make(map[string]cloudapi.Device, len(cloudDevices))
	matchedCloud := make(map[string]bool, len(cloudDevices))

	for _, d := range cloudDevices {
		if d.ID != "" {
			cloudByNodeID[d.ID] = d
		}
		if d.NodeID != "" {
			cloudByNodeID[d.NodeID] = d
		}
		for _, addr := range d.Addresses {
			cloudByIP[stripCIDR(addr)] = d
		}
	}

	buildID := func(base string) string {
		clean := sanitizePeerID(base)
		if _, exists := seenIDs[clean]; !exists {
			seenIDs[clean] = 1
			return clean
		}
		idx := 2
		for {
			cand := fmt.Sprintf("%s-%d", clean, idx)
			if _, exists := seenIDs[cand]; !exists {
				seenIDs[cand] = 1
				return cand
			}
			idx++
		}
	}

	addLocalPeer := func(ps *ipnstate.PeerStatus, isSelf bool) {
		if ps == nil {
			return
		}
		ips := make([]string, 0, len(ps.TailscaleIPs))
		for _, addr := range ps.TailscaleIPs {
			ips = append(ips, addr.String())
		}
		primaryIP := ""
		for _, ip := range ips {
			if a, err := netip.ParseAddr(ip); err == nil && a.Is4() {
				primaryIP = ip
				break
			}
		}
		if primaryIP == "" && len(ips) > 0 {
			primaryIP = ips[0]
		}

		var tags []string
		if ps.Tags != nil {
			tags = viewSliceStrings(ps.Tags)
		}
		approvedRoutes := make([]string, 0)
		if ps.PrimaryRoutes != nil {
			for i := range ps.PrimaryRoutes.Len() {
				p := ps.PrimaryRoutes.At(i)
				if p.IsValid() && p.Bits() > 0 {
					approvedRoutes = append(approvedRoutes, p.String())
				}
			}
		}
		advertisedRoutes := make([]string, 0)
		if ps.AllowedIPs != nil {
			for i := range ps.AllowedIPs.Len() {
				p := ps.AllowedIPs.At(i)
				if !p.IsValid() || p.Bits() == 0 {
					continue
				}
				if p.IsSingleIP() && slices.Contains(ips, p.Addr().String()) {
					continue
				}
				advertisedRoutes = append(advertisedRoutes, p.String())
			}
		}

		var cd *cloudapi.Device
		if d, ok := cloudByNodeID[string(ps.ID)]; ok {
			copyD := d
			cd = &copyD
		} else {
			for _, ip := range ips {
				if d, ok := cloudByIP[ip]; ok {
					copyD := d
					cd = &copyD
					break
				}
			}
		}

		userLogin := ""
		if status != nil && status.User != nil {
			if prof, ok := status.User[ps.UserID]; ok && prof.LoginName != "tagged-devices" {
				userLogin = prof.LoginName
			}
		}
		var expiryDisabled *bool
		keyExpiry := ""
		if ps.KeyExpiry != nil && !ps.KeyExpiry.IsZero() {
			keyExpiry = ps.KeyExpiry.UTC().Format(time.RFC3339)
		}
		if cd != nil {
			matchedCloud[cd.ID] = true
			if userLogin == "" && cd.User != "tagged-devices" {
				userLogin = cd.User
			}
			if len(tags) == 0 && len(cd.Tags) > 0 {
				tags = append([]string(nil), cd.Tags...)
			}
			if len(cd.AdvertisedRoutes) > 0 {
				advertisedRoutes = mergeUniqueStrings(advertisedRoutes, filterNonExitRoutes(cd.AdvertisedRoutes))
			}
			if len(cd.EnabledRoutes) > 0 {
				approvedRoutes = mergeUniqueStrings(approvedRoutes, filterNonExitRoutes(cd.EnabledRoutes))
			}
			v := cd.KeyExpiryDisabled
			expiryDisabled = &v
			if keyExpiry == "" && cd.Expires != "" {
				keyExpiry = cd.Expires
			}
		}

		hostName := ps.HostName
		dnsName := strings.TrimSuffix(ps.DNSName, ".")
		if (hostName == "" || strings.EqualFold(hostName, "localhost")) && dnsName != "" {
			hostName = strings.SplitN(dnsName, ".", 2)[0]
		}
		if dnsName == "" && hostName != "" && tailnetName != "" {
			dnsName = hostName + "." + tailnetName
		}

		connType := "offline"
		switch {
		case isSelf:
			connType = "self"
		case !ps.Online:
			connType = "offline"
		case ps.CurAddr != "":
			connType = "direct"
		case ps.Relay != "":
			connType = "derp"
		default:
			connType = "direct"
		}

		active := ps.Active
		tx, rx := ps.TxBytes, ps.RxBytes
		lastSeen := ""
		if !ps.LastSeen.IsZero() {
			lastSeen = ps.LastSeen.UTC().Format(time.RFC3339)
		}
		nodeID := string(ps.ID)
		peerID := buildID(firstNonEmpty(hostName, nodeID, primaryIP))

		peers = append(peers, TailmeshPeer{
			ID:               peerID,
			NodeID:           nodeID,
			HostName:         firstNonEmpty(hostName, primaryIP, peerID),
			DNSName:          dnsName,
			TailscaleIP:      primaryIP,
			TailscaleIPs:     ips,
			OS:               firstNonEmpty(ps.OS, "linux"),
			ConnectionType:   connType,
			Relay:            ps.Relay,
			CurAddr:          ps.CurAddr,
			Tags:             nonNilSlice(tags),
			UserLogin:        userLogin,
			ExpiryDisabled:   expiryDisabled,
			KeyExpiry:        keyExpiry,
			AdvertisedRoutes: nonNilSlice(advertisedRoutes),
			ApprovedRoutes:   nonNilSlice(approvedRoutes),
			ExitNode:         ps.ExitNode,
			ExitNodeOption:   ps.ExitNodeOption,
			TxBytes:          &tx,
			RxBytes:          &rx,
			Online:           ps.Online || isSelf,
			Active:           &active,
			LastSeen:         lastSeen,
			Zone:             DeterminePeerZone(tags, approvedRoutes, advertisedRoutes),
		})
	}

	if status != nil {
		if status.Self != nil {
			addLocalPeer(status.Self, true)
		}
		keys := make([]string, 0, len(status.Peer))
		byKey := make(map[string]*ipnstate.PeerStatus, len(status.Peer))
		for k, ps := range status.Peer {
			ks := k.String()
			keys = append(keys, ks)
			byKey[ks] = ps
		}
		slices.Sort(keys)
		for _, k := range keys {
			addLocalPeer(byKey[k], false)
		}
	}

	// Add peers known only from Cloud API.
	for _, cd := range cloudDevices {
		if matchedCloud[cd.ID] {
			continue
		}
		ips := make([]string, 0, len(cd.Addresses))
		primaryIP := ""
		for _, a := range cd.Addresses {
			clean := stripCIDR(a)
			ips = append(ips, clean)
			if primaryIP == "" {
				if addr, err := netip.ParseAddr(clean); err == nil && addr.Is4() {
					primaryIP = clean
				}
			}
		}
		if primaryIP == "" && len(ips) > 0 {
			primaryIP = ips[0]
		}
		online := cd.ConnectedToControl || cd.Online
		connType := "offline"
		if online {
			connType = "direct"
		}
		userLogin := cd.User
		if userLogin == "tagged-devices" {
			userLogin = ""
		}
		adv := filterNonExitRoutes(cd.AdvertisedRoutes)
		app := filterNonExitRoutes(cd.EnabledRoutes)
		expDis := cd.KeyExpiryDisabled
		active := cd.Active
		hostName := firstNonEmpty(cd.Hostname, strings.SplitN(cd.Name, ".", 2)[0], primaryIP)
		peerID := buildID(firstNonEmpty(hostName, cd.ID, primaryIP))

		peers = append(peers, TailmeshPeer{
			ID:               peerID,
			NodeID:           firstNonEmpty(cd.ID, cd.NodeID),
			HostName:         hostName,
			DNSName:          strings.TrimSuffix(cd.Name, "."),
			TailscaleIP:      primaryIP,
			TailscaleIPs:     ips,
			OS:               firstNonEmpty(cd.OS, "linux"),
			ConnectionType:   connType,
			Tags:             nonNilSlice(cd.Tags),
			UserLogin:        userLogin,
			ExpiryDisabled:   &expDis,
			KeyExpiry:        cd.Expires,
			AdvertisedRoutes: nonNilSlice(adv),
			ApprovedRoutes:   nonNilSlice(app),
			Online:           online,
			Active:           &active,
			LastSeen:         cd.LastSeen,
			Zone:             DeterminePeerZone(cd.Tags, app, adv),
		})
	}

	return peers
}

func toPeerInputs(peers []TailmeshPeer) []policy.PeerInput {
	out := make([]policy.PeerInput, len(peers))
	for i, p := range peers {
		out[i] = policy.PeerInput{
			ID:             p.ID,
			NodeID:         p.NodeID,
			HostName:       p.HostName,
			TailscaleIP:    p.TailscaleIP,
			TailscaleIPs:   p.TailscaleIPs,
			Tags:           p.Tags,
			UserLogin:      p.UserLogin,
			ConnectionType: p.ConnectionType,
			LatencyMs:      p.LatencyMs,
			Relay:          p.Relay,
		}
	}
	return out
}

func toSubnetZoneInputs(zones []TailmeshSubnetZone) []policy.SubnetZoneInput {
	out := make([]policy.SubnetZoneInput, len(zones))
	for i, z := range zones {
		out[i] = policy.SubnetZoneInput{
			ID:           z.ID,
			CIDR:         z.CIDR,
			RouterPeerID: z.RouterPeerID,
			Approved:     z.Approved,
		}
	}
	return out
}

func applySubnetAccess(zones []TailmeshSubnetZone, access map[string]policy.SubnetAccessResult) {
	for i := range zones {
		if sa, ok := access[zones[i].ID]; ok {
			zones[i].ReachableFromPeers = sa.ReachableFromPeers
			zones[i].AccessByPeer = sa.AccessByPeer
		}
	}
}

func buildSnapshotEdges(
	eval *policy.EvaluationResult,
	peers []TailmeshPeer,
	subnetZones []TailmeshSubnetZone,
	isolationChecks []TailmeshIsolationSummary,
	hasPolicyOrPF bool,
) []TailmeshEdge {
	edges := make([]TailmeshEdge, 0, len(eval.PolicyEdges)+len(subnetZones)+len(isolationChecks))
	for _, pe := range eval.PolicyEdges {
		fa := pe.FullAccess
		edges = append(edges, TailmeshEdge{
			ID:                     pe.ID,
			SourcePeerID:           pe.SourcePeerID,
			TargetPeerID:           pe.TargetPeerID,
			Kind:                   "policy",
			ConnectionType:         pe.ConnectionType,
			Ports:                  pe.Ports,
			RuleType:               pe.RuleType,
			FullAccess:             &fa,
			Allowed:                pe.Allowed,
			Conditional:            pe.Conditional,
			VerifiedByPacketFilter: pe.VerifiedByPacketFilter,
			Verification:           pe.Verification,
			Via:                    pe.Via,
			Drift:                  pe.Drift,
			LatencyMs:              pe.LatencyMs,
			Relay:                  pe.Relay,
			Label:                  pe.Label,
		})
	}

	if !hasPolicyOrPF && len(peers) > 0 {
		anchor := peers[0]
		for _, p := range peers {
			if p.ConnectionType == "self" {
				anchor = p
				break
			}
		}
		for _, peer := range peers {
			if peer.ID == anchor.ID || !peer.Online {
				continue
			}
			label := "Direct"
			if peer.ConnectionType == "derp" {
				label = "DERP"
				if peer.Relay != "" {
					label += ":" + peer.Relay
				}
			}
			if peer.LatencyMs != nil {
				label += fmt.Sprintf(" · %.1fms", *peer.LatencyMs)
			}
			edges = append(edges, TailmeshEdge{
				ID:             fmt.Sprintf("transport:%s->%s", anchor.ID, peer.ID),
				SourcePeerID:   anchor.ID,
				TargetPeerID:   peer.ID,
				Kind:           "transport",
				ConnectionType: peer.ConnectionType,
				Ports:          []string{"*"},
				Allowed:        true,
				LatencyMs:      peer.LatencyMs,
				Relay:          peer.Relay,
				Label:          label,
			})
		}
	}

	for _, zone := range subnetZones {
		label := "Pending " + zone.CIDR
		if zone.Approved {
			label = "Subnet " + zone.CIDR
		}
		edges = append(edges, TailmeshEdge{
			ID:             fmt.Sprintf("subnet:%s->%s", zone.RouterPeerID, zone.ID),
			SourcePeerID:   zone.RouterPeerID,
			TargetPeerID:   zone.ID,
			Kind:           "subnet",
			ConnectionType: "direct",
			Ports:          []string{"*"},
			Allowed:        zone.Approved,
			Label:          label,
		})
	}

	for _, iso := range isolationChecks {
		var fromID, targetID string
		for _, p := range peers {
			if p.NodeID == iso.FromNodeID || p.ID == iso.FromNodeID {
				fromID = p.ID
			}
			if p.TailscaleIP == iso.TargetHost || slices.Contains(p.TailscaleIPs, iso.TargetHost) {
				targetID = p.ID
			}
		}
		if targetID == "" {
			for _, z := range subnetZones {
				if policy.IPInCIDR(iso.TargetHost, z.CIDR) {
					targetID = z.ID
					break
				}
			}
		}
		if fromID == "" || targetID == "" {
			continue
		}
		kind := "isolation-allowed"
		prefix := "Allowed"
		if iso.Expect == "blocked" {
			kind = "isolation-blocked"
			prefix = "Blocked"
		}
		desc := iso.Description
		if desc == "" {
			desc = iso.Name
		}
		edges = append(edges, TailmeshEdge{
			ID:              "iso:" + iso.ID,
			SourcePeerID:    fromID,
			TargetPeerID:    targetID,
			Kind:            kind,
			Ports:           []string{fmt.Sprintf("%d", iso.Port)},
			RuleType:        "isolation",
			Allowed:         iso.Expect == "allowed",
			IsolationRuleID: iso.ID,
			IsolationStatus: iso.Status,
			Label:           fmt.Sprintf("%s: :%d", prefix, iso.Port),
			Description:     desc,
		})
	}

	return edges
}

func readBoundedFile(path string, maxBytes int64) (string, error) {
	f, err := os.Open(strings.TrimSpace(path))
	if err != nil {
		return "", err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return "", err
	}
	if int64(len(data)) > maxBytes {
		return "", fmt.Errorf("file exceeds %d byte limit", maxBytes)
	}
	return string(data), nil
}

func stripCIDR(s string) string {
	if idx := strings.IndexByte(s, '/'); idx != -1 {
		return strings.TrimSpace(s[:idx])
	}
	return strings.TrimSpace(s)
}

func filterNonExitRoutes(routes []string) []string {
	var out []string
	for _, r := range routes {
		if r == "0.0.0.0/0" || r == "::/0" {
			continue
		}
		out = append(out, r)
	}
	return out
}

func mergeUniqueStrings(a, b []string) []string {
	seen := make(map[string]struct{}, len(a)+len(b))
	out := make([]string, 0, len(a)+len(b))
	for _, s := range append(append([]string(nil), a...), b...) {
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

func sanitizePeerID(base string) string {
	var b strings.Builder
	prevDash := false
	for _, r := range strings.ToLower(base) {
		isOK := (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '-'
		if isOK {
			b.WriteRune(r)
			prevDash = false
		} else if !prevDash && b.Len() > 0 {
			b.WriteByte('-')
			prevDash = true
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "peer"
	}
	return out
}

func nonNilSlice(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

type stringSliceView interface {
	Len() int
	At(i int) string
}

func viewSliceStrings(v stringSliceView) []string {
	if v == nil || v.Len() == 0 {
		return nil
	}
	out := make([]string, v.Len())
	for i := range v.Len() {
		out[i] = v.At(i)
	}
	return out
}
