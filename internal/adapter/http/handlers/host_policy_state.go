package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/wafio/wafio-cp-backend/internal/adapter/repository"
	"github.com/wafio/wafio-cp-backend/shared/hostpolicy"
)

// ebpfDesiredState is the authoritative configuration stored in agents.desired_state.
// It is the single source of truth for all mutable eBPF settings. On every write
// the updated blob is persisted to DB and pushed to the agent via gRPC.
type ebpfDesiredState struct {
	Revision         int64                             `json:"_revision,omitempty,string"`
	Config           *hostpolicy.FullConfigAPI         `json:"config,omitempty"`
	Blocklist        []hostpolicy.BlocklistEntry       `json:"blocklist"`
	Allowlist        []hostpolicy.AllowlistEntry       `json:"allowlist"`
	GeoBlocked       []hostpolicy.CountryEntry         `json:"geo_blocked"`
	PortPolicies     []hostpolicy.PortPolicyAPI        `json:"port_policies"`
	PortPolicyConfig *hostpolicy.PortPolicyConfigAPI   `json:"port_policy_config,omitempty"`
	EgressBlocklist  []hostpolicy.EgressBlocklistEntry `json:"egress_blocklist"`
	TraceConfig      *hostpolicy.TraceConfigAPI        `json:"trace_config,omitempty"`
	// Geo mode: "block" (absent in states saved before allow mode)
	// uses GeoBlocked; "allow" drops every public source outside GeoAllowed.
	// The allowed countries have a key of their own, so a host agent older
	// than allow mode ignores them instead of blocking them. The
	// acknowledgement is the dashboard confirm dialog's (lockout guard).
	GeoMode              string   `json:"geo_mode,omitempty"`
	GeoAllowed           []string `json:"geo_allowed,omitempty"`
	GeoAllowAcknowledged bool     `json:"geo_allow_acknowledged,omitempty"`
}

// prunedBlocklist removes expired entries from a blocklist slice, returning
// an empty (non-nil) slice if all entries were pruned.
func prunedBlocklist(entries []hostpolicy.BlocklistEntry) []hostpolicy.BlocklistEntry {
	now := time.Now()
	out := entries[:0]
	for _, e := range entries {
		if e.ExpiresAt != nil && !e.ExpiresAt.After(now) {
			continue // skip expired
		}
		out = append(out, e)
	}
	if out == nil {
		out = []hostpolicy.BlocklistEntry{}
	}
	return out
}

// prunedEgressBlocklist removes expired entries from an egress blocklist slice.
func prunedEgressBlocklist(entries []hostpolicy.EgressBlocklistEntry) []hostpolicy.EgressBlocklistEntry {
	now := time.Now()
	out := entries[:0]
	for _, e := range entries {
		if e.ExpiresAt != nil && !e.ExpiresAt.After(now) {
			continue // skip expired
		}
		out = append(out, e)
	}
	if out == nil {
		out = []hostpolicy.EgressBlocklistEntry{}
	}
	return out
}

// prunedAllowlist removes expired entries from an allowlist slice.
func prunedAllowlist(entries []hostpolicy.AllowlistEntry) []hostpolicy.AllowlistEntry {
	now := time.Now()
	out := entries[:0]
	for _, e := range entries {
		if e.ExpiresAt != nil && !e.ExpiresAt.After(now) {
			continue
		}
		out = append(out, e)
	}
	if out == nil {
		out = []hostpolicy.AllowlistEntry{}
	}
	return out
}

// readState loads the desired state from the DB for the given agent.
func (h *HostPolicyHandler) readState(ctx context.Context, agentID string) (*ebpfDesiredState, error) {
	raw, err := h.Repo.EBPF.GetDesiredState(ctx, agentID)
	if err != nil {
		return nil, err
	}
	if len(bytes.TrimSpace(raw)) == 0 || bytes.TrimSpace(raw)[0] != '{' {
		return nil, fmt.Errorf("desired state must be an object")
	}
	var s ebpfDesiredState
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, err
	}
	return &s, nil
}

// writeState runs the firewall lockout guard, then persists the
// desired state and pushes it to the agent via gRPC. A rejected state is
// never stored, so the dashboard shows the lockout error before any push;
// the agent repeats the same guard before touching a map. Warnings describe
// accepted states that still block something operators usually rely on.
func (h *HostPolicyHandler) writeState(ctx context.Context, agentID, projectID string, s *ebpfDesiredState) ([]hostpolicy.FirewallWarning, error) {
	sshPorts := h.agentSSHPorts(ctx, projectID, agentID)
	var features []string
	if hostpolicy.HasScopedAllowlistEntry(s.Allowlist) || needsPolicyFeature(s) {
		features = h.agentFirewallFeatures(ctx, projectID, agentID)
	}
	// An agent whose firewall does not run reports no features. That does not make it an old one.
	report := h.reportedFirewall(ctx, agentID)
	stopped := report.Running != nil && !*report.Running && report.DownReason != ""
	if stopped {
		features = nil
	}
	warnings, err := h.validateStateFor(s, sshPorts, features)
	if err != nil {
		return nil, err
	}
	if stopped {
		warnings = append(warnings, hostpolicy.FirewallWarning{Code: hostpolicy.WarnFirewallNotRunning,
			Message: "Saved, but not in force: the firewall of this host does not run. The agent says: " + strings.TrimRight(report.DownReason, ".") + "."})
	}
	if err := h.storeState(ctx, agentID, projectID, s); err != nil {
		return nil, err
	}
	return warnings, nil
}

// otherProtocolsUnsupported is the coverage note for a host whose agent gets the policy without
// the other_protocols settings and the port 0 rules.
var otherProtocolsUnsupported = hostpolicy.FirewallWarning{
	Code: hostpolicy.WarnOtherProtocolsUnsupported,
	Message: "This agent does not support the setting for protocols without ports: " +
		"under a default deny it passes every protocol other than TCP and UDP.",
}

// controlPlaneEgressUnsupported is the coverage note for a host whose agent ignores agents_only.
var controlPlaneEgressUnsupported = hostpolicy.FirewallWarning{
	Code: hostpolicy.WarnControlPlaneEgressUnsupported,
	Message: "This agent does not support the choice of who may reach the control plane: " +
		"every program on this server can open connections to the control plane's address and port, " +
		"whatever the outbound rules say. Update the host agent.",
}

func agentsOnly(cfg *hostpolicy.PortPolicyConfigAPI) bool {
	return cfg != nil && cfg.ControlPlaneEgress == hostpolicy.ControlPlaneEgressAgentsOnly
}

// needsPolicyFeature reports whether the port policy holds a part that only some agents apply.
func needsPolicyFeature(s *ebpfDesiredState) bool {
	return hostpolicy.NeedsOtherProtocols(s.PortPolicyConfig, s.PortPolicies) || agentsOnly(s.PortPolicyConfig)
}

// leftOutNotes are the coverage notes for the parts of the policy that would act and that this
// agent does not apply. An expired rule never acts, and nothing is known of a host that never
// reported (nil).
func leftOutNotes(s *ebpfDesiredState, features []string) []hostpolicy.FirewallWarning {
	if features == nil {
		return nil
	}
	var notes []hostpolicy.FirewallWarning
	now := time.Now()
	live := slices.DeleteFunc(slices.Clone(s.PortPolicies), func(p hostpolicy.PortPolicyAPI) bool {
		_, _, expired := hostpolicy.PortPolicyDeadline(p, now)
		return expired
	})
	if !slices.Contains(features, hostpolicy.PortPolicyFeatureOtherProtocols) &&
		hostpolicy.NeedsOtherProtocols(s.PortPolicyConfig, live) {
		notes = append(notes, otherProtocolsUnsupported)
	}
	if !slices.Contains(features, hostpolicy.PortPolicyFeatureControlPlaneEgress) && agentsOnly(s.PortPolicyConfig) {
		notes = append(notes, controlPlaneEgressUnsupported)
	}
	return notes
}

// validateStateFor is the firewall lockout guard for one host:
// its sshd ports (nil = 22 assumed) and its reported firewall features. It
// reads nothing; a refusal is returned before anything is stored. The
// single-host handlers and the multi-host apply share it.
func (h *HostPolicyHandler) validateStateFor(s *ebpfDesiredState, sshPorts []uint16, features []string) ([]hostpolicy.FirewallWarning, error) {
	normalizeGeoState(s)
	cfg := s.Config
	if cfg == nil {
		def := hostpolicy.DefaultFullConfigAPI() // the config a host gets for a state without one
		cfg = &def
	}
	warnings, err := hostpolicy.ValidateFirewallSafety(hostpolicy.FirewallSafetyInput{
		Config:               cfg,
		PortPolicyConfig:     s.PortPolicyConfig,
		PortPolicies:         s.PortPolicies,
		Blocklist:            s.Blocklist,
		Allowlist:            s.Allowlist,
		EgressBlocklist:      s.EgressBlocklist,
		SSHPorts:             sshPorts,
		ControlPlanePort:     h.ControlPlanePort,
		GeoMode:              s.GeoMode,
		GeoAllowed:           s.GeoAllowed,
		GeoAllowAcknowledged: s.GeoAllowAcknowledged,
		// A host that cannot enforce port scopes drops scoped entries
		// before its own check; judge the state the way it will.
		AllowlistPortsUnsupported: hostpolicy.HasScopedAllowlistEntry(s.Allowlist) &&
			!slices.Contains(features, hostpolicy.AllowlistFeaturePorts),
		// Nothing is known of a host that never reported.
		ControlPlaneEgressUnsupported: features != nil && !slices.Contains(features, hostpolicy.PortPolicyFeatureControlPlaneEgress),
	})
	if err == nil {
		warnings = append(warnings, leftOutNotes(s, features)...)
	}
	return warnings, err
}

// storeState persists a guarded desired state with the revision CAS
// (repository.ErrDesiredStateConflict when it changed since it was read)
// and pushes the stored state to the agent over gRPC.
func (h *HostPolicyHandler) storeState(ctx context.Context, agentID, projectID string, s *ebpfDesiredState) error {
	raw, err := json.Marshal(s)
	if err != nil {
		return err
	}
	stored, err := h.Repo.EBPF.CompareAndSwapDesiredState(ctx, projectID, agentID, s.Revision, raw)
	if err != nil {
		return err
	}
	s.Revision, _ = repository.DesiredStateRevision(stored)
	if h.GRPCSrv != nil {
		h.GRPCSrv.SendEBPFStateViaGRPC(agentID, projectID, stored)
	}
	return nil
}

// The add and remove functions below each change one list of a desired state; the single-host
// handlers and the multi-host apply (host_bulk_apply.go) call the same ones.

// Capacities of the desired-state IP lists (prefixes).
const (
	blocklistCapacity = 100000
	allowlistCapacity = 10000
)

// addBlocklist upserts entries by ip (a re-add refreshes added_at and
// restarts its TTL) and checks the list against its map capacity.
func addBlocklist(s *ebpfDesiredState, entries []hostpolicy.IPEntry, now time.Time) error {
	existing := make(map[string]int, len(s.Blocklist))
	for i, e := range s.Blocklist {
		existing[e.IP] = i
	}
	for _, e := range entries {
		entry := hostpolicy.BlocklistEntry{IP: strings.TrimSpace(e.IP), AddedAt: now}
		if e.TTLMs > 0 {
			exp := now.Add(time.Duration(e.TTLMs) * time.Millisecond)
			entry.ExpiresAt = &exp
		}
		if idx, ok := existing[entry.IP]; ok {
			s.Blocklist[idx] = entry
		} else {
			s.Blocklist = append(s.Blocklist, entry)
		}
	}
	ips := make([]string, 0, len(s.Blocklist))
	for _, entry := range s.Blocklist {
		ips = append(ips, entry.IP)
	}
	return validatePolicyIPs(ips, blocklistCapacity)
}

// removeBlocklist drops entries whose ip matches exactly and returns how many
// it removed.
func removeBlocklist(s *ebpfDesiredState, ips []string) int {
	remove := make(map[string]bool, len(ips))
	for _, ip := range ips {
		remove[ip] = true
	}
	before := len(s.Blocklist)
	filtered := s.Blocklist[:0]
	for _, e := range s.Blocklist {
		if !remove[e.IP] {
			filtered = append(filtered, e)
		}
	}
	s.Blocklist = filtered
	return before - len(filtered)
}

// addAllowlist upserts entries by identity (upsertAllowlist) and checks the
// list against its capacity; it returns the audit records of the add.
func addAllowlist(s *ebpfDesiredState, entries []hostpolicy.IPEntry, now time.Time) ([]map[string]any, error) {
	var audit []map[string]any
	s.Allowlist, audit = upsertAllowlist(s.Allowlist, entries, now)
	ips := make([]string, 0, len(s.Allowlist))
	for _, entry := range s.Allowlist {
		ips = append(ips, entry.IP)
	}
	return audit, validatePolicyIPs(ips, allowlistCapacity)
}

// removeAllowlist drops entries matching an ip exactly or by identity (any
// spelling of the same prefixes) and returns how many it removed.
func removeAllowlist(s *ebpfDesiredState, ips []string) int {
	remove := make(map[string]bool, 2*len(ips))
	for _, ip := range ips {
		remove[ip] = true
		remove[allowlistIdentity(ip)] = true
	}
	before := len(s.Allowlist)
	filtered := s.Allowlist[:0]
	for _, e := range s.Allowlist {
		if !remove[e.IP] && !remove[allowlistIdentity(e.IP)] {
			filtered = append(filtered, e)
		}
	}
	s.Allowlist = filtered
	return before - len(filtered)
}

// errEgressIPv6Unsupported: an IPv6 egress entry for a host whose TC object
// does not filter IPv6.
var errEgressIPv6Unsupported = errors.New("this host's eBPF objects do not filter IPv6 egress traffic; update the host agent and its eBPF objects")

// addEgressBlocklist upserts entries by exact ip (empty ips are skipped) and
// returns how many it took. ipv6Supported is asked only when the list holds
// an IPv6 entry; the capacity check follows the IPv6 gate.
func addEgressBlocklist(s *ebpfDesiredState, entries []hostpolicy.IPEntry, now time.Time, ipv6Supported func() bool) (int, error) {
	added := 0
	// ip → index of its first stored entry (a stored duplicate keeps its
	// later copies untouched, as the former linear scan did).
	index := make(map[string]int, len(s.EgressBlocklist)+len(entries))
	for i, e := range s.EgressBlocklist {
		if _, seen := index[e.IP]; !seen {
			index[e.IP] = i
		}
	}
	for _, r := range entries {
		if r.IP == "" {
			continue
		}
		entry := hostpolicy.EgressBlocklistEntry{IP: r.IP, AddedAt: now}
		if r.TTLMs > 0 {
			exp := now.Add(time.Duration(r.TTLMs) * time.Millisecond)
			entry.ExpiresAt = &exp
		}
		if i, ok := index[r.IP]; ok {
			s.EgressBlocklist[i] = entry
		} else {
			index[r.IP] = len(s.EgressBlocklist)
			s.EgressBlocklist = append(s.EgressBlocklist, entry)
		}
		added++
	}
	ips := make([]string, 0, len(s.EgressBlocklist))
	for _, entry := range s.EgressBlocklist {
		ips = append(ips, entry.IP)
	}
	if hasIPv6Entry(ips) && !ipv6Supported() {
		return added, errEgressIPv6Unsupported
	}
	return added, hostpolicy.ValidateEgressBlocklistCapacity(ips)
}

// removeEgressBlocklist drops entries whose ip matches exactly and returns
// how many it removed.
func removeEgressBlocklist(s *ebpfDesiredState, ips []string) int {
	toRemove := make(map[string]bool, len(ips))
	for _, ip := range ips {
		if ip != "" {
			toRemove[ip] = true
		}
	}
	filtered := s.EgressBlocklist[:0]
	for _, e := range s.EgressBlocklist {
		if !toRemove[e.IP] {
			filtered = append(filtered, e)
		}
	}
	removed := len(s.EgressBlocklist) - len(filtered)
	s.EgressBlocklist = filtered
	return removed
}

// addPortPolicies upserts validated, canonical rules by map slot. Only an addition that grows the
// list past the capacity is refused: a list stored above it can still be changed and shrunk.
func addPortPolicies(s *ebpfDesiredState, policies []hostpolicy.PortPolicyAPI) error {
	before := len(s.PortPolicies)
	s.PortPolicies = upsertPortPolicies(s.PortPolicies, policies)
	if n := len(s.PortPolicies); n > before && n > hostpolicy.PortPolicyCapacity {
		return hostpolicy.ErrPortPolicyCapacity
	}
	return nil
}

// removePortPolicies drops every stored spelling of each key's map slot;
// it returns how many stored rules it removed.
func removePortPolicies(s *ebpfDesiredState, keys []hostpolicy.PortPolicyAPI) int {
	before := len(s.PortPolicies)
	for _, k := range keys {
		s.PortPolicies = removePortPolicy(s.PortPolicies, k)
	}
	return before - len(s.PortPolicies)
}

// ControlPlanePortFromAddr extracts the port of server.agent_grpc_addr
// (":9090", "0.0.0.0:9090"); 0 (= 9090 in the guard) when it has none.
func ControlPlanePortFromAddr(addr string) uint16 {
	_, portStr, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return 0
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return 0
	}
	return uint16(port)
}

// upsertPortPolicies adds rules by BPF map slot: "" and "any" (or "" and
// "ingress") name one slot, so a new rule replaces every stored spelling of
// it in place, and a rule for a new slot is appended.
func upsertPortPolicies(existing, add []hostpolicy.PortPolicyAPI) []hostpolicy.PortPolicyAPI {
	out := slices.Clone(existing)
	for _, p := range add {
		replaced := false
		kept := out[:0]
		for _, e := range out {
			if hostpolicy.SamePortPolicyKey(e, p) {
				if !replaced {
					kept = append(kept, p)
					replaced = true
				}
				continue
			}
			kept = append(kept, e)
		}
		if !replaced {
			kept = append(kept, p)
		}
		out = kept
	}
	return out
}

// removePortPolicy drops every stored spelling of key's map slot.
func removePortPolicy(existing []hostpolicy.PortPolicyAPI, key hostpolicy.PortPolicyAPI) []hostpolicy.PortPolicyAPI {
	out := make([]hostpolicy.PortPolicyAPI, 0, len(existing))
	for _, p := range existing {
		if !hostpolicy.SamePortPolicyKey(p, key) {
			out = append(out, p)
		}
	}
	return out
}

// agentSSHPorts is the sshd listener set the host agent reported in its
// host info; nil (guard assumes 22) when unknown or unreadable.
func (h *HostPolicyHandler) agentSSHPorts(ctx context.Context, projectID, agentID string) []uint16 {
	if h.Repo == nil || h.Repo.EBPF == nil {
		return nil
	}
	ports, err := h.Repo.EBPF.GetAgentSSHPorts(ctx, projectID, agentID)
	if err != nil {
		slog.Warn("firewall_guard_ssh_ports_unavailable", "agent_id", agentID, "err", err)
		return nil
	}
	return ports
}
