package handlers

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/wafio/wafio-cp-backend/internal/adapter/repository"
	"github.com/wafio/wafio-cp-backend/shared/hostpolicy"
)

// ListAllowlist returns one page of the allowlist from the desired state
// (expired entries hidden; see desiredListPage).
//
//	GET /api/projects/:id/host/allowlist?agent_id=&limit=&offset=
func (h *HostPolicyHandler) ListAllowlist(c fiber.Ctx) error {
	agentID, err := h.resolveAgentID(c)
	if err != nil {
		return err
	}
	s, stateErr := h.readState(c.Context(), agentID)
	if stateErr != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "desired state unavailable", "code": "STATE_UNAVAILABLE"})
	}
	projectID := c.Params("id")
	sshPorts := h.agentSSHPorts(c.Context(), projectID, agentID)
	entries := prunedAllowlist(s.Allowlist)
	views := make([]allowlistEntryView, 0, len(entries))
	for _, e := range entries {
		ports := e.Ports
		if ports == nil {
			ports = []hostpolicy.PortScope{}
		}
		views = append(views, allowlistEntryView{IP: e.IP, AddedAt: e.AddedAt, ExpiresAt: e.ExpiresAt, HitCount: e.HitCount,
			Ports: ports, LockoutEscape: hostpolicy.LockoutEscape(e, sshPorts)})
	}
	page := parsePage(c, maxBlocklistLimit)
	out := pageOf(views, page)
	return c.JSON(fiber.Map{"entries": out, "count": len(out), "total": len(views), "limit": page.Limit, "offset": page.Offset,
		"allowlist_ports_supported": h.agentHasFirewallFeature(c.Context(), projectID, agentID, hostpolicy.AllowlistFeaturePorts)})
}

// allowlistEntryView is an allowlist entry as GET returns it: ports always
// present ([] = every port and protocol) and lockout_escape computed with
// the host's SSH ports (ebpf.LockoutEscape: what the lockout guard counts
// as a management escape hatch).
type allowlistEntryView struct {
	IP            string                 `json:"ip"`
	AddedAt       time.Time              `json:"added_at"`
	ExpiresAt     *time.Time             `json:"expires_at,omitempty"`
	HitCount      uint32                 `json:"hit_count"`
	Ports         []hostpolicy.PortScope `json:"ports"`
	LockoutEscape bool                   `json:"lockout_escape"`
}

// allowlistIdentity is the identity of an allowlist entry: its canonical
// prefixes, so re-adding "10.0.0.1/24" replaces "10.0.0.0/24".
func allowlistIdentity(ip string) string {
	keys, err := hostpolicy.IPListKeys(ip)
	if err != nil || len(keys) == 0 {
		return strings.TrimSpace(ip)
	}
	return strings.Join(keys, ",")
}

// maxAllowlistAddEntries caps one allowlist add at the allowlist's capacity
// (10,000 prefixes): a larger request can never be stored, and it is refused
// before any entry is parsed.
const maxAllowlistAddEntries = 10000

// allowlistAddError is a refused allowlist add: the API code and the cause.
type allowlistAddError struct {
	code string
	err  error
}

// parseAllowlistAdd decodes and checks the body of POST …/host/allowlist:
// at least one entry, each a valid address, CIDR or range, its ports
// normalised (INVALID_PORTS, ALLOWLIST_PORTS_TOO_MANY) and never on a
// family-wide entry (ALLOWLIST_WILDCARD_SCOPED). scoped: some entry has
// ports.
func parseAllowlistAdd(body []byte) (entries []hostpolicy.IPEntry, scoped bool, perr *allowlistAddError) {
	var req struct {
		Entries []hostpolicy.IPEntry `json:"entries"`
	}
	if err := json.Unmarshal(body, &req); err != nil || len(req.Entries) == 0 {
		return nil, false, &allowlistAddError{code: "BAD_REQUEST", err: errors.New("entries required")}
	}
	if len(req.Entries) > maxAllowlistAddEntries {
		return nil, false, &allowlistAddError{code: "IP_LIST_FULL",
			err: fmt.Errorf("an allowlist add takes at most %d entries, the allowlist's capacity", maxAllowlistAddEntries)}
	}
	return checkAllowlistEntries(req.Entries)
}

// checkAllowlistEntries validates allowlist entries and normalises their
// ports in place (shared by the single-host add and the multi-host apply).
func checkAllowlistEntries(entries []hostpolicy.IPEntry) (_ []hostpolicy.IPEntry, scoped bool, perr *allowlistAddError) {
	for i, e := range entries {
		if err := validateIPEntry(e.IP); err != nil {
			return nil, false, &allowlistAddError{code: "INVALID_IP", err: err}
		}
		ports, err := hostpolicy.NormalizePortScopes(e.Ports)
		if err != nil {
			code, ok := hostpolicy.FirewallErrorCode(err)
			if !ok {
				code = "INVALID_PORTS"
			}
			return nil, false, &allowlistAddError{code: code, err: err}
		}
		if len(ports) > 0 && isFamilyWideEntry(e.IP) {
			return nil, false, &allowlistAddError{code: "ALLOWLIST_WILDCARD_SCOPED", err: hostpolicy.ErrAllowlistWildcardScoped}
		}
		entries[i].Ports = ports
		scoped = scoped || len(ports) > 0
	}
	return entries, scoped, nil
}

// isFamilyWideEntry: the entry lands on 0.0.0.0/0 or ::/0 (any spelling).
func isFamilyWideEntry(ip string) bool {
	prefixes, err := hostpolicy.IPListPrefixes(ip)
	if err != nil {
		return false
	}
	for _, p := range prefixes {
		if p.Bits() == 0 {
			return true
		}
	}
	return false
}

// AddAllowlist adds IP entries to the desired allowlist and pushes to agent.
// An entry may carry ports (empty = every port and protocol);
// re-adding a prefix replaces its ports and TTL. Scoped entries need a host
// that reported "allowlist_ports" (409 ALLOWLIST_PORTS_UNSUPPORTED).
//
//	POST /api/projects/:id/host/allowlist
func (h *HostPolicyHandler) AddAllowlist(c fiber.Ctx) error {
	agentID, projectID, err := h.resolveAgentAndProject(c)
	if err != nil {
		return err
	}
	entries, scoped, perr := parseAllowlistAdd(c.Body())
	if perr != nil {
		if perr.code == "BAD_REQUEST" {
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "entries required", "code": "BAD_REQUEST"})
		}
		return invalidInput(c, perr.code, perr.err)
	}
	// A host whose objects cannot match scopes would leave the entry out
	// (fail closed); refuse it here so the dashboard says so at once.
	if scoped && !h.agentHasFirewallFeature(c.Context(), projectID, agentID, hostpolicy.AllowlistFeaturePorts) {
		return c.Status(fiber.StatusConflict).JSON(fiber.Map{
			"error": "The host agent has not reported support for port-scoped allowlist entries. Update the host agent together with its eBPF objects, or add the entry for every port.",
			"code":  "ALLOWLIST_PORTS_UNSUPPORTED",
		})
	}
	s, stateErr := h.readState(c.Context(), agentID)
	if stateErr != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "desired state unavailable", "code": "STATE_UNAVAILABLE"})
	}
	auditEntries, err := addAllowlist(s, entries, time.Now().UTC())
	if err != nil {
		return ipListError(c, "allowlist", err)
	}
	warnings, err := h.writeState(c.Context(), agentID, projectID, s)
	if err != nil {
		return desiredStateWriteError(c, err)
	}
	alAddUserID, _ := c.Locals("user_id").(string)
	addedAlIPs := make([]string, 0, len(entries))
	for _, e := range entries {
		addedAlIPs = append(addedAlIPs, e.IP)
	}
	_ = h.Repo.Audit.Log(c.Context(), repository.AuditEvent{
		ProjectID: projectID, ActorUserID: alAddUserID,
		Action: repository.AuditFirewallAllowlistAdded, TargetType: "agent", TargetID: agentID,
		IP: c.IP(), UserAgent: string(c.Request().Header.UserAgent()),
		MetadataJSON: map[string]any{"ips": addedAlIPs, "entries": auditEntries},
	})
	return jsonWithWarnings(c, fiber.Map{"status": "ok", "count": len(s.Allowlist)}, warnings)
}

// upsertAllowlist adds entries to an allowlist by identity (the canonical
// prefixes): a re-added prefix replaces its stored entry in place,
// ports and TTL included — and any other spelling of it is dropped, so the
// prefix keeps one set of ports. It returns the new list and one audit
// record per added entry: {ip, ports, expires_at, previous_ports} (previous
// ports null for a new prefix, [] for one that allowed every port). Each
// identity is computed once, so an add is linear in the list and the request
// (it used to rescan the list per added entry).
func upsertAllowlist(list []hostpolicy.AllowlistEntry, add []hostpolicy.IPEntry, now time.Time) ([]hostpolicy.AllowlistEntry, []map[string]any) {
	ids := make([]string, len(list), len(list)+len(add))
	first := make(map[string]int, len(list)+len(add)) // identity -> index of its kept entry
	for i, e := range list {
		ids[i] = allowlistIdentity(e.IP)
		if _, seen := first[ids[i]]; !seen {
			first[ids[i]] = i
		}
	}
	touched := make(map[string]bool, len(add))
	audit := make([]map[string]any, 0, len(add))
	for _, e := range add {
		entry := hostpolicy.AllowlistEntry{IP: strings.TrimSpace(e.IP), AddedAt: now, Ports: e.Ports}
		if e.TTLMs > 0 {
			exp := now.Add(time.Duration(e.TTLMs) * time.Millisecond)
			entry.ExpiresAt = &exp
		}
		rec := map[string]any{"ip": entry.IP, "ports": auditPorts(entry.Ports), "expires_at": entry.ExpiresAt, "previous_ports": nil}
		id := allowlistIdentity(entry.IP)
		touched[id] = true
		if idx, ok := first[id]; ok {
			rec["previous_ports"] = auditPorts(list[idx].Ports)
			list[idx] = entry
		} else {
			first[id] = len(list)
			list = append(list, entry)
			ids = append(ids, id)
		}
		audit = append(audit, rec)
	}
	out := make([]hostpolicy.AllowlistEntry, 0, len(list))
	for i, e := range list {
		if touched[ids[i]] && first[ids[i]] != i {
			continue // another spelling of a re-added prefix
		}
		out = append(out, e)
	}
	return out, audit
}

// geoAllowAllowlistRemovedWarning: an allowlist removal under geo allow mode.
var geoAllowAllowlistRemovedWarning = hostpolicy.FirewallWarning{
	Code: WarnGeoAllowAllowlistRemoved,
	Message: "Geo allow mode is active: the removed addresses can no longer reach the host from outside the allowed countries, " +
		"and connections they opened after allow mode went live are cut. Re-add your management address if you administer the host from abroad.",
}

// entryIPs lists the ip of each {ip} body entry.
func entryIPs(entries []struct {
	IP string `json:"ip"`
}) []string {
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		out = append(out, e.IP)
	}
	return out
}

// auditPorts spells an entry's ports for the audit log: [] = every port.
func auditPorts(ports []hostpolicy.PortScope) []string {
	out := make([]string, 0, len(ports))
	for _, p := range ports {
		out = append(out, p.String())
	}
	return out
}

// DeleteAllowlist removes IP entries from the desired allowlist and pushes to agent.
//
//	DELETE /api/ebpf/allowlist
func (h *HostPolicyHandler) DeleteAllowlist(c fiber.Ctx) error {
	agentID, projectID, err := h.resolveAgentAndProject(c)
	if err != nil {
		return err
	}
	var req struct {
		Entries []struct {
			IP string `json:"ip"`
		} `json:"entries"`
	}
	if err := json.Unmarshal(c.Body(), &req); err != nil || len(req.Entries) == 0 {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "entries required"})
	}
	s, stateErr := h.readState(c.Context(), agentID)
	if stateErr != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "desired state unavailable", "code": "STATE_UNAVAILABLE"})
	}
	removeAllowlist(s, entryIPs(req.Entries))
	warnings, err := h.writeState(c.Context(), agentID, projectID, s)
	if err != nil {
		return desiredStateWriteError(c, err)
	}
	// Removing an allowlist entry needs no acknowledgement, but under geo
	// allow mode it can take away the operator's own way in.
	if geoAllowActive(s) {
		warnings = append(warnings, geoAllowAllowlistRemovedWarning)
	}
	alDelUserID, _ := c.Locals("user_id").(string)
	removedAlIPs := make([]string, 0, len(req.Entries))
	for _, e := range req.Entries {
		removedAlIPs = append(removedAlIPs, e.IP)
	}
	_ = h.Repo.Audit.Log(c.Context(), repository.AuditEvent{
		ProjectID: projectID, ActorUserID: alDelUserID,
		Action: repository.AuditFirewallAllowlistRemoved, TargetType: "agent", TargetID: agentID,
		IP: c.IP(), UserAgent: string(c.Request().Header.UserAgent()),
		MetadataJSON: map[string]any{"ips": removedAlIPs},
	})
	return jsonWithWarnings(c, fiber.Map{"status": "ok", "count": len(s.Allowlist)}, warnings)
}
