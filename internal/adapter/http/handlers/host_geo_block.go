package handlers

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/wafio/wafio-cp-backend/internal/adapter/repository"
	"github.com/wafio/wafio-cp-backend/shared/hostpolicy"
)

// ListGeoBlocked returns the geo-blocked countries from the desired state.
//
//	GET /api/ebpf/geo/blocked
func (h *HostPolicyHandler) ListGeoBlocked(c fiber.Ctx) error {
	agentID, err := h.resolveAgentID(c)
	if err != nil {
		return err
	}
	s, stateErr := h.readState(c.Context(), agentID)
	if stateErr != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "desired state unavailable", "code": "STATE_UNAVAILABLE"})
	}
	if s.GeoBlocked == nil {
		s.GeoBlocked = []hostpolicy.CountryEntry{}
	}
	mode, ok := hostpolicy.NormalizeGeoMode(s.GeoMode)
	if !ok {
		mode = hostpolicy.GeoModeBlock
	}
	allowed := s.GeoAllowed
	if allowed == nil {
		allowed = []string{}
	}
	return c.JSON(fiber.Map{
		"countries": s.GeoBlocked, "count": len(s.GeoBlocked),
		"mode": mode, "allowed_countries": allowed,
		"allow_acknowledged": mode == hostpolicy.GeoModeAllow && s.GeoAllowAcknowledged,
		"allow_supported":    h.agentHasFirewallFeature(c.Context(), c.Params("id"), agentID, hostpolicy.GeoFeatureAllow),
	})
}

// geoUpdateRequest is the body of PUT /geo/blocked. Every field is
// optional: countries changes the block list (blocked: true adds, false
// removes), allowed_countries the allow list (allowed: true adds, false
// removes), mode switches between "block" and "allow". allow_acknowledged
// is the confirm dialog's answer; it is required when the result is allow
// mode and the request switches to it or removes an allowed country.
type geoUpdateRequest struct {
	Countries         []hostpolicy.CountryEntry        `json:"countries"`
	Mode              *string                          `json:"mode"`
	AllowedCountries  []hostpolicy.AllowedCountryEntry `json:"allowed_countries"`
	AllowAcknowledged bool                             `json:"allow_acknowledged"`
}

// geoChange summarises what applyGeoUpdate did.
type geoChange struct {
	prevMode, mode  string
	switchedToAllow bool // allow mode goes from inactive to active
	listChanged     bool // the active mode's country list changed
}

// geoAllowActive: allow mode is in force (geo filtering on). Like the agent,
// geo counts as on without a config.
func geoAllowActive(s *ebpfDesiredState) bool {
	return s.GeoMode == hostpolicy.GeoModeAllow && (s.Config == nil || s.Config.Global.EnableGeoblock)
}

// normalizeGeoState keeps allow mode from lying dormant:
// geo filtering switched off while in allow mode returns the mode to block
// and drops the acknowledgement, so turning geo back on (the Settings
// toggle, PUT /host/config) re-enters block mode, and allow mode comes back
// only through the geo endpoint, fresh acknowledgement, agent support
// check, requester warning and a firewall.geo_updated audit entry. Every
// mode other than allow drops the acknowledgement too.
func normalizeGeoState(s *ebpfDesiredState) {
	if s.GeoMode == hostpolicy.GeoModeAllow && s.Config != nil && !s.Config.Global.EnableGeoblock {
		s.GeoMode = hostpolicy.GeoModeBlock
	}
	if s.GeoMode != hostpolicy.GeoModeAllow {
		s.GeoAllowAcknowledged = false
	}
}

// applyGeoUpdate merges a geo request into the desired state. Country codes
// are normalised to upper case and the lists sorted; an invalid code or mode
// is refused (hostpolicy.ErrGeoCountryInvalid / ErrGeoModeInvalid). Switching
// to allow mode, or removing an allowed country while in it, takes the
// request's acknowledgement (the lockout guard then refuses a missing one);
// adding allowed countries only widens access and keeps the stored one.
// Block mode clears it. Geo filtering is switched on with allow mode, and
// with a non-empty block list as before. Allow mode stored but inactive
// (geo off) counts as a switch, never as a silent re-entry.
func applyGeoUpdate(s *ebpfDesiredState, req geoUpdateRequest) (geoChange, error) {
	prev, ok := hostpolicy.NormalizeGeoMode(s.GeoMode)
	if !ok {
		prev = hostpolicy.GeoModeBlock
	}
	wasActive := prev == hostpolicy.GeoModeAllow && (s.Config == nil || s.Config.Global.EnableGeoblock)
	ch := geoChange{prevMode: prev, mode: prev}
	if req.Mode != nil {
		mode, ok := hostpolicy.NormalizeGeoMode(*req.Mode)
		if !ok || strings.TrimSpace(*req.Mode) == "" {
			return ch, fmt.Errorf("%w (got %q)", hostpolicy.ErrGeoModeInvalid, clipGeo(*req.Mode))
		}
		ch.mode = mode
	}

	blocked := make(map[string]bool, len(s.GeoBlocked))
	for _, e := range s.GeoBlocked {
		code := e.Code
		if n, ok := hostpolicy.NormalizeCountryCode(code); ok {
			code = n
		}
		blocked[code] = e.Blocked
	}
	blockedChanged := false
	for _, e := range req.Countries {
		code, ok := hostpolicy.NormalizeCountryCode(e.Code)
		if !ok {
			return ch, fmt.Errorf("%w (got %q)", hostpolicy.ErrGeoCountryInvalid, clipGeo(e.Code))
		}
		if e.Blocked {
			blockedChanged = blockedChanged || !blocked[code]
			blocked[code] = true
		} else if _, had := blocked[code]; had {
			blockedChanged = true
			delete(blocked, code)
		}
	}
	merged := make([]hostpolicy.CountryEntry, 0, len(blocked))
	for code, b := range blocked {
		merged = append(merged, hostpolicy.CountryEntry{Code: code, Blocked: b})
	}
	slices.SortFunc(merged, func(a, b hostpolicy.CountryEntry) int { return strings.Compare(a.Code, b.Code) })
	s.GeoBlocked = merged

	allowed := make(map[string]bool, len(s.GeoAllowed))
	for _, code := range s.GeoAllowed {
		if n, ok := hostpolicy.NormalizeCountryCode(code); ok {
			code = n
		}
		allowed[code] = true
	}
	removedAllowed, addedAllowed := false, false
	for _, e := range req.AllowedCountries {
		code, ok := hostpolicy.NormalizeCountryCode(e.Code)
		if !ok {
			return ch, fmt.Errorf("%w (got %q)", hostpolicy.ErrGeoCountryInvalid, clipGeo(e.Code))
		}
		if e.Allowed {
			addedAllowed = addedAllowed || !allowed[code]
			allowed[code] = true
		} else if allowed[code] {
			delete(allowed, code)
			removedAllowed = true
		}
	}
	s.GeoAllowed = make([]string, 0, len(allowed))
	for code := range allowed {
		s.GeoAllowed = append(s.GeoAllowed, code)
	}
	slices.Sort(s.GeoAllowed)

	s.GeoMode = ch.mode
	if ch.mode == hostpolicy.GeoModeAllow {
		ch.switchedToAllow = !wasActive
		ch.listChanged = ch.switchedToAllow || removedAllowed || addedAllowed
		if ch.switchedToAllow || removedAllowed {
			s.GeoAllowAcknowledged = req.AllowAcknowledged
		}
	} else {
		ch.listChanged = prev != ch.mode || blockedChanged
		s.GeoAllowAcknowledged = false
	}
	// A host filters by country only with geo on; the default config has it off.
	if ch.mode == hostpolicy.GeoModeAllow || len(s.GeoBlocked) > 0 {
		if s.Config == nil {
			def := hostpolicy.DefaultFullConfigAPI()
			s.Config = &def
		}
		s.Config.Global.EnableGeoblock = true
	}
	return ch, nil
}

// GeoRangeSource lists the GeoIP ranges of countries: the control plane's
// own country database (*geo.MaxMindLookup), used to refuse a geo list the
// host's tries cannot hold before it is stored.
type GeoRangeSource interface {
	ForEachCountryCIDR(codes []string, fn func(*net.IPNet)) error
}

// geoCapacityCheck refuses a geo list that would not fit the host's geo
// tries (GEO_RANGES_EXCEED_CAPACITY), or an allow list without a single
// range in the data (GEO_ALLOW_NO_RANGES), with the control plane's GeoIP
// database. Without one, or when it cannot be read, the agent's own
// check (planGeo) decides; it degrades geo only.
func (h *HostPolicyHandler) geoCapacityCheck(s *ebpfDesiredState) error {
	if h.GeoRanges == nil {
		return nil
	}
	codes := s.GeoAllowed
	if s.GeoMode != hostpolicy.GeoModeAllow {
		codes = nil
		for _, e := range s.GeoBlocked {
			if e.Blocked {
				codes = append(codes, e.Code)
			}
		}
	}
	if len(codes) == 0 {
		return nil
	}
	var prefixes []netip.Prefix
	if err := h.GeoRanges.ForEachCountryCIDR(codes, func(n *net.IPNet) {
		if p, ok := hostpolicy.GeoPrefixFromIPNet(n); ok {
			prefixes = append(prefixes, p)
		}
	}); err != nil {
		slog.Warn("geo_capacity_check_skipped", "err", err)
		return nil
	}
	if s.GeoMode == hostpolicy.GeoModeAllow && len(prefixes) == 0 {
		return hostpolicy.ErrGeoAllowNoRanges
	}
	_, _, err := hostpolicy.GeoRangesFit(prefixes)
	return err
}

// clipGeo keeps echoed client input short in an error message.
func clipGeo(s string) string {
	if len(s) > 16 {
		return s[:16] + "…"
	}
	return s
}

// agentHasFirewallFeature reports whether the host agent listed feature in
// host_info.firewall_features; false when unknown or unreadable.
func (h *HostPolicyHandler) agentHasFirewallFeature(ctx context.Context, projectID, agentID, feature string) bool {
	return slices.Contains(h.agentFirewallFeatures(ctx, projectID, agentID), feature)
}

// agentFirewallFeatures is host_info.firewall_features of the host agent;
// nil when unknown or unreadable.
func (h *HostPolicyHandler) agentFirewallFeatures(ctx context.Context, projectID, agentID string) []string {
	if h.Repo == nil || h.Repo.EBPF == nil {
		return nil
	}
	features, err := h.Repo.EBPF.GetAgentFirewallFeatures(ctx, projectID, agentID)
	if err != nil {
		slog.Warn("firewall_features_unavailable", "agent_id", agentID, "err", err)
		return nil
	}
	return features
}

// UpdateGeoBlocked changes the geo countries and mode and pushes to agent.
//
//	PUT /api/projects/:id/host/geo/blocked
func (h *HostPolicyHandler) UpdateGeoBlocked(c fiber.Ctx) error {
	agentID, projectID, err := h.resolveAgentAndProject(c)
	if err != nil {
		return err
	}
	var req geoUpdateRequest
	if err := json.Unmarshal(c.Body(), &req); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "invalid body", "code": "BAD_REQUEST"})
	}
	s, stateErr := h.readState(c.Context(), agentID)
	if stateErr != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "desired state unavailable", "code": "STATE_UNAVAILABLE"})
	}
	change, err := applyGeoUpdate(s, req)
	if err != nil {
		return desiredStateWriteError(c, err)
	}
	// A host agent older than allow mode would ignore the allowed countries
	// (fail open) and report the policy as applied; one without a GeoIP
	// dataset would refuse it. Only switch hosts that reported support.
	if change.switchedToAllow && !h.agentHasFirewallFeature(c.Context(), projectID, agentID, hostpolicy.GeoFeatureAllow) {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error": "The host agent has not reported geo allow mode support. Update the host agent and its eBPF objects together, and install the GeoIP country database (security data geoip-country).",
			"code":  "GEO_ALLOW_UNSUPPORTED",
		})
	}
	if change.listChanged {
		if err := h.geoCapacityCheck(s); err != nil {
			return desiredStateWriteError(c, err)
		}
	}

	warnings, err := h.writeState(c.Context(), agentID, projectID, s)
	if err != nil {
		return desiredStateWriteError(c, err)
	}
	if w, ok := h.geoRequesterOutside(c.IP(), s); ok {
		warnings = append(warnings, w)
	}
	geoUserID, _ := c.Locals("user_id").(string)
	codes := make([]string, 0, len(req.Countries))
	for _, c2 := range req.Countries {
		codes = append(codes, c2.Code)
	}
	allowedCodes := make([]string, 0, len(req.AllowedCountries))
	for _, c2 := range req.AllowedCountries {
		allowedCodes = append(allowedCodes, c2.Code)
	}
	_ = h.Repo.Audit.Log(c.Context(), repository.AuditEvent{
		ProjectID: projectID, ActorUserID: geoUserID,
		Action: repository.AuditFirewallGeoUpdated, TargetType: "agent", TargetID: agentID,
		IP: c.IP(), UserAgent: string(c.Request().Header.UserAgent()),
		MetadataJSON: map[string]any{
			"countries": codes, "allowed_countries": allowedCodes,
			"mode": change.mode, "previous_mode": change.prevMode,
			"allow_acknowledged": s.GeoAllowAcknowledged,
		},
	})
	return jsonWithWarnings(c, fiber.Map{
		"status": "ok", "count": len(s.GeoBlocked),
		"mode": change.mode, "allowed_count": len(s.GeoAllowed),
	}, warnings)
}

// WarnGeoAllowRequesterOutside: the address the change came from resolves
// to a country outside the allow list (best effort: the control plane sees
// the dashboard client, which is not always the SSH client).
const WarnGeoAllowRequesterOutside = "GEO_ALLOW_REQUESTER_OUTSIDE"

// WarnGeoBlockRequesterInside: the address the change came from resolves to a blocked country.
const WarnGeoBlockRequesterInside = "GEO_BLOCK_REQUESTER_INSIDE"

// WarnGeoAllowAllowlistRemoved: allowlist entries were removed while geo
// allow mode is active (no acknowledgement is asked for that).
const WarnGeoAllowAllowlistRemoved = "GEO_ALLOW_ALLOWLIST_REMOVED"

// geoRequesterOutside warns when the country filter in force shuts out the requesting address:
// outside the allow list, or on the block list. An allowlisted address stays open.
func (h *HostPolicyHandler) geoRequesterOutside(ip string, s *ebpfDesiredState) (hostpolicy.FirewallWarning, bool) {
	if h.GeoEnricher == nil || s.Config == nil || !s.Config.Global.EnableGeoblock || allowlistedOnEveryPort(s.Allowlist, ip) {
		return hostpolicy.FirewallWarning{}, false
	}
	_, iso, _, _, _ := h.GeoEnricher.Enrich(ip)
	iso, ok := hostpolicy.NormalizeCountryCode(iso)
	if !ok {
		return hostpolicy.FirewallWarning{}, false
	}
	if s.GeoMode != hostpolicy.GeoModeAllow {
		if !slices.ContainsFunc(s.GeoBlocked, func(e hostpolicy.CountryEntry) bool { return e.Blocked && e.Code == iso }) {
			return hostpolicy.FirewallWarning{}, false
		}
		return hostpolicy.FirewallWarning{
			Code: WarnGeoBlockRequesterInside,
			Message: fmt.Sprintf("This change came from %s, which the GeoIP data places in %s, a blocked country. "+
				"If you administer the host from there, add the address to the allowlist.", ip, iso),
		}, true
	}
	if slices.Contains(s.GeoAllowed, iso) {
		return hostpolicy.FirewallWarning{}, false
	}
	return hostpolicy.FirewallWarning{
		Code: WarnGeoAllowRequesterOutside,
		Message: fmt.Sprintf("This change came from %s, which the GeoIP data places in %s, outside the allowed countries. "+
			"If you administer the host from there, add the address to the allowlist.", ip, iso),
	}, true
}

// allowlistedOnEveryPort: a live allowlist entry without port scopes covers ip.
func allowlistedOnEveryPort(entries []hostpolicy.AllowlistEntry, ip string) bool {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	addr, now := addr.Unmap(), time.Now()
	return slices.ContainsFunc(entries, func(e hostpolicy.AllowlistEntry) bool {
		if len(e.Ports) > 0 || e.ExpiresAt != nil && !e.ExpiresAt.After(now) {
			return false
		}
		prefixes, _ := hostpolicy.IPListPrefixes(e.IP)
		return slices.ContainsFunc(prefixes, func(p netip.Prefix) bool { return p.Contains(addr) })
	})
}
