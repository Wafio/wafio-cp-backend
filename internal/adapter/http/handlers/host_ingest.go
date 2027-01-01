package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/wafio/wafio-cp-backend/internal/adapter/repository"
	"github.com/wafio/wafio-cp-backend/internal/agentserver"
	"github.com/wafio/wafio-cp-backend/internal/application"
	"github.com/wafio/wafio-cp-backend/internal/domain"
	"github.com/wafio/wafio-cp-backend/internal/lru"
	"github.com/wafio/wafio-cp-backend/internal/validate"
	"github.com/wafio/wafio-cp-backend/shared/hostpolicy"
)

// GRPCPolicyPusher is the interface the host handlers use to push
// trace policies and eBPF state to connected agents via gRPC.
// Implemented by *agentserver.Server.
type GRPCPolicyPusher interface {
	PushTracePoliciesViaGRPC(agentID, projectID string)
	SendEBPFStateViaGRPC(agentID, projectID string, state json.RawMessage)
}

// HostIngestHandler receives the telemetry that agents push and stores it in PostgreSQL.
//
// Endpoint: POST /api/internal/host/ingest (authenticated via X-Wafio-Host-Key). The agent sends
// a PushPayload JSON body with all telemetry data; the handler validates the API key, resolves
// the agent and writes to the database.
type HostIngestHandler struct {
	Repo    *repository.Repository
	touches agentserver.Touches
}

// refusalAuditEvery is how often one refusal of a host key writes an audit row.
const refusalAuditEvery = 10 * time.Minute

// refusalSeen holds when a host and reason last wrote one.
var refusalSeen = lru.New[time.Time](4096)

// auditRefusal writes an agent.rejected audit row for telemetry that a valid
// host key sent under a name it cannot register, at most once per host and
// reason every refusalAuditEvery.
func (h *HostIngestHandler) auditRefusal(c fiber.Ctx, host *repository.Host, name, reason string) {
	now, due := time.Now(), false
	refusalSeen.Update(host.ID+"|"+reason, func(v *time.Time, created bool) {
		if created || now.Sub(*v) >= refusalAuditEvery {
			*v, due = now, true
		}
	})
	if !due {
		return
	}
	if err := h.Repo.Audit.Log(c.Context(), repository.AuditEvent{
		ProjectID: host.ProjectID, Action: repository.AuditAgentRejected,
		TargetType: "host", TargetID: host.ID, TargetName: host.Name, IP: c.IP(),
		MetadataJSON: map[string]any{
			"reason": reason, "host_id": host.ID,
			"agent_kind": domain.AgentKindHost, "presented_name": name,
		},
	}); err != nil {
		log.Printf("[host_ingest] audit of a refused agent on host %s: %v", host.ID, err)
	}
}

// RequireAgentKey validates the bearer credentials presented by an agent.
//
// The only accepted credential header is:
//
//  1. `X-Wafio-Host-Key` (required): resolves the owning host via an
//     argon2id hash lookup, then upserts the host agent row so the rest
//     of the pipeline keeps the existing agent_id contract.
//
// On success the middleware populates `agent_id`, `agent_user_id`,
// `host_id` and `project_id` in Fiber Locals.
func (h *HostIngestHandler) RequireAgentKey() fiber.Handler {
	return func(c fiber.Ctx) error {
		if hostKey := c.Get("X-Wafio-Host-Key"); hostKey != "" {
			return h.authorizeWithHostKey(c, hostKey)
		}

		return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{
			"error": "missing X-Wafio-Host-Key header",
			"code":  "AGENT_AUTH_REQUIRED",
		})
	}
}

// authorizeWithHostKey resolves the Host Key to a host row, ensures there is
// a host agent record for (host_id, name), and wires it into Locals.
func (h *HostIngestHandler) authorizeWithHostKey(c fiber.Ctx, rawKey string) error {
	host, err := h.Repo.Host.VerifyKey(c.Context(), rawKey)
	if err != nil && !errors.Is(err, repository.ErrHostKeyInvalid) {
		// A database error or no verification slot says nothing about the
		// key; the agent retries.
		log.Printf("[host_ingest] host key check failed: %v", err)
		return c.Status(fiber.StatusServiceUnavailable).JSON(fiber.Map{
			"error": "host key check unavailable; retry",
			"code":  "AGENT_AUTH_UNAVAILABLE",
		})
	}
	if err != nil {
		return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{
			"error": "invalid host key",
			"code":  "AGENT_AUTH_FAILED",
		})
	}
	if host.Status == "revoked" {
		return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{
			"error": "host revoked",
			"code":  "AGENT_REVOKED",
		})
	}

	agentName := c.Get("X-Wafio-Agent-Name")
	if len(agentName) > 255 || !validate.PlainText(agentName) { // agents.name is VARCHAR(255)
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error": "X-Wafio-Agent-Name must be at most 255 characters without control, formatting or bidi characters",
			"code":  "VALIDATION_FAILED",
		})
	}
	if agentName == "" {
		agentName = host.Name + "@ebpf"
	}
	agentID, err := h.Repo.EBPF.HostAgentForHostKey(c.Context(), host.ID, host.UserID, host.ProjectID, agentName)
	if errors.Is(err, repository.ErrAgentLimit) {
		h.auditRefusal(c, host, agentName, "agent_limit")
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error": clientText(err, "agent limit reached"),
			"code":  "AGENT_LIMIT_REACHED",
		})
	}
	if errors.Is(err, domain.ErrEnrollAgentNameTaken) {
		h.auditRefusal(c, host, agentName, "agent_name_taken")
		return c.Status(fiber.StatusConflict).JSON(fiber.Map{
			"error": agentNameTakenText,
			"code":  "AGENT_NAME_TAKEN",
		})
	}
	if err != nil {
		// The driver error names tables and constraints; keep it server-side.
		log.Printf("[host_ingest] upsert agent for host %s: %v", host.ID, err)
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{
			"error": "failed to resolve agent",
			"code":  "AGENT_RESOLVE_FAILED",
		})
	}
	c.Locals("agent_id", agentID)
	c.Locals("agent_user_id", host.UserID)
	c.Locals("host_id", host.ID)
	c.Locals("project_id", host.ProjectID)
	c.Locals("agent_kind", domain.AgentKindHost)

	// Off the request, so that the handler does not pay for the write, and coalesced per agent, so that
	// many requests do not mean many writes. Only server-side ids are held past the request.
	projectID, hostID := host.ProjectID, host.ID
	h.touches.Note(agentID, func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = h.Repo.Host.TouchHeartbeat(ctx, projectID, hostID)
		_ = h.Repo.EBPF.TouchAgentLastSeen(ctx, projectID, agentID)
	})
	return c.Next()
}

// Ingest receives and stores telemetry from an agent.
//
//	POST /api/internal/host/ingest
func (h *HostIngestHandler) Ingest(c fiber.Ctx) error {
	agentID, ok := c.Locals("agent_id").(string)
	if !ok || agentID == "" {
		return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{"error": "agent not authenticated"})
	}
	hostID, _ := c.Locals("host_id").(string)
	projectID, _ := c.Locals("project_id").(string)

	var p application.HostTelemetryPayload
	if err := c.Bind().Body(&p); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error": "invalid payload",
		})
	}

	if err := NewHostTelemetryIngest(h.Repo).IngestDecoded(c.Context(), projectID, agentID, hostID, &p); err != nil {
		return c.Status(fiber.StatusMultiStatus).JSON(fiber.Map{
			"status":  "partial",
			"message": "some data ingested with errors",
		})
	}
	return c.SendStatus(fiber.StatusNoContent)
}

// NewHostTelemetryIngest wires the host telemetry ingest service to the
// PostgreSQL repositories.
func NewHostTelemetryIngest(repo *repository.Repository) *application.HostTelemetryIngest {
	svc := &application.HostTelemetryIngest{
		Telemetry:    repo.EBPF,
		Hosts:        repo.Host,
		Rules:        repo.DetectionRules,
		Incidents:    repo.Incident,
		Behaviour:    repo.Behaviour,
		FirewallHits: NewFirewallRuleHitMerger(repo),
	}
	return svc
}

// NewFirewallRuleHitMerger returns the port that merges live BPF hit counts
// into the persisted eBPF desired state.
func NewFirewallRuleHitMerger(repo *repository.Repository) domain.FirewallRuleHitMerger {
	return firewallRuleHitMerger{repo: repo}
}

// firewallRuleHitMerger merges live BPF hit counts into the persisted eBPF
// desired state. It lives next to ebpfDesiredState, which the application
// layer cannot import.
type firewallRuleHitMerger struct{ repo *repository.Repository }

func (m firewallRuleHitMerger) MergeFirewallRuleHits(ctx context.Context, projectID, agentID string, stats *domain.HostRuleStats) error {
	raw, err := m.repo.EBPF.GetDesiredState(ctx, agentID)
	if err != nil {
		return err
	}
	var s ebpfDesiredState
	if err := json.Unmarshal(raw, &s); err != nil {
		return err
	}

	// Build index maps for O(1) lookup
	blMap := make(map[string]uint32, len(stats.Blocklist))
	for _, e := range stats.Blocklist {
		blMap[e.IP] = e.HitCount
	}
	alMap := make(map[string]uint32, len(stats.Allowlist))
	for _, e := range stats.Allowlist {
		alMap[e.IP] = e.HitCount
	}
	// Canonical: the agent may report a protocol by number where the rule names it.
	ppKey := func(port uint16, proto, dir string) string {
		p := hostpolicy.CanonicalPortPolicy(hostpolicy.PortPolicyAPI{Port: port, Proto: proto, Direction: dir})
		return fmt.Sprintf("%d/%s/%s", p.Port, p.Proto, p.Direction)
	}
	ppMap := make(map[string]uint64, len(stats.PortPolicies))
	for _, p := range stats.PortPolicies {
		ppMap[ppKey(p.Port, p.Proto, p.Direction)] = p.HitCount
	}
	egMap := make(map[string]uint32, len(stats.EgressBlocklist))
	for _, e := range stats.EgressBlocklist {
		egMap[e.IP] = e.HitCount
	}

	changed := false
	for i := range s.Blocklist {
		if hc, ok := listEntryHits(blMap, s.Blocklist[i].IP); ok && s.Blocklist[i].HitCount != hc {
			s.Blocklist[i].HitCount = hc
			changed = true
		}
	}
	for i := range s.Allowlist {
		if hc, ok := listEntryHits(alMap, s.Allowlist[i].IP); ok && s.Allowlist[i].HitCount != hc {
			s.Allowlist[i].HitCount = hc
			changed = true
		}
	}
	for i := range s.PortPolicies {
		k := ppKey(s.PortPolicies[i].Port, s.PortPolicies[i].Proto, s.PortPolicies[i].Direction)
		if hc, ok := ppMap[k]; ok && s.PortPolicies[i].HitCount != hc {
			s.PortPolicies[i].HitCount = hc
			changed = true
		}
	}
	for i := range s.EgressBlocklist {
		if hc, ok := listEntryHits(egMap, s.EgressBlocklist[i].IP); ok && s.EgressBlocklist[i].HitCount != hc {
			s.EgressBlocklist[i].HitCount = hc
			changed = true
		}
	}

	if changed {
		updated, err := json.Marshal(s)
		if err != nil {
			return err
		}
		if err := m.repo.EBPF.SetDesiredState(ctx, projectID, agentID, updated); err != nil {
			log.Printf("[ingest] hit count update error: %v", err)
		}
	}
	return nil
}

// listEntryHits sums the live hit counts of the map entries a desired list
// entry occupies (the agent reports one entry per prefix in canonical
// spelling, so "192.0.2.7/24" and a range match their prefixes). ok is false
// when the agent reported none of them.
func listEntryHits(live map[string]uint32, entry string) (uint32, bool) {
	keys, err := hostpolicy.IPListKeys(entry)
	if err != nil {
		hc, ok := live[entry]
		return hc, ok
	}
	var sum uint64
	found := false
	for _, k := range keys {
		if hc, ok := live[k]; ok {
			sum += uint64(hc)
			found = true
		}
	}
	if sum > math.MaxUint32 {
		sum = math.MaxUint32
	}
	return uint32(sum), found
}
