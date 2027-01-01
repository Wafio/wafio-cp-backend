package handlers

import (
	"encoding/json"
	"errors"
	"log/slog"
	"strconv"

	"github.com/gofiber/fiber/v3"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/wafio/wafio-cp-backend/internal/adapter/http/auth"
	"github.com/wafio/wafio-cp-backend/internal/adapter/repository"
)

// The numbers an agent accepts as its connection limit.
const (
	minAgentConnections = 1000
	maxAgentConnections = 262144
)

// connectionLimitFromBody reads {"max_connections": <whole number in range> | null}. The key must be
// there: a body without it is not a request for automatic.
func connectionLimitFromBody(body []byte) (limit *int, ok bool) {
	var doc map[string]json.RawMessage
	if json.Unmarshal(body, &doc) != nil {
		return nil, false
	}
	raw, present := doc["max_connections"]
	if !present {
		return nil, false
	}
	if string(raw) == "null" {
		return nil, true
	}
	n, err := strconv.Atoi(string(raw))
	if err != nil || n < minAgentConnections || n > maxAgentConnections {
		return nil, false
	}
	return &n, true
}

// PutConnectionLimit sets the most connections a WAF agent holds at once, or returns it to automatic,
// and sends the agent its bundle.
//
//	PUT /api/projects/:id/agents/:agentId/connection-limit  { max_connections }
func (h *AgentManagerHandler) PutConnectionLimit(c fiber.Ctx) error {
	userID, _ := c.Locals(auth.UserIDKey).(string)
	projectID := c.Params("id")
	agentID := c.Params("agentId")
	limit, ok := connectionLimitFromBody(c.Body())
	if !ok {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error": "max_connections must be a whole number from 1000 to 262144, or null for automatic",
			"code":  "INVALID_CONNECTION_LIMIT",
			"min":   minAgentConnections,
			"max":   maxAgentConnections,
		})
	}
	notFound := func() error {
		return c.Status(fiber.StatusNotFound).JSON(fiber.Map{"error": "agent not found", "code": "AGENT_NOT_FOUND"})
	}
	if _, err := uuid.Parse(agentID); err != nil {
		return notFound()
	}
	change, err := h.Repo.WAF.SetAgentConnectionLimit(c.Context(), projectID, agentID, limit)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return notFound()
	case errors.Is(err, repository.ErrAgentNoConnectionLimit):
		return c.Status(fiber.StatusConflict).JSON(fiber.Map{
			"error": "this WAF agent is too old for a connection limit; upgrade it to use this",
			"code":  deliveryCodeAgentTooOld,
		})
	case err != nil:
		slog.Error("connection_limit_save_failed", "agent_id", agentID, "err", err)
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "internal error", "code": "INTERNAL_ERROR"})
	}
	if h.AgentServer != nil {
		go h.AgentServer.PushBundleToProject(projectID)
	}
	_ = h.Repo.Audit.Log(c.Context(), repository.AuditEvent{
		ProjectID: projectID, ActorUserID: userID,
		Action: repository.AuditWafConnectionLimitUpdated, TargetType: "agent", TargetID: agentID,
		TargetName: change.AgentName,
		IP:         c.IP(), UserAgent: string(c.Request().Header.UserAgent()),
		MetadataJSON: map[string]any{"from": change.From, "to": limit},
	})
	var automatic any
	if change.Automatic > 0 {
		automatic = change.Automatic
	}
	return c.JSON(fiber.Map{
		"ok":              true,
		"max_connections": limit,
		"exceeds_memory":  limit != nil && change.Automatic > 0 && int64(*limit) > change.Automatic,
		"automatic":       automatic,
	})
}
