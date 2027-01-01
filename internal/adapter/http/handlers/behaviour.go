package handlers

import (
	"encoding/json"
	"errors"
	"slices"
	"strconv"

	"github.com/gofiber/fiber/v3"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/wafio/wafio-cp-backend/internal/adapter/repository"
	"github.com/wafio/wafio-cp-backend/internal/domain"
	"github.com/wafio/wafio-cp-backend/shared/tracefilter"
)

// BehaviourHandler serves the lists of what the services of a project's hosts do, and their accepts.
type BehaviourHandler struct {
	Repo *repository.Repository
}

// maxBehaviourAccept is the most entries one accept takes.
const maxBehaviourAccept = 200

var behaviourStates = []string{
	string(tracefilter.EntryLearned), string(tracefilter.EntryPleaseCheck), string(tracefilter.EntryNew), domain.BehaviourAccepted,
}

// List returns one page of the entries: GET /api/projects/:id/host/behaviour
func (h *BehaviourHandler) List(c fiber.Ctx) error {
	projectID := c.Params("id")
	f := domain.BehaviourFilter{HostID: c.Query("host_id"), State: c.Query("state"), IncidentID: c.Query("incident_id")}
	if f.State != "" && !slices.Contains(behaviourStates, f.State) {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "state must be learned, please_check, new or accepted", "code": "INVALID_FILTER"})
	}
	if f.IncidentID != "" && uuid.Validate(f.IncidentID) != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "incident_id must be an id", "code": "INVALID_FILTER"})
	}
	if f.HostID != "" {
		if _, err := h.Repo.Host.GetByID(c.Context(), projectID, f.HostID); err != nil {
			return c.Status(fiber.StatusNotFound).JSON(fiber.Map{"error": "host not found"})
		}
	}
	f.Limit, _ = strconv.Atoi(c.Query("limit", "100"))
	if f.Limit <= 0 || f.Limit > 500 {
		f.Limit = 100
	}
	f.Offset, _ = strconv.Atoi(c.Query("offset", "0"))
	f.Offset = max(f.Offset, 0)
	page, err := h.Repo.Behaviour.Page(c.Context(), projectID, f)
	if err != nil {
		apiErr := ResolveDBError(err, "behaviour")
		return c.Status(apiErr.HTTPStatus).JSON(fiber.Map{"error": apiErr.Message, "code": apiErr.Code})
	}
	return c.JSON(page)
}

// Accept accepts entries: POST /api/projects/:id/host/behaviour/accept
func (h *BehaviourHandler) Accept(c fiber.Ctx) error {
	projectID := c.Params("id")
	var body struct {
		EntryIDs []string `json:"entry_ids"`
		AllHosts bool     `json:"all_hosts"`
	}
	if err := json.Unmarshal(c.Body(), &body); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "invalid body", "code": "BAD_REQUEST"})
	}
	if len(body.EntryIDs) == 0 || len(body.EntryIDs) > maxBehaviourAccept ||
		slices.ContainsFunc(body.EntryIDs, func(id string) bool { return uuid.Validate(id) != nil }) {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "entry_ids must hold 1 to 200 entry ids", "code": "BAD_REQUEST"})
	}
	actor := actorOf(c)
	accepts, resolved, err := h.Repo.Behaviour.Accept(c.Context(), projectID, actor.userID, body.EntryIDs, body.AllHosts)
	if errors.Is(err, repository.ErrBehaviourEntry) {
		return c.Status(fiber.StatusNotFound).JSON(fiber.Map{"error": "no such entry", "code": "NOT_FOUND"})
	}
	if err != nil {
		apiErr := ResolveDBError(err, "behaviour")
		return c.Status(apiErr.HTTPStatus).JSON(fiber.Map{"error": apiErr.Message, "code": apiErr.Code})
	}
	for _, a := range accepts {
		h.audit(c, projectID, actor, repository.AuditBehaviourAccepted, a)
	}
	for _, id := range resolved {
		auditDetached(c.Context(), h.Repo, repository.AuditEvent{
			ProjectID: projectID, ActorUserID: actor.userID, Action: repository.AuditIncidentResolved,
			TargetType: "incident", TargetID: id, IP: actor.ip, UserAgent: actor.userAgent,
		})
	}
	return c.JSON(fiber.Map{"accepts": accepts, "resolved_incidents": resolved})
}

// TakeBack removes an accept: DELETE /api/projects/:id/host/behaviour/accepts/:aid
func (h *BehaviourHandler) TakeBack(c fiber.Ctx) error {
	projectID, acceptID := c.Params("id"), c.Params("aid")
	if uuid.Validate(acceptID) != nil {
		return c.Status(fiber.StatusNotFound).JSON(fiber.Map{"error": "accept not found", "code": "NOT_FOUND"})
	}
	a, err := h.Repo.Behaviour.TakeBack(c.Context(), projectID, acceptID)
	if errors.Is(err, pgx.ErrNoRows) {
		return c.Status(fiber.StatusNotFound).JSON(fiber.Map{"error": "accept not found", "code": "NOT_FOUND"})
	}
	if err != nil {
		apiErr := ResolveDBError(err, "behaviour")
		return c.Status(apiErr.HTTPStatus).JSON(fiber.Map{"error": apiErr.Message, "code": apiErr.Code})
	}
	h.audit(c, projectID, actorOf(c), repository.AuditBehaviourAcceptRemoved, a)
	return c.JSON(fiber.Map{"ok": true})
}

func (h *BehaviourHandler) audit(c fiber.Ctx, projectID string, actor bulkActor, action string, a domain.BehaviourAccept) {
	auditDetached(c.Context(), h.Repo, repository.AuditEvent{
		ProjectID: projectID, ActorUserID: actor.userID, Action: action,
		TargetType: "behaviour_accept", TargetID: a.ID, TargetName: a.Service + " " + a.Question + " " + a.Target,
		IP: actor.ip, UserAgent: actor.userAgent,
		MetadataJSON: map[string]any{"service": a.Service, "question": a.Question, "target": a.Target, "host_id": a.HostID},
	})
}
