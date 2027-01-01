package handlers

import (
	"encoding/json"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gofiber/fiber/v3"
	"github.com/jackc/pgx/v5"
	"github.com/wafio/wafio-cp-backend/internal/adapter/http/auth"
	"github.com/wafio/wafio-cp-backend/internal/adapter/repository"
	"github.com/wafio/wafio-cp-backend/internal/domain"
	"github.com/wafio/wafio-cp-backend/internal/engine"
)

// WAFBotsHandler serves the bad bot protection of an application, under /api/projects/:id/apps/:appId.
type WAFBotsHandler struct {
	Repo        *repository.Repository
	AgentServer interface{ PushBundleToProject(projectID string) }
}

const (
	// botCardWindow is the time the numbers and the programs of the card cover.
	botCardWindow = 7 * 24 * time.Hour
	// botCardPrograms is the most programs the card lists.
	botCardPrograms = 100
)

type botChallenge struct {
	Enabled bool   `json:"enabled"`
	Trigger string `json:"trigger"`
}

type botCard struct {
	BotBlock             *bool              `json:"bot_block"`
	Challenge            botChallenge       `json:"challenge"`
	AgentBotScore        *bool              `json:"agent_bot_score"`
	LoginProtectionPaths []string           `json:"login_protection_paths"`
	Exempt               []domain.BotExempt `json:"bot_exempt"`
	// New counts what the notice counts and no member has looked at, listed programs or not.
	New int `json:"new"`
	// SearchEnginesMissing: the search engines the policy of the app does not name as good bots.
	SearchEnginesMissing []string                `json:"search_engines_missing"`
	From                 time.Time               `json:"from"`
	Numbers              repository.BotNumbers   `json:"numbers"`
	Programs             []repository.BotProgram `json:"programs"`
}

func (h *WAFBotsHandler) failed(c fiber.Ctx, what string, err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return c.Status(fiber.StatusNotFound).JSON(fiber.Map{"error": "not found"})
	}
	slog.Error("waf_bots_"+what+"_failed", "project_id", c.Params("id"), "app_id", c.Params("appId"), "err", err)
	return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "failed to " + strings.ReplaceAll(what, "_", " ")})
}

// loginPaths returns the paths of a path_exceptions list that have login protection on.
func loginPaths(raw []byte) []string {
	out := []string{}
	var list []engine.PathExceptionConfig
	if len(raw) == 0 || json.Unmarshal(raw, &list) != nil {
		return out
	}
	for _, e := range list {
		if !e.Disabled && e.LoginProtection != nil && e.LoginProtection.Enabled {
			out = append(out, e.Path)
		}
	}
	return out
}

type knownGoodBot struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Page string `json:"page"`
	// ListFetchedAt is null before the first fetch of the addresses.
	ListFetchedAt *time.Time `json:"list_fetched_at"`
}

// GoodBots serves GET .../waf/good-bots of a project or an application: the ready list and when each good
// bot was last seen.
func (h *WAFBotsHandler) GoodBots(c fiber.Ctx) error {
	ctx := c.Context()
	fetched, err := h.Repo.WAF.GoodBotListsFetched(ctx)
	if err != nil {
		return h.failed(c, "load_good_bots", err)
	}
	seen, err := h.Repo.WAF.GoodBotsSeen(ctx, c.Params("id"), c.Params("appId"), time.Now().Add(-repository.AppDecisionsMaxWindow))
	if err != nil {
		return h.failed(c, "load_good_bots", err)
	}
	catalog := []knownGoodBot{}
	for _, list := range engine.GoodBotCatalog() {
		item := knownGoodBot{ID: list.ID, Name: list.Name, Page: list.Page}
		if at, ok := fetched[list.ID]; ok {
			item.ListFetchedAt = &at
		}
		catalog = append(catalog, item)
	}
	return c.JSON(fiber.Map{"catalog": catalog, "last_seen": seen})
}

// Get serves GET .../bots: the switches, the numbers of the last week and the programs.
func (h *WAFBotsHandler) Get(c fiber.Ctx) error {
	ctx, projectID, appID := c.Context(), c.Params("id"), c.Params("appId")
	state, err := h.Repo.WAF.BotState(ctx, projectID, appID)
	if err != nil {
		return h.failed(c, "load_bot_protection", err)
	}
	app, err := h.Repo.App.GetByID(ctx, appID)
	if err != nil {
		return h.failed(c, "load_bot_protection", err)
	}
	pc, err := domain.ParseProxyConfig(app.ProxyConfig)
	if err != nil {
		return h.failed(c, "load_bot_protection", err)
	}
	now := time.Now().UTC()
	card := botCard{
		BotBlock:             pc.BotBlock,
		Challenge:            botChallenge{Trigger: "always"},
		AgentBotScore:        state.AgentBotScore,
		LoginProtectionPaths: loginPaths(state.PathExceptions),
		Exempt:               domain.ActiveBotExempt(pc.BotExempt, now),
		SearchEnginesMissing: engine.MissingSearchEngines(state.GoodBots),
		From:                 now.Add(-botCardWindow).Truncate(time.Second),
	}
	if len(state.Challenge) > 0 {
		var stored botChallenge
		if json.Unmarshal(state.Challenge, &stored) == nil {
			card.Challenge.Enabled = stored.Enabled
			if stored.Trigger != "" {
				card.Challenge.Trigger = stored.Trigger
			}
		}
	}
	if card.Numbers, err = h.Repo.WAF.BotNumbers(ctx, projectID, appID, card.From); err != nil {
		return h.failed(c, "load_bot_protection", err)
	}
	if card.Programs, err = h.Repo.WAF.BotPrograms(ctx, projectID, appID, card.From); err != nil {
		return h.failed(c, "load_bot_protection", err)
	}
	seen, err := h.Repo.WAF.BotProgramsSeen(ctx, projectID, appID)
	if err != nil {
		return h.failed(c, "load_bot_protection", err)
	}
	for i := range card.Programs {
		// A stored app has no notice, so nothing on it is new.
		card.Programs[i].New = pc.BotBlock != nil && card.Programs[i].Refused && !seen[card.Programs[i].Key()]
	}
	if pc.BotBlock != nil {
		keys, err := h.Repo.WAF.BotRefusedKeys(ctx, appID)
		if err != nil {
			return h.failed(c, "load_bot_protection", err)
		}
		for _, key := range keys {
			if !seen[key] {
				card.New++
			}
		}
	}
	// New ones first, so that the cut keeps what the notice is about.
	slices.SortStableFunc(card.Programs, func(a, b repository.BotProgram) int {
		switch {
		case a.New == b.New:
			return 0
		case a.New:
			return -1
		}
		return 1
	})
	card.Programs = card.Programs[:min(len(card.Programs), botCardPrograms)]
	return c.JSON(card)
}

// Seen serves POST .../bots/seen: the refused programs of the week raise no notice again.
func (h *WAFBotsHandler) Seen(c fiber.Ctx) error {
	projectID, appID := c.Params("id"), c.Params("appId")
	keys, err := h.Repo.WAF.BotRefusedKeys(c.Context(), appID)
	if err != nil {
		return h.failed(c, "mark_programs_seen", err)
	}
	if len(keys) > 0 {
		if err := h.Repo.WAF.MarkBotProgramsSeen(c.Context(), projectID, appID, keys); err != nil {
			return h.failed(c, "mark_programs_seen", err)
		}
	}
	return c.SendStatus(fiber.StatusNoContent)
}

func (h *WAFBotsHandler) push(projectID string) {
	if h.AgentServer != nil {
		go h.AgentServer.PushBundleToProject(projectID)
	}
}

func (h *WAFBotsHandler) audit(c fiber.Ctx, action string, metadata map[string]any) {
	actor, _ := c.Locals(auth.UserIDKey).(string)
	_ = h.Repo.Audit.Log(c.Context(), repository.AuditEvent{ProjectID: c.Params("id"), ActorUserID: actor, Action: action,
		TargetType: "app", TargetID: c.Params("appId"), IP: c.IP(), UserAgent: string(c.Request().Header.UserAgent()),
		MetadataJSON: metadata})
}

// EndExempt serves DELETE .../bots/exempt?network=: it takes one entry out of proxy_config.bot_exempt.
func (h *WAFBotsHandler) EndExempt(c fiber.Ctx) error {
	network := c.Query("network")
	err := h.Repo.WAF.EndBotExempt(c.Context(), c.Params("id"), c.Params("appId"), network)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return c.Status(fiber.StatusNotFound).JSON(fiber.Map{"error": "no exemption for this network", "code": "BOT_EXEMPT_NOT_FOUND"})
	case err != nil:
		return h.failed(c, "end_the_exemption", err)
	}
	h.push(c.Params("id"))
	h.audit(c, "waf.bot.exempt_ended", map[string]any{"network": network})
	return c.SendStatus(fiber.StatusNoContent)
}

// Put serves PUT .../bots {"block": true|false|null}: null removes proxy_config.bot_block, so that the bot
// score only records. With block true, add_search_engines also names the missing search engines as good bots.
func (h *WAFBotsHandler) Put(c fiber.Ctx) error {
	var body struct {
		Block            json.RawMessage `json:"block"`
		AddSearchEngines bool            `json:"add_search_engines"`
	}
	var block *bool
	if err := c.Bind().Body(&body); err != nil || len(body.Block) == 0 || json.Unmarshal(body.Block, &block) != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "block is true, false or null", "code": "BOT_BLOCK_INVALID"})
	}
	ctx, projectID, appID := c.Context(), c.Params("id"), c.Params("appId")
	metadata := map[string]any{"bot_block": block}
	if block != nil && *block && body.AddSearchEngines {
		actor, _ := c.Locals(auth.UserIDKey).(string)
		saved, err := h.Repo.WAF.BlockBotsWithSearchEngines(ctx, projectID, appID, actor, storedDetectionLevel)
		if errors.Is(err, engine.ErrGoodBotsFull) {
			return c.Status(fiber.StatusConflict).JSON(fiber.Map{"error": err.Error(), "code": "BOT_GOOD_BOTS_FULL"})
		}
		if err != nil {
			return h.failed(c, "save_bot_protection", err)
		}
		if len(saved.Added) > 0 {
			metadata["search_engines_added"] = saved.Added
			h.auditPolicy(c, saved)
		}
	} else if err := h.Repo.WAF.SetBotBlock(ctx, projectID, appID, block); err != nil {
		return h.failed(c, "save_bot_protection", err)
	}
	h.push(projectID)
	h.audit(c, "waf.bot.block_updated", metadata)
	return c.JSON(fiber.Map{"bot_block": block})
}

// auditPolicy records the save of the policy that added good bots, as a save of the policy records itself.
func (h *WAFBotsHandler) auditPolicy(c fiber.Ctx, saved repository.SearchEngineSave) {
	projectID, appID := c.Params("id"), c.Params("appId")
	actor, _ := c.Locals(auth.UserIDKey).(string)
	event := repository.AuditEvent{ProjectID: projectID, ActorUserID: actor, Action: repository.AuditWafAppConfigUpdated,
		TargetType: "app", TargetID: appID, IP: c.IP(), UserAgent: string(c.Request().Header.UserAgent())}
	if saved.OfProject {
		event.Action, event.TargetType, event.TargetID = repository.AuditWafConfigSaved, "project", projectID
		if project, err := h.Repo.Project.GetByID(c.Context(), projectID); err == nil {
			event.TargetName = project.Name
		}
	} else if app, err := h.Repo.App.GetByID(c.Context(), appID); err == nil {
		event.TargetName = app.Name
	}
	if parsed, err := engine.LoadRuleMapFromJSON(saved.Rules); err == nil {
		event.MetadataJSON = buildConfigMeta(parsed, saved.Rules, nil)
	}
	_ = h.Repo.Audit.Log(c.Context(), event)
}

// LetIn serves POST .../waf/decisions/:decisionId/let-in: "this was a real visitor". It stores the verdict
// false_positive and exempts the client address from the bot score for 24 hours.
func (h *WAFBotsHandler) LetIn(c fiber.Ctx) error {
	id, at, err := feedbackIdentity(c)
	if err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "decision ID and recorded_at are required"})
	}
	var body struct {
		Note string `json:"note"`
	}
	if len(c.Body()) > 0 {
		if err := c.Bind().Body(&body); err != nil {
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "invalid body"})
		}
	}
	body.Note = strings.TrimSpace(body.Note)
	if utf8.RuneCountInString(body.Note) > 2000 {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "note must be at most 2000 characters"})
	}
	actor, _ := c.Locals(auth.UserIDKey).(string)
	feedback, added, list, err := h.Repo.WAF.LetVisitorIn(c.Context(), domain.WAFDecisionFeedback{
		ProjectID: c.Params("id"), AppID: c.Params("appId"), DecisionID: id, DecisionRecordedAt: at,
		ActorUserID: actor, Verdict: "false_positive", Note: body.Note}, time.Now())
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return c.Status(fiber.StatusNotFound).JSON(fiber.Map{"error": "decision not found"})
	case errors.Is(err, repository.ErrNoClientAddress):
		return c.Status(fiber.StatusConflict).JSON(fiber.Map{"error": err.Error(), "code": "BOT_NO_CLIENT_ADDRESS"})
	case err != nil:
		return h.failed(c, "let_the_visitor_in", err)
	}
	h.push(c.Params("id"))
	h.audit(c, "waf.bot.visitor_let_in", map[string]any{"network": added.Network, "until": added.Until,
		"decision_id": id, "decision_recorded_at": at, "feedback_id": feedback.ID})
	return c.Status(fiber.StatusCreated).JSON(fiber.Map{"feedback": feedback, "network": added.Network,
		"until": added.Until, "bot_exempt": list})
}
