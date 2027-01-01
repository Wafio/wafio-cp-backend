package handlers

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/gofiber/fiber/v3"

	"github.com/wafio/wafio-cp-backend/internal/adapter/repository"
	"github.com/wafio/wafio-cp-backend/internal/domain"
	"github.com/wafio/wafio-cp-backend/internal/engine"
)

const (
	bundleCodeTooLarge = "BUNDLE_TOO_LARGE"
	bundleCodeBusy     = "BUNDLE_BUSY"
)

// BundleLimitAnswers answers for the size check the repository makes on every change to what the
// bundle of a WAF agent is built from. A refused change gets 409, whatever the handler made of the
// error, and one that gave up waiting for other changes gets 503. A change that is saved while a bundle stays over the limit says so in bundle_warning; an
// answer without a body (204) has no place for it.
func BundleLimitAnswers(c fiber.Ctx) error {
	report := &repository.BundleReport{}
	c.SetContext(repository.WithBundleReport(c.Context(), report))
	err := c.Next()
	if report.Busy {
		return c.Status(fiber.StatusServiceUnavailable).JSON(fiber.Map{
			"error": "Other changes to this project are still being saved. Try again in a moment.",
			"code":  bundleCodeBusy,
		})
	}
	if report.Agent == "" {
		return err
	}
	if report.Refused {
		return c.Status(fiber.StatusConflict).JSON(fiber.Map{
			"error": fmt.Sprintf("The WAF agent %q can receive a configuration of at most %s bytes; with this change it would be %s bytes. "+
				"Use fewer or shorter rules and lists, or serve some applications from another agent.",
				shownName(report.Agent), groupDigits(engine.MaxAgentBundleBytes), groupDigits(report.Size)),
			"code": bundleCodeTooLarge,
		})
	}
	status := c.Response().StatusCode()
	if err != nil || status < 200 || status > 299 || !strings.HasPrefix(string(c.Response().Header.ContentType()), fiber.MIMEApplicationJSON) {
		return err
	}
	var body map[string]json.RawMessage
	if json.Unmarshal(c.Response().Body(), &body) != nil || body == nil {
		return nil
	}
	body["bundle_warning"], _ = json.Marshal(fmt.Sprintf(
		"Saved, but the configuration of the WAF agent %q is %s bytes and it can receive at most %s bytes, so it gets no changes until this is smaller.",
		shownName(report.Agent), groupDigits(report.Size), groupDigits(engine.MaxAgentBundleBytes)))
	return c.JSON(body)
}

// bundleSizeAge is how long a measured size is shown before it is measured again, so that a list of
// agents does not build their bundles on every call.
const bundleSizeAge = 30 * time.Second

// bundleAnswerWait is the longest an answer waits for a size that is being measured.
const bundleAnswerWait = time.Second

// bundleBuildTime bounds one build made for the lists, which no request cancels.
const bundleBuildTime = 15 * time.Second

type measuredBundle struct {
	size int
	at   time.Time
}

// sentBundles is a BundleSizer that also knows the size of what it last built for a connected agent.
type sentBundles interface {
	KnownBundleSize(agentID string) (size int, at time.Time, ok bool)
}

// knownSize returns the newest size known for the agent, and whether it is recent enough to stand.
func (h *AgentManagerHandler) knownSize(agentID string) (m measuredBundle, fresh bool) {
	v, _ := h.bundleSizes.Load(agentID)
	m, _ = v.(measuredBundle)
	if sent, ok := h.Bundles.(sentBundles); ok {
		if size, at, ok := sent.KnownBundleSize(agentID); ok && at.After(m.at) {
			m = measuredBundle{size: size, at: at}
		}
	}
	return m, time.Since(m.at) < bundleSizeAge
}

// markOverLimit sets BundleOverLimit on the WAF agents whose bundle is larger than they accept. One
// goroutine at a time builds the bundles whose size is not known, however many requests ask. The
// request that starts it waits for the first build only; an agent without a size yet is not marked.
func (h *AgentManagerHandler) markOverLimit(ctx context.Context, agents []repository.AgentWithHostInfo) {
	if h.Bundles == nil {
		return
	}
	var unknown []repository.AgentWithHostInfo
	for _, a := range agents {
		if a.Kind != domain.AgentKindWAF {
			continue
		}
		if _, fresh := h.knownSize(a.ID); !fresh {
			unknown = append(unknown, a)
		}
	}
	// shortcut: while the builder is in the list of one request, the agents of another wait for a
	// later call; give it a queue when a fleet is so large that this takes minutes.
	if len(unknown) > 0 && h.measuring.TryLock() {
		first := make(chan struct{})
		go h.measureBundles(unknown, first)
		select {
		case <-first:
		case <-time.After(bundleAnswerWait):
		case <-ctx.Done():
		}
	}
	for i := range agents {
		a := &agents[i]
		if a.Kind != domain.AgentKindWAF {
			continue
		}
		if m, _ := h.knownSize(a.ID); m.size > engine.MaxAgentBundleBytes {
			a.BundleOverLimit = &domain.BundleOverLimit{Size: m.size, Limit: engine.MaxAgentBundleBytes}
		}
	}
}

// measureBundles is the one builder of markOverLimit, which holds measuring for it. It closes first
// after its first agent. A bundle that cannot be measured is logged: the list itself can still be read.
func (h *AgentManagerHandler) measureBundles(agents []repository.AgentWithHostInfo, first chan struct{}) {
	signal := sync.OnceFunc(func() { close(first) })
	defer func() {
		if r := recover(); r != nil {
			slog.Error("fleet_bundle_measure_panic", "panic", r)
		}
		h.measuring.Unlock()
		signal()
	}()
	for _, a := range agents {
		if _, fresh := h.knownSize(a.ID); !fresh {
			ctx, cancel := context.WithTimeout(context.Background(), bundleBuildTime)
			size, err := h.Bundles.BundleBytes(ctx, a.ProjectID, a.ID, nil)
			cancel()
			if err != nil {
				slog.Warn("fleet_bundle_measure_failed", "agent_id", a.ID, "err", err)
			} else {
				h.bundleSizes.Store(a.ID, measuredBundle{size: size, at: time.Now()})
			}
		}
		signal()
	}
}
