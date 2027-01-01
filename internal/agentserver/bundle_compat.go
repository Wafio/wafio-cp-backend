package agentserver

import (
	"log"
	"slices"

	"github.com/wafio/wafio-cp-backend/internal/engine"
)

// bundleForAgent returns the bundle sent on this connection: the stored one, with the legacy keys of v1
// documents rewritten by engine.NormalizeBundle, in the form this agent takes. The rewrites are never
// stored.
func (h *streamHandle) bundleForAgent(bundle []byte) []byte {
	out, legacy := engine.NormalizeBundle(bundle)
	h.noteChanges(legacy)
	return h.inAgentForm(out)
}

// scoresBots reports an agent that reads bot_protection.good_bots.
func (h *streamHandle) scoresBots() bool { return slices.Contains(h.features, engine.FeatureBotScore) }

// inAgentForm names in the challenge allowlist the good bots that the agent cannot tell by their
// addresses (engine.WithCrawlerNames).
func (h *streamHandle) inAgentForm(bundle []byte) []byte {
	return engine.WithCrawlerNames(bundle, h.scoresBots())
}

// takes reports whether the agent can receive the bundle. One over the limit ends the stream, at every
// connect again, so it is not sent and the agent keeps the settings it has.
func (h *streamHandle) takes(bundle []byte) bool {
	if len(bundle) <= engine.MaxAgentBundleBytes {
		return true
	}
	log.Printf("[agentserver] agent=%q keeps its settings: the new ones are %d bytes and it accepts %d",
		h.agentName, len(bundle), engine.MaxAgentBundleBytes)
	return false
}

// noteChanges logs the legacy rewrites a bundle sent on this connection had:
// once per connection, scope and rewrite.
func (h *streamHandle) noteChanges(legacy []string) {
	for _, line := range legacy {
		if _, seen := h.legacyLogged.LoadOrStore(line, struct{}{}); !seen {
			log.Printf("[agentserver] agent=%q: %s", h.agentName, line)
		}
	}
}
