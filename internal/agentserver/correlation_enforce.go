package agentserver

import (
	"slices"

	agentv1 "github.com/wafio/wafio-cp-backend/shared/agentpb"
	"github.com/wafio/wafio-cp-backend/shared/tracefilter"
)

// Correlation enforcement delivery: the project's chains with action kill go
// to every host agent stream that reports the Hello feature, as
// BundleUpdate{command_id="trace:correlation"}, when the stream connects and
// whenever the project's chains change. The agent does not ack it; the next
// change or connect sends the whole set again. Agents without the feature
// never get the message.

func (h *streamHandle) supportsCorrelationEnforcement() bool {
	return isHostAgentKind(h.agentKind) && slices.Contains(h.features, tracefilter.CorrelationEnforcementFeature)
}

// PushCorrelationEnforcement sends the project's kill chains to its host
// agents that handle them.
func (s *Server) PushCorrelationEnforcement(projectID string) {
	if s == nil || projectID == "" || s.CorrelationEnforcement == nil {
		return
	}
	for _, h := range s.streamsWhere(func(h *streamHandle) bool {
		return h.projectID == projectID && h.supportsCorrelationEnforcement()
	}) {
		go s.sendCorrelationEnforcementNow(h)
	}
}

// sendCorrelationEnforcement sends the project's kill chains to one newly
// connected stream.
func (s *Server) sendCorrelationEnforcement(h *streamHandle) {
	if s.CorrelationEnforcement == nil || !h.supportsCorrelationEnforcement() {
		return
	}
	go s.sendCorrelationEnforcementNow(h)
}

// sendCorrelationEnforcementNow builds the message and sends it, one at a
// time per stream: two quick changes cannot reach the agent in the reverse
// order, since the later send reads the rules after the earlier one. Nothing
// is sent while the control plane has not loaded the project's rules.
func (s *Server) sendCorrelationEnforcementNow(h *streamHandle) {
	defer recoverPanic("correlation-enforcement")
	h.correlationMu.Lock()
	defer h.correlationMu.Unlock()
	body := s.CorrelationEnforcement(h.projectID)
	if body == nil {
		return
	}
	msg := correlationEnforcementMessage(body)
	_ = s.sendBounded(h, func() error { return h.send(msg) })
}

func correlationEnforcementMessage(body []byte) *agentv1.ServerMessage {
	return &agentv1.ServerMessage{Kind: &agentv1.ServerMessage_Bundle{Bundle: &agentv1.BundleUpdate{
		CommandId:  tracefilter.CorrelationEnforcementCommandID,
		BundleJson: body,
	}}}
}
