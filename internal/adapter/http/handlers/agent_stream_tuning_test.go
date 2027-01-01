package handlers

import (
	"encoding/json"
	"strings"
	"testing"

	agentv1 "github.com/wafio/wafio-cp-backend/shared/agentpb"
)

func TestLiveDecisionTuningFields(t *testing.T) {
	with, err := json.Marshal(newLiveDecisionDTO(&agentv1.WAFDecisionEvent{
		TuningComponents: []string{"json:/content"}, TuningEngines: []string{"cmd"},
	}))
	if err != nil || !strings.Contains(string(with), `"tuning_components":["json:/content"],"tuning_engines":["cmd"]`) {
		t.Errorf("%v %s", err, with)
	}
	without, err := json.Marshal(newLiveDecisionDTO(&agentv1.WAFDecisionEvent{}))
	if err != nil || strings.Contains(string(without), "tuning_") {
		t.Errorf("%v %s", err, without)
	}
}
