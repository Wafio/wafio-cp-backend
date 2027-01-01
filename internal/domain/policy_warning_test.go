package domain

import (
	"strings"
	"testing"
)

func TestPolicyWarningNamesTheFieldExemption(t *testing.T) {
	const sentence = "The exemption for a field is not applied: requests are still refused there."
	if m := PolicyNeedsNewerAgentWarning([]string{"a", ChoiceFieldExemption}).Message; !strings.Contains(m, sentence) {
		t.Error(m)
	}
	if m := PolicyNeedsNewerAgentWarning([]string{"a"}).Message; strings.Contains(m, sentence) {
		t.Error(m)
	}
}
