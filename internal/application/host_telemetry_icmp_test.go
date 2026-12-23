package application

import (
	"encoding/json"
	"strings"
	"testing"
)

// ICMP type 0 is echo reply, so it must survive as a value and not read as absent.
func TestFirewallEventKeepsICMPType(t *testing.T) {
	var events []eventPayload
	if err := json.Unmarshal([]byte(`[{"proto":"ICMP","icmp_type":0},{"proto":"proto_47"}]`), &events); err != nil {
		t.Fatal(err)
	}
	out, err := json.Marshal(firewallEventRows(events))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(out), `"icmp_type"`) != 1 || !strings.Contains(string(out), `"icmp_type":0`) {
		t.Errorf("rows = %s", out)
	}
}
