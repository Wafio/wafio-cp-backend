package handlers

import (
	"testing"

	"github.com/wafio/wafio-cp-backend/shared/hostpolicy"
)

// A packet limit that cuts normal connections is refused when it is new; the stored one can be saved again.
func TestPacketLimitOfASave(t *testing.T) {
	stored := &hostpolicy.FullConfigAPI{Global: hostpolicy.GlobalConfigAPI{MaxPayloadBytes: 1000}}
	for _, tc := range []struct {
		name   string
		limit  uint32
		stored *hostpolicy.FullConfigAPI
		ok     bool
	}{
		{"no limit", 0, nil, true},
		{"the smallest accepted", 1500, nil, true},
		{"just below it", 1499, nil, false},
		{"one byte", 1, stored, false},
		{"the stored one again", 1000, stored, true},
		{"another low one over a stored low one", 1024, stored, false},
	} {
		if err := checkPacketLimit(tc.limit, tc.stored); (err == nil) != tc.ok {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
}

// Starting to enforce is refused with a packet limit that cuts normal connections. A host that enforces keeps it.
func TestEnforceNeedsAUsablePacketLimit(t *testing.T) {
	state := func(enabled, monitor bool, limit uint32) hostpolicy.FullConfigAPI {
		return hostpolicy.FullConfigAPI{Global: hostpolicy.GlobalConfigAPI{Enabled: enabled, MonitorOnly: monitor, MaxPayloadBytes: limit}}
	}
	monitor, off, enforcing := state(true, true, 1000), state(false, false, 1000), state(true, false, 1000)
	for _, tc := range []struct {
		name   string
		cfg    hostpolicy.FullConfigAPI
		stored *hostpolicy.FullConfigAPI
		ok     bool
	}{
		{"monitor to enforce", enforcing, &monitor, false},
		{"off to enforce", enforcing, &off, false},
		{"nothing stored", enforcing, nil, false},
		{"enforcing already", enforcing, &enforcing, true},
		{"stays in monitor", monitor, &monitor, true},
		{"no limit", state(true, false, 0), &monitor, true},
		{"a usable limit", state(true, false, 1500), &monitor, true},
	} {
		if err := checkEnforce(tc.cfg, tc.stored); (err == nil) != tc.ok {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
}

// A new rate limit that comes to no whole packet in a window is refused; the stored one can be saved again.
func TestRateLimitOfAWindow(t *testing.T) {
	low := hostpolicy.RateConfigAPI{WindowMs: 10, MaxPPS: 1}
	for _, tc := range []struct {
		name   string
		rate   hostpolicy.RateConfigAPI
		stored *hostpolicy.FullConfigAPI
		ok     bool
	}{
		{"packets come to 0", low, nil, false},
		{"stored like this", low, &hostpolicy.FullConfigAPI{Rate: low}, true},
		{"stored with another window", low, &hostpolicy.FullConfigAPI{Rate: hostpolicy.RateConfigAPI{WindowMs: 1000, MaxPPS: 1}}, false},
		{"a burst makes room", hostpolicy.RateConfigAPI{WindowMs: 10, MaxPPS: 1, BurstPPS: 1}, nil, true},
		{"bytes come to 0", hostpolicy.RateConfigAPI{WindowMs: 10, MaxBPS: 99}, nil, false},
		{"bytes for less than one packet", hostpolicy.RateConfigAPI{WindowMs: 10, MaxBPS: 149_999}, nil, false},
		{"bytes for one packet", hostpolicy.RateConfigAPI{WindowMs: 10, MaxBPS: 150_000}, nil, true},
		{"SYN come to 0", hostpolicy.RateConfigAPI{WindowMs: 10, MaxSynPPS: 99}, nil, false},
		{"exactly one", hostpolicy.RateConfigAPI{WindowMs: 10, MaxSynPPS: 100}, nil, true},
		{"the default window", hostpolicy.RateConfigAPI{MaxPPS: 1}, nil, true},
		{"no limit", hostpolicy.RateConfigAPI{WindowMs: 10}, nil, true},
	} {
		if err := checkRateWindow(tc.rate, tc.stored); (err == nil) != tc.ok {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
}
