package application

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wafio/wafio-cp-backend/internal/domain"
)

// analyticsStore is a Firewall analytics store with fixed answers that notes which reads it got.
type analyticsStore struct {
	domain.FirewallAnalyticsStore
	current, prev map[string]int64
	unique        int64
	peak          [24]int64
	topIPs        []domain.FirewallTopIPRow
	fail          bool

	mu    sync.Mutex
	calls map[string]int
}

func (s *analyticsStore) note(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.calls == nil {
		s.calls = map[string]int{}
	}
	s.calls[name]++
}

func (s *analyticsStore) FirewallDropsSummaryRange(_ context.Context, _ []string, _, beforeTs int64) (map[string]int64, error) {
	if beforeTs == 0 {
		s.note("current")
		return s.current, s.err()
	}
	s.note("previous")
	return s.prev, s.err()
}
func (s *analyticsStore) FirewallUniqueIPCount(context.Context, []string, int64) (int64, error) {
	s.note("unique")
	return s.unique, s.err()
}
func (s *analyticsStore) FirewallPeakHours(context.Context, []string, int64) ([24]int64, error) {
	s.note("peak")
	return s.peak, s.err()
}
func (s *analyticsStore) FirewallTopIPsRange(context.Context, []string, int64, int) ([]domain.FirewallTopIPRow, error) {
	s.note("top")
	return s.topIPs, s.err()
}
func (s *analyticsStore) err() error {
	if s.fail {
		return errFakeStore
	}
	return nil
}

// countryByIP gives each address the country the test assigned it.
type countryByIP map[string]string

func (c countryByIP) Enrich(ip string) (string, string, float64, float64, string) {
	return "", c[ip], 0, 0, ""
}

func analyticsAgents() []domain.EBPFAgent {
	return []domain.EBPFAgent{{ID: "a1", Name: "one"}, {ID: "a2", Name: "two"}}
}

func computeAnalytics(t *testing.T, store *analyticsStore, geo domain.GeoEnricher, rangeKey string, agents []domain.EBPFAgent, ports fakePortPolicies) (string, []domain.FirewallTopIPRow, bool) {
	t.Helper()
	svc := &FirewallAnalytics{Store: store, Geo: geo, PortPolicies: ports}
	window := ParseFirewallRange(rangeKey, time.Unix(1_800_000_000, 0))
	data, rows, loaded, err := svc.computeFirewallAnalytics(context.Background(), agents, window)
	if err != nil {
		t.Fatal(err)
	}
	return string(data), rows, loaded
}

func TestComputeFirewallAnalyticsFullWindow(t *testing.T) {
	store := &analyticsStore{
		current: map[string]int64{"blocklist": 10, "syn_flood": 5, "mystery": 2},
		prev:    map[string]int64{"blocklist": 4},
		unique:  7,
		peak:    [24]int64{3: 9},
		topIPs: []domain.FirewallTopIPRow{
			{SrcIP: "1.1.1.1", Total: 30}, {SrcIP: "1.1.1.2", Total: 12}, {SrcIP: "2.2.2.2", Total: 9},
			{SrcIP: "3.3.3.3", Total: 4}, {SrcIP: "4.4.4.4", Total: 2},
		},
	}
	geo := countryByIP{"1.1.1.1": "US", "1.1.1.2": "US", "2.2.2.2": "GB", "4.4.4.4": "ZZ"}
	data, rows, loaded := computeAnalytics(t, store, geo, "24h", analyticsAgents(), fakePortPolicies{"a1": 2, "a2": 3})
	const want = `{"active_rules":5,"agents":[{"id":"a1","name":"one","online":false,"last_seen":null,"registered_at":"0001-01-01T00:00:00Z"},{"id":"a2","name":"two","online":false,"last_seen":null,"registered_at":"0001-01-01T00:00:00Z"}],"attack_origins":[{"code":"US","name":"United States","count":42,"pct":247.05882352941177},{"code":"GB","name":"United Kingdom","count":9,"pct":52.94117647058824},{"code":"XX","name":"Unknown / Private","count":4,"pct":23.52941176470588},{"code":"ZZ","name":"Unknown / Private","count":2,"pct":11.76470588235294}],"countries_count":2,"drops_current":{"blocklist":10,"egress":0,"geo_block":0,"other":2,"port_policy":0,"port_scan":0,"rate_limit":0,"syn_flood":5},"drops_previous":{"blocklist":4,"egress":0,"geo_block":0,"other":0,"port_policy":0,"port_scan":0,"rate_limit":0,"syn_flood":0},"peak_hours":[0,0,0,9,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"range":"24h","since":"2027-01-14T08:00:00Z","total_current":17,"total_previous":4,"unique_ips":7}`
	var at struct {
		GeneratedAt time.Time `json:"generated_at"`
	}
	if err := json.Unmarshal([]byte(data), &at); err != nil || time.Since(at.GeneratedAt) > time.Minute {
		t.Errorf("generated_at %s: %v", at.GeneratedAt, err)
	}
	data = strings.Replace(data, `"generated_at":"`+at.GeneratedAt.Format(time.RFC3339)+`",`, "", 1)
	if data != want {
		t.Errorf("analytics:\n got  %s\n want %s", data, want)
	}
	if !loaded || len(rows) != 5 {
		t.Errorf("top IPs: loaded=%v rows=%d", loaded, len(rows))
	}
}

func TestComputeFirewallAnalyticsAllRangeHasNoPreviousWindow(t *testing.T) {
	store := &analyticsStore{current: map[string]int64{"egress": 1}}
	data, _, _ := computeAnalytics(t, store, nil, "all", analyticsAgents(), fakePortPolicies{})
	if store.calls["previous"] != 0 || store.calls["top"] != 0 {
		t.Errorf("reads: %v", store.calls)
	}
	var got struct {
		Since         *time.Time       `json:"since"`
		Previous      map[string]int64 `json:"drops_previous"`
		AttackOrigins []any            `json:"attack_origins"`
		Countries     int              `json:"countries_count"`
		ActiveRules   int              `json:"active_rules"`
	}
	if err := json.Unmarshal([]byte(data), &got); err != nil {
		t.Fatal(err)
	}
	if got.Since != nil || len(got.Previous) != 8 || got.Previous["egress"] != 0 || got.AttackOrigins == nil || len(got.AttackOrigins) != 0 || got.Countries != 0 || got.ActiveRules != 0 {
		t.Errorf("analytics: %s", data)
	}
}

func TestComputeFirewallAnalyticsKeepsZerosWhenReadsFail(t *testing.T) {
	store := &analyticsStore{fail: true, current: map[string]int64{"egress": 9}}
	data, rows, loaded := computeAnalytics(t, store, countryByIP{}, "7d", analyticsAgents(), fakePortPolicies{"a1": 4})
	var got struct {
		TotalCurrent int64 `json:"total_current"`
		UniqueIPs    int64 `json:"unique_ips"`
		ActiveRules  int   `json:"active_rules"`
		PeakHours    []int `json:"peak_hours"`
	}
	if err := json.Unmarshal([]byte(data), &got); err != nil {
		t.Fatal(err)
	}
	if got.TotalCurrent != 0 || got.UniqueIPs != 0 || got.ActiveRules != 4 || len(got.PeakHours) != 24 || loaded || rows != nil {
		t.Errorf("analytics: %s loaded=%v rows=%v", data, loaded, rows)
	}
}

func TestComputeFirewallAnalyticsWithoutAgentsReadsNothing(t *testing.T) {
	store := &analyticsStore{}
	data, _, _ := computeAnalytics(t, store, countryByIP{}, "1h", nil, fakePortPolicies{})
	if len(store.calls) != 0 {
		t.Errorf("reads: %v", store.calls)
	}
	var got struct {
		Agents []any `json:"agents"`
	}
	if err := json.Unmarshal([]byte(data), &got); err != nil || got.Agents == nil || len(got.Agents) != 0 {
		t.Errorf("agents: %s (%v)", data, err)
	}
}

func TestComputeFirewallAnalyticsUnknownOriginsCountAsOneCountry(t *testing.T) {
	store := &analyticsStore{
		current: map[string]int64{"blocklist": 10},
		topIPs:  []domain.FirewallTopIPRow{{SrcIP: "9.9.9.9", Total: 5}, {SrcIP: "8.8.8.8", Total: 5}},
	}
	data, _, _ := computeAnalytics(t, store, countryByIP{"8.8.8.8": "ZZ"}, "1h", analyticsAgents()[:1], fakePortPolicies{"a1": 1})
	var got struct {
		Countries int `json:"countries_count"`
		Origins   []struct {
			Code  string  `json:"code"`
			Count int64   `json:"count"`
			Pct   float64 `json:"pct"`
		} `json:"attack_origins"`
	}
	if err := json.Unmarshal([]byte(data), &got); err != nil {
		t.Fatal(err)
	}
	if got.Countries != 2 || len(got.Origins) != 2 || got.Origins[0].Count != 5 || got.Origins[0].Pct != 50 {
		t.Errorf("origins: %s", data)
	}
}

func TestComputeFirewallAnalyticsListsAtMostFifteenOrigins(t *testing.T) {
	codes := []string{"US", "GB", "DE", "FR", "JP", "CN", "IN", "BR", "CA", "AU", "IT", "ES", "NL", "SE", "NO", "CH", "PL"}
	geo := countryByIP{}
	var rows []domain.FirewallTopIPRow
	for i, cc := range codes {
		ip := fmt.Sprintf("10.0.0.%d", i)
		geo[ip] = cc
		rows = append(rows, domain.FirewallTopIPRow{SrcIP: ip, Total: 100 - i})
	}
	store := &analyticsStore{current: map[string]int64{"blocklist": 1000}, topIPs: rows}
	data, _, _ := computeAnalytics(t, store, geo, "30d", analyticsAgents(), fakePortPolicies{})
	var got struct {
		Countries int `json:"countries_count"`
		Origins   []struct {
			Code string `json:"code"`
		} `json:"attack_origins"`
	}
	if err := json.Unmarshal([]byte(data), &got); err != nil {
		t.Fatal(err)
	}
	if got.Countries != 17 || len(got.Origins) != 15 || got.Origins[0].Code != "US" || got.Origins[14].Code != "NO" {
		t.Errorf("origins: %s", data)
	}
}

func TestComputeFirewallAnalyticsMarksAgentsOnline(t *testing.T) {
	now := time.Now()
	stale := now.Add(-time.Hour)
	agents := []domain.EBPFAgent{{ID: "a1", LastSeen: &now}, {ID: "a2", LastSeen: &stale}, {ID: "a3"}}
	data, _, _ := computeAnalytics(t, &analyticsStore{}, nil, "all", agents, fakePortPolicies{"a1": 1, "a2": 1, "a3": 1})
	var got struct {
		Agents []struct {
			Online bool `json:"online"`
		} `json:"agents"`
	}
	if err := json.Unmarshal([]byte(data), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Agents) != 3 || !got.Agents[0].Online || got.Agents[1].Online || got.Agents[2].Online {
		t.Errorf("agents: %s", data)
	}
}
