package engine

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
)

// maxSemanticBaseScore bounds every semantic_policies.<engine>.base_score.
const maxSemanticBaseScore = 9999

// maxOverrideThreshold bounds a path rule_override threshold, like the
// project thresholds.
const maxOverrideThreshold = 9999

// ignoredValue is a stored value the parser dropped instead of failing the
// whole config (see LoadResult.ignored).
type ignoredValue struct {
	key      string // JSON path, e.g. semantic_policies.sql.base_score
	value    string
	want     string // accepted range, e.g. "0–9999"
	fallback string // what applies instead
}

// ownBaseScoreEngines are the engines whose own base_score is
// honoured, in the order dropOutOfRangeBaseScores receives their policies.
var ownBaseScoreEngines = [...]string{"sql", "xss", "cmd", "php", "python", "lfi", "ssrf", "java"}

// dropOutOfRangeBaseScores clears an out-of-range base_score on those
// engines (sql … java, in ownBaseScoreEngines order) and reports it. Before that change
// these keys were accepted and ignored, so a stored config may carry any
// value; failing the whole bundle over one would take an upgraded agent down
// (live and cached bundle alike). Treated as absent, the engine keeps its
// category or default base score.
func dropOutOfRangeBaseScores(at string, policies ...*SemanticPolicyJSON) []ignoredValue {
	var dropped []ignoredValue
	for i, p := range policies {
		if p == nil || p.BaseScore == nil {
			continue
		}
		if v := *p.BaseScore; v < 0 || v > maxSemanticBaseScore {
			dropped = append(dropped, ignoredValue{
				key: at + "." + ownBaseScoreEngines[i] + ".base_score", value: strconv.Itoa(v),
				want: fmt.Sprintf("0–%d", maxSemanticBaseScore), fallback: "the engine keeps its category or default base score",
			})
			p.BaseScore = nil
		}
	}
	return dropped
}

// detectorPolicyKeys are the detectors whose semantic_policies key was
// accepted and ignored before it became configurable (2026-10-16), in
// the order dropOutOfRangeDetectorBaseScores receives their policies.
var detectorPolicyKeys = [...]string{"jwt", "graphql"}

// dropOutOfRangeDetectorBaseScores is dropOutOfRangeBaseScores for the JWT
// and GraphQL detectors: a stored config may carry any value under these
// keys, so the agent drops an out-of-range one (default base score applies)
// and a control-plane save rejects it.
func dropOutOfRangeDetectorBaseScores(at string, jwt, graphql *SemanticPolicyJSON) []ignoredValue {
	var dropped []ignoredValue
	for i, p := range []*SemanticPolicyJSON{jwt, graphql} {
		if p == nil || p.BaseScore == nil {
			continue
		}
		if v := *p.BaseScore; v < 0 || v > maxSemanticBaseScore {
			dropped = append(dropped, ignoredValue{
				key: at + "." + detectorPolicyKeys[i] + ".base_score", value: strconv.Itoa(v),
				want: fmt.Sprintf("0–%d", maxSemanticBaseScore), fallback: "the detector keeps its default base score",
			})
			p.BaseScore = nil
		}
	}
	return dropped
}

// engineEntry is one engine key with its policy.
type engineEntry struct {
	key    string
	policy *SemanticPolicyJSON
}

// engineEntries lists the twenty engine policies of semantic_policies, in the order of the keys.
func (s *SemanticPoliciesConfig) engineEntries() []engineEntry {
	return []engineEntry{
		{"sql", s.SQL}, {"xss", s.XSS}, {"cmd", s.CMD}, {"php", s.PHP},
		{"python", s.Python}, {"lfi", s.LFI}, {"ssrf", s.SSRF}, {"java", s.Java},
		{"nosql", s.NoSQL}, {"ssti", s.SSTI}, {"xxe", s.XXE}, {"deser", s.Deser},
		{"ldap", s.LDAP}, {"proto_pollution", s.ProtoPollution},
		{"jwt", s.JWT}, {"graphql", s.GraphQL},
		{"header_injection", s.HeaderInjection}, {"open_redirect", s.OpenRedirect},
		{"prompt_injection", s.PromptInjection}, {"anomaly", s.Anomaly},
	}
}

// engineEntries lists the twenty engine policies of a path override, in the order of the keys.
func (ov *PathSemanticOverride) engineEntries() []engineEntry {
	return []engineEntry{
		{"sql", ov.SQL}, {"xss", ov.XSS}, {"cmd", ov.CMD}, {"php", ov.PHP},
		{"python", ov.Python}, {"lfi", ov.LFI}, {"ssrf", ov.SSRF}, {"java", ov.Java},
		{"nosql", ov.NoSQL}, {"ssti", ov.SSTI}, {"xxe", ov.XXE}, {"deser", ov.Deser},
		{"ldap", ov.LDAP}, {"proto_pollution", ov.ProtoPollution},
		{"jwt", ov.JWT}, {"graphql", ov.GraphQL},
		{"header_injection", ov.HeaderInjection}, {"open_redirect", ov.OpenRedirect},
		{"prompt_injection", ov.PromptInjection}, {"anomaly", ov.Anomaly},
	}
}

// dropUnknownActions clears an action that is neither "block" nor "log" and reports it. The agent
// loads the document with the engine blocking, as when no action is set; a control-plane save
// rejects it and names the key.
func dropUnknownActions(at string, entries []engineEntry) []ignoredValue {
	var dropped []ignoredValue
	for _, e := range entries {
		if e.policy == nil {
			continue
		}
		switch e.policy.Action {
		case "", EngineActionBlock, EngineActionLog:
		default:
			dropped = append(dropped, ignoredValue{
				key: at + "." + e.key + ".action", value: strconv.Quote(string(e.policy.Action)),
				want: `"block" or "log"`, fallback: "the engine keeps the action it inherits, block when none is set",
			})
			e.policy.Action = ""
		}
	}
	return dropped
}

// sanitizeRuleOverride applies the range rules to a path rule_override. A threshold
// outside 1–9999 is dropped (0 or less meant the path never blocks or logs;
// the project threshold applies instead), and each category override is laid
// over cats (the project's effective categories, DefaultRulesJSON-filled)
// so a field it omits keeps the project's value instead of 0. A field of a
// category of the default document outside its range (base_score 0–999,
// sensitivity 1–3, confidence 0–1) falls back to that inherited value.
func sanitizeRuleOverride(at string, ro *PathRuleOverride, cats CategoryConfig) []ignoredValue {
	var dropped []ignoredValue
	for _, t := range []struct {
		name string
		v    **int
	}{{"block_threshold", &ro.BlockThreshold}, {"log_threshold", &ro.LogThreshold}} {
		if *t.v == nil {
			continue
		}
		if v := **t.v; v < 1 || v > maxOverrideThreshold {
			dropped = append(dropped, ignoredValue{
				key: at + "." + t.name, value: strconv.Itoa(v),
				want: fmt.Sprintf("1–%d", maxOverrideThreshold), fallback: "the project threshold applies on this path",
			})
			*t.v = nil
		}
	}
	if len(ro.rawCategories) > 0 {
		names := make([]string, 0, len(ro.rawCategories))
		for name := range ro.rawCategories {
			names = append(names, name)
		}
		sort.Strings(names) // deterministic ignored-value order
		defaults := defaultCategories()
		filled := make(map[string]CategoryMeta, len(ro.rawCategories))
		for _, name := range names {
			inherited := cats[name] // zero for a name the default document does not hold
			meta := inherited
			if err := json.Unmarshal(ro.rawCategories[name], &meta); err != nil {
				meta = ro.Categories[name] // unreachable: the same bytes decoded once already
			}
			if _, known := defaults[name]; known {
				dropped = append(dropped, clampOverrideCategory(at+".categories."+name, &meta, inherited)...)
			}
			filled[name] = meta
		}
		ro.Categories = filled
	}
	return dropped
}

// clampOverrideCategory resets each out-of-range field of a rule_override
// category to the inherited (project-effective) value and reports it.
func clampOverrideCategory(at string, meta *CategoryMeta, inherited CategoryMeta) []ignoredValue {
	const fallback = "the project's value for the category applies on this path"
	var dropped []ignoredValue
	if meta.BaseScore < 0 || meta.BaseScore > 999 {
		dropped = append(dropped, ignoredValue{key: at + ".base_score", value: strconv.Itoa(meta.BaseScore), want: "0–999", fallback: fallback})
		meta.BaseScore = inherited.BaseScore
	}
	if meta.Sensitivity != 0 && (meta.Sensitivity < 1 || meta.Sensitivity > 3) {
		dropped = append(dropped, ignoredValue{key: at + ".sensitivity", value: strconv.Itoa(meta.Sensitivity), want: "1–3", fallback: fallback})
		meta.Sensitivity = inherited.Sensitivity
	}
	if meta.Confidence < 0 || meta.Confidence > 1 {
		dropped = append(dropped, ignoredValue{key: at + ".confidence", value: strconv.FormatFloat(meta.Confidence, 'g', -1, 64), want: "0–1", fallback: fallback})
		meta.Confidence = inherited.Confidence
	}
	return dropped
}
