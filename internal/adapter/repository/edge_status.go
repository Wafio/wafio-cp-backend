package repository

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/wafio/wafio-cp-backend/internal/domain"
)

// EdgeFeatureState is one part of an EdgeStatus as the server stores and shows it. The values were
// checked against fixed lists before they got here.
type EdgeFeatureState struct {
	Feature         string `json:"feature"`
	State           string `json:"state"`
	Code            string `json:"code"`
	Detail          string `json:"detail"`
	RunningPrevious bool   `json:"running_previous"`
}

// EdgeStatusReport is what an agent reported for one application, after the checks of the agent
// server. Cache and Compression are JSON objects of counters, nil when the agent sent none.
type EdgeStatusReport struct {
	ProjectID, AgentID, AppID string
	Generation                int64
	Features                  []EdgeFeatureState
	Cache, Compression        json.RawMessage
}

// UpsertEdgeStatus replaces the stored report of the application. It stores nothing, and reports
// false, unless the application is in the project and has an enabled assignment to this agent, and
// unless the report is not older than the stored one from the same agent (a lower generation).
func (r *EdgeRepo) UpsertEdgeStatus(ctx context.Context, rep EdgeStatusReport) (bool, error) {
	feats, err := json.Marshal(rep.Features)
	if err != nil {
		return false, err
	}
	var cache, comp any
	if len(rep.Cache) > 0 {
		cache = string(rep.Cache)
	}
	if len(rep.Compression) > 0 {
		comp = string(rep.Compression)
	}
	tag, err := r.pool.Exec(ctx, `INSERT INTO app_edge_status (app_id, project_id, agent_id, generation, features, cache, compression, received_at)
		SELECT a.id, a.project_id, ag.id, $4, $5::jsonb, $6::jsonb, $7::jsonb, NOW()
		FROM apps a
		JOIN waf_agent_apps waa ON waa.app_id = a.id AND waa.enabled = TRUE
		JOIN agents ag ON ag.id = waa.agent_id AND ag.project_id = a.project_id AND ag.kind = 'waf' AND ag.deleted_at IS NULL
		WHERE a.id = $1 AND a.project_id = $2 AND ag.id = $3
		ON CONFLICT (app_id) DO UPDATE SET agent_id = EXCLUDED.agent_id, generation = EXCLUDED.generation, features = EXCLUDED.features,
			cache = EXCLUDED.cache, compression = EXCLUDED.compression, received_at = NOW()
		WHERE app_edge_status.agent_id <> EXCLUDED.agent_id OR app_edge_status.generation <= EXCLUDED.generation`,
		rep.AppID, rep.ProjectID, rep.AgentID, rep.Generation, string(feats), cache, comp)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

// EdgeStatus is a stored report.
type EdgeStatus struct {
	AgentID            string
	Generation         int64
	Features           []EdgeFeatureState
	Cache, Compression json.RawMessage
	ReceivedAt         time.Time
}

// GetEdgeStatus returns the report of the application that the given agent made, nil when there is
// none: a report of an agent the application has left is not shown.
func (r *EdgeRepo) GetEdgeStatus(ctx context.Context, projectID, appID, agentID string) (*EdgeStatus, error) {
	if !canonicalIDs(&projectID, &appID, &agentID) {
		return nil, nil
	}
	s := EdgeStatus{AgentID: agentID}
	var feats []byte
	err := r.pool.QueryRow(ctx, `SELECT generation, features, cache, compression, received_at FROM app_edge_status
		WHERE app_id = $1 AND project_id = $2 AND agent_id = $3`, appID, projectID, agentID).
		Scan(&s.Generation, &feats, &s.Cache, &s.Compression, &s.ReceivedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(feats, &s.Features); err != nil {
		return nil, err
	}
	return &s, nil
}

// SettingsRefused returns, by application, the state of the applications whose newest settings the agent
// that serves them did not take.
func (r *EdgeRepo) SettingsRefused(ctx context.Context, appIDs []string) (map[string]EdgeFeatureState, error) {
	out := map[string]EdgeFeatureState{}
	if len(appIDs) == 0 {
		return out, nil
	}
	rows, err := r.pool.Query(ctx, `SELECT s.app_id::text, COALESCE(f->>'detail', ''), COALESCE((f->>'running_previous')::boolean, false), COALESCE(f->>'code', '')
		FROM app_edge_status s
		JOIN waf_agent_apps waa ON waa.app_id = s.app_id AND waa.agent_id = s.agent_id AND waa.enabled = TRUE
		CROSS JOIN LATERAL jsonb_array_elements(s.features) f
		WHERE s.app_id = ANY($1::uuid[]) AND f->>'feature' = $2 AND f->>'state' = 'refused'`, appIDs, EdgeApp)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var app string
		st := EdgeFeatureState{Feature: EdgeApp, State: "refused"}
		if err := rows.Scan(&app, &st.Detail, &st.RunningPrevious, &st.Code); err != nil {
			return nil, err
		}
		out[app] = st
	}
	return out, rows.Err()
}

// policyChoices are the policy choices an agent before 2.4.0 ignores: the name on the screen and the test of
// the effective rules, and for a choice a custom tuning rule can hold too, the test of such a rule.
var policyChoices = []struct{ name, path, tuningRule string }{
	{"access rules that also hold on longer paths", `$.path_exceptions[*] ? (@.access_below == true)`, ""},
	{"paths kept open under a restricted path", `$.path_exceptions[*] ? (@.access_open == true)`, ""},
	{"refuse a request whose field cannot be encrypted", `$.path_exceptions[*].field_rules[*] ? (@.on_failure == "refuse")`, ""},
	{"count an IPv6 client by its network", `$ ? (@.path_exceptions[*].rate_limit.ipv6_network == true || (@.l7_flood.enabled == true && @.l7_flood.ipv6_network == true) || (@.block_policy.enabled == true && @.block_policy.ipv6_network == true))`, ""},
	{"start the count of blocked requests again", `$.block_policy ? (@.enabled == true && @.count_window_sec > 0)`, ""},
	{"only record the check in Monitor mode", `$.challenge ? (@.enabled == true && @.follow_mode == true)`, ""},
	{"check the script that runs before an exemption by file ending", `$.path_exceptions[*] ? (@.match_script == true)`, ""},
	{"refuse a compressed body past the unpacking limits", `$.semantic_policies ? (@.on_decompress_limit == "block")`, ""},
	{domain.ChoiceFieldExemption, `$.path_exceptions[*].tuning.effect.skip_semantic_in_target[*]`, `$.effect.skip_semantic_in_target[*]`},
}

// PolicyChoicesIgnored returns, by application, the choices of its policy that the agent serving it does not
// know. Rules of its own replace those of the project, except for a challenge they leave out; empty ones replace
// nothing. An agent that has not connected since the feature is stored is left out.
func (r *EdgeRepo) PolicyChoicesIgnored(ctx context.Context, appIDs []string) (map[string][]string, error) {
	out := map[string][]string{}
	if len(appIDs) == 0 {
		return out, nil
	}
	n := len(policyChoices)
	names, paths, tuningRules := make([]string, n), make([]string, n), make([]string, n)
	for i, c := range policyChoices {
		names[i], paths[i], tuningRules[i] = c.name, c.path, c.tuningRule
	}
	rows, err := r.pool.Query(ctx, `SELECT DISTINCT a.id::text, c.name, c.n
		FROM apps a
		JOIN waf_agent_apps waa ON waa.app_id = a.id AND waa.enabled = TRUE
		JOIN agents ag ON ag.id = waa.agent_id AND ag.deleted_at IS NULL AND ag.policy_choices = FALSE
		LEFT JOIN app_configs ac ON ac.app_id = a.id
		LEFT JOIN project_configs pc ON pc.project_id = a.project_id
		CROSS JOIN unnest($2::text[], $3::text[], $4::text[]) WITH ORDINALITY c(name, path, tuning_rule, n)
		WHERE a.id = ANY($1::uuid[])
		  AND (jsonb_path_exists(COALESCE(jsonb_build_object('challenge', pc.rules_json->'challenge') || CASE WHEN jsonb_typeof(ac.rules_json) = 'object' AND ac.rules_json <> '{}' THEN ac.rules_json END, pc.rules_json), c.path::jsonpath)
		    OR EXISTS (SELECT 1 FROM waf_custom_rules r WHERE r.app_id = a.id AND r.enabled AND r.mode = 'tuning'
		      AND jsonb_path_exists(r.tuning, NULLIF(c.tuning_rule, '')::jsonpath)))
		ORDER BY 1, 3`, appIDs, names, paths, tuningRules)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var app, name string
		var n int64
		if err := rows.Scan(&app, &name, &n); err != nil {
			return nil, err
		}
		out[app] = append(out[app], name)
	}
	return out, rows.Err()
}

// BundleGeneration returns the bundle generation of the agent, 0 when it has none.
func (r *EdgeRepo) BundleGeneration(ctx context.Context, agentID string) (int64, error) {
	var gen int64
	err := r.pool.QueryRow(ctx, `SELECT generation FROM waf_agent_bundles WHERE agent_id = $1`, agentID).Scan(&gen)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil
	}
	return gen, err
}
