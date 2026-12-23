package repository

import (
	"context"
	"encoding/json"
	"testing"
)

// A proxy_config is written as a whole, and body_spool alone outlives a write that does not name it.
func TestDBUpdateKeepsBodySpool(t *testing.T) {
	f := newTLSDB(t)
	ctx := context.Background()
	app := f.app("spool", "0.0.0.0", 8081)
	for _, step := range []struct {
		write string
		want  any // the stored body_spool, nil for none
	}{
		{`{"max_conns":1}`, nil},
		{`{"body_spool":false,"max_conns":2}`, false},
		{`{"max_conns":3}`, false},
		{`{"body_spool":null,"max_conns":4}`, false},
		{`null`, false},
		{`{"body_spool":true,"max_conns":7}`, true},
		{`{"max_conns":8}`, true},
		{``, true},
	} {
		if err := f.repo.App.UpdateAtomic(ctx, f.project, app, AppPatch{ProxyConfig: json.RawMessage(step.write)}, nil); err != nil {
			t.Fatalf("%s: %v", step.write, err)
		}
		var stored []byte
		if err := f.repo.DB.QueryRow(ctx, `SELECT proxy_config FROM apps WHERE id = $1`, app).Scan(&stored); err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		if err := json.Unmarshal(stored, &doc); err != nil {
			t.Fatalf("%s: stored %s: %v", step.write, stored, err)
		}
		if doc["body_spool"] != step.want {
			t.Errorf("after %q: stored %s, want body_spool %v", step.write, stored, step.want)
		}
	}
}
