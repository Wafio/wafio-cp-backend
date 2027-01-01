package repository

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/google/uuid"
)

const (
	hostSecurityUpFile   = "../../../migrations/000136_tencent_host_security_reads.up.sql"
	hostSecurityDownFile = "../../../migrations/000136_tencent_host_security_reads.down.sql"
	// hostSecurityFirstName is the rule's name as 000136 wrote it; 000143 renamed it.
	hostSecurityFirstName = "Downgrade verified Tencent Cloud security agent reads"
)

func hostSecuritySQL(t *testing.T, path string) string {
	t.Helper()
	sql, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(sql)
}

// The complete built-in library, in the order ingest runs it: the rules that raise a credential
// read must not win over the one that lowers the verified security agent.
func TestHostSecurityAgentReadsAreLowered(t *testing.T) {
	for _, comm := range []string{"YDService", "ParseLoop", "FileMonLoop", "PollLoop"} {
		for file, loud := range map[string]int{"/etc/shadow": 4, "/proc/1234/environ": 3} {
			check := func(what string, severity, uid int, verified bool, flags int64, comm string) int {
				t.Helper()
				ev := openEv(comm, "systemd", file, severity, uid, verified)
				ev.Flags = flags
				got, stored := replayEvent(t, ev)
				if !stored {
					t.Errorf("%s %s %s: not stored", comm, file, what)
				}
				return got.Severity
			}
			if got := check("verified", 3, 0, true, 0, comm); got != 1 {
				t.Errorf("%s reads %s, verified: severity %d, want 1", comm, file, got)
			}
			for _, kept := range []struct {
				what     string
				uid      int
				verified bool
				flags    int64
				comm     string
			}{
				{"unverified", 0, false, 0, comm},
				{"non-root", 1000, true, 0, comm},
				{"write", 0, true, 1, comm},
				{"another name", 0, true, 0, "xmrig"},
			} {
				if got := check(kept.what, 3, kept.uid, kept.verified, kept.flags, kept.comm); got < loud {
					t.Errorf("%s reads %s, %s: severity %d, want at least %d", kept.comm, file, kept.what, got, loud)
				}
			}
		}
	}
}

func TestHostSecurityAgentMigrationMatchesBuiltins(t *testing.T) {
	up, down := hostSecuritySQL(t, hostSecurityUpFile), hostSecuritySQL(t, hostSecurityDownFile)
	for _, line := range strings.Split(up+down, "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), "--") && strings.Contains(strings.ToLower(line), "enabled") {
			t.Fatalf("migration 000136 writes enabled: %s", line)
		}
	}
	q := func(s string) string { return strings.ReplaceAll(s, "'", "''") }
	names := map[string]bool{}
	for _, r := range hostSecurityAgentRules("p") {
		names[r.Name] = true
	}
	found := 0
	for _, r := range builtinRules("p", "h") {
		if !names[r.Name] {
			continue
		}
		found++
		r.Name = hostSecurityFirstName
		conds, _ := json.Marshal(r.Conditions)
		tags, _ := json.Marshal(r.Tags)
		want := fmt.Sprintf("'%s', '%s', true, '%s', '%s'::jsonb, %s, %d, ARRAY(SELECT jsonb_array_elements_text('%s'::jsonb))",
			q(r.Name), q(r.Description), r.Action, q(string(conds)), strconv.Itoa(*r.SeverityOverride), r.Priority, tags)
		if !strings.Contains(up, want) {
			t.Errorf("%s: up does not insert the seeded definition", r.Name)
		}
		if !strings.Contains(down, "'"+q(r.Name)+"'") {
			t.Errorf("%s: down does not remove it", r.Name)
		}
	}
	if found != len(names) {
		t.Fatalf("builtinRules seeds %d of %d host security agent rules", found, len(names))
	}
}

// Replays 000136 on a host seeded before it (TEST_DB_URL): down leaves the earlier library, up
// adds the rule once as a new host gets it, and the operator's flag and custom rules survive.
func TestHostSecurityAgentMigrationReplay(t *testing.T) {
	pool := traceSeedTestPool(t)
	ctx := context.Background()
	up, down := hostSecuritySQL(t, hostSecurityUpFile), hostSecuritySQL(t, hostSecurityDownFile)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	projectID, hostID := uuid.NewString(), uuid.NewString()
	exec(`INSERT INTO projects VALUES($1)`, projectID)
	exec(`INSERT INTO hosts VALUES($1)`, hostID)
	repo := NewDetectionRulesRepo(pool)
	if err := repo.SeedBuiltinRules(ctx, projectID, hostID); err != nil {
		t.Fatal(err)
	}
	rule := hostSecurityAgentRules(projectID)[0]
	custom := rule
	custom.HostID = hostID
	if _, err := repo.CreateRule(ctx, custom); err != nil {
		t.Fatal(err)
	}
	all := len(builtinRules(projectID, hostID))
	exec(`UPDATE trace_detection_rules SET name = $1 WHERE built_in AND name = $2`, hostSecurityFirstName, rule.Name)
	rule.Name = hostSecurityFirstName
	exec(down)
	if got := snapshotBuiltins(t, pool, hostID); len(got) != all-1 {
		t.Fatalf("%d built-ins after down, want %d", len(got), all-1)
	}
	exec(up)
	exec(up) // adds nothing the second time (snapshotBuiltins refuses a duplicate)
	var seeded []byte
	for _, r := range builtinRules(projectID, hostID) {
		if r.Name == hostSecurityAgentRules(projectID)[0].Name {
			seeded, _ = json.Marshal(r.Conditions)
			rule = r
			rule.Name = hostSecurityFirstName
		}
	}
	after := snapshotBuiltins(t, pool, hostID)
	got, ok := after[rule.Name]
	if !ok || len(after) != all {
		t.Fatalf("after up: %d built-ins, rule present %v", len(after), ok)
	}
	var gotConds, wantConds any
	_ = json.Unmarshal([]byte(got.Conditions), &gotConds)
	_ = json.Unmarshal(seeded, &wantConds)
	gj, _ := json.Marshal(gotConds)
	wj, _ := json.Marshal(wantConds)
	if !got.Enabled || got.Action != rule.Action || got.Priority != rule.Priority || got.Desc != rule.Description ||
		!slices.Equal(got.Tags, rule.Tags) || got.Severity == nil || *got.Severity != *rule.SeverityOverride || string(gj) != string(wj) {
		t.Fatalf("stored %+v differs from the seeded rule %+v", got, rule)
	}
	exec(`UPDATE trace_detection_rules SET enabled = false WHERE built_in AND name = $1`, rule.Name)
	exec(up)
	if snapshotBuiltins(t, pool, hostID)[rule.Name].Enabled {
		t.Fatal("up switched a disabled built-in on")
	}
	exec(down)
	var kept int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM trace_detection_rules WHERE NOT built_in AND name = $1`, custom.Name).Scan(&kept); err != nil || kept != 1 {
		t.Fatalf("custom rules after down: %d (%v), want 1", kept, err)
	}
}
