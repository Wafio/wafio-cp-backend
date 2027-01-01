package repository

import (
	"context"
	"os"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/wafio/wafio-cp-backend/internal/application"
	"github.com/wafio/wafio-cp-backend/internal/domain"
)

// ran is ev with the program at exe, as an agent that confirmed it sends it.
func ran(ev application.TraceEventPayload, exe string) application.TraceEventPayload {
	ev.ExePath, ev.ExeOnHost = exe, true
	return ev
}

// unconfirmed is ev with a path the agent could not confirm on the host.
func unconfirmed(ev application.TraceEventPayload, exe string) application.TraceEventPayload {
	ev.ExePath, ev.ExeOnHost = exe, false
	return ev
}

func inContainer(ev application.TraceEventPayload) application.TraceEventPayload {
	ev.IsContainer = true
	return ev
}

const (
	cloexec  = 0o2000000
	oWrite   = 0o1101 // O_WRONLY|O_CREAT|O_TRUNC
	snakeoil = "/etc/ssl/private/ssl-cert-snakeoil.key"
)

func TestPgIsreadyShadowReadRules(t *testing.T) {
	const perl = "/usr/bin/perl"
	read := openOf("pg_isready", "sh", "cron", "/etc/shadow", 0, false, 3, cloexec, 3)
	for name, ev := range map[string]application.TraceEventPayload{
		"the system Perl":                ran(read, perl),
		"the system Perl, not confirmed": unconfirmed(read, perl),
		"no program path":                read,
		"a health check in a container":  inContainer(unconfirmed(read, perl)),
		"a container without a path":     inContainer(read),
	} {
		wantStored(t, name, ev, 1)
	}
	for name, ev := range map[string]application.TraceEventPayload{
		"the name on another program":      ran(read, "/tmp/pg_isready"),
		"the same, not confirmed":          unconfirmed(read, "/tmp/pg_isready"),
		"the same in a container":          inContainer(unconfirmed(read, "/tmp/pg_isready")),
		"a write without a path":           withFlags(read, oWrite),
		"a write in a container":           withFlags(inContainer(unconfirmed(read, perl)), oWrite),
		"another program in a container":   inContainer(openOf("cat", "sh", "runc", "/etc/shadow", 0, false, 3, 0, 3)),
		"another program without any path": openOf("cat", "sh", "cron", "/etc/shadow", 0, false, 3, 0, 3),
	} {
		wantOpens(t, name, ev)
	}
}

func TestTarServiceReadRule(t *testing.T) {
	const tar = "/usr/bin/tar"
	read := func(file string) application.TraceEventPayload {
		return openOf("tar", "systemd", "swapper/0", file, 0, false, 3, cloexec, 3)
	}
	shadow := read("/etc/shadow")
	// A tar whose parent has exited is a child of PID 1: the event reads like a service's.
	orphan := ran(shadow, tar)
	wantOpens(t, "a tar service, rule as shipped", ran(shadow, tar))
	wantOpens(t, "a background tar left by a shell that exited, rule as shipped", orphan)

	rules := builtinRules("p", "h")
	for i := range rules {
		rules[i].Enabled = rules[i].Enabled || rules[i].Name == "Downgrade tar service reads under /etc"
	}
	check := func(name string, ev application.TraceEventPayload, lowered bool) {
		t.Helper()
		got, stored := replayRules(t, slices.Clone(rules), ev)
		if !stored || (got.Severity == 2) != lowered || (!lowered && got.Severity < 3) {
			t.Errorf("%s: stored=%v severity=%d (%s), want lowered=%v", name, stored, got.Severity, got.Description, lowered)
		}
	}
	check("a background tar left by a shell that exited", orphan, true)
	for _, file := range []string{"/etc/shadow", "/etc/gshadow", "/etc/sudoers", "/etc/ssh/ssh_host_ed25519_key", snakeoil} {
		for _, exe := range []string{tar, "/bin/tar"} {
			check("tar service, "+exe+" "+file, ran(read(file), exe), true)
		}
	}
	from := func(parent, grandparent string) application.TraceEventPayload {
		return ran(openOf("tar", parent, grandparent, "/etc/shadow", 0, false, 3, 0, 3), tar)
	}
	for name, ev := range map[string]application.TraceEventPayload{
		"another program":                 ran(openOf("cat", "systemd", "swapper/0", "/etc/shadow", 0, false, 3, 0, 3), "/usr/bin/cat"),
		"the name on a program elsewhere": ran(shadow, "/tmp/tar"),
		"a path not confirmed":            unconfirmed(shadow, tar),
		"no program path":                 shadow,
		"a shell below a web server":      from("sh", "php-fpm8.5"),
		"a web server":                    from("php-fpm8.5", "php-fpm8.5"),
		"a shell below nginx":             from("sh", "nginx"),
		"a cron job":                      from("sh", "cron"),
		"a service script":                from("backup.sh", "systemd"),
		"a user's systemd manager":        from("systemd", "systemd"),
		"a user who is not root":          ran(openOf("tar", "systemd", "swapper/0", "/etc/shadow", 33, false, 3, 0, 3), tar),
		"a refused open":                  ran(openOf("tar", "systemd", "swapper/0", "/etc/shadow", 0, false, -13, cloexec, 3), tar),
		"a write":                         withFlags(ran(shadow, tar), oWrite),
		"a key outside /etc":              ran(read("/root/.ssh/id_ed25519"), tar),
	} {
		check(name, ev, false)
	}
}

func TestPostgreSQLServerKeyReadRule(t *testing.T) {
	const server = "/usr/lib/postgresql/17/bin/postgres"
	read := func(comm, parent, grandparent, file string, uid, ret int) application.TraceEventPayload {
		return openOf(comm, parent, grandparent, file, uid, false, ret, cloexec, 3)
	}
	start := read("postgres", "pg_ctl", "pg_ctlcluster", snakeoil, 104, 3)
	for name, ev := range map[string]application.TraceEventPayload{
		"start":                   ran(start, server),
		"reload":                  ran(read("postgres", "systemd", "swapper/0", snakeoil, 104, 3), server),
		"pg_ctl run by a service": ran(read("postgres", "pg_ctl", "systemd", snakeoil, 104, 3), server),
	} {
		wantStored(t, name, ev, 2)
	}
	for name, ev := range map[string]application.TraceEventPayload{
		"another key, at start":           ran(read("postgres", "pg_ctl", "pg_ctlcluster", exampleSSLKey, 104, 3), server),
		"a database session":              ran(read("postgres", "postgres", "systemd", snakeoil, 104, 3), server),
		"a program a session runs":        ran(read("cat", "sh", "postgres", snakeoil, 104, 3), "/usr/bin/cat"),
		"another program at that lineage": ran(read("cat", "pg_ctl", "pg_ctlcluster", snakeoil, 104, 3), "/usr/bin/cat"),
		"the name on a program elsewhere": ran(start, "/tmp/postgres"),
		"a path not confirmed":            unconfirmed(start, server),
		"no program path":                 start,
		"pg_ctl run from a shell":         ran(read("postgres", "pg_ctl", "sh", snakeoil, 104, 3), server),
		"root":                            ran(read("postgres", "pg_ctl", "pg_ctlcluster", snakeoil, 0, 3), server),
		"a refused open":                  ran(read("postgres", "pg_ctl", "pg_ctlcluster", snakeoil, 104, -13), server),
		"a write":                         withFlags(ran(start, server), oWrite),
		"the password file":               ran(read("postgres", "pg_ctl", "pg_ctlcluster", "/etc/shadow", 104, 3), server),
	} {
		wantOpens(t, name, ev)
	}

	// A user's rule at the default priority comes before the built-in.
	mine := func(action string, severity *int) []domain.DetectionRule {
		return append(builtinRules("p", "h"), domain.DetectionRule{ID: "mine", Name: "mine", Enabled: true, Action: action,
			SeverityOverride: severity, Priority: 100, Conditions: []domain.RuleCondition{{Field: "filename", Op: "eq", Value: snakeoil}}})
	}
	four := 4
	if got, stored := replayRules(t, mine(domain.RuleActionEscalate, &four), ran(start, server)); !stored || got.Severity != 4 {
		t.Errorf("a user's escalate rule: stored=%v severity=%d, want 4 stored", stored, got.Severity)
	}
	if got, stored := replayRules(t, mine(domain.RuleActionSuppress, nil), ran(start, server)); stored {
		t.Errorf("a user's suppress rule: stored at severity %d, want dropped", got.Severity)
	}
}

// Migration 000143 on hosts seeded before it (TEST_DB_URL): up gives what a new host is seeded
// with and keeps every flag, down gives what was there, and custom rules are not written.
func TestDBServiceReadsMigration(t *testing.T) {
	pool := traceSeedTestPool(t)
	projectID := uuid.NewString()
	ctx := context.Background()
	repo := NewDetectionRulesRepo(pool)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	run := func(direction string) {
		t.Helper()
		sql, err := os.ReadFile("../../../migrations/000143_incident_rules." + direction + ".sql")
		if err != nil {
			t.Fatal(err)
		}
		exec(string(sql))
	}
	rows := func(host string) string {
		t.Helper()
		var out string
		if err := pool.QueryRow(ctx, `SELECT COALESCE(string_agg(concat_ws('|', name, built_in, description, enabled, action, conditions::text,
			severity_override, priority, tags::text), E'\n' ORDER BY name, built_in), '') FROM trace_detection_rules
			WHERE project_id=$1 AND host_id=$2`, projectID, host).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	const isready = "Downgrade pg_isready shadow read"
	const oldIsready = `[{"field":"comm","op":"eq","value":"pg_isready"},{"field":"event_name","op":"eq","value":"openat"},{"field":"filename","op":"eq","value":"/etc/shadow"},{"field":"event_name","op":"eq","value":"openat"},{"field":"flags","op":"bit_none","value":579}]`
	renamed := hostSecurityAgentRules(projectID)[0].Name
	added := []string{}
	for _, r := range serviceReadRules(projectID) {
		added = append(added, r.Name)
	}
	exec(`INSERT INTO projects VALUES($1)`, projectID)
	hosts := []string{uuid.NewString(), uuid.NewString()}
	seeded := map[string]string{}
	before := map[string]string{}
	for i, host := range hosts {
		exec(`INSERT INTO hosts VALUES($1)`, host)
		if err := repo.SeedBuiltinRules(ctx, projectID, host); err != nil {
			t.Fatal(err)
		}
		sev := 1
		if _, err := repo.CreateRule(ctx, domain.DetectionRule{ProjectID: projectID, HostID: host, Name: hostSecurityFirstName, Enabled: true,
			Action: domain.RuleActionDowngrade, SeverityOverride: &sev, Conditions: []domain.RuleCondition{{Field: "exe_path", Op: "eq", Value: ""}}}); err != nil {
			t.Fatal(err)
		}
		if i == 1 {
			exec(`UPDATE trace_detection_rules SET enabled=false WHERE project_id=$1 AND host_id=$2 AND built_in
				AND (name LIKE $3 || '%' OR name = $4)`, projectID, host, isready, renamed)
		}
		seeded[host] = rows(host)
		exec(`DELETE FROM trace_detection_rules WHERE project_id=$1 AND host_id=$2 AND built_in AND name = ANY($3)`, projectID, host, added)
		exec(`UPDATE trace_detection_rules SET conditions=$3::jsonb, description=$4 WHERE project_id=$1 AND host_id=$2 AND built_in AND name=$5`,
			projectID, host, oldIsready, "pg_isready health checks touch the account database through libwrap resolution. The read is bounded and expected.", isready)
		exec(`UPDATE trace_detection_rules SET name=$3 WHERE project_id=$1 AND host_id=$2 AND built_in AND name=$4`, projectID, host, hostSecurityFirstName, renamed)
		before[host] = rows(host)
		if before[host] == seeded[host] {
			t.Fatal("nothing to migrate")
		}
	}
	for _, direction := range []string{"up", "down", "up", "up"} {
		run(direction)
		for _, host := range hosts {
			want := seeded[host]
			if direction == "down" {
				want = before[host]
			}
			if got := rows(host); got != want {
				t.Fatalf("after %s, host %s:\n%s\nwant\n%s", direction, host, got, want)
			}
		}
	}
}
