package repository

import (
	"encoding/json"
	"os"
	"strconv"
	"strings"
	"testing"
)

const (
	credentialMountsUpFile   = "../../../migrations/000129_systemd_credential_mounts.up.sql"
	credentialMountsDownFile = "../../../migrations/000129_systemd_credential_mounts.down.sql"
)

// credMount is a mount event of the credential setup with its mount flags.
func credMount(parent, file string, flags int64) replayCase {
	ev := mountEv("(sd-mkdcreds)", parent, "systemd", file, 0)
	ev.Flags = flags
	return replayCase{name: parent + " " + file, ev: ev}
}

// Ubuntu 24.04, systemd-tmpfiles-clean and a unit with LoadCredential: the
// credential setup mounts in "(sd-mkdcreds)" under "(<binary>)" under PID 1
// (flags as measured). Kept at MEDIUM, tagged; look-alikes stay HIGH.
func TestSystemdCredentialMountRule(t *testing.T) {
	medium := []replayCase{
		credMount("(tmpfiles)", "", 540672),   // MS_SLAVE|MS_REC
		credMount("(tmpfiles)", "tmpfs", 270), // nosuid,nodev,noexec,nosymfollow
		credMount("(fwupdmgr)", "ramfs", 270), // where tmpfs is missing
		credMount("(true)", "/dev/shm", 8192), // MS_MOVE of the prepared store
	}
	for _, c := range medium {
		got, stored := replayEvent(t, c.ev)
		if !stored || got.Severity != 2 || !strings.Contains(got.Description, "unverified-identity") {
			t.Errorf("%s: stored=%v severity=%d %q", c.name, stored, got.Severity, got.Description)
		}
	}
	inContainer := mountEv("(sd-mkdcreds)", "(tmpfiles)", "systemd", "tmpfs", 0)
	inContainer.IsContainer = true
	loud := []replayCase{
		{name: "same name in a container", ev: inContainer, minSeverity: 3},
		{name: "non-root", ev: mountEv("(sd-mkdcreds)", "(tmpfiles)", "systemd", "tmpfs", 1000), minSeverity: 3},
		{name: "plain parent name", ev: mountEv("(sd-mkdcreds)", "bash", "systemd", "tmpfs", 0), minSeverity: 3},
		{name: "grandparent not systemd", ev: mountEv("(sd-mkdcreds)", "(tmpfiles)", "sshd-session", "tmpfs", 0), minSeverity: 3},
		{name: "other name", ev: mountEv("(sd-mkdcred)", "(tmpfiles)", "systemd", "tmpfs", 0), minSeverity: 3},
		{name: "block device", ev: mountEv("(sd-mkdcreds)", "(tmpfiles)", "systemd", "/dev/sda1", 0), minSeverity: 3},
		{name: "overlay", ev: mountEv("(sd-mkdcreds)", "(tmpfiles)", "systemd", "overlay", 0), minSeverity: 3},
		{name: "bind of /dev/shm, not a move", ev: credMount("(true)", "/dev/shm", 4096).ev, minSeverity: 3},
		{name: "move from elsewhere", ev: credMount("(true)", "/tmp", 8192).ev, minSeverity: 3},
	}
	for _, c := range loud {
		got, stored := replayEvent(t, c.ev)
		if !stored || got.Severity < c.minSeverity {
			t.Errorf("%s: stored=%v severity=%d, want >= %d", c.name, stored, got.Severity, c.minSeverity)
		}
	}
}

// Migration 000129 inserts exactly what builtinRules seeds and never writes enabled.
func TestSystemdCredentialMigrationMatchesBuiltins(t *testing.T) {
	up, err := os.ReadFile(credentialMountsUpFile)
	if err != nil {
		t.Fatal(err)
	}
	down, err := os.ReadFile(credentialMountsDownFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, sql := range []string{string(up), string(down)} {
		for _, line := range strings.Split(sql, "\n") {
			if !strings.HasPrefix(strings.TrimSpace(line), "--") && strings.Contains(strings.ToLower(line), "enabled") {
				t.Fatalf("migration 000129 writes enabled: %s", line)
			}
		}
	}
	q := func(s string) string { return strings.ReplaceAll(s, "'", "''") }
	names := map[string]bool{}
	for _, r := range systemdCredentialRules("p") {
		names[r.Name] = true
	}
	found := 0
	for _, r := range builtinRules("p", "h") {
		if !names[r.Name] {
			continue
		}
		found++
		conds, _ := json.Marshal(r.Conditions)
		tags, _ := json.Marshal(r.Tags)
		if !strings.Contains(string(up), "'"+q(r.Name)+"', '"+q(r.Description)+"', true, '"+r.Action+"', '"+q(string(conds))+"'::jsonb, "+strconv.Itoa(*r.SeverityOverride)+", "+strconv.Itoa(r.Priority)+", ARRAY(SELECT jsonb_array_elements_text('"+string(tags)+"'::jsonb))") {
			t.Errorf("%s: up does not insert the seeded definition", r.Name)
		}
		if !strings.Contains(string(down), "'"+q(r.Name)+"'") {
			t.Errorf("%s: down does not remove it", r.Name)
		}
	}
	if found != len(names) {
		t.Fatalf("builtinRules seeds %d of %d credential rules", found, len(names))
	}
}
