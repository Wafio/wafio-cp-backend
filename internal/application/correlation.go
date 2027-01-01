// Correlation chains at ingest: the built-in chains and the per-project
// registry of engines (the engine itself is shared/tracefilter's, which host
// agents run as well for chains with action kill). A completed chain
// escalates the triggering event to CRITICAL.
package application

import (
	"context"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wafio/wafio-cp-backend/shared/tracefilter"
)

// BuiltinCorrelationRules returns the default multi-stage detection chains.
func BuiltinCorrelationRules() []*CorrelationRule {
	return []*CorrelationRule{
		{
			ID:      "webshell-exec-chain",
			Name:    "Web_Shell_Execution_Chain",
			Entity:  CorrelateByProcess,
			MaxSpan: 5 * time.Minute,
			Stages: []CorrelationStage{
				{Conditions: []CorrelationCondition{
					{Field: "event_name", Op: "eq", Value: "openat"},
					{Field: "filename", Op: "starts_with_any", Value: []string{"/dev/shm/", "/tmp/", "/var/tmp/", "/var/www/"}},
				}},
				{Within: time.Minute, Conditions: []CorrelationCondition{
					{Field: "event_name", Op: "in", Value: []string{"fchmodat", "chmod"}},
				}},
				{Within: time.Minute, Conditions: []CorrelationCondition{
					{Field: "event_name", Op: "eq", Value: "execve"},
					{Field: "parent_comm", Op: "in", Value: []string{"nginx", "apache2", "httpd", "php-fpm"}},
				}},
			},
		},
		{
			// Stage 0 is a read of a root-only secret by a process outside the authentication
			// stack; stage 1 is egress to a routable address. /etc/passwd is world-readable and
			// read by nearly every process through NSS, and local DNS (127.0.0.53), syslog
			// (AF_UNIX) or LAN peers are normal follow-ups, so none of them counts. Process names
			// are set by the process itself: a dumper running under an excluded name is missed by
			// this chain (the per-event rules still see its shadow read).
			ID:        "cred-dump-exfil-chain",
			Name:      "Credential_Dump_Exfiltration_Chain",
			Entity:    CorrelateByProcess,
			MaxSpan:   5 * time.Minute,
			Technique: "T1041",
			Tactic:    "Exfiltration",
			Stages: []CorrelationStage{
				{Conditions: []CorrelationCondition{
					{Field: "event_name", Op: "eq", Value: "openat"},
					{Field: "filename", Op: "in", Value: credentialSecretFiles},
					{Field: "exe_verified", Op: "neq", Value: true},
					{Field: "comm", Op: "not_in", Value: authStackComms},
				}},
				{Within: time.Minute, Conditions: []CorrelationCondition{
					{Field: "event_name", Op: "in", Value: []string{"connect", "sendto"}},
					{Field: "dest_scope", Op: "eq", Value: DestScopePublic},
				}},
			},
		},
	}
}

// credentialSecretFiles are the root-only password hash stores (and their
// shadow-utils backups) a credential dump reads.
var credentialSecretFiles = []string{
	"/etc/shadow", "/etc/shadow-", "/etc/gshadow", "/etc/gshadow-", "/etc/security/opasswd",
}

// authStackComms read the shadow files as part of normal authentication,
// account checks or account management (PAM pam_unix, shadow-utils, login
// managers). Names as the kernel reports them (comm, ≤ 15 bytes).
var authStackComms = []string{
	// remote and console login
	"sshd", "sshd-session", "sshd-auth", "login", "agetty", "gdm-session-wor", "lightdm", "sddm-helper",
	// privilege change
	"su", "sudo", "sudoedit", "doas", "pkexec", "polkitd", "polkit-agent-he", "unix_chkpwd", "unix_update",
	// schedulers (pam_unix account checks)
	"cron", "crond", "anacron", "atd",
	// system services
	"systemd", "systemd-logind", "systemd-userdbd", "systemd-homed", "accounts-daemon", "nscd", "sssd", "sssd_be",
	// account management (shadow-utils / passwd)
	"passwd", "chpasswd", "chage", "chsh", "chfn", "useradd", "usermod", "userdel", "groupadd", "groupmod",
	"groupdel", "gpasswd", "newusers", "pwck", "grpck", "vipw", "vigr", "pwconv", "grpconv", "pwunconv", "grpunconv",
}

// canonicalBuiltins indexes the built-in chains by name for
// CanonicalBuiltinCorrelationRule.
var canonicalBuiltins = func() map[string]*CorrelationRule {
	m := map[string]*CorrelationRule{}
	for _, r := range BuiltinCorrelationRules() {
		m[r.Name] = r
	}
	return m
}()

// CanonicalBuiltinCorrelationRule returns the current definition of a
// built-in chain by name (nil if unknown). Built-in rows are seeded per
// project and their stages are not editable, so the stored copy goes stale
// whenever a built-in changes; readers take entity, span, stages and MITRE
// attribution from here instead of from the seeded row.
func CanonicalBuiltinCorrelationRule(name string) *CorrelationRule {
	r, ok := canonicalBuiltins[name]
	if !ok {
		return nil
	}
	cp := *r
	cp.Stages = append([]CorrelationStage(nil), r.Stages...)
	return &cp
}

// CorrelationRegistry holds one engine per project. Ingest evaluates through
// it; CRUD handlers swap rule sets, which resets in-flight chain state for
// that project only. Projects without configured rules fall back to the
// built-in chains.
type CorrelationRegistry struct {
	mu      sync.Mutex
	engines map[string]*CorrelationEngine
	// reads: per project, an engine of its chains that start at a read, which
	// is not fed opens the kernel refused.
	reads map[string]*CorrelationEngine
	// loaded: LoadAll read the stored rule sets. Before it, only projects
	// whose rules were set since are known (set).
	loaded bool
	set    map[string]bool
	// onChange: SetChangeHook.
	onChange atomic.Pointer[func(projectID string)]
}

// SetChangeHook installs fn, called after a project's engine was replaced
// (SetRules) or dropped (Reset), outside the registry lock. The control
// plane sends trace forwarding filters through it. fn must
// not block; nil removes the hook.
func (r *CorrelationRegistry) SetChangeHook(fn func(projectID string)) {
	if fn == nil {
		r.onChange.Store(nil)
		return
	}
	r.onChange.Store(&fn)
}

func (r *CorrelationRegistry) changed(projectID string) {
	if fn := r.onChange.Load(); fn != nil {
		(*fn)(projectID)
	}
}

var correlationRegistry = &CorrelationRegistry{engines: map[string]*CorrelationEngine{}, set: map[string]bool{}}

// Correlations returns the process-wide registry.
func Correlations() *CorrelationRegistry { return correlationRegistry }

// SetRules atomically replaces the engine for a project.
func (r *CorrelationRegistry) SetRules(projectID string, rules []*CorrelationRule) {
	enabled := make([]*CorrelationRule, 0, len(rules))
	for _, rule := range rules {
		if rule != nil {
			enabled = append(enabled, rule)
		}
	}
	r.mu.Lock()
	r.install(projectID, enabled)
	if r.set == nil {
		r.set = map[string]bool{}
	}
	r.set[projectID] = true
	r.mu.Unlock()
	r.changed(projectID)
}

// CorrelationRuleSource is the port the registry loads stored rule sets
// through at startup. The map holds every project that has stored correlation
// rows, each with its enabled rules (an empty slice when every rule is
// disabled); projects absent from the map keep the built-in chains.
type CorrelationRuleSource interface {
	EnabledCorrelationRulesByProject(ctx context.Context) (map[string][]*CorrelationRule, error)
}

// LoadAll installs every stored project rule set from src, so a restart
// keeps disabled built-ins off and custom chains on before any rule is
// edited. Returns the number of projects loaded.
func (r *CorrelationRegistry) LoadAll(ctx context.Context, src CorrelationRuleSource) (int, error) {
	byProject, err := src.EnabledCorrelationRulesByProject(ctx)
	if err != nil {
		return 0, err
	}
	for projectID, rules := range byProject {
		r.SetRules(projectID, rules)
	}
	r.mu.Lock()
	r.loaded = true
	r.mu.Unlock()
	return len(byProject), nil
}

// Reset drops a project back to the built-in chains.
func (r *CorrelationRegistry) Reset(projectID string) {
	r.mu.Lock()
	delete(r.engines, projectID)
	delete(r.reads, projectID)
	r.mu.Unlock()
	r.changed(projectID)
}

// Evaluate runs the event through the project's engine (built-ins when unset).
func (r *CorrelationRegistry) Evaluate(projectID string, ev CorrelationEvent) []string {
	var ids []string
	for _, rule := range r.EvaluateRules(projectID, ev, false) {
		ids = append(ids, rule.ID)
	}
	return ids
}

// EvaluateRules is Evaluate returning the completed rules themselves. refused
// marks an open the kernel refused: it read nothing, so it is no step of a
// chain that starts at a read.
func (r *CorrelationRegistry) EvaluateRules(projectID string, ev CorrelationEvent, refused bool) []*CorrelationRule {
	all := r.engine(projectID)
	r.mu.Lock()
	reads := r.reads[projectID]
	r.mu.Unlock()
	completed := slices.DeleteFunc(all.EvaluateRules(ev), startsAtRead)
	if reads != nil && !refused {
		completed = append(completed, reads.EvaluateRules(ev)...)
	}
	return completed
}

// startsAtRead picks the built-in credential chain (the only one with T1041).
// Custom chains keep every event they match, and a chain set to kill is
// enforced by the agent, so ingest reports what the agent acts on.
func startsAtRead(r *CorrelationRule) bool { return r.Technique == "T1041" && !r.Kills() }

// Enforcement is the correlation enforcement message for the host agents of
// a project: its enabled chains with action kill. nil while the stored rule
// sets are not loaded and the project's were not set since: an agent then
// keeps the kill chains it holds instead of being told there are none.
func (r *CorrelationRegistry) Enforcement(projectID string) []byte {
	r.mu.Lock()
	known := r.loaded || r.set[projectID]
	r.mu.Unlock()
	if !known {
		return nil
	}
	return tracefilter.BuildCorrelationEnforcement(r.engine(projectID).Rules())
}

func (r *CorrelationRegistry) engine(projectID string) *CorrelationEngine {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.engines[projectID]; !ok {
		r.install(projectID, BuiltinCorrelationRules())
	}
	return r.engines[projectID]
}

// install builds a project's engines; r.mu is held.
func (r *CorrelationRegistry) install(projectID string, rules []*CorrelationRule) {
	if r.reads == nil {
		r.reads = map[string]*CorrelationEngine{}
	}
	r.engines[projectID] = NewCorrelationEngine(rules...)
	r.reads[projectID] = NewCorrelationEngine(slices.DeleteFunc(slices.Clone(rules), func(rule *CorrelationRule) bool { return !startsAtRead(rule) })...)
}
