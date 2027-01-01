package tracefilter

import (
	"errors"
	"math"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// DetectionRule is a per-host, user-configurable rule for runtime security
// event processing, comparable to Falco rules. Rules are evaluated in priority
// order (lower priority number = evaluated first) at trace event ingest time.
//
// Built-in rules are seeded when a host is registered. They cannot be deleted
// but can be disabled.
type DetectionRule struct {
	ID               string          `json:"id"`
	ProjectID        string          `json:"project_id"`
	HostID           string          `json:"host_id"`
	Name             string          `json:"name"`
	Description      string          `json:"description"`
	Enabled          bool            `json:"enabled"`
	BuiltIn          bool            `json:"built_in"`
	Action           string          `json:"action"`
	Conditions       []RuleCondition `json:"conditions"`
	SeverityOverride *int            `json:"severity_override"`
	Priority         int             `json:"priority"`
	Tags             []string        `json:"tags"`
	// SkipSeverityGuard opts a built-in rule out of the automatic
	// "severity <= 2" append in the builtin factory. Lineage-tight rules
	// (three-generation ancestry or exact binary+target pairs) calibrated
	// against measured noise may target HIGH/CRITICAL events deliberately;
	// the event still stays stored and marked, never dropped.
	SkipSeverityGuard bool `json:"-"`
	// SkipWriteGuard opts out of the automatic "event_name=openat +
	// flags bit_none 579" append for downgrades on non-file events
	// (credential changes, socket creation) where the write-guard is
	// meaningless.
	SkipWriteGuard bool       `json:"-"`
	HitCount       int64      `json:"hit_count"`
	LastHitAt      *time.Time `json:"last_hit_at"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

// RuleCondition is a single predicate evaluated against a trace event field.
// All conditions in a rule are AND-ed together.
type RuleCondition struct {
	Field string `json:"field"` // comm, parent_comm, grandparent_comm, event_name,
	//                           // category, severity, filename, args, addr, port, uid, gid,
	//                           // addr_family, flags, detail, ret_val, is_container,
	//                           // exe_verified, exe_path, container_image, container_name, behaviour
	// args (string, rename only): the destination of a rename, cleaned like filename. A rule
	// with a condition on it must also have event_name eq rename: DetectionRule.Validate
	// refuses it otherwise, and the evaluator never applies one that got past that.
	// exe_verified (bool): the kernel saw the process in the agent-verified
	// protected set when it produced the event. comm and the lineage
	// names are chosen by the process itself; a rule that drops events keys
	// on exe_verified instead.
	// exe_path (string): the path of the program the process runs. A condition on it matches only when
	// the agent confirmed that the program is the file at that path on the host, runs in the host's own
	// mount namespace, and only root can change the file or a folder on the way (exe_on_host). Everywhere
	// else the path is unknown, not empty: an event from an agent that predates the field, from a program
	// in a container or a sandboxed service, whose file was deleted or replaced or can be changed by
	// other users, or whose process was already gone, matches no operator, neq and not_in included. So a
	// rule with this condition never applies to such an event. (An absent exe_verified reads false and an absent string field reads "", which neq and
	// not_in do match.) The condition says nothing about the process name: add comm to narrow it.
	// behaviour (string): turns on the check of CheckBehaviour named by the value. It takes eq only, stands
	// alone in a rule that escalates, matches no event in the rule evaluator and is not sent to agents.
	// ret_val (number): the syscall result. The exit hooks (execve, connect)
	// and enforcement report one, and so does an open when the agent records
	// its result (a descriptor, or a negative errno). An open without a recorded
	// result carries 0, so ret_val gte 0 drops only opens reported as failed.
	Op    string `json:"op"`    // eq, neq, in, not_in, contains, starts_with, starts_with_any, glob, gte, lte, bit_and, bit_none
	Value any    `json:"value"` // string, []string, int (depends on field+op)
}

// BehaviourField is the condition field that names a behaviour check.
const BehaviourField = "behaviour"

// BehaviourCheck is the name of the behaviour check the rule turns on, false for any other rule.
func (r DetectionRule) BehaviourCheck() (string, bool) {
	for _, c := range r.Conditions {
		if c.Field == BehaviourField {
			name, ok := c.Value.(string)
			return name, ok
		}
	}
	return "", false
}

// Valid action constants for DetectionRule.Action.
const (
	RuleActionSuppress  = "suppress"
	RuleActionEscalate  = "escalate"
	RuleActionDowngrade = "downgrade"
	RuleActionTag       = "tag"
)

// Validate rejects predicates that the trace evaluator cannot apply reliably.
func (r DetectionRule) Validate() error {
	if strings.TrimSpace(r.Name) == "" {
		return errors.New("name is required")
	}
	switch r.Action {
	case RuleActionSuppress, RuleActionTag:
	case RuleActionEscalate, RuleActionDowngrade:
		if r.SeverityOverride == nil {
			return errors.New("severity_override is required")
		}
	default:
		return errors.New("unsupported action")
	}
	if r.SeverityOverride != nil && (*r.SeverityOverride < 0 || *r.SeverityOverride > 4) {
		return errors.New("severity_override must be between 0 and 4")
	}
	if len(r.Conditions) == 0 {
		return errors.New("at least one condition is required")
	}
	for _, c := range r.Conditions {
		if err := c.Validate(); err != nil {
			return err
		}
	}
	if !argsNameTheirEvent(r.Conditions) {
		return errors.New("a condition on args needs event_name eq rename")
	}
	if _, ok := r.BehaviourCheck(); ok && (len(r.Conditions) != 1 || r.Action != RuleActionEscalate) {
		return errors.New("a behaviour check stands alone in a rule that escalates")
	}
	return nil
}

// argsNameTheirEvent reports whether the conditions are fit to carry one on args: the field holds
// the destination of a rename and nothing else, so a rule that reads it has to say that it is about
// a rename.
func argsNameTheirEvent(conds []RuleCondition) bool {
	hasArgs, hasRename := false, false
	for _, c := range conds {
		hasArgs = hasArgs || c.Field == "args"
		hasRename = hasRename || (c.Field == "event_name" && c.Op == "eq" && c.Value == "rename")
	}
	return !hasArgs || hasRename
}

func (c RuleCondition) Validate() error {
	numeric := false
	boolean := false
	switch c.Field {
	case "comm", "parent_comm", "grandparent_comm", "event_name", "category", "filename", "args", "addr", "exe_path", "container_image", "container_name":
	case "severity", "port", "uid", "gid", "addr_family", "flags", "detail", "ret_val":
		numeric = true
	case "is_container", "exe_verified":
		boolean = true
	case BehaviourField:
		if name, _ := c.Value.(string); c.Op != "eq" || !slices.Contains(BehaviourChecks, name) {
			return errors.New("behaviour takes eq and the name of a check")
		}
		return nil
	default:
		return errors.New("unsupported condition field")
	}
	scalar := func(value any) bool {
		if boolean {
			_, ok := value.(bool)
			return ok
		}
		if numeric {
			var n float64
			switch v := value.(type) {
			case float64:
				n = v
			case int:
				n = float64(v)
			case int64:
				n = float64(v)
			default:
				return false
			}
			return !math.IsNaN(n) && !math.IsInf(n, 0) && math.Trunc(n) == n && n >= 0 && (c.Field != "severity" || n <= 4) && (c.Field != "port" || n <= 65535)
		}
		_, ok := value.(string)
		return ok
	}
	switch c.Op {
	case "in", "not_in", "starts_with_any":
		if c.Op == "starts_with_any" && (numeric || boolean) {
			return errors.New("string operator requires a string field and value")
		}
		values, ok := c.Value.([]any)
		if stringsList, stringsOK := c.Value.([]string); stringsOK {
			values = make([]any, len(stringsList))
			for i, v := range stringsList {
				values[i] = v
			}
			ok = true
		}
		if !ok || len(values) == 0 {
			return errors.New("list operators require a non-empty typed array")
		}
		for _, value := range values {
			if !scalar(value) {
				return errors.New("invalid list value for condition field")
			}
		}
	case "eq", "neq":
		if !scalar(c.Value) {
			return errors.New("invalid condition value")
		}
	case "gte", "lte", "bit_and", "bit_none":
		if !numeric || !scalar(c.Value) {
			return errors.New("numeric operator requires a numeric field and value")
		}
		if (c.Op == "bit_and" || c.Op == "bit_none") && c.Field != "flags" && c.Field != "detail" {
			return errors.New("bitwise operators are supported only for flags and detail")
		}
	case "contains", "starts_with", "glob":
		if numeric || boolean || !scalar(c.Value) {
			return errors.New("string operator requires a string field and value")
		}
		if c.Op == "glob" {
			if _, err := filepath.Match(c.Value.(string), ""); err != nil {
				return errors.New("invalid glob pattern")
			}
		}
	default:
		return errors.New("unsupported condition operator")
	}
	return nil
}
