package engine

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// RuleCondition is a single condition in a GUI rule. The v2 optional keys
// (negate, case_sensitive, transforms, body_scope) are backward compatible:
// legacy {field,operator,value} payloads behave exactly as before.
type RuleCondition struct {
	Field    string `json:"field"`
	Operator string `json:"operator"`
	Value    string `json:"value"`
	// Negate inverts the final per-condition result (Azure-style; supersedes
	// the not_* operator pairs, which keep working).
	Negate bool `json:"negate,omitempty"`
	// CaseSensitive makes string comparisons case-sensitive (their default
	// is case-INsensitive). Regex is always case-sensitive; use an explicit
	// "(?i)" pattern prefix for case-insensitive regex matching.
	CaseSensitive bool `json:"case_sensitive,omitempty"`
	// Transforms are applied, in order, to the RESOLVED field value (never to
	// the rule value) before the operator comparison. See transforms.go.
	Transforms []string `json:"transforms,omitempty"`
	// BodyScope restricts json pointer matching to keys or values
	// ("all"|"key"|"value", default "all"). JSON body fields only.
	BodyScope string `json:"body_scope,omitempty"`
	// EachValue lets a condition of a block, challenge or log rule also hold for any one value of its
	// target.
	EachValue bool `json:"each_value,omitempty"`
}

// CustomGUIRule is a visual condition rule evaluated pre-semantic.
type CustomGUIRule struct {
	ID         string          `json:"id"`
	Name       string          `json:"name"`
	Enabled    bool            `json:"enabled"`
	Priority   int             `json:"priority"`
	CreatedAt  int64           `json:"created_at,omitempty"` // unix seconds; stable-order tie-break
	Logic      string          `json:"logic"`                // "and" | "or"
	Conditions []RuleCondition `json:"conditions"`
	Action     string          `json:"action"` // "block" | "allow" | "challenge" | "log"
}

// CustomScriptRule is a uddin-lang script rule evaluated post-decision.
type CustomScriptRule struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Enabled   bool   `json:"enabled"`
	Priority  int    `json:"priority"`
	CreatedAt int64  `json:"created_at,omitempty"` // unix seconds; stable-order tie-break
	Script    string `json:"script"`
}

// WAFRuleContext holds request + decision context for rule evaluation.
type WAFRuleContext struct {
	Method  string
	Path    string
	Query   string
	IP      string
	Country string
	UA      string
	Headers map[string]string
	Body    string // truncated to 4KB max

	// Custom Rules v2 request context. All optional: unset fields simply
	// never match their conditions.
	Host          string            // request Host header
	Cookies       map[string]string // request cookies by name
	URI           string            // path + query
	PathExt       string            // lowercased extension without dot, "" if none
	BodySize      int64             // full request body size in bytes
	BodyTruncated bool              // true when Body was truncated at the 4KB cap
	Parsed        *ParsedBody       // content-type-aware body parse (parsed_body.go)
	// RegexBudget bounds this request's regex condition work. nil = unlimited.
	RegexBudget *RegexBudget
	// The values of a header or cookie name that Headers or Cookies do not show.
	MoreHeaders, MoreCookies []FormValue
	// Work bounds testing single values and records what rules could not read. nil = unlimited.
	Work *RuleWork
	// CPU bounds what a dry run may cost, over the rule and its trace. nil = unlimited.
	CPU *DryRunWork
	// OwnMatcherOnly is a dry run for an agent without FeatureRuleLongText: every regex condition is
	// paid from the budget of a pattern's own matcher.
	OwnMatcherOnly bool
	// NoEachValue is a dry run for an agent without FeatureRuleEachValue: each_value is ignored.
	NoEachValue bool
	// reading and differs belong to one run over the conditions of a rule (holdInRuns).
	reading reading
	differs *bool

	// Post-decision context, read by the score, action and detected conditions.
	Score    float64
	Action   string
	Detected []string
}

// ruleOrder is the stable evaluation-order key for custom rules:
// Priority asc, then CreatedAt asc, then ID asc, deterministic even for
// equal priorities (fixes the previous non-stable tie-break).
type ruleOrder struct {
	priority  int
	createdAt int64
	id        string
}

func (a ruleOrder) less(b ruleOrder) bool {
	if a.priority != b.priority {
		return a.priority < b.priority
	}
	if a.createdAt != b.createdAt {
		return a.createdAt < b.createdAt
	}
	return a.id < b.id
}

// sortByOrder sorts a copy of rules by the stable rule order.
func sortByOrder[T any](rules []T, key func(T) ruleOrder) []T {
	sorted := make([]T, len(rules))
	copy(sorted, rules)
	sort.SliceStable(sorted, func(i, j int) bool { return key(sorted[i]).less(key(sorted[j])) })
	return sorted
}

// CompileScript validates a single script source for saving: it must parse,
// may only use allowlisted builtins, and may not break or continue outside a
// loop of its own function. A disallowed builtin yields *ScriptForbiddenError
// naming it.
func CompileScript(script string) error {
	if strings.TrimSpace(script) == "" {
		return context.Canceled // empty script
	}
	prog, err := checkScriptSandbox(script)
	if err != nil {
		return err
	}
	return checkScriptFlow(prog)
}

// EvalGUIRules returns the first matching enabled GUI rule in stable order
// (priority asc, created_at asc, id asc), or ("", "") if none matches. It is
// the match probe of the rule editor's dry run. In the agent's request
// pipeline, log and challenge rules do not end evaluation.
func EvalGUIRules(rules []CustomGUIRule, ctx *WAFRuleContext) (action string, ruleID string) {
	for _, r := range sortByOrder(rules, func(r CustomGUIRule) ruleOrder {
		return ruleOrder{priority: r.Priority, createdAt: r.CreatedAt, id: r.ID}
	}) {
		if !r.Enabled {
			continue
		}
		if matchGUIRule(&r, ctx) {
			return r.Action, r.ID
		}
	}
	return "", ""
}

// Wall-clock budget of script rules in the agent that runs them. It is part of the sandbox
// contract that SandboxProfile writes out.
const (
	DefaultScriptRuleTimeout = 5 * time.Millisecond  // per script
	DefaultScriptRulesBudget = 15 * time.Millisecond // all script rules of one request
)

// CoverageRegexBudget is the coverage flag of a verdict whose request regex budget ran out: later
// regex conditions of custom GUI and tuning rules were not evaluated.
const CoverageRegexBudget = "regex_budget"

func matchGUIRule(r *CustomGUIRule, ctx *WAFRuleContext) bool {
	if len(r.Conditions) == 0 {
		return false
	}
	or := strings.ToLower(r.Logic) == "or"
	restricting := restricts(r.Action)
	// The new reading of a value makes a condition of a rule that restricts hold, and one of an exemption not. Under
	// OR for the first and AND for the other that ends the rule; otherwise it goes on to further conditions.
	goesOn := len(r.Conditions) > 1 && or != restricting
	hit, read := holdInRuns(ctx, restricting, goesOn, func(ctx *WAFRuleContext) (bool, bool) {
		holds := func(ctx *WAFRuleContext) (bool, bool) {
			return conditionsHold(r.Conditions, or, ctx, func(c *RuleCondition) bool { return ruleCondition(restricting, c, ctx) })
		}
		hit, read := holds(ctx)
		// Some frameworks ignore data after a document and some refuse the body: a rule that restricts
		// also holds on the reading with nothing of such a body.
		if !hit && read && restricting && ctx.hasTrailingData() {
			hit, _ = holds(ctx.withoutBody())
		}
		return hit, read
	})
	// An allow rule does not apply when it read a body it could not see all of, when a regex of the request
	// went without its text, or when it reads the body after a budget of the body ran out.
	return hit && (restricting || (!read || !ctx.Parsed.Unread) &&
		!ctx.RegexBudget.textSpent() && !ctx.bodyBudgetSpent(r.Conditions))
}

// maxDryRunWork bounds what one dry run may cost, the rule and its trace together, in units of one regex
// instruction over one byte, a few nanoseconds each: about a second of one core.
const maxDryRunWork = 1 << 27

// ErrDryRunWork refuses a dry run that would cost more. A save is not affected, and a smaller sample
// tries the same rule.
var ErrDryRunWork = errors.New("the sample is too large for these conditions: shorten the sample or the patterns")

// DryRunWork is what a dry run may still spend. nil = unlimited.
type DryRunWork struct {
	left meter
	// regexes holds the patterns compiled for this dry run: they are not registered, and compiling one
	// for each value it is held against would cost more than holding it.
	regexes map[string]ruleRegexEntry
	// lazy holds, for each pattern, the states of the texts read with its lazy DFA.
	lazy map[string]*dfaRead
}

// NewDryRunWork returns the budget of one dry run.
func NewDryRunWork() *DryRunWork {
	return &DryRunWork{left: meter{left: maxDryRunWork}, regexes: map[string]ruleRegexEntry{}, lazy: map[string]*dfaRead{}}
}

func (w *DryRunWork) regex(pattern string) ruleRegexEntry {
	if w == nil {
		return ruleRegexLookup(pattern)
	}
	e, ok := w.regexes[pattern]
	if !ok {
		e = ruleRegexLookup(pattern)
		w.regexes[pattern] = e
	}
	return e
}

// pays takes the cost of work about to be done; false when it must not be.
func (w *DryRunWork) pays(cost int) bool { return w == nil || w.left.take(int64(cost)) }

// Exceeded reports that something was left undone, so that the dry run has no answer.
func (w *DryRunWork) Exceeded() bool { return w != nil && w.left.spent }

// evalOperator applies an operator to a RESOLVED value. caseSensitive only
// affects string operators (default insensitive); regex is always sensitive.
func evalOperator(op, ruleVal, value string, caseSensitive bool) bool {
	switch op {
	case "contains":
		if caseSensitive {
			return strings.Contains(value, ruleVal)
		}
		return strings.Contains(strings.ToLower(value), strings.ToLower(ruleVal))
	case "not_contains":
		if caseSensitive {
			return !strings.Contains(value, ruleVal)
		}
		return !strings.Contains(strings.ToLower(value), strings.ToLower(ruleVal))
	case "starts_with":
		if caseSensitive {
			return strings.HasPrefix(value, ruleVal)
		}
		return strings.HasPrefix(strings.ToLower(value), strings.ToLower(ruleVal))
	case "ends_with":
		if caseSensitive {
			return strings.HasSuffix(value, ruleVal)
		}
		return strings.HasSuffix(strings.ToLower(value), strings.ToLower(ruleVal))
	case "equals":
		if caseSensitive {
			return value == ruleVal
		}
		return strings.EqualFold(value, ruleVal)
	case "not_equals":
		if caseSensitive {
			return value != ruleVal
		}
		return !strings.EqualFold(value, ruleVal)
	case "matches", "regex":
		// Regex is case-sensitive by nature; the case_sensitive flag only
		// affects string operators. Use an explicit "(?i)" prefix in the
		// pattern for case-insensitive regex matching. Go regexp (RE2),
		// compiled at rule load and cached by pattern; an invalid or
		// over-budget pattern never matches. evalCondition handles these
		// operators itself (negation); this case serves direct callers.
		re := ruleRegex(ruleVal)
		return re != nil && re.MatchString(value)
	case "wildcard":
		v, p := value, ruleVal
		if !caseSensitive {
			v, p = strings.ToLower(v), strings.ToLower(p)
		}
		ok, err := filepath.Match(p, v)
		return err == nil && ok
	case "contains_word":
		needle, hay := ruleVal, value
		if !caseSensitive {
			needle, hay = strings.ToLower(needle), strings.ToLower(hay)
		}
		return containsWordBounded(hay, needle)
	case "cidr":
		return cidrContains(value, ruleVal)
	case "not_cidr":
		return !cidrContains(value, ruleVal)
	case "in":
		for v := range strings.SplitSeq(ruleVal, ",") {
			v = strings.TrimSpace(v)
			if caseSensitive && v == value {
				return true
			}
			if !caseSensitive && strings.EqualFold(v, value) {
				return true
			}
		}
		return false
	case "not_in":
		for v := range strings.SplitSeq(ruleVal, ",") {
			v = strings.TrimSpace(v)
			if caseSensitive && v == value {
				return false
			}
			if !caseSensitive && strings.EqualFold(v, value) {
				return false
			}
		}
		return true
	case "exists":
		return value != ""
	case "len_eq", "len_gt", "len_lt":
		n, err := strconv.Atoi(strings.TrimSpace(ruleVal))
		if err != nil {
			return false
		}
		l := utf8.RuneCountInString(value)
		switch op {
		case "len_eq":
			return l == n
		case "len_gt":
			return l > n
		default:
			return l < n
		}
	case "num_gt", "num_ge", "num_lt", "num_le":
		lhs, err1 := strconv.ParseFloat(strings.TrimSpace(value), 64)
		rhs, err2 := strconv.ParseFloat(strings.TrimSpace(ruleVal), 64)
		if err1 != nil || err2 != nil {
			return false // non-numeric lhs (or rhs) → no match
		}
		switch op {
		case "num_gt":
			return lhs > rhs
		case "num_ge":
			return lhs >= rhs
		case "num_lt":
			return lhs < rhs
		default:
			return lhs <= rhs
		}
	}
	return false
}

// containsWordBounded reports whether needle occurs in hay bounded by
// non-word characters (AWS containsWord semantics). The needle itself must
// consist of word characters only ([A-Za-z0-9_]); otherwise it never matches.
func containsWordBounded(hay, needle string) bool {
	if needle == "" {
		return false
	}
	for _, r := range needle {
		if !isWordRune(r) {
			return false
		}
	}
	for i := 0; i+len(needle) <= len(hay); {
		idx := strings.Index(hay[i:], needle)
		if idx < 0 {
			return false
		}
		pos := i + idx
		end := pos + len(needle)
		beforeOK := pos == 0 || !isWordByte(hay[pos-1])
		afterOK := end == len(hay) || !isWordByte(hay[end])
		if beforeOK && afterOK {
			return true
		}
		i = pos + 1
	}
	return false
}

// getFieldValue resolves a condition field to its string value. Field base
// names are case-insensitive. Names after query:, form:, multipart: and
// param: match the way apps bind them (engine/field_names.go: case, PHP
// spellings, bracket names by dot path, every value of a repeated name);
// json: pointers match keys case-insensitively and take "*" segments.
// bodyScope is the per-condition BodyScope, used by json fields only. With
// last, only the last value of a repeated JSON name is read.
func getFieldValue(field, bodyScope string, last bool, ctx *WAFRuleContext) string {
	base, _ := splitField(field)
	p := ctx.jsonBody()
	if p == nil || base != "json" && base != "param" {
		return readFieldValue(field, bodyScope, last, ctx)
	}
	key := textKey{field, bodyScope, last}
	text, kept := p.texts[key]
	if !kept {
		text = readFieldValue(field, bodyScope, last, ctx)
		ctx.CPU.pays(len(text))
		if p.texts == nil {
			p.texts = map[textKey]string{}
		}
		p.texts[key] = text
	}
	return text
}

func readFieldValue(field, bodyScope string, last bool, ctx *WAFRuleContext) string {
	base, name, hasName := strings.Cut(field, ":")
	switch strings.ToLower(base) {
	case "path":
		return ctx.Path
	case "method":
		return ctx.Method
	case "ip":
		return ctx.IP
	case "country":
		return ctx.Country
	case "user_agent":
		return ctx.UA
	case "host":
		return ctx.Host
	case "uri":
		return ctx.URI
	case "path_ext":
		return ctx.PathExt
	case "body":
		return ctx.Body
	case "body_size":
		return strconv.FormatInt(ctx.BodySize, 10)
	case "body_truncated":
		return strconv.FormatBool(ctx.BodyTruncated)
	case "files_count":
		if ctx.Parsed == nil {
			return "0"
		}
		return strconv.Itoa(ctx.Parsed.FilesCount)
	case "json":
		return jsonFieldValue(ctx.jsonBody(), name, bodyScope, last) // empty name = whole doc
	case "header":
		if !hasName {
			return ""
		}
		return shownValue(ctx.Headers, name)
	case "cookie":
		if !hasName {
			return ""
		}
		return shownValue(ctx.Cookies, name)
	case "query":
		if !hasName {
			return ctx.Query // raw query string
		}
		return formFieldValues(ParseFormPairs(ctx.Query), name)
	case "form":
		if ctx.Parsed == nil || !hasName {
			return ""
		}
		return formFieldValues(ctx.Parsed.FormPairs, name)
	case "multipart":
		if ctx.Parsed == nil || !hasName {
			return ""
		}
		return multipartFieldValue(ctx.Parsed, name)
	case "param":
		if !hasName {
			return ""
		}
		return strings.Join(paramValueList(ctx, name, last), "\n")
	}
	return ""
}

// formFieldValues joins (",") the value of every pair a name or dot path names
// (FormField: all values of a repeated name, every spelling an app binds).
func formFieldValues(pairs []FormValue, field string) string {
	return strings.Join(formValueList(pairs, field), ",")
}

func formValueList(pairs []FormValue, field string) []string {
	f := NewFormField(field)
	var vals []string
	for _, kv := range pairs {
		if f.Matches(kv.Name, FormNameSegments(kv.Name)) {
			vals = append(vals, kv.Value)
		}
	}
	return vals
}

func partNamed(f *FormField, part MultipartPart) bool {
	for _, n := range part.Names {
		if f.Matches(n, FormNameSegments(n)) {
			return true
		}
	}
	return false
}

// paramValueList lists every value a name or dot path names in the query
// string and in the body: form and multipart fields as formValueList reads
// them, JSON by followJSONPath (a named object or array gives all its
// scalars), with last only the last of a repeated JSON name.
func paramValueList(ctx *WAFRuleContext, field string, last bool) []string {
	vals := formValueList(ParseFormPairs(ctx.Query), field)
	if p := ctx.Parsed; p != nil {
		vals = append(vals, formValueList(p.FormPairs, field)...)
		f := NewFormField(field)
		for _, part := range p.MultipartParts {
			if partNamed(f, part) {
				vals = append(vals, part.Value)
			}
		}
		if p := ctx.jsonBody(); p != nil {
			followJSONPath(p.JSON, field, last, func(v any) {
				anyScalar(v, last, func(s string) bool {
					vals = append(vals, s)
					return false
				})
			})
		}
	}
	return vals
}

// multipartFieldValue resolves multipart:<...> field variants:
// filename (all filenames), filename:<field> (one), content_type (all part
// content types), <field> (part values); several values are joined (",").
func multipartFieldValue(p *ParsedBody, name string) string {
	switch name {
	case "filename":
		return joinMapValues(p.MultipartFilenames, false)
	case "content_type":
		return joinMapValues(p.MultipartContentTypes, true)
	}
	return strings.Join(multipartValueList(p, name), ",")
}

// multipartValueList lists the part values (or, for filename:<field>, the
// filenames) of every part a name or dot path names.
func multipartValueList(p *ParsedBody, name string) []string {
	field, filename := strings.CutPrefix(name, "filename:")
	f := NewFormField(field)
	var vals []string
	for _, part := range p.MultipartParts {
		switch {
		case !partNamed(f, part):
		case !filename:
			vals = append(vals, part.Value)
		case part.Filename != "":
			vals = append(vals, part.Filename)
		}
	}
	return vals
}

func cidrContains(ipStr, cidrStr string) bool {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}
	_, network, err := net.ParseCIDR(cidrStr)
	if err != nil {
		return false
	}
	return network.Contains(ip)
}
