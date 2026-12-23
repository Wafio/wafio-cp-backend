package engine

// How one condition is held against its target, as the WAF agent does it. A target has one text. A JSON
// target has up to three: the one with the last value of each repeated name, for "json" without a
// pointer the one with the later of two paths that share a dotted name, and the one with every value.
// A rule that blocks, challenges or logs and has EachValue also tries every single value.

import (
	"maps"
	"slices"
	"strings"
)

// Coverage flags of a decision, beside CoverageRegexBudget.
const (
	// CoverageRuleBodyUnread: a rule read the body and did not see all of it.
	CoverageRuleBodyUnread = "rule_body_unread"
	// CoverageRuleValueLimit: a rule did not test every value of its target.
	CoverageRuleValueLimit = "rule_value_limit"
)

// RuleValueBudget bounds testing single values in one request, about one unit a short value. Past it
// the conditions read the texts only.
const RuleValueBudget = 1 << 21

// RuleTransformBudget bounds the bytes the transforms of a request's conditions read of JSON text over
// MaxBodyParseBytes, a hash counting as four of the others.
const RuleTransformBudget = 192 << 20

// RuleWork is what one request's rules may still spend on the single values of its targets, and what
// they could not read. nil = unlimited and not recorded.
type RuleWork struct {
	values, transforms meter
	bodyUnread         bool
}

// NewRuleWork returns the budgets of one request.
func NewRuleWork() *RuleWork {
	return &RuleWork{values: meter{left: RuleValueBudget}, transforms: meter{left: RuleTransformBudget}}
}

// paysForTransforms takes the cost of running transforms over a text of n bytes.
func (w *RuleWork) paysForTransforms(transforms []string, n int) bool {
	if w == nil {
		return true
	}
	passes := 0
	for _, t := range transforms {
		if t == "sha256" {
			passes += 4
		} else {
			passes++
		}
	}
	return w.transforms.take(int64(passes) * int64(n))
}

// paysForValue takes the cost of testing one value of n bytes. A transform costs about two plain
// tests, a hash about eight, a long value one more for every 64 bytes.
func (w *RuleWork) paysForValue(transforms []string, n int) bool {
	if w == nil {
		return true
	}
	tests := 1
	for _, t := range transforms {
		if t == "sha256" {
			tests += 8
		} else {
			tests += 2
		}
	}
	return w.values.take(int64(tests * (1 + n/64)))
}

// Coverage lists what the rules of this request could not evaluate, as an agent flags its decision.
func (ctx *WAFRuleContext) Coverage() []string {
	var flags []string
	if ctx.RegexBudget.Exhausted() {
		flags = append(flags, CoverageRegexBudget)
	}
	if ctx.Work != nil && ctx.Work.bodyUnread {
		flags = append(flags, CoverageRuleBodyUnread)
	}
	if ctx.Work != nil && (ctx.Work.values.spent || ctx.Work.transforms.spent) {
		flags = append(flags, CoverageRuleValueLimit)
	}
	return flags
}

// bodyBudgetSpent reports that conds read the body after something of it went untested for lack of a
// budget: an exemption on them proves nothing then.
func (ctx *WAFRuleContext) bodyBudgetSpent(conds []RuleCondition) bool {
	spent := ctx.RegexBudget.bodySpent() || ctx.Work != nil && (ctx.Work.values.spent || ctx.Work.transforms.spent)
	return spent && slices.ContainsFunc(conds, namesBody)
}

// namesBody reports whether c reads something of the request body.
func namesBody(c RuleCondition) bool {
	base, _ := splitField(c.Field)
	switch strings.TrimSpace(base) {
	case "body", "body_size", "body_truncated", "files_count", "json", "form", "multipart", "param":
		return true
	}
	return false
}

// Fresh is ctx with nothing spent of its budgets.
func (ctx *WAFRuleContext) Fresh() *WAFRuleContext {
	c := *ctx
	c.RegexBudget, c.Work = NewRegexBudget(), NewRuleWork()
	return &c
}

// withoutBody is the request as it reads when nothing of its body does.
func (ctx *WAFRuleContext) withoutBody() *WAFRuleContext {
	c := *ctx
	c.Parsed = nil
	return &c
}

func (ctx *WAFRuleContext) jsonBody() *ParsedBody {
	if ctx.Parsed == nil || !isJSONType(ctx.Parsed.ContentType) {
		return nil
	}
	return ctx.Parsed
}

// longJSON reports whether the request has a JSON body an agent counts as long.
func (ctx *WAFRuleContext) longJSON() bool {
	p := ctx.jsonBody()
	return p != nil && !isFramedJSON(p.ContentType) && ctx.BodySize > MaxBodyParseBytes && ctx.BodySize <= MaxJSONParseBytes
}

func (ctx *WAFRuleContext) hasTrailingData() bool { return ctx.Parsed != nil && ctx.Parsed.Trailing }

// restricts reports whether a rule of this action blocks, challenges or logs.
func restricts(action string) bool {
	switch strings.ToLower(strings.TrimSpace(action)) {
	case "block", "challenge", "log":
		return true
	}
	return false
}

func splitField(field string) (base, name string) {
	base, name, _ = strings.Cut(field, ":")
	return strings.ToLower(base), name
}

func isBareJSON(field string) bool {
	base, name := splitField(field)
	return base == "json" && name == ""
}

// readsJSON reports whether c reads the JSON of this body.
func readsJSON(c *RuleCondition, ctx *WAFRuleContext) bool {
	base, _ := splitField(c.Field)
	return (base == "json" || base == "param") && ctx.jsonBody() != nil
}

// conditionsHold reports whether the conditions hold under AND or OR, and whether finding out read the
// body's JSON. They are asked in the order they are written, so that each regex is paid for at its turn.
// Before the first one that reads the body, a later condition that costs nothing may settle the rule and
// spare it.
func conditionsHold(conds []RuleCondition, or bool, ctx *WAFRuleContext, holds func(*RuleCondition) bool) (held, read bool) {
	settles := func(c RuleCondition) bool {
		return !readsJSON(&c, ctx) && !isRegexOperator(c.Operator) && !c.EachValue && holds(&c) == or
	}
	for i := range conds {
		if !read && readsJSON(&conds[i], ctx) {
			if slices.ContainsFunc(conds[i+1:], settles) {
				return or, false
			}
			read = true
			if ctx.Work != nil && ctx.Parsed.Unread {
				ctx.Work.bodyUnread = true
			}
		}
		if holds(&conds[i]) == or {
			return or, read
		}
	}
	return !or, read
}

// ruleCondition is a condition of a GUI rule. In a rule that restricts, one that says what is missing
// or short holds on any text, one that looks for something on the texts a v2.3.0 agent read, and with
// EachValue also on any single value.
func ruleCondition(restricting bool, c *RuleCondition, ctx *WAFRuleContext) bool {
	if !restricting {
		return evalCondition(c, ctx)
	}
	looks := looksForSomething(c)
	held, _ := onJoinedTexts(c, ctx, true, !looks)
	return held || c.EachValue && looks && onAValue(c, ctx)
}

// evalCondition is a condition as an exemption (an allow or a tuning rule) reads it: it holds on every
// text of its target, and on a body with data after its document with nothing of the body read.
func evalCondition(c *RuleCondition, ctx *WAFRuleContext) bool {
	_, held := onJoinedTexts(c, ctx, false, true)
	if readsJSON(c, ctx) && ctx.hasTrailingData() {
		_, held = onJoinedTexts(c, ctx.withoutBody(), false, true)
	}
	return held
}

// callWork is what testing one value costs a dry run besides its bytes, in the units of maxDryRunWork.
const callWork = 32

// pays says which regex budget a text is paid from.
type pays int

const (
	paysRequest    pays = iota // not from a JSON body
	paysJSON                   // the last reading and single values of one
	paysLongerJSON             // its other readings
)

// onJoinedTexts reports whether c holds on any, and on all, of the texts of its target; every asks for
// the one with every value too.
func onJoinedTexts(c *RuleCondition, ctx *WAFRuleContext, restricting, every bool) (held, all bool) {
	text := getFieldValue(c.Field, c.BodyScope, true, ctx)
	json := readsJSON(c, ctx)
	bare := json && isBareJSON(c.Field)
	budget := paysRequest
	if json {
		budget = paysJSON
	}
	held = onText(c, text, budget, ctx, restricting)
	all = held
	var others []string
	if bare {
		if named := ctx.textByName(); named.shared {
			others = append(others, named.text)
		}
	}
	if every && json && (bare || ctx.Parsed.Repeats) {
		if full := getFieldValue(c.Field, c.BodyScope, false, ctx); full != text {
			others = append(others, full)
		}
	}
	for _, other := range others {
		hit := onText(c, other, paysLongerJSON, ctx, restricting)
		held, all = held || hit, all && hit
	}
	return held, all
}

func (ctx *WAFRuleContext) textByName() *namedText {
	p := ctx.Parsed
	if p.byName == nil {
		text, shared := dottedText(p.JSON, true, true)
		ctx.CPU.pays(len(text))
		p.byName = &namedText{text, shared}
	}
	return p.byName
}

// onText is c against one text. When that of a long JSON body cannot be paid for, a rule that restricts
// reads the target as if nothing of the body had been read.
func onText(c *RuleCondition, text string, budget pays, ctx *WAFRuleContext, restricting bool) bool {
	hit, paid := holdsValue(c, text, budget, ctx, false)
	if paid {
		return hit
	}
	if !restricting || !ctx.longJSON() {
		return false
	}
	bare := ctx.withoutBody()
	hit, paid = holdsValue(c, getFieldValue(c.Field, c.BodyScope, true, bare), paysRequest, bare, false)
	return hit && paid
}

// holdsValue reports whether c holds for value, after its transforms. paid is false when the budgets of
// JSON text do not cover it; on a body that is not long, the budget for other text is then spent too.
// single marks one value of several: a blank one never holds.
func holdsValue(c *RuleCondition, value string, budget pays, ctx *WAFRuleContext, single bool) (hit, paid bool) {
	hit, paid = paidValue(c, value, budget, ctx, single)
	if !paid && !ctx.longJSON() {
		ctx.RegexBudget.miss()
	}
	return hit, paid
}

func paidValue(c *RuleCondition, value string, budget pays, ctx *WAFRuleContext, single bool) (hit, paid bool) {
	sent := len(value)
	long := budget != paysRequest && ctx.longJSON()
	if len(c.Transforms) > 0 {
		if long && !single && !ctx.Work.paysForTransforms(c.Transforms, sent) {
			return false, false
		}
		// What a dry run cannot pay for is not done, and it then has no answer at all.
		if !ctx.CPU.pays(len(c.Transforms) * sent) {
			return false, true
		}
		value = applyTransformsSafe(value, c.Transforms)
	}
	if single && strings.TrimSpace(value) == "" {
		return false, true
	}
	if !isRegexOperator(c.Operator) {
		if long && c.Operator == "wildcard" {
			work := globWorkPerByte(c.Value)
			if work > 0 && !ctx.RegexBudget.chargeJSON(work*len(value), budget == paysLongerJSON) {
				return false, false
			}
		}
		work := (len(value) + len(c.Value)) / 4
		switch c.Operator {
		case "wildcard":
			work = len(c.Value) * len(value)
		case "in", "not_in": // the list is split and compared entry by entry
			work = len(value)/4 + len(c.Value)
		}
		if !ctx.CPU.pays(callWork + work) {
			return false, true
		}
		return evalOperator(c.Operator, c.Value, value, c.CaseSensitive) != c.Negate, true
	}
	// An invalid or over-budget pattern never matches, negated or not: a negated condition that cannot
	// match would match every request. Neither does one the request's regex budget cannot pay for; the
	// caller then marks the verdict incomplete.
	e := ctx.CPU.regex(c.Value)
	if e.re == nil {
		return false, true
	}
	read := max(len(value), sent) // a transform that shortens the text still read all of it
	if budget == paysRequest {
		return ctx.RegexBudget.charge(e.insts, read) && ctx.CPU.pays(callWork+e.insts*len(value)) &&
			e.re.MatchString(value) != c.Negate, true
	}
	if !ctx.RegexBudget.chargeJSON(read, budget == paysLongerJSON) {
		return false, false
	}
	if !ctx.CPU.pays(callWork + e.insts*len(value)) {
		return false, true
	}
	return e.re.MatchString(value) != c.Negate, true
}

// looksForSomething reports whether c asks what is in its target. One that says what is missing or
// short would hold for most targets with two values.
func looksForSomething(c *RuleCondition) bool {
	if c.Negate || slices.Contains(c.Transforms, "length") { // the length of one value says how short it is
		return false
	}
	switch c.Operator {
	case "contains", "starts_with", "ends_with", "equals", "matches", "regex", "wildcard",
		"contains_word", "cidr", "in", "len_gt", "num_gt", "num_ge", "num_lt", "num_le":
		return true
	}
	return false
}

// onAValue is c against each value of its target by itself.
func onAValue(c *RuleCondition, ctx *WAFRuleContext) bool {
	text := getFieldValue(c.Field, c.BodyScope, true, ctx)
	// A text that holds all of the values needs no more: none of them can contain or outgrow what the
	// whole does not.
	if len(c.Transforms) == 0 && (c.Operator == "contains" || c.Operator == "contains_word" || c.Operator == "len_gt") &&
		holdsEveryValue(c, ctx, text) {
		return false
	}
	held := false
	anyValue(c.Field, c.BodyScope, ctx, func(v string) bool {
		if v == text { // tested with the texts
			return false
		}
		if ctx.CPU.Exceeded() || !ctx.Work.paysForValue(c.Transforms, len(v)) {
			return true
		}
		hit, paid := holdsValue(c, v, paysJSON, ctx, true)
		held = hit && paid
		return held
	})
	return held
}

// holdsEveryValue reports whether text, what the condition reads, has all values of its target in it.
func holdsEveryValue(c *RuleCondition, ctx *WAFRuleContext, text string) bool {
	if readsJSON(c, ctx) {
		if isBareJSON(c.Field) {
			return text == getFieldValue(c.Field, c.BodyScope, false, ctx)
		}
		return !ctx.Parsed.Repeats
	}
	switch base, name := splitField(c.Field); base {
	case "query", "form", "param":
		return true
	case "multipart": // these two show one part of a name only
		return name != "filename" && name != "content_type"
	}
	return false
}

// anyValue feeds f every single value behind field, the values of a repeated name too, until it says to
// stop, and returns whether it did. A field with one text of its own (the path, say) has none.
func anyValue(field, bodyScope string, ctx *WAFRuleContext, f func(string) bool) bool {
	base, name := splitField(field)
	var doc any
	if p := ctx.jsonBody(); p != nil {
		doc = p.JSON
	}
	if base == "json" {
		if name == "" {
			return anyScalar(doc, false, f)
		}
		return slices.ContainsFunc(resolveJSONPointer(doc, name, false), func(node any) bool { return anySingle(node, bodyScope, f) })
	}
	if name == "" {
		return false
	}
	p := ctx.Parsed
	switch base {
	case "param":
		return slices.ContainsFunc(paramValueList(ctx, name, false), f)
	case "query":
		return slices.ContainsFunc(formValueList(ParseFormPairs(ctx.Query), name), f)
	case "form":
		return p != nil && slices.ContainsFunc(formValueList(p.FormPairs, name), f)
	case "multipart":
		switch {
		case p == nil:
			return false
		case name == "filename":
			return slices.ContainsFunc(p.MultipartParts, func(part MultipartPart) bool { return part.Filename != "" && f(part.Filename) })
		case name == "content_type":
			return slices.ContainsFunc(p.MultipartParts, func(part MultipartPart) bool { return part.ContentType != "" && f(part.ContentType) })
		}
		return slices.ContainsFunc(multipartValueList(p, name), f)
	case "header":
		return anyNamed(ctx.Headers, ctx.MoreHeaders, name, f)
	case "cookie":
		return anyNamed(ctx.Cookies, ctx.MoreCookies, name, f)
	}
	return false
}

func anyNamed(shown map[string]string, more []FormValue, name string, f func(string) bool) bool {
	for _, k := range slices.Sorted(maps.Keys(shown)) {
		if strings.EqualFold(k, name) && f(shown[k]) {
			return true
		}
	}
	return slices.ContainsFunc(more, func(v FormValue) bool { return strings.EqualFold(v.Name, name) && f(v.Value) })
}

// shownValue is the value a condition reads for a header or cookie: that of the first name, in byte
// order, equal to name ignoring case.
func shownValue(values map[string]string, name string) string {
	for _, k := range slices.Sorted(maps.Keys(values)) {
		if strings.EqualFold(k, name) {
			return values[k]
		}
	}
	return ""
}

// globWorkPerByte is what matching a wildcard may cost for each byte of a value beyond one pass: the
// length of its longest part after a star that has ?, a class or an escape.
func globWorkPerByte(pattern string) int {
	most := 0
	for pattern != "" {
		rest := strings.TrimLeft(pattern, "*")
		star := rest != pattern
		end, inClass := 0, false
	chunk:
		for ; end < len(rest); end++ {
			switch rest[end] {
			case '\\':
				if end+1 < len(rest) {
					end++
				}
			case '[':
				inClass = true
			case ']':
				inClass = false
			case '*':
				if !inClass {
					break chunk
				}
			}
		}
		if star && strings.ContainsAny(rest[:end], `?[\`) {
			most = max(most, end)
		}
		pattern = rest[end:]
	}
	return most
}
