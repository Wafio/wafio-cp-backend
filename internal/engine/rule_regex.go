package engine

import (
	"errors"
	"fmt"
	"regexp"
	"regexp/syntax"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"unicode"
	"unicode/utf8"
	"unsafe"
)

// Custom-rule regexes: GUI and tuning-scope conditions with the
// "matches"/"regex" operator and tuning targets in "regex" match mode.
//
// Engine: Go's regexp (RE2). Matching is linear in the input, and memory is
// the compiled program. coregex, used before, built automata that grew with
// counted repetitions of Unicode classes (`[\p{L}\p{N}]{200}`: ~590 MiB
// held, ~0.7 s to compile and first match); one saved rule could exhaust the
// agent and the control plane that validates it.
//
// Budget: RE2 match time is proportional to input length × compiled program
// size (measured ~26 µs per instruction per 4 KiB of crafted input), so a
// pattern whose program exceeds MaxRuleRegexProgram instructions is rejected
// at save (400) and dropped at agent load. Typical rule patterns compile to
// 10–70 instructions and match 4 KiB in well under a millisecond.
//
// The control plane sizes a pattern when a rule is saved and compiles it for the
// rule editor's dry run, under the same budget. Request input never grows a cache.

// MaxRuleRegexProgram is the largest compiled program, in RE2 instructions,
// a custom-rule regex may have. `^[\p{L} ]{2,100}$` and `[\p{L}\p{N}]{200}`
// compile to 202; `[\p{L}\p{N}]{1000}` (1002) is rejected.
const MaxRuleRegexProgram = 256

// ErrRuleRegexTooComplex marks a pattern over its program limit (MaxRuleRegexProgram,
// maxPathRegexProgram for a path) and regexes that together are over maxClassCost.
var ErrRuleRegexTooComplex = errors.New("regex too complex")

// RuleRegexError is the save-time verdict on a pattern: "" when it compiles
// within the budget, else the reason ("regex too complex: ...", a syntax
// error). The control plane reports it per rule (regex_error) on every rule
// listing, so verdicts are memoized per pattern (deterministic; at most
// maxRegexVerdicts patterns, then computed per call). A pattern that needs more
// parse work than *work has left is not parsed and reports "".
func RuleRegexError(pattern string, work *int) string {
	if v, ok := regexVerdicts.Load(pattern); ok {
		return v.(string)
	}
	cost := classCost(pattern) + parseByteCost*len(pattern)
	if cost > *work {
		return ""
	}
	*work -= cost
	msg := ""
	if _, err := regexProgram(pattern, MaxRuleRegexProgram); err != nil {
		msg = err.Error()
	}
	if regexVerdictCount.Load() < maxRegexVerdicts {
		if _, loaded := regexVerdicts.LoadOrStore(pattern, msg); !loaded {
			regexVerdictCount.Add(1)
		}
	}
	return msg
}

const maxRegexVerdicts = 2048

// ResponseParseWork is the parse work one response spends on patterns without a remembered verdict,
// in the units of classCost plus parseByteCost a byte: about 0.2 s, and enough for the conditions
// of any one rule that passes the save limits.
const (
	ResponseParseWork = 1 << 23
	parseByteCost     = 32
)

var (
	regexVerdicts     sync.Map // pattern -> RuleRegexError result
	regexVerdictCount atomic.Int64
)

// instFloor is a lower bound on the instructions re compiles to, limit+1 once past limit.
// perQuantifier is 0 on a parsed tree, where Simplify may still fold x** into x*, and 1 after it.
func instFloor(re *syntax.Regexp, perQuantifier, limit int) int {
	n := 0
	switch re.Op {
	case syntax.OpNoMatch:
		return 0
	case syntax.OpLiteral:
		return max(1, len(re.Rune))
	case syntax.OpCapture:
		n = 2
	case syntax.OpStar, syntax.OpPlus, syntax.OpQuest:
		n = perQuantifier
	case syntax.OpRepeat:
		copies := re.Max
		if copies < 0 {
			copies = max(re.Min, 1)
		}
		if copies == 0 {
			return 1
		}
		return min(copies*instFloor(re.Sub[0], perQuantifier, limit), limit+1)
	case syntax.OpConcat, syntax.OpAlternate:
	default: // a class, an any-char or empty-width test, an empty match
		return 1
	}
	for _, sub := range re.Sub {
		if n += instFloor(sub, perQuantifier, limit); n > limit {
			return limit + 1
		}
	}
	return n
}

// boundedSimplify returns re simplified for syntax.Compile and the floor of that program's size.
// The first count runs before Simplify writes out every counted repetition, so past limit the tree
// may be nil.
func boundedSimplify(re *syntax.Regexp, limit int) (*syntax.Regexp, int) {
	if n := instFloor(re, 0, limit); n > limit {
		return nil, n
	}
	re = re.Simplify()
	return re, instFloor(re, 1, limit)
}

// Parse time grows with the runes the class ranges of a pattern span and with each \p, so a save and
// a dry run sum both, in runes, over the new regexes of one document or rule and hold the sum to
// maxClassCost.
const (
	maxClassCost     = 1 << 22
	unicodeClassCost = 1 << 12
	// \w, \s, \d, their negations and [:name:] hold about this many runes or fewer.
	namedClassCost = 32
	// unicode.SimpleFold has no pairs outside these.
	firstFoldRune = 'A'
	lastFoldRune  = 0x1e943
)

// classCost is that cost for one pattern. Every "x-y" counts, wherever it stands and whatever the
// flags say, so the sum can be too high but not too low.
func classCost(pattern string) int {
	cost := 0
	before, last, dash := rune(-1), rune(-1), false
	for s := pattern; s != ""; {
		switch {
		case strings.HasPrefix(s, `\p`) || strings.HasPrefix(s, `\P`):
			cost += unicodeClassCost
		case strings.HasPrefix(s, "[:") || len(s) > 1 && s[0] == '\\' && strings.IndexByte("wWsSdD", s[1]) >= 0:
			cost += namedClassCost
		}
		r, n := classRune(s)
		if dash && before >= 0 && r >= 0 {
			cost += int(max(0, min(r, lastFoldRune)-max(before, firstFoldRune)+1))
		}
		before, last, dash = last, r, s[:n] == "-"
		s = s[n:]
	}
	return cost
}

// classRune reads one character or escape of a pattern: the rune it stands for (-1 for a class or
// assertion such as \d) and its length in bytes.
func classRune(s string) (rune, int) {
	if s[0] != '\\' || len(s) == 1 {
		return utf8.DecodeRuneInString(s)
	}
	switch c := s[1]; {
	case c == 'x':
		if rest := s[2:]; strings.HasPrefix(rest, "{") {
			if end := strings.IndexByte(rest, '}'); end > 0 {
				if v, err := strconv.ParseUint(rest[1:end], 16, 31); err == nil {
					return rune(v), 2 + end + 1
				}
			}
		} else if len(rest) >= 2 {
			if v, err := strconv.ParseUint(rest[:2], 16, 8); err == nil {
				return rune(v), 4
			}
		}
		return -1, 2
	case '0' <= c && c <= '7':
		v, n := rune(0), 1
		for ; n < 4 && n < len(s) && '0' <= s[n] && s[n] <= '7'; n++ {
			v = v*8 + rune(s[n]-'0')
		}
		return v, n
	case strings.IndexByte("afnrtv", c) >= 0:
		return 0, 2 // a control character, below every rune that folds
	case c < utf8.RuneSelf && !unicode.IsLetter(rune(c)) && !unicode.IsDigit(rune(c)):
		return rune(c), 2
	default:
		return -1, 2
	}
}

func checkClassCost(cost int) error {
	if cost > maxClassCost {
		return fmt.Errorf("%w: the character ranges of all regexes together span more than %d characters", ErrRuleRegexTooComplex, maxClassCost)
	}
	return nil
}

// shortRegexError drops the pattern that the parser quotes. It can be the whole of a long value, and
// a response replaces a message that holds "://" or "json:". The caller names the value by position.
func shortRegexError(err error) error {
	var se *syntax.Error
	if errors.As(err, &se) {
		return fmt.Errorf("error parsing regexp: %s", se.Code)
	}
	return err
}

// regexProgram compiles pattern to its RE2 program and refuses one over limit instructions,
// without building it when the syntax tree already shows the size. The class cost is the caller's
// to check: a stored pattern over it still loads and runs.
func regexProgram(pattern string, limit int) (*syntax.Prog, error) {
	parsed, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return nil, shortRegexError(err)
	}
	simple, floor := boundedSimplify(parsed, limit)
	if floor > limit {
		return nil, fmt.Errorf("%w: compiles to more than %d instructions", ErrRuleRegexTooComplex, limit)
	}
	prog, err := syntax.Compile(simple)
	if err != nil {
		return nil, err
	}
	if n := len(prog.Inst); n > limit {
		return nil, fmt.Errorf("%w: compiles to %d instructions (max %d)", ErrRuleRegexTooComplex, n, limit)
	}
	return prog, nil
}

func compileRuleRegexEntry(pattern string) (ruleRegexEntry, error) {
	ruleRegexCompiles.Add(1)
	prog, err := regexProgram(pattern, MaxRuleRegexProgram)
	if err != nil {
		return ruleRegexEntry{}, err
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		return ruleRegexEntry{}, err
	}
	return ruleRegexEntry{re: re, insts: len(prog.Inst), size: programBytes(prog, len(pattern)), noDFA: hasNoLazyDFA(prog)}, nil
}

// RegexBudgetPerRequest bounds what a pattern's own matcher reads for one request's custom rules of
// text that is not from a JSON body, in RE2 program instructions × input bytes. RE2 costs at most
// ~6.4 ns per unit (every instruction active at every byte), so this is near 3.4 ms. Past it an agent
// reads such text with a lazy DFA of the pattern.
const RegexBudgetPerRequest = 1 << 19

// RegexScanBudgetPerRequest bounds what an agent spends on that lazy DFA: a unit is a byte read, and a
// byte of states the DFA builds costs stateByteUnits.
const RegexScanBudgetPerRequest = 1 << 28

// JSONRegexBudgetPerRequest bounds the regex work over text of a JSON body, in the same units: the
// agent matches it with an engine whose cost for a byte does not grow with the pattern.
const JSONRegexBudgetPerRequest = 160 << 20

// A dry run cannot see what an agent's DFA builds. It counts the states a text leads through and takes
// each for agentStateBytes at most.
const (
	stateByteUnits  = 8
	agentStateBytes = 2 << 10
)

// jsonOwnUnits is what one instruction × byte of a pattern's own matcher costs that budget, for a
// pattern without a lazy DFA.
const jsonOwnUnits = 16

// meter is what is left of one budget. The first cost that does not fit spends it.
type meter struct {
	left  int64
	spent bool
	// states is the most an agent may have paid for the states of what it read from this budget.
	states int64
}

func (m *meter) take(cost int64) bool { return !m.spent && m.takeIfThere(cost) }

// takeIfThere also marks a cost that does not fit, and a smaller one may still fit afterwards.
func (m *meter) takeIfThere(cost int64) bool {
	if cost > m.left {
		m.spent = true
		return false
	}
	m.left -= cost
	return true
}

// RegexBudget is the remaining regex work of one request (not safe for
// concurrent use; one request is evaluated on one goroutine). A condition that
// no budget covers is not evaluated: it counts as not matching and the caller
// marks the verdict incomplete (coverage CoverageRegexBudget). The input is
// never truncated; a payload past a cut would slip a block rule. A nil budget is
// unlimited.
type RegexBudget struct {
	// text pays for a pattern's own matcher on text that is not from a JSON body, scan for what the
	// lazy DFA reads of it. Once text is spent, no later condition goes to a pattern's own matcher.
	text, scan meter
	// json pays for the reading of a JSON body with the last value of each name and for its single
	// values, longer for its other readings.
	json, longer meter
	// unsure is a text an agent's lazy DFA may give up on, which a dry run cannot tell.
	unsure bool
	// again pays for the second text of a value that transforms read in two ways, so that the first
	// one pays as it would alone.
	again *RegexBudget
}

// Again returns the budget of the second text of a value read in two ways.
func (b *RegexBudget) Again() *RegexBudget {
	if b == nil {
		return nil
	}
	if b.again == nil {
		b.again = NewRegexBudget()
	}
	return b.again
}

// NewRegexBudget returns the regex budget of one request.
func NewRegexBudget() *RegexBudget {
	return &RegexBudget{
		text:   meter{left: RegexBudgetPerRequest},
		scan:   meter{left: RegexScanBudgetPerRequest},
		json:   meter{left: JSONRegexBudgetPerRequest},
		longer: meter{left: JSONRegexBudgetPerRequest},
	}
}

// Exhausted reports that a regex condition was left unevaluated, in either reading of its text.
func (b *RegexBudget) Exhausted() bool {
	return b != nil && (b.textSpent() || b.bodySpent() || b.again.Exhausted())
}

// Uncertain reports that the agent may leave a condition unevaluated that was evaluated here.
func (b *RegexBudget) Uncertain() bool { return b != nil && (b.unsure || b.again.Uncertain()) }

// textSpent reports that a regex on text of the request went without it. What went unread of a second reading is
// logged and changes no decision, here and in bodySpent.
func (b *RegexBudget) textSpent() bool { return b != nil && b.text.spent }

// bodySpent reports that a regex on text of a JSON body went without it.
func (b *RegexBudget) bodySpent() bool {
	return b != nil && (b.json.spent || b.longer.spent)
}

// chargeText pays for matching e against n bytes that are not from a JSON body, as an agent does: the
// pattern's own matcher while the budget covers instructions × bytes, past that the lazy DFA, whose
// budget it returns. ownOnly is an agent that has no lazy DFA for such text.
func (b *RegexBudget) chargeText(e ruleRegexEntry, n int, ownOnly bool) (ok bool, lazy *meter) {
	if b == nil {
		return true, nil
	}
	n = max(n, 1)
	if own := int64(e.insts) * int64(n); !b.text.spent && own <= b.text.left {
		b.text.left -= own
		return true, nil
	}
	if !ownOnly && !e.noDFA && b.takeRead(&b.scan, n) {
		return true, &b.scan
	}
	b.text.spent = true
	return false, nil
}

// takeRead takes n bytes read from m. With what the states read before may have cost, the agent may
// not have them left.
func (b *RegexBudget) takeRead(m *meter, n int) bool {
	if !m.takeIfThere(int64(max(n, 1))) {
		return false
	}
	b.unsure = b.unsure || m.states > m.left
	return true
}

// chargeJSON takes the cost of matching n bytes of text of a JSON body.
func (b *RegexBudget) chargeJSON(n int, longer bool) bool {
	return b == nil || b.takeRead(b.jsonMeter(longer), n)
}

// chargeJSONRegex is chargeJSON for e, and returns the budget when the lazy DFA reads. A pattern
// without one has only its own matcher, and only while instructions × bytes are few.
func (b *RegexBudget) chargeJSONRegex(e ruleRegexEntry, n int, longer bool) (ok bool, lazy *meter) {
	switch {
	case b == nil:
		return true, nil
	case !e.noDFA:
		m := b.jsonMeter(longer)
		return b.takeRead(m, n), m
	}
	own := int64(e.insts) * int64(max(n, 1))
	if own > RegexBudgetPerRequest {
		b.jsonMeter(longer).spent = true
		return false, nil
	}
	return b.takeRead(b.jsonMeter(longer), int(own*jsonOwnUnits)), nil
}

func (b *RegexBudget) jsonMeter(longer bool) *meter {
	if longer {
		return &b.longer
	}
	return &b.json
}

// miss marks the budget for other text as spent, for a condition that went unread for another reason.
func (b *RegexBudget) miss() {
	if b != nil {
		b.text.spent = true
	}
}

// programBytes estimates the memory a compiled program holds: instructions,
// their distinct rune tables, and a fixed overhead for the Regexp itself.
func programBytes(prog *syntax.Prog, patternLen int) int {
	n := 1024 + patternLen + len(prog.Inst)*int(unsafe.Sizeof(syntax.Inst{}))
	seen := map[*rune]bool{}
	for i := range prog.Inst {
		if r := prog.Inst[i].Rune; len(r) > 0 && !seen[&r[0]] {
			seen[&r[0]] = true
			n += 4 * len(r)
		}
	}
	return n
}

type ruleRegexEntry struct {
	re    *regexp.Regexp // nil = invalid or over budget: never matches
	insts int            // program instructions, the per-byte match cost
	size  int            // estimated bytes held (programBytes)
	noDFA bool           // hasNoLazyDFA
}

type ruleRegexGen struct {
	m sync.Map // pattern -> ruleRegexEntry
}

var (
	ruleRegexCache atomic.Pointer[ruleRegexGen]
	// ruleRegexCompiles counts pattern compilations (tests assert that the
	// request path adds none for registered patterns).
	ruleRegexCompiles atomic.Uint64
)

func init() { ruleRegexCache.Store(new(ruleRegexGen)) }

// ruleRegex returns the compiled pattern: from the cache when registered,
// else compiled for this use only. nil for an invalid or over-budget pattern.
func ruleRegex(pattern string) *regexp.Regexp { return ruleRegexLookup(pattern).re }

// ruleRegexLookup is ruleRegex with the program's instruction count.
func ruleRegexLookup(pattern string) ruleRegexEntry {
	if v, ok := ruleRegexCache.Load().m.Load(pattern); ok {
		return v.(ruleRegexEntry)
	}
	e, _ := compileRuleRegexEntry(pattern)
	return e
}

func targetRegexes(t TuningTarget, fn func(pattern string)) {
	if !isRegexTarget(t) {
		return
	}
	for _, comp := range t.Components {
		if name, ok := targetComponentName(strings.TrimSpace(comp)); ok && name != "" {
			fn(name)
		}
	}
}

// isRegexOperator reports the condition operators that match a regex.
func isRegexOperator(op string) bool { return op == "matches" || op == "regex" }

// RuleRegexProblem reports the first regex of a rule (its conditions and, for
// a tuning rule, its target) that is invalid or over the program budget, as
// "condition N: <reason>" or "target <component>: <reason>"; "" when every
// regex is usable. The agent drops such a rule at load; the control plane
// returns this text as the rule's regex_error. work is the parse work left for
// this response (ResponseParseWork at the start).
func RuleRegexProblem(conds []RuleCondition, target TuningTarget, work *int) string {
	for i := range conds {
		if isRegexOperator(conds[i].Operator) {
			if msg := RuleRegexError(conds[i].Value, work); msg != "" {
				return fmt.Sprintf("condition %d: %s", i+1, msg)
			}
		}
	}
	var problem string
	targetRegexes(target, func(p string) {
		if problem == "" {
			if msg := RuleRegexError(p, work); msg != "" {
				problem = fmt.Sprintf("target %q: %s", p, msg)
			}
		}
	})
	return problem
}
