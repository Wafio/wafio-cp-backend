package engine

import (
	"math/rand"
	"regexp/syntax"
	"strings"
	"testing"
)

// The floor must not refuse a pattern that the program count accepts, and what it lets through
// must stay close to the limit.
func TestBoundedSimplifyAgainstProgram(t *testing.T) {
	patterns := []string{
		`^[\p{L} ]{2,100}$`, `[\p{L}\p{N}]{200}`, `^/admin/[0-9]+$`, `(?i)curl`, `^/api/v[0-9]+/`, `^/a$|^/b$`, `a{200}`,
		`(?i)(?:gptbot|chatgpt-user|claudebot|applebot-extended)`, "(?i)(?:" + strings.Join(DefaultGoodBotAllowlist, "|") + ")",
		`(?:a*)*`, `(?:(?:(?:a*)+)?){100}`, `(?:(?:a{1,})+){100}`, `(?:(?:)*)+`, `(?:){0,1000}`, `(?:a?){0,100}`,
		`(?:a{0}){1000}`, `(?:x{0,}){300}`, `[^\x00-\x{10FFFF}]{300}`,
	}
	for _, p := range DefaultGoodBotAllowlist {
		patterns = append(patterns, "(?i)"+uaPattern(p))
	}
	g := &rustportRegexpGen{r: rand.New(rand.NewSource(1))}
	for range 4000 {
		p := g.expr(3)
		patterns = append(patterns, p, "(?:"+p+"){9}", "(?:"+p+"){2,60}")
	}
	checked := 0
	for _, p := range patterns {
		parsed, err := syntax.Parse(p, syntax.Perl)
		if err != nil {
			continue
		}
		prog, err := syntax.Compile(parsed.Simplify())
		if err != nil {
			t.Fatalf("%q: %v", p, err)
		}
		n := len(prog.Inst)
		for _, limit := range []int{8, MaxRuleRegexProgram, maxPathRegexProgram} {
			_, floor := boundedSimplify(parsed, limit)
			if floor > limit && n <= limit {
				t.Fatalf("%q, limit %d: refused at floor %d, program is %d", p, limit, floor, n)
			}
			if floor <= limit && n > 3*limit+2 {
				t.Fatalf("%q, limit %d: floor %d let a program of %d through", p, limit, floor, n)
			}
		}
		checked++
	}
	if checked < 2000 {
		t.Fatalf("only %d patterns parsed", checked)
	}
}
