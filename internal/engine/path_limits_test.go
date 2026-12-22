package engine

import (
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

func pathExceptionsDoc(t *testing.T, match string, paths ...string) []byte {
	t.Helper()
	list := make([]map[string]string, len(paths))
	for i, p := range paths {
		list[i] = map[string]string{"path": p, "match": match}
	}
	doc, err := json.Marshal(map[string]any{"path_exceptions": list})
	if err != nil {
		t.Fatal(err)
	}
	return doc
}

func allocatedBytes(fn func()) uint64 {
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	fn()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

// hugeRegex is under maxPathLen and compiles to hundreds of thousands of instructions.
var hugeRegex = "(?:" + strings.Repeat("a", 480) + "){1000}"

func TestPathExceptionCountAndLengthLimits(t *testing.T) {
	paths := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = fmt.Sprintf("/p%d", i)
		}
		return out
	}
	for name, validate := range map[string]func([]byte) error{"save": ValidateRulesJSONForSave, "stored": ValidateRulesJSON} {
		if err := validate(pathExceptionsDoc(t, "prefix", paths(maxPathExceptions)...)); err != nil {
			t.Errorf("%s: %d exceptions: %v", name, maxPathExceptions, err)
		}
		err := validate(pathExceptionsDoc(t, "prefix", paths(maxPathExceptions+1)...))
		if err == nil || !strings.Contains(err.Error(), "max 50 exceptions") {
			t.Errorf("%s: %d exceptions: got %v", name, maxPathExceptions+1, err)
		}
		if err := validate(pathExceptionsDoc(t, "prefix", "/"+strings.Repeat("a", maxPathLen-1))); err != nil {
			t.Errorf("%s: path of %d: %v", name, maxPathLen, err)
		}
		err = validate(pathExceptionsDoc(t, "prefix", "/ok", "/"+strings.Repeat("a", maxPathLen)))
		if err == nil || !strings.Contains(err.Error(), "path_exceptions[1].path too long") {
			t.Errorf("%s: path of %d: got %v", name, maxPathLen+1, err)
		}
	}
}

func TestPathExceptionLimitsComeBeforeCompile(t *testing.T) {
	many := make([]string, maxPathExceptions+1)
	for i := range many {
		many[i] = hugeRegex
	}
	for name, doc := range map[string][]byte{
		"count":  pathExceptionsDoc(t, "regex", many...),
		"length": pathExceptionsDoc(t, "regex", hugeRegex+strings.Repeat("b", maxPathLen)),
	} {
		for side, validate := range map[string]func([]byte) error{"save": ValidateRulesJSONForSave, "stored": ValidateRulesJSON} {
			var err error
			got := allocatedBytes(func() { err = validate(doc) })
			if err == nil {
				t.Errorf("%s, %s: accepted", name, side)
			}
			// One compiled hugeRegex takes tens of MiB.
			if got > 8<<20 {
				t.Errorf("%s, %s: allocated %d bytes, a pattern was compiled", name, side, got)
			}
		}
	}
}

func TestPathExceptionRegexProgramBudget(t *testing.T) {
	one, err := compileRuleRegexEntry("a")
	if err != nil {
		t.Fatal(err)
	}
	atMax := strings.Repeat("a", MaxRuleRegexProgram-one.insts+1)
	if e, err := compileRuleRegexEntry(atMax); err != nil || e.insts != MaxRuleRegexProgram {
		t.Fatalf("pattern of %d instructions, err %v", e.insts, err)
	}
	if err := ValidateRulesJSONForSave(pathExceptionsDoc(t, "regex", atMax)); err != nil {
		t.Errorf("at the budget: %v", err)
	}
	over := pathExceptionsDoc(t, "regex", atMax+"a")
	err = ValidateRulesJSONForSave(over)
	if !errors.Is(err, ErrRuleRegexTooComplex) || !strings.Contains(err.Error(), "path_exceptions[0].path invalid regex") {
		t.Errorf("over the budget: got %v", err)
	}
	// A stored document over the budget is still valid, and a prefix path has no budget.
	if err := ValidateRulesJSON(over); err != nil {
		t.Errorf("stored over the budget: %v", err)
	}
	if err := ValidateRulesJSONForSave(pathExceptionsDoc(t, "prefix", atMax+"a")); err != nil {
		t.Errorf("long prefix: %v", err)
	}
}

func TestStoredPathExceptionsOverTheLimitsStillLoad(t *testing.T) {
	list := []map[string]any{
		{"path": "^/reports/(?:" + strings.Repeat("a", 300) + ")?x$", "match": "regex", "inspection_off": true},
		{"path": "/" + strings.Repeat("b", maxPathLen+100), "match": "prefix"},
	}
	for i := range maxPathExceptions {
		list = append(list, map[string]any{"path": "/p" + strconv.Itoa(i)})
	}
	doc, err := json.Marshal(map[string]any{"path_exceptions": list})
	if err != nil {
		t.Fatal(err)
	}
	res, err := LoadRuleMapFromJSON(doc)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.PathExceptions) != len(list) {
		t.Fatalf("loaded %d of %d exceptions", len(res.PathExceptions), len(list))
	}
	if exc := MatchPathException("/reports/x", res.PathExceptions); exc == nil || exc.compiledRegex == nil {
		t.Errorf("the regex exception no longer matches: %+v", exc)
	}
}
