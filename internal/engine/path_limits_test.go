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
	// The program holds the literals plus a fail and a match instruction.
	atMax := "a{1000}a{1000}a{46}"
	if prog, err := regexProgram(atMax, maxPathRegexProgram); err != nil || len(prog.Inst) != maxPathRegexProgram {
		t.Fatalf("pattern at the budget: %v, %v", prog, err)
	}
	for _, path := range []string{
		atMax,
		strings.Repeat("a", maxPathLen),
		"(?i)" + strings.Repeat("a", maxPathLen-4),
		`^/api/[a-z0-9]{1,64}/[a-z0-9-]{36}/files/[^/]{1,128}$`,
		"^/" + strings.Repeat("(a)", 150) + "$", // over the limit of a rule condition
	} {
		if err := ValidateRulesJSONForSave(pathExceptionsDoc(t, "regex", path)); err != nil {
			t.Errorf("%.60q: %v", path, err)
		}
	}
	// What an exception that folds case is matched with.
	if _, err := regexProgram("(?i)"+strings.Repeat("a", maxPathLen), maxPathRegexProgram); err != nil {
		t.Errorf("folded literal of %d: %v", maxPathLen, err)
	}
	for _, path := range []string{"a{1000}a{1000}a{47}", "^/(?:abcdefgh){300}$", hugeRegex} {
		over := pathExceptionsDoc(t, "regex", path)
		err := ValidateRulesJSONForSave(over)
		if !errors.Is(err, ErrRuleRegexTooComplex) || !strings.Contains(err.Error(), "path_exceptions[0].path invalid regex") {
			t.Errorf("%.60q: got %v", path, err)
		}
		if err := ValidateRulesJSON(over); err != nil {
			t.Errorf("%.60q stored over the budget: %v", path, err)
		}
	}
	// A prefix path has no program.
	if err := ValidateRulesJSONForSave(pathExceptionsDoc(t, "prefix", "a{1000}a{1000}a{47}")); err != nil {
		t.Errorf("prefix: %v", err)
	}
}

func TestOversizedRegexIsNotBuilt(t *testing.T) {
	// hugeRegex would be about 480,000 instructions, tens of MiB.
	doc := pathExceptionsDoc(t, "regex", hugeRegex)
	for name, compile := range map[string]func() error{
		"rule condition": func() error { _, err := compileRuleRegexEntry(hugeRegex); return err },
		"path exception": func() error { return ValidateRulesJSONForSave(doc) },
	} {
		var err error
		got := allocatedBytes(func() { err = compile() })
		if !errors.Is(err, ErrRuleRegexTooComplex) {
			t.Errorf("%s: got %v", name, err)
		}
		if got > 1<<20 {
			t.Errorf("%s: allocated %d bytes, the program was built", name, got)
		}
	}
}

func TestStoredPathExceptionsOverTheLimitsStillLoad(t *testing.T) {
	list := []map[string]any{
		{"path": "^/reports/(?:(?:" + strings.Repeat("a", 300) + "){8})?x$", "match": "regex", "inspection_off": true},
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
