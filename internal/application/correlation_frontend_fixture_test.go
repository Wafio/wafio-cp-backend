package application

import (
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/wafio/wafio-cp-backend/internal/testutil/jsonfixture"
	"github.com/wafio/wafio-cp-backend/shared/tracefilter"
)

// The dashboard's chain editor lists the same fields, operators and
// destination scopes; its tests read the copy of this file.
func TestFrontendCorrelationFixture(t *testing.T) {
	// The validator names the scopes in the order the editor shows them.
	r := webShellChain()
	r.Stages[0].Conditions = append(r.Stages[0].Conditions,
		CorrelationCondition{Field: "dest_scope", Op: "eq", Value: "unknown"})
	err := ValidateCorrelationRule(r)
	if err == nil {
		t.Fatal("an unknown dest_scope passed validation")
	}
	m := regexp.MustCompile(`dest_scope must be one of ([a-z, ]+)$`).FindStringSubmatch(err.Error())
	if m == nil {
		t.Fatalf("unexpected validation error: %v", err)
	}
	scopes := strings.Split(m[1], ", ")
	fields, ops, destScopes, actions := tracefilter.CorrelationVocabulary()
	if got := slices.Sorted(slices.Values(scopes)); !slices.Equal(got, destScopes) {
		t.Fatalf("the error names %v but the validator holds %v", got, destScopes)
	}
	jsonfixture.Check(t, "../../test/frontend-fixtures/correlation.json", map[string]any{
		"fields":      fields,
		"ops":         ops,
		"dest_scopes": scopes,
		"actions":     actions,
	})
}
