package engine

import (
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"
)

// Bounds of an exemption for a field, in a tuning effect and in a decision.
const (
	MaxExemptComponents     = 8
	MaxExemptComponentBytes = 256
)

// CheckExemptComponent checks the name of a field that engines can be switched off for: json:<pointer>
// (RFC 6901, a step * stands for every element of a list), form:<name> or multipart:<name>. The name
// comes from the sender of a request, so the error does not repeat it.
func CheckExemptComponent(c string) error {
	if len(c) > MaxExemptComponentBytes {
		return fmt.Errorf("max %d bytes", MaxExemptComponentBytes)
	}
	if !utf8.ValidString(c) || strings.ContainsRune(c, 0) {
		return errors.New("not valid text")
	}
	kind, name, _ := strings.Cut(c, ":")
	switch {
	case kind != "json" && kind != "form" && kind != "multipart", name == "":
		return errors.New("a field is json:<pointer>, form:<name> or multipart:<name>")
	case kind != "json":
		return nil
	}
	rest := strings.ReplaceAll(strings.ReplaceAll(name, "~0", ""), "~1", "")
	if name[0] != '/' || strings.Contains(rest, "~") {
		return errors.New("a json field needs an RFC 6901 pointer starting with '/'")
	}
	return nil
}

// KnownSemanticEngine reports whether key is an engine key that skip_semantic takes, "*" not included.
func KnownSemanticEngine(key string) bool { return knownSemanticEngineKeys[key] }

// checkFieldExemption checks an effect that holds skip_semantic_in_target, and the target it needs.
func checkFieldExemption(e TuningEffect, t TuningTarget) error {
	if len(e.SkipSemantic) > 0 || e.ScanMode != "" || e.Action != "" || e.Weaken != nil {
		return errors.New("effect: skip_semantic_in_target stands alone: remove skip_semantic, scan_mode, action and weaken")
	}
	if len(e.SkipSemanticInTarget) > len(knownSemanticEngineKeys) {
		return fmt.Errorf("effect: skip_semantic_in_target: max %d engines", len(knownSemanticEngineKeys))
	}
	for _, key := range e.SkipSemanticInTarget {
		if !KnownSemanticEngine(key) {
			return fmt.Errorf("effect: skip_semantic_in_target: unknown semantic engine %q", key)
		}
	}
	if t.Match != "" && t.Match != "exact" {
		return errors.New("target: match is exact when the effect is skip_semantic_in_target")
	}
	if n := len(t.Components); n < 1 || n > MaxExemptComponents {
		return fmt.Errorf("target: skip_semantic_in_target needs 1 to %d components (got %d)", MaxExemptComponents, n)
	}
	for i, c := range t.Components {
		if err := CheckExemptComponent(c); err != nil {
			return fmt.Errorf("target: components[%d]: %w", i, err)
		}
	}
	return nil
}
