package engine

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"unicode"
	"unicode/utf8"
)

// checkFoldedDuplicateKeys rejects a document in which one JSON object holds
// two keys that encoding/json reads as the same struct field: keys equal
// under its Unicode case folding, exact duplicates included. Go decodes both
// into one field and the last one wins, while PostgreSQL jsonb reorders
// object keys on store, so the control plane (request bytes) and the agent
// (stored jsonb) would read different values — `{"base_score":0,
// "BASE_SCORE":200}` is 200 at save and 0 on the agent. data must already be
// valid JSON (its nesting depth is then bounded by encoding/json).
func checkFoldedDuplicateKeys(data []byte) error {
	type frame struct {
		object  bool
		path    string
		keys    map[string]string // folded key -> first spelling
		nextKey string            // object: key of the value being read
		wantKey bool              // object: next token is a key or '}'
		index   int               // array: index of the next element
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var stack []*frame
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("rules_json invalid: %w", err)
		}
		var top *frame
		if n := len(stack); n > 0 {
			top = stack[n-1]
		}
		if top != nil && top.object && top.wantKey {
			if tok == json.Delim('}') {
				stack = stack[:len(stack)-1]
				continue
			}
			key, _ := tok.(string)
			folded := foldJSONKey(key)
			if first, dup := top.keys[folded]; dup {
				return fmt.Errorf("duplicate key %s (also %s) in rules_json at %s; keys in one object may not differ only in case",
					shortKey(key), shortKey(first), displayKeyPath(top.path))
			}
			top.keys[folded] = key
			top.nextKey, top.wantKey = key, false
			continue
		}
		if tok == json.Delim(']') {
			stack = stack[:len(stack)-1]
			continue
		}
		// A value: scalar, or the start of an object or array.
		var path string
		switch {
		case top == nil:
		case top.object:
			path = joinKeyPath(top.path, top.nextKey)
			top.wantKey = true
		default:
			path = fmt.Sprintf("%s[%d]", top.path, top.index)
			top.index++
		}
		switch tok {
		case json.Delim('{'):
			stack = append(stack, &frame{object: true, path: path, keys: map[string]string{}, wantKey: true})
		case json.Delim('['):
			stack = append(stack, &frame{path: path})
		}
	}
}

// foldJSONKey folds a key the way encoding/json matches struct fields
// (foldName: ASCII upper case, other runes to the smallest rune of their
// case-fold orbit), so equal results mean the decoder reads the same field.
func foldJSONKey(s string) string {
	b := make([]byte, 0, len(s))
	for _, r := range s {
		if r < utf8.RuneSelf {
			if 'a' <= r && r <= 'z' {
				r -= 'a' - 'A'
			}
			b = append(b, byte(r))
			continue
		}
		for {
			f := unicode.SimpleFold(r)
			if f <= r {
				r = f
				break
			}
			r = f
		}
		b = utf8.AppendRune(b, r)
	}
	return string(b)
}

func joinKeyPath(path, key string) string {
	if path == "" {
		return shortKey(key)
	}
	return path + "." + shortKey(key)
}

func displayKeyPath(path string) string {
	if path == "" {
		return "the top level"
	}
	return path
}

// shortKey quotes a key for an error message only when it is not a plain
// identifier, and caps its length.
func shortKey(key string) string {
	if len(key) > 48 {
		key = key[:48] + "…"
	}
	for _, r := range key {
		if !(r == '_' || r == '-' || unicode.IsLetter(r) || unicode.IsDigit(r)) {
			return strconv.Quote(key)
		}
	}
	return key
}
