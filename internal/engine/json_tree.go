package engine

// The JSON document of a request body as custom rules read it. A Go map keeps one member of a repeated
// name, and applications do not agree on which one they take, so the tree here keeps every member.
// Readers ask for every member, or with last only for the last of each name.

import (
	"bytes"
	"cmp"
	"encoding/json"
	"iter"
	"reflect"
	"slices"
	"strconv"
	"strings"
)

// JSONMember is one name and value of a JSON object.
type JSONMember struct {
	Name  string
	Value any
}

// JSONObject is the members of a JSON object, stably sorted by the bytes of their names. A member equal
// to the one before it in name and value is left out.
type JSONObject []JSONMember

// decodeJSONTree reads the first JSON document of raw: nil, string, bool, json.Number, []any or
// JSONObject. repeats: an object still has one name twice. trailing: more than space follows it.
func decodeJSONTree(raw []byte) (doc any, repeats, trailing bool, err error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	var first json.RawMessage // decoding it checks the syntax and the nesting depth
	if err := dec.Decode(&first); err != nil {
		return nil, false, false, err
	}
	trailing = len(bytes.TrimLeft(raw[dec.InputOffset():], " \t\r\n")) > 0
	tokens := json.NewDecoder(bytes.NewReader(first))
	tokens.UseNumber() // rules compare number literals
	doc = readJSONValue(tokens, &repeats)
	return doc, repeats, trailing, nil
}

// readJSONValue builds the next value of a document that is known to be valid.
func readJSONValue(dec *json.Decoder, repeats *bool) any {
	tok, _ := dec.Token()
	switch tok {
	case json.Delim('['):
		list := []any{}
		for dec.More() {
			list = append(list, readJSONValue(dec, repeats))
		}
		_, _ = dec.Token()
		return list
	case json.Delim('{'):
		object := JSONObject{}
		for dec.More() {
			token, _ := dec.Token()
			name, _ := token.(string)
			object = append(object, JSONMember{name, readJSONValue(dec, repeats)})
		}
		_, _ = dec.Token()
		slices.SortStableFunc(object, func(a, b JSONMember) int { return strings.Compare(a.Name, b.Name) })
		object = slices.CompactFunc(object, func(a, b JSONMember) bool {
			return a.Name == b.Name && reflect.DeepEqual(a.Value, b.Value)
		})
		for i := 1; i < len(object); i++ {
			*repeats = *repeats || object[i].Name == object[i-1].Name
		}
		return object
	}
	return tok
}

// members is every member, or with last only the last of each name, as a reader that keeps one has it.
func (o JSONObject) members(last bool) iter.Seq[JSONMember] {
	return func(yield func(JSONMember) bool) {
		for i, m := range o {
			if last && i+1 < len(o) && o[i+1].Name == m.Name {
				continue
			}
			if !yield(m) {
				return
			}
		}
	}
}

// walkByName gives f every scalar of root ordered by its dotted name ("a.b", "a.10", "a.2"), which is not
// the order of the tree. Two paths can have one name (a key "a.b", and "b" inside "a"): both values are
// given, or with onePerName the later one, and it returns true. No name is built: the names of a deep
// document are far longer than it is.
func walkByName(root any, last, onePerName bool, f func(string)) (shared bool) {
	// What is left of the last name of a node.
	type named struct {
		rest string
		node any
	}
	// A node on its own, or the nodes whose dotted names are equal so far.
	type step struct {
		node  any
		alike []named
	}
	type keyed struct {
		next byte
		named
	}
	left := []step{{node: root}}
	for len(left) > 0 {
		s := left[len(left)-1]
		left = left[:len(left)-1]
		if s.alike == nil {
			switch node := s.node.(type) {
			case JSONObject:
				// A name that goes on past a sibling and then sorts before "." or ".x" comes between
				// the sibling and what is inside it.
				if namesInterleave(node, last) {
					left = append(left, step{alike: []named{{node: node}}})
					continue
				}
				at := len(left)
				for m := range node.members(last) {
					left = append(left, step{node: m.Value})
				}
				slices.Reverse(left[at:])
			case []any:
				at := len(left)
				for _, i := range writtenOrder(len(node)) {
					left = append(left, step{node: node[i]})
				}
				slices.Reverse(left[at:])
			default:
				if text, ok := scalarToString(node); ok {
					f(text)
				}
			}
			continue
		}
		var next []keyed
		here, values := "", 0
		for _, n := range s.alike {
			if n.rest != "" {
				next = append(next, keyed{n.rest[0], named{n.rest[1:], n.node}})
				continue
			}
			switch node := n.node.(type) {
			case JSONObject:
				for m := range node.members(last) {
					next = append(next, keyed{'.', named{m.Name, m.Value}})
				}
			case []any:
				for i, v := range node {
					next = append(next, keyed{'.', named{strconv.Itoa(i), v}})
				}
			default:
				if text, ok := scalarToString(node); ok {
					values++
					if onePerName {
						here = text
					} else {
						f(text)
					}
				}
			}
		}
		shared = shared || values > 1
		if onePerName && values > 0 {
			f(here)
		}
		// Stable, so nodes with one name stay in the order of the tree.
		slices.SortStableFunc(next, func(a, b keyed) int { return cmp.Compare(a.next, b.next) })
		for len(next) > 0 {
			from, _ := slices.BinarySearchFunc(next, next[len(next)-1].next, func(k keyed, b byte) int { return cmp.Compare(k.next, b) })
			alike := make([]named, 0, len(next)-from)
			for _, k := range next[from:] {
				alike = append(alike, k.named)
			}
			next = next[:from]
			// Alone with some of its name left, a node has nothing to sort against.
			if len(alike) == 1 && alike[0].rest != "" {
				left = append(left, step{node: alike[0].node})
			} else {
				left = append(left, step{alike: alike})
			}
		}
	}
	return shared
}

func namesInterleave(o JSONObject, last bool) bool {
	before, first := "", true
	for m := range o.members(last) {
		if !first && len(m.Name) > len(before) && strings.HasPrefix(m.Name, before) && m.Name[len(before)] <= '.' {
			return true
		}
		before, first = m.Name, false
	}
	return false
}

// writtenOrder is 0..n-1 in the order of the numbers written out: 0, 1, 10, 11, .., 2.
func writtenOrder(n int) []int {
	out := make([]int, 0, n)
	var from func(int)
	from = func(i int) {
		if i >= n {
			return
		}
		out = append(out, i)
		for digit := range 10 {
			from(i*10 + digit)
		}
	}
	if n > 0 {
		out = append(out, 0)
	}
	for i := 1; i <= 9; i++ {
		from(i)
	}
	return out
}

// dottedText is what "json" without a pointer reads: the scalars in the order of their dotted names.
func dottedText(root any, last, onePerName bool) (text string, shared bool) {
	var lines []string
	shared = walkByName(root, last, onePerName, func(v string) { lines = append(lines, v) })
	return strings.Join(lines, "\n"), shared
}

// anyScalar feeds f every scalar at or below v, in tree order, until it says to stop, and returns
// whether it did.
func anyScalar(v any, last bool, f func(string) bool) bool {
	switch node := v.(type) {
	case JSONObject:
		for m := range node.members(last) {
			if anyScalar(m.Value, last, f) {
				return true
			}
		}
		return false
	case []any:
		return slices.ContainsFunc(node, func(e any) bool { return anyScalar(e, last, f) })
	}
	text, ok := scalarToString(v)
	return ok && f(text)
}

// resolveJSONPointer resolves an RFC 6901 pointer ("" = whole document) to every node it names. Two
// extensions make it read what apps read: object keys match case-insensitively (Go structs, ASP.NET),
// and a "*" segment stands for every array element or object value (/items/*/sku). Unknown keys, bad
// indices and scalars with segments left name nothing.
func resolveJSONPointer(root any, pointer string, last bool) []any {
	if pointer == "" {
		return []any{root}
	}
	if !strings.HasPrefix(pointer, "/") {
		return nil
	}
	cur := []any{root}
	for _, raw := range strings.Split(pointer[1:], "/") {
		seg := strings.ReplaceAll(strings.ReplaceAll(raw, "~1", "/"), "~0", "~")
		var next []any
		for _, node := range cur {
			switch node := node.(type) {
			case JSONObject:
				for m := range node.members(last) {
					if raw == "*" || strings.EqualFold(m.Name, seg) {
						next = append(next, m.Value)
					}
				}
			case []any:
				if raw == "*" {
					next = append(next, node...)
				} else if idx, err := strconv.Atoi(seg); err == nil && idx >= 0 && idx < len(node) {
					next = append(next, node[idx])
				}
			}
		}
		if len(next) == 0 {
			return nil
		}
		cur = next
	}
	return cur
}

// jsonFieldValue resolves a bare "json" or "json:<pointer>" field value. bodyScope picks what a
// container gives: its names ("key"), its scalar members ("value") or both.
func jsonFieldValue(p *ParsedBody, pointer, bodyScope string, last bool) string {
	if p == nil {
		return ""
	}
	if pointer == "" {
		text, _ := dottedText(p.JSON, last, false)
		return text
	}
	nodes := resolveJSONPointer(p.JSON, pointer, last)
	if len(nodes) == 1 {
		s, _ := jsonNodeString(nodes[0], bodyScope, last)
		return s
	}
	return strings.Join(jsonValueList(nodes, bodyScope, last), "\n")
}

// jsonValueList is the non-empty string of every resolved node.
func jsonValueList(nodes []any, bodyScope string, last bool) []string {
	var out []string
	for _, node := range nodes {
		if s, ok := jsonNodeString(node, bodyScope, last); ok && s != "" {
			out = append(out, s)
		}
	}
	return out
}

func scopeOf(bodyScope string) string {
	return strings.ToLower(strings.TrimSpace(bodyScope))
}

// names is each member name once: members are sorted, so a repeated name follows itself.
func (o JSONObject) names() []string {
	out := make([]string, 0, len(o))
	for i, m := range o {
		if i == 0 || o[i-1].Name != m.Name {
			out = append(out, m.Name)
		}
	}
	return out
}

// scalars are the scalar members of an object or the scalar elements of an array.
func scalars(node any, last bool) []string {
	var out []string
	add := func(v any) {
		if s, ok := scalarToString(v); ok {
			out = append(out, s)
		}
	}
	switch node := node.(type) {
	case JSONObject:
		for m := range node.members(last) {
			add(m.Value)
		}
	case []any:
		for _, v := range node {
			add(v)
		}
	}
	return out
}

// jsonNodeString is one resolved node as a condition value: a scalar as is, an object or array as its
// names or positions and/or its scalar children, one a line (bodyScope).
func jsonNodeString(node any, bodyScope string, last bool) (string, bool) {
	var keys []string
	switch node := node.(type) {
	case JSONObject:
		keys = node.names()
	case []any:
		for i := range node {
			keys = append(keys, strconv.Itoa(i))
		}
	default:
		return scalarToString(node)
	}
	switch scopeOf(bodyScope) {
	case "key":
		return strings.Join(keys, "\n"), true
	case "value":
		return strings.Join(scalars(node, last), "\n"), true
	}
	return strings.Join(append(keys, scalars(node, last)...), "\n"), true
}

// anySingle feeds f the values one node holds as a condition reads them when it tests each alone: a
// scalar itself, a container its scalar members, or with the scope "key" the member names of an object.
// A position in an array is not a value.
func anySingle(node any, bodyScope string, f func(string) bool) bool {
	byName := scopeOf(bodyScope) == "key"
	switch node := node.(type) {
	case JSONObject:
		if byName {
			return slices.ContainsFunc(node.names(), f)
		}
		return slices.ContainsFunc(scalars(node, false), f)
	case []any:
		return !byName && slices.ContainsFunc(scalars(node, false), f)
	}
	text, ok := scalarToString(node)
	return ok && f(text)
}
