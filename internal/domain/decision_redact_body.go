package domain

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// Body redaction of stored decisions: body_preview (512 B)
// and request_body (≤ 4 KiB) are prefixes of the request body, so a login
// form's password would land in waf_decisions. RedactDecisionBody replaces
// the values of secret-named fields (IsSecretFieldName) of a form-urlencoded
// body, a JSON document (any depth, keys case-insensitive; every value under a
// secret-named key, nested objects and arrays included), XML element text and
// attributes, multipart field values and labelled lines of text, keeping every
// other byte (a JSON value of a form field is written back percent-encoded). Both copies
// are cut prefixes: what parses is redacted, a value cut by the prefix is still
// replaced, and it never panics. Text without field names is left as it is.
//
// The field an exact match source names ("body:<field>", "body.json:<key>")
// keeps its value, as a named query parameter does (evidence.namedValue: a
// credential check keeps only the reduced form; "body:hpp:<field>" or a
// repeated field only payload-like values).

// Body kinds RedactDecisionBody tells apart.
const (
	bodyKindForm = iota
	bodyKindJSON
	bodyKindXML
	bodyKindMultipart
)

// RedactDecisionBody redacts a stored body copy. contentType is either the
// request's Content-Type or the agent's normalised short form ("json",
// "form", "multipart", "xml", "text", …, as in waf_decisions.content_type);
// an unknown or empty type is sniffed. The WAF agent stores a multipart
// body as its "name=value&…" summary, which is redacted as a form.
//
// body is taken as the whole request body; RedactDecisionBodyCopy says
// whether a stored copy may be cut.
func RedactDecisionBody(body, contentType string, m MatchEvidence) string {
	return RedactDecisionBodyCopy(body, contentType, m, true)
}

// Stored body copies of a WAF decision: the agent keeps the first
// DecisionBodyPreviewMax runes as body_preview and the first
// DecisionRequestBodyMax bytes as request_body.
const (
	DecisionBodyPreviewMax = 512
	DecisionRequestBodyMax = 4096
)

// BodyCopyComplete reports whether a stored copy of at most limit bytes (or
// runes) is the whole body of bodySize bytes. A copy cut by runes can grow
// past the cut when invalid UTF-8 is replaced, so its length alone cannot
// say it is whole: only a body no longer than limit, copied byte for byte,
// is.
func BodyCopyComplete(copy string, bodySize, limit int) bool {
	return bodySize > 0 && bodySize <= limit && len(copy) == bodySize && utf8.ValidString(copy)
}

// RedactDecisionBodyCopy is RedactDecisionBody for a stored copy that holds
// the whole request body only when complete is true (len(copy) equals the
// request's body size). An exact source whose flagged value is unknown
// (MatchEvidence.Flagged nil: the control plane) keeps a secret-named target
// of a copy that may be cut only when it looks like a payload: the target
// may occur again past the cut.
func RedactDecisionBodyCopy(body, contentType string, m MatchEvidence, complete bool) string {
	if body == "" {
		return body
	}
	kind, boundary, orForm := decisionBodyKind(body, contentType)
	e := m.parse()
	e.cut = !complete
	var out string
	switch kind {
	case bodyKindForm:
		return redactFormOrText(body, contentType, e)
	case bodyKindJSON:
		out = redactJSONBody(body, e)
	case bodyKindXML:
		out = maskFields(body, xmlSecretFields(body), e)
	case bodyKindMultipart:
		out = redactMultipartBody(body, boundary, e)
	}
	if orForm && out == body {
		return redactQuery(body, e, evidenceBody, false)
	}
	return out
}

// redactFormOrText reads a body as a form. One that is a text too, by its label and its white space, also
// gets the lines that give a value under a secret name.
func redactFormOrText(body, contentType string, e evidence) string {
	out := redactQuery(body, e, evidenceBody, false)
	urlencoded := strings.HasPrefix(strings.ToLower(strings.TrimSpace(contentType)), "application/x-www-form-urlencoded")
	if !strings.ContainsAny(body, " \t\n\f\r") || urlencoded && !strings.Contains(body, "\n") {
		return out
	}
	return maskFields(out, labelledFields(out), e)
}

// labelledFields lists the values that a line of text gives under a secret name, as a mail or a log writes
// them: password: x, token="x".
func labelledFields(s string) []bodyField {
	inName := func(c byte) bool {
		return 'a' <= c|0x20 && c|0x20 <= 'z' || '0' <= c && c <= '9' || strings.IndexByte("_.-[]", c) >= 0
	}
	var fields []bodyField
	lineEnd := 0
	for at := 0; at < len(s); at++ {
		if s[at] != ':' && s[at] != '=' {
			continue
		}
		end := at
		for end > 0 && strings.IndexByte(" \t\"'", s[end-1]) >= 0 {
			end--
		}
		start := end
		for start > 0 && inName(s[start-1]) {
			start--
		}
		name := s[start:end]
		if !IsSecretFieldName(name) {
			continue
		}
		from := at + 1
		for from < len(s) && (s[from] == ' ' || s[from] == '\t') {
			from++
		}
		if lineEnd < from {
			lineEnd = len(s)
			if i := strings.IndexAny(s[from:], "\r\n"); i >= 0 {
				lineEnd = from + i
			}
		}
		rest := s[from:lineEnd]
		to := lineEnd
		switch {
		case rest != "" && (rest[0] == '"' || rest[0] == '\''):
			from++
			if i := strings.IndexByte(rest[1:], rest[0]); i >= 0 {
				to = from + i
			}
		// After ':' the value is the rest of the line, after '=' it ends where a word or a pair does.
		case s[at] == ':':
			to = from + len(strings.TrimRight(rest, " \t\f"))
		default:
			if i := strings.IndexAny(rest, " \t\f&;,"); i >= 0 {
				to = from + i
			}
		}
		if from < to {
			fields = append(fields, bodyField{name, from, to})
		}
	}
	return fields
}

// redactEmbeddedJSON replaces the secrets of a JSON text carried as the value of a parameter or of a form
// field, and writes the value back percent-encoded where it has to be. ok is false when there is nothing to
// hide.
func redactEmbeddedJSON(value string) (string, bool) {
	text := unescapeQueryLenient(value)
	if !holdsJSON(text) {
		return "", false
	}
	redacted := redactJSONBody(text, evidence{})
	if redacted == text {
		return "", false
	}
	// Percent-encode what would end a value or decode to something else.
	var b strings.Builder
	for i := 0; i < len(redacted); i++ {
		if c := redacted[i]; c <= ' ' || c >= 0x7f || strings.IndexByte("%&;+=#", c) >= 0 {
			fmt.Fprintf(&b, "%%%02X", c)
		} else {
			b.WriteByte(c)
		}
	}
	return b.String(), true
}

func holdsJSON(text string) bool {
	t := strings.TrimLeft(text, " \t\r\n\f")
	return strings.HasPrefix(t, "{") || strings.HasPrefix(t, "[")
}

// unescapeQueryLenient decodes %XX and '+' and keeps a '%' that starts no escape, as the WAF agent reads a
// value.
func unescapeQueryLenient(s string) string {
	if !strings.ContainsAny(s, "%+") {
		return s
	}
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '+' {
			c = ' '
		} else if c == '%' && i+2 < len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
				c = byte(v)
				i += 2
			}
		}
		b = append(b, c)
	}
	return string(b)
}

// decisionBodyKind says how a stored body copy is read, with the boundary of a multipart one, and
// whether it is read as a form too when that reading changes nothing. The label is the client's word,
// so a body that shows its kind is read as that kind under any label.
func decisionBodyKind(body, contentType string) (kind int, boundary string, orForm bool) {
	ct := strings.ToLower(strings.TrimSpace(contentType))
	mt, params, _ := strings.Cut(ct, ";")
	mt = strings.TrimSpace(mt)
	multipart := mt == "multipart" || strings.HasPrefix(mt, "multipart/")
	if multipart {
		boundary := multipartBoundary(contentType, params, body)
		// Text may stand before the first boundary.
		preamble := boundary != "" && strings.Contains(body, "--"+boundary) &&
			strings.Contains(strings.ToLower(body), "content-disposition")
		if strings.HasPrefix(body, "--") || preamble {
			return bodyKindMultipart, boundary, false
		}
	}
	formLabel := multipart || mt == "form" || mt == "application/x-www-form-urlencoded"
	t := strings.TrimLeft(strings.TrimPrefix(body, "\xef\xbb\xbf"), " \t\r\n")
	switch {
	case strings.HasPrefix(t, "--") && strings.Contains(strings.ToLower(t), "content-disposition"):
		return bodyKindMultipart, multipartBoundary("", "", t), formLabel
	case strings.HasPrefix(t, "{") || strings.HasPrefix(t, "["):
		return bodyKindJSON, "", formLabel
	case strings.HasPrefix(t, "<"):
		return bodyKindXML, "", formLabel
	case strings.Contains(mt, "json"):
		return bodyKindJSON, "", true
	}
	return bodyKindForm, "", false
}

// multipartBoundary reads the boundary from the Content-Type parameters,
// else from the body's first line ("--<boundary>").
func multipartBoundary(contentType, lowerParams, body string) string {
	if i := strings.Index(lowerParams, "boundary="); i >= 0 {
		// Same offset in the original-case parameters (boundaries are
		// case-sensitive).
		_, origParams, _ := strings.Cut(contentType, ";")
		if len(origParams) == len(lowerParams) {
			b := origParams[i+len("boundary="):]
			if j := strings.IndexByte(b, ';'); j >= 0 {
				b = b[:j]
			}
			if b = strings.Trim(strings.TrimSpace(b), `"`); b != "" {
				return b
			}
		}
	}
	line := body
	if i := strings.IndexAny(body, "\r\n"); i >= 0 {
		line = body[:i]
	}
	return strings.TrimSpace(strings.TrimPrefix(line, "--"))
}

// bodyRewriter copies s into a builder lazily: nothing is allocated until the
// first replacement.
type bodyRewriter struct {
	s       string
	b       strings.Builder
	copied  int
	changed bool
}

func (w *bodyRewriter) replace(start, end int, with string) {
	if start < w.copied || end < start || end > len(w.s) {
		return
	}
	if w.s[start:end] == with {
		return
	}
	if !w.changed {
		w.b.Grow(len(w.s) + 16)
		w.changed = true
	}
	w.b.WriteString(w.s[w.copied:start])
	w.b.WriteString(with)
	w.copied = end
}

func (w *bodyRewriter) result() string {
	if !w.changed {
		return w.s
	}
	w.b.WriteString(w.s[w.copied:])
	return w.b.String()
}

// JSON value modes under a key.
const (
	jsonKeep    = iota // not secret
	jsonRedact         // secret: scalars become "[redacted]"
	jsonNamed          // the key an exact source names: evidence.namedValue
	jsonPerItem        // named but multi-valued: payload-like scalars kept
)

type jsonFrame struct {
	object bool
	mode   int // mode of the values in this container (arrays) / inherited (objects)
}

// maxRedactJSONDepth caps the containers the JSON walk tracks (a fixed
// stack: no allocation per level). Past it the walk no longer knows which
// key a value sits under, so it redacts conservatively: every scalar value
// deeper than the cap becomes DecisionRedactedMarker (a string followed by
// ':' is a key and stays). The semantic engines skip content deeper than
// maxJSONDepth (32), so no exact match source lies there.
const maxRedactJSONDepth = 64

// redactJSONBody replaces the scalar values under secret-named keys of a
// (possibly cut) JSON document. Malformed input is copied through. Keys are
// read as the body scanner reads them (jsonKeyNames: JSON escapes, then
// URL-decoding). When the target's flagged value is unknown (control plane),
// several values of the target key, or a copy that may be cut, keep only
// payload-like values.
func redactJSONBody(s string, e evidence) string {
	s = maskJSONPairs(s)
	if e.kind == evidenceBody && e.countsTargets() {
		if e.cut {
			e.multi = true
		} else if _, n := walkRedactJSON(s, e, true); n > 1 {
			e.multi = true
		}
	}
	out, _ := walkRedactJSON(s, e, false)
	return out
}

// jsonPair is what a container of a JSON text has said so far about a pair of a name and a value.
type jsonPair struct {
	start          int
	object, secret bool
	member         int // of the value that comes next in an object
	elements       int
	value          [2]int // where the value of the pair is; no value: an end of 0
}

const (
	memberOther = iota
	memberName
	memberValue
)

// take takes the value s[start:end]; text is the inside of a string, else "".
func (p *jsonPair) take(start, end int, text string, word bool) {
	names := func() bool {
		if text == "" {
			return false
		}
		_, decoded := jsonKeyNames(text)
		return IsSecretFieldName(decoded)
	}
	var value [2]int
	if !word {
		value = [2]int{start, end}
	}
	if p.object {
		switch p.member {
		case memberName:
			p.secret = p.secret || names()
		case memberValue:
			p.value = value
		}
		p.member = memberOther
		return
	}
	switch p.elements {
	case 0:
		p.secret = names()
	case 1:
		p.value = value
	}
	p.elements++
}

func jsonMember(rawKey string) int {
	key, _ := jsonKeyNames(rawKey)
	switch {
	case strings.EqualFold(key, "name"), strings.EqualFold(key, "key"), strings.EqualFold(key, "field"),
		strings.EqualFold(key, "id"):
		return memberName
	case strings.EqualFold(key, "value"):
		return memberValue
	}
	return memberOther
}

// maskJSONPairs hides the values that a name beside them says are secret: {"name":"password","value":"x"}
// and ["password","x"].
func maskJSONPairs(s string) string {
	var open []jsonPair
	var hidden [][2]int
	deeper := 0
	closePair := func(end int) {
		if len(open) == 0 {
			return
		}
		p := open[len(open)-1]
		open = open[:len(open)-1]
		if p.secret && p.value[1] > 0 && (p.object || p.elements == 2) {
			hidden = append(hidden, p.value)
		}
		if len(open) > 0 {
			open[len(open)-1].take(p.start, end, "", false)
		}
	}
	for i := 0; i < len(s); {
		switch c := s[i]; c {
		case ' ', '\t', '\r', '\n', ':', ',':
			i++
		case '{', '[':
			if deeper > 0 || len(open) == maxRedactJSONDepth {
				deeper++
			} else {
				open = append(open, jsonPair{start: i, object: c == '{'})
			}
			i++
		case '}', ']':
			i++
			if deeper > 0 {
				deeper--
			} else {
				closePair(i)
			}
		default:
			end, text := i+1, ""
			if c == '"' {
				var closed bool
				end, closed = jsonStringEnd(s, i)
				text = s[i+1 : end-boolInt(closed)]
			} else {
				for end < len(s) && !isJSONDelim(s[end]) {
					end++
				}
			}
			if deeper == 0 && len(open) > 0 {
				p := &open[len(open)-1]
				if p.object && isJSONKeyAt(s, end) {
					p.member = memberOther
					if c == '"' {
						p.member = jsonMember(text)
					}
				} else {
					lit := s[i:end]
					p.take(i, end, text, lit == "true" || lit == "false" || lit == "null")
				}
			}
			i = end
		}
	}
	// A cut text leaves its containers open.
	for len(open) > 0 {
		closePair(len(s))
	}
	slices.SortFunc(hidden, func(a, b [2]int) int { return a[0] - b[0] })
	w := bodyRewriter{s: s}
	for _, span := range hidden {
		w.replace(span[0], span[1], `"`+DecisionRedactedMarker+`"`)
	}
	return w.result()
}

// jsonWalk is the state of one walkRedactJSON pass.
type jsonWalk struct {
	s     string
	e     evidence
	count bool
	w     bodyRewriter

	stack [maxRedactJSONDepth]jsonFrame
	depth int // tracked frames
	over  int // containers past the cap

	// In an object: expectKey until a key string is read, then ':' gives the
	// value mode in pending.
	expectKey bool
	pending   int
	countNext bool // the next value is a target key's
	n         int
}

// walkRedactJSON walks s byte by byte. With count it rewrites nothing and
// returns the number of keys naming e.target whose value is not redacted yet.
func walkRedactJSON(s string, e evidence, count bool) (string, int) {
	jw := jsonWalk{s: s, e: e, count: count, w: bodyRewriter{s: s}, pending: jsonKeep}
	for i := 0; i < len(s); {
		switch c := s[i]; c {
		case ' ', '\t', '\r', '\n', ':':
			i++
		case ',':
			if jw.inObject() {
				jw.expectKey = true
			}
			i++
		case '{', '[':
			jw.open(c)
			i++
		case '}', ']':
			jw.close()
			i++
		case '"':
			i = jw.str(i)
		default:
			i = jw.literal(i)
		}
	}
	return jw.w.result(), jw.n
}

func (jw *jsonWalk) replace(start, end int, with string) {
	if !jw.count {
		jw.w.replace(start, end, with)
	}
}

func (jw *jsonWalk) redact(start, end int) {
	jw.replace(start, end, `"`+DecisionRedactedMarker+`"`)
}

func (jw *jsonWalk) inObject() bool {
	return jw.over == 0 && jw.depth > 0 && jw.stack[jw.depth-1].object
}

func (jw *jsonWalk) valueMode() int {
	switch {
	case jw.over > 0:
		return jsonRedact
	case jw.depth == 0:
		return jsonKeep
	case jw.stack[jw.depth-1].object:
		return jw.pending
	}
	return jw.stack[jw.depth-1].mode
}

// countValue takes the value that follows a target key into the count.
func (jw *jsonWalk) countValue() {
	if jw.countNext {
		jw.n++
		jw.countNext = false
	}
}

// open starts the container c.
func (jw *jsonWalk) open(c byte) {
	jw.countValue()
	mode := jw.valueMode()
	if mode == jsonNamed {
		// A container under the flagged key: its members keep their
		// own names' rules; under a credential check, or when the
		// flagged value (a string) is known, they are redacted.
		mode = jsonKeep
		if jw.e.cred || jw.e.valueKnown {
			mode = jsonRedact
		}
	}
	if jw.over > 0 || jw.depth == len(jw.stack) {
		jw.over++
	} else {
		jw.stack[jw.depth] = jsonFrame{object: c == '{', mode: mode}
		jw.depth++
	}
	jw.expectKey = c == '{'
	jw.pending = jsonKeep
}

func (jw *jsonWalk) close() {
	if jw.over > 0 {
		jw.over--
	} else if jw.depth > 0 {
		jw.depth--
	}
	jw.expectKey, jw.countNext = false, false
}

// str handles the string that starts at s[i] and returns the index after it.
func (jw *jsonWalk) str(i int) int {
	end, closed := jsonStringEnd(jw.s, i)
	inner := jw.s[i+1 : end-boolInt(closed)]
	if jw.over > 0 {
		if !isJSONKeyAt(jw.s, end) && !isRedactedValue(inner) {
			jw.redact(i, end)
		}
		return end
	}
	if jw.inObject() && jw.expectKey {
		jw.pending = jsonKeyMode(inner, jw.stack[jw.depth-1].mode, jw.e)
		jw.countNext = jw.count && jw.pending >= jsonNamed
		jw.expectKey = false
		return end
	}
	if jw.countNext {
		if !isRedactedValue(inner) {
			jw.n++
		}
		jw.countNext = false
	}
	switch jw.valueMode() {
	case jsonRedact:
		if !isRedactedValue(inner) {
			jw.redact(i, end)
		}
	case jsonPerItem:
		if !LooksLikeAttackPayload(inner) && !isRedactedValue(inner) {
			jw.redact(i, end)
		}
	case jsonNamed:
		if nv := jw.e.namedValue(inner); nv != inner {
			jw.replace(i, end, `"`+nv+`"`)
		}
	}
	return end
}

// literal handles the bare literal that starts at s[i]: a number, true, false,
// null or garbage up to a delimiter. It returns the index after it.
func (jw *jsonWalk) literal(i int) int {
	j := i
	for j < len(jw.s) && !isJSONDelim(jw.s[j]) {
		j++
	}
	if j == i {
		j++
	}
	lit := jw.s[i:j]
	if (jw.inObject() && jw.expectKey) || (jw.over > 0 && isJSONKeyAt(jw.s, j)) {
		return j // unquoted key: malformed, copied through
	}
	jw.countValue()
	if lit != "true" && lit != "false" && lit != "null" {
		switch jw.valueMode() {
		case jsonRedact, jsonPerItem:
			jw.redact(i, j)
		case jsonNamed:
			if nv := jw.e.namedValue(lit); nv != lit {
				jw.replace(i, j, `"`+nv+`"`)
			}
		}
	}
	return j
}

// jsonKeyMode is the value mode a key gives its value: named (the target an
// exact source names; per item when it is multi-valued), redact (a secret
// name), else the container's inherited mode.
func jsonKeyMode(rawKey string, inherited int, e evidence) int {
	unescaped, decoded := jsonKeyNames(rawKey)
	secret := IsSecretFieldName(decoded) || (unescaped != decoded && IsSecretFieldName(unescaped))
	switch {
	case !secret:
		return inherited
	case e.kind == evidenceBody && strings.EqualFold(decoded, e.target):
		if e.multi {
			return jsonPerItem
		}
		return jsonNamed
	}
	return jsonRedact
}

// isJSONKeyAt reports whether the next non-space byte at or after i is ':'.
func isJSONKeyAt(s string, i int) bool {
	for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n') {
		i++
	}
	return i < len(s) && s[i] == ':'
}

func isJSONDelim(c byte) bool {
	switch c {
	case ' ', '\t', '\r', '\n', ',', ':', '{', '}', '[', ']', '"':
		return true
	}
	return false
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// jsonStringEnd returns the index just past the string starting at s[i] ('"')
// and whether it was closed (false: cut by the prefix, end = len(s)).
func jsonStringEnd(s string, i int) (end int, closed bool) {
	for j := i + 1; j < len(s); j++ {
		switch s[j] {
		case '\\':
			j++
		case '"':
			return j + 1, true
		}
	}
	return len(s), false
}

// jsonKeyNames decodes a raw JSON key as the body scanner reads it: JSON
// escapes (jsonUnescape), then URL-decoding when it carries '%'
// (decodeJSONKey). Allocates only for a key with an escape or a '%'.
func jsonKeyNames(raw string) (unescaped, decoded string) {
	unescaped = raw
	if u, ok := jsonUnescape(raw); ok {
		unescaped = u
	}
	return unescaped, decodeJSONKey(unescaped)
}

// jsonUnescape decodes the escapes of a raw JSON string body (no quotes) as
// encoding/json does: a lone or mismatched surrogate becomes U+FFFD. ok is
// false for a malformed escape (raw is returned).
func jsonUnescape(raw string) (string, bool) {
	if strings.IndexByte(raw, '\\') < 0 {
		return raw, true
	}
	b := make([]byte, 0, len(raw))
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c != '\\' {
			b = append(b, c)
			continue
		}
		i++
		if i >= len(raw) {
			return raw, false
		}
		switch raw[i] {
		case '"', '\\', '/':
			b = append(b, raw[i])
		case 'b':
			b = append(b, '\b')
		case 'f':
			b = append(b, '\f')
		case 'n':
			b = append(b, '\n')
		case 'r':
			b = append(b, '\r')
		case 't':
			b = append(b, '\t')
		case 'u':
			r, ok := jsonHex4(raw, i+1)
			if !ok {
				return raw, false
			}
			i += 4
			if utf16.IsSurrogate(r) {
				r2, ok2 := rune(0), false
				if i+2 < len(raw) && raw[i+1] == '\\' && raw[i+2] == 'u' {
					r2, ok2 = jsonHex4(raw, i+3)
				}
				if dec := utf16.DecodeRune(r, r2); ok2 && dec != utf8.RuneError {
					r = dec
					i += 6
				} else {
					r = utf8.RuneError
				}
			}
			b = utf8.AppendRune(b, r)
		default:
			return raw, false
		}
	}
	return string(b), true
}

// jsonHex4 reads the 4 hex digits of a \u escape at raw[i:].
func jsonHex4(raw string, i int) (rune, bool) {
	if i+4 > len(raw) {
		return 0, false
	}
	var r rune
	for k := i; k < i+4; k++ {
		c := raw[k]
		switch {
		case '0' <= c && c <= '9':
			c -= '0'
		case 'a' <= c && c <= 'f':
			c -= 'a' - 10
		case 'A' <= c && c <= 'F':
			c -= 'A' - 10
		default:
			return 0, false
		}
		r = r<<4 | rune(c)
	}
	return r, true
}

// redactMultipartBody replaces the content of secret-named text parts (no
// filename) of a raw multipart body; file parts are left as they are.
func redactMultipartBody(s, boundary string, e evidence) string {
	if boundary == "" {
		return s
	}
	out := maskFields(s, multipartFields(s, boundary), e)
	// A part without a secret name may hold a JSON text with secrets in it.
	w := bodyRewriter{s: out}
	for _, p := range multipartFields(out, boundary) {
		if body := out[p.start:p.end]; !IsSecretFieldName(p.name) && holdsJSON(body) {
			w.replace(p.start, p.end, redactJSONBody(body, evidence{}))
		}
	}
	return w.result()
}

// multipartFields lists the text parts (no filename) of a raw multipart body.
func multipartFields(s, boundary string) []bodyField {
	delim := "--" + boundary
	var parts []bodyField
	pos := strings.Index(s, delim)
	for pos >= 0 {
		hdrStart := pos + len(delim)
		if strings.HasPrefix(s[hdrStart:], "--") {
			break // closing delimiter
		}
		next := strings.Index(s[hdrStart:], delim)
		partEnd := len(s)
		if next >= 0 {
			partEnd = hdrStart + next
		}
		seg := s[hdrStart:partEnd]
		hdrEnd, sepLen := strings.Index(seg, "\r\n\r\n"), 4
		if hdrEnd < 0 {
			hdrEnd, sepLen = strings.Index(seg, "\n\n"), 2
		}
		if hdrEnd >= 0 {
			name, isFile := multipartDisposition(seg[:hdrEnd])
			cs, ce := hdrStart+hdrEnd+sepLen, partEnd
			// The line break before the next delimiter belongs to it.
			if next >= 0 {
				if ce-2 >= cs && s[ce-2:ce] == "\r\n" {
					ce -= 2
				} else if ce-1 >= cs && s[ce-1] == '\n' {
					ce--
				}
			}
			if !isFile {
				parts = append(parts, bodyField{name: name, start: cs, end: ce})
			}
		}
		if next < 0 {
			break
		}
		pos = partEnd
	}
	return parts
}

// bodyField is a value of a body and the field name it stands under.
type bodyField struct {
	name       string
	start, end int
}

// maskFields replaces the values that stand under secret names. fields are in the order of the body.
func maskFields(s string, parts []bodyField, e evidence) string {
	w := bodyRewriter{s: s}
	if e.kind == evidenceBody && e.countsTargets() {
		n := 0
		for _, p := range parts {
			if p.name == e.target && !isRedactedValue(s[p.start:p.end]) {
				n++
			}
		}
		e.multi = n > 1 || e.cut
	}
	for _, p := range parts {
		if !IsSecretFieldName(p.name) {
			continue
		}
		val := s[p.start:p.end]
		if val == "" || isRedactedValue(val) {
			continue
		}
		nv := DecisionRedactedMarker
		if e.kind == evidenceBody && p.name == e.target {
			if e.exact && e.multi {
				if LooksLikeAttackPayload(val) {
					continue
				}
			} else {
				nv = e.namedValue(val)
			}
		}
		w.replace(p.start, p.end, nv)
	}
	return w.result()
}

// multipartDisposition reads the field name of a part's headers and whether
// it is a file part.
func multipartDisposition(headers string) (name string, isFile bool) {
	for line := range strings.SplitSeq(headers, "\n") {
		line = strings.TrimSpace(line)
		k, v, ok := strings.Cut(line, ":")
		if !ok || !strings.EqualFold(strings.TrimSpace(k), "content-disposition") {
			continue
		}
		for p := range strings.SplitSeq(v, ";") {
			pk, pv, ok := strings.Cut(strings.TrimSpace(p), "=")
			if !ok {
				continue
			}
			pv = strings.Trim(strings.TrimSpace(pv), `"`)
			switch strings.ToLower(strings.TrimSpace(pk)) {
			case "name":
				name = pv
			case "filename", "filename*":
				isFile = true
			}
		}
	}
	return name, isFile
}

// secretXMLName is the secret name of an XML element or attribute: its part after the namespace
// prefix, else the whole of it, else "".
func secretXMLName(name string) string {
	if local := name[strings.LastIndexByte(name, ':')+1:]; IsSecretFieldName(local) {
		return local
	}
	if IsSecretFieldName(name) {
		return name
	}
	return ""
}

// past is where the next end after from stops, or the end of s.
func past(s string, from int, end string) int {
	from = min(from, len(s))
	if i := strings.Index(s[from:], end); i >= 0 {
		return from + i + len(end)
	}
	return len(s)
}

func isXMLSpace(c byte) bool { return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' }

func skipXMLSpace(s string, i int) int {
	for i < len(s) && isXMLSpace(s[i]) {
		i++
	}
	return i
}

func endOfXMLName(s string, i int) int {
	for i < len(s) && !isXMLSpace(s[i]) && s[i] != '=' && s[i] != '/' && s[i] != '>' {
		i++
	}
	return i
}

// nextMarkup is where the next markup at or after i starts, or len(s): a '<' that starts none is text.
func nextMarkup(s string, i int) int {
	for {
		k := strings.IndexByte(s[i:], '<')
		if k < 0 || i+k+1 >= len(s) {
			return len(s)
		}
		i += k
		if c := s[i+1]; 'a' <= c|0x20 && c|0x20 <= 'z' || c == '_' || c == ':' || c == '/' || c == '!' || c == '?' || c >= 0x80 {
			return i
		}
		i++
	}
}

// maxXMLDepth is how many open elements of an XML body are followed by name. Deeper ones are only counted,
// and what stands in them is hidden.
const maxXMLDepth = 64

type xmlElement struct {
	tag string
	// secret is the name the element's text stands under: its own, or the one that its name attribute gives.
	secret string
	// paired is set when the element is, or is inside, the value that goes with a secret name.
	paired string
	// nextValue is set when a name or key child holds a secret name: the value that follows is its value.
	nextValue string
}

// The XML-RPC calls that take a password by position or in a list.
const (
	callOther = iota
	callBlog
	callMulticall
)

type xmlWalk struct {
	s            string
	fields       []bodyField
	open         []xmlElement
	deeper, call int
	params       int // param elements of params opened so far
}

// byPlaceName stands for a value that is hidden by its place.
const byPlaceName = "password"

func localXMLName(name string) string { return name[strings.LastIndexByte(name, ':')+1:] }

// byPlace names the password of a WordPress call, which is its second, third or fourth parameter, or stands
// in a list of a system.multicall.
func (x *xmlWalk) byPlace() string {
	if len(x.open) == 0 || x.open[0].tag != "methodCall" {
		return ""
	}
	container := func(e xmlElement) bool { return e.tag == "struct" || e.tag == "array" }
	switch x.call {
	case callBlog:
		if x.params >= 2 && x.params <= 4 && !slices.ContainsFunc(x.open, container) &&
			slices.ContainsFunc(x.open, func(e xmlElement) bool { return e.tag == "param" }) {
			return byPlaceName
		}
	case callMulticall:
		for _, e := range slices.Backward(x.open) {
			if container(e) {
				if e.tag == "array" {
					return byPlaceName
				}
				break
			}
		}
	}
	return ""
}

// text takes the run of text s[start:end], judged by the element it stands in directly.
func (x *xmlWalk) text(start, end int) {
	for start < end && isXMLSpace(x.s[start]) {
		start++
	}
	for end > start && isXMLSpace(x.s[end-1]) {
		end--
	}
	if start == end {
		return
	}
	if x.deeper > 0 {
		x.fields = append(x.fields, bodyField{byPlaceName, start, end})
		return
	}
	if len(x.open) == 0 {
		return
	}
	element, text := x.open[len(x.open)-1], x.s[start:end]
	if name := cmp.Or(element.paired, element.secret, x.byPlace()); name != "" {
		x.fields = append(x.fields, bodyField{name, start, end})
	}
	if len(x.open) == 2 && x.open[0].tag == "methodCall" && element.tag == "methodName" {
		blog := func(prefix string) bool { return strings.HasPrefix(text, prefix) }
		if slices.ContainsFunc([]string{"wp.", "blogger.", "metaWeblog.", "mt."}, blog) {
			x.call = callBlog
		} else if text == "system.multicall" {
			x.call = callMulticall
		}
	}
	if tag := localXMLName(element.tag); (strings.EqualFold(tag, "name") || strings.EqualFold(tag, "key")) &&
		len(x.open) > 1 && IsSecretFieldName(text) {
		x.open[len(x.open)-2].nextValue = text
	}
}

// startTag reads the start tag at x.s[at:] and returns the index after it.
func (x *xmlWalk) startTag(at int) int {
	s := x.s
	j := endOfXMLName(s, at+1)
	tag := s[at+1 : j]
	type attribute struct {
		name        string
		start, stop int
	}
	var attributes []attribute
	for {
		for j < len(s) && (isXMLSpace(s[j]) || s[j] == '/') {
			j++
		}
		if j >= len(s) || s[j] == '>' {
			break
		}
		// The first byte belongs to the name whatever it is, so that the loop moves on.
		end := endOfXMLName(s, j+1)
		name := s[j:end]
		j = skipXMLSpace(s, end)
		if j >= len(s) || s[j] != '=' {
			continue
		}
		j = skipXMLSpace(s, j+1)
		var start, stop int
		if j < len(s) && (s[j] == '"' || s[j] == '\'') {
			start, stop = j+1, len(s)
			if k := strings.IndexByte(s[start:], s[j]); k >= 0 {
				stop = start + k
			}
			j = min(stop+1, len(s))
		} else {
			start = j
			for j < len(s) && !isXMLSpace(s[j]) && s[j] != '>' {
				j++
			}
			stop = j
		}
		attributes = append(attributes, attribute{name, start, stop})
	}
	own, named := secretXMLName(tag), ""
	for _, a := range attributes {
		local, value := localXMLName(a.name), s[a.start:a.stop]
		names := func(n string) bool { return strings.EqualFold(local, n) }
		if slices.ContainsFunc([]string{"name", "key", "id", "field"}, names) && IsSecretFieldName(value) {
			named = value
			break
		}
	}
	paired := ""
	if len(x.open) > 0 {
		around := &x.open[len(x.open)-1]
		paired = around.paired
		if paired == "" && strings.EqualFold(localXMLName(tag), "value") {
			paired, around.nextValue = around.nextValue, ""
		}
	}
	hidden := x.deeper > 0 || len(x.open) == maxXMLDepth
	for _, a := range attributes {
		name := secretXMLName(a.name)
		if name == "" && !strings.HasPrefix(a.name, "xmlns") {
			name = cmp.Or(own, paired)
		}
		if name == "" && strings.EqualFold(localXMLName(a.name), "value") {
			name = named
		}
		if name == "" && hidden {
			name = byPlaceName
		}
		if name != "" {
			x.fields = append(x.fields, bodyField{name, a.start, a.stop})
		}
	}
	next := min(j+1, len(s))
	switch {
	case strings.HasSuffix(s[:next], "/>"):
	case hidden:
		x.deeper++
	default:
		if tag == "param" && len(x.open) > 0 && x.open[len(x.open)-1].tag == "params" {
			x.params++
		}
		x.open = append(x.open, xmlElement{tag: tag, secret: cmp.Or(own, named), paired: paired})
	}
	return next
}

// xmlSecretFields lists the values of an XML body that stand under a secret name: the text and CDATA directly
// inside a secret-named element, its attributes, secret-named attributes, the value beside a secret name and
// the password of a WordPress call. A cut body leaves its elements open, so its end is covered.
func xmlSecretFields(s string) []bodyField {
	x := xmlWalk{s: s}
	for i := 0; i < len(s); {
		at := nextMarkup(s, i)
		x.text(i, at)
		if at == len(s) {
			break
		}
		switch markup := s[at:]; {
		case strings.HasPrefix(markup, "<!--"):
			i = past(s, at+4, "-->")
		case strings.HasPrefix(markup, "<![CDATA["):
			start := at + 9
			i = past(s, start, "]]>")
			end := i
			if strings.HasSuffix(s[:i], "]]>") {
				end -= 3
			}
			x.text(start, end)
		case markup[1] == '!' || markup[1] == '?':
			i = past(s, at+2, ">")
		case markup[1] == '/':
			closed := s[at+2 : endOfXMLName(s, at+2)]
			if x.deeper > 0 {
				x.deeper--
			} else {
				for k := len(x.open) - 1; k >= 0; k-- {
					if x.open[k].tag == closed {
						x.open = x.open[:k]
						break
					}
				}
			}
			i = past(s, at+2, ">")
		default:
			i = x.startTag(at)
		}
	}
	return x.fields
}
