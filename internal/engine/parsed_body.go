package engine

// Content-type-aware request body parsing for Custom Rules v2.
// ParseRequestBody runs once
// per request: every branch is bounded (bytes, parts, part sizes). Raw bytes
// remain available via WAFRuleContext.Body, parsing is purely additive.

import (
	"bytes"
	"encoding/json"
	"io"
	"mime"
	"mime/multipart"
	"sort"
	"strconv"
	"strings"
)

const (
	// MaxBodyParseBytes is how much of a form or multipart body is parsed, and of the frames of a
	// JSON stream.
	MaxBodyParseBytes = 64 * 1024
	// MaxJSONParseBytes is the longest JSON document that is parsed.
	MaxJSONParseBytes = 1 << 20
)

const (
	maxMultipartParts   = 64
	maxPartValueBytes   = 64 * 1024
	maxFilePreviewBytes = 4 * 1024
)

// ParseRequestBody dispatches on the normalized Content-Type, as the WAF agent does:
//
//	application/json (+json suffix, text/json) → JSON tree (parseJSONBody)
//	application/x-www-form-urlencoded          → Form map (dup keys comma-joined)
//	multipart/*                                → Multipart maps (bounded)
//	anything else (incl. empty)                → collections nil
func ParseRequestBody(contentType string, raw []byte) *ParsedBody {
	full := contentType
	p := &ParsedBody{ContentType: normalizeContentType(contentType)}
	if len(raw) == 0 {
		return p
	}
	// shortcut: a longer form or multipart body is read up to here without a mark, as on an agent.
	first := raw[:min(len(raw), MaxBodyParseBytes)]
	switch ct := p.ContentType; {
	case isJSONType(ct):
		parseJSONBody(raw, p)
	case ct == "application/x-www-form-urlencoded":
		parseFormBody(first, p)
	case strings.HasPrefix(ct, "multipart/"):
		parseMultipartBody(full, first, p)
	}
	return p
}

func isJSONType(mediaType string) bool {
	return mediaType == "application/json" || mediaType == "text/json" || strings.HasSuffix(mediaType, "+json")
}

// isFramedJSON reports JSON between binary frame headers (Connect and gRPC streams).
func isFramedJSON(mediaType string) bool {
	switch mediaType {
	case "application/connect+json", "application/grpc+json", "application/grpc-web+json", "application/grpc-web-text+json":
		return true
	}
	return false
}

// normalizeContentType strips parameters (charset, boundary, ...) and lowercases.
func normalizeContentType(ct string) string {
	ct, _, _ = strings.Cut(ct, ";")
	return strings.ToLower(strings.TrimSpace(ct))
}

// parseJSONBody reads the first document of a body. A body longer than MaxJSONParseBytes, or with more
// than space after its document, or with no valid one, is marked Unread. The frames of a stream, and the
// start of a longer body, are read as one whole document or not at all.
func parseJSONBody(raw []byte, p *ParsedBody) {
	framed := isFramedJSON(p.ContentType)
	over := !framed && len(raw) > MaxJSONParseBytes
	// Documents one to a line over the limit are not read and not marked, as on an agent.
	if over && startsAsJSONLines(raw[:MaxBodyParseBytes]) {
		return
	}
	whole := framed || over
	if whole {
		raw = raw[:min(len(raw), MaxBodyParseBytes)]
	} else {
		// Most frameworks drop a byte order mark before they parse, and a client with nothing to send
		// may still name the type.
		raw = bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf"))
		if len(bytes.TrimLeft(raw, " \t\r\n")) == 0 {
			return
		}
	}
	// Some frameworks read the first document and ignore the rest, so the rules read it too.
	doc, repeats, trailing, err := decodeJSONTree(raw)
	// Documents one to a line (bulk requests, log shipping) are a format of their own: an agent marks
	// nothing. Up to 64 KiB it reads none, of a longer body the first.
	lines := err == nil && !whole && trailing && isJSONLines(raw)
	if lines && len(raw) <= MaxBodyParseBytes {
		p.ParseError = "invalid json body"
		return
	}
	if err == nil && !(whole && trailing) {
		p.JSON, p.Repeats, p.Trailing = doc, repeats, trailing
	}
	switch {
	case over:
		p.Unread, p.ParseError = true, "body exceeds MaxBodyParseBytes"
	case err != nil || trailing && !lines:
		p.Unread, p.ParseError = !framed, "invalid json body"
	}
}

// isJSONLines reports whether each line of raw that is not blank is a whole document.
func isJSONLines(raw []byte) bool {
	for line := range bytes.SplitSeq(raw, []byte("\n")) {
		if len(bytes.TrimLeft(line, " \t\r")) > 0 && !json.Valid(line) {
			return false
		}
	}
	return true
}

// startsAsJSONLines reports whether start, the start of a longer body, is documents one to a line: two
// lines at least that are not blank, and each line before the last line break a whole document.
func startsAsJSONLines(start []byte) bool {
	n := 0
	for line := range bytes.SplitSeq(start, []byte("\n")) {
		if len(bytes.TrimLeft(line, " \t\r")) > 0 {
			n++
		}
	}
	end := bytes.LastIndexByte(start, '\n')
	return n >= 2 && end >= 0 && isJSONLines(start[:end])
}

func parseFormBody(raw []byte, p *ParsedBody) {
	p.FormPairs = ParseFormPairs(string(raw))
	// The values of one name are joined once, after all of them are read.
	values := make(map[string][]string, len(p.FormPairs))
	for _, kv := range p.FormPairs {
		values[kv.Name] = append(values[kv.Name], kv.Value)
	}
	p.Form = make(map[string]string, len(values))
	for name, v := range values {
		p.Form[name] = strings.Join(v, ",") // a=1&a=2 → "1,2"
	}
}

// ParseFormPairs splits an urlencoded string into its pairs, decoded like PHP
// and Node (LenientFormUnescape): an invalid escape stays literal and never
// hides the other pairs, as it did with url.ParseQuery.
func ParseFormPairs(s string) []FormValue {
	var out []FormValue
	for pair := range strings.SplitSeq(s, "&") {
		if pair == "" {
			continue
		}
		k, v, _ := strings.Cut(pair, "=")
		out = append(out, FormValue{LenientFormUnescape(k), LenientFormUnescape(v)})
	}
	return out
}

func parseMultipartBody(fullContentType string, raw []byte, p *ParsedBody) {
	_, params, err := mime.ParseMediaType(fullContentType)
	if err != nil || params["boundary"] == "" {
		p.ParseError = "multipart boundary missing"
		return
	}
	reader := multipart.NewReader(bytes.NewReader(raw), params["boundary"])
	p.Multipart = make(map[string]string)
	p.MultipartFilenames = make(map[string]string)
	p.MultipartContentTypes = make(map[string]string)
	for n := 0; n < maxMultipartParts; n++ {
		part, err := reader.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			p.ParseError = "malformed multipart body"
			return
		}
		names := MultipartPartNames(part)
		if len(names) == 0 {
			_ = part.Close() // drains the part; never fails
			continue
		}
		name := names[len(names)-1] // the one PHP reads
		mp := MultipartPart{Names: names, ContentType: part.Header.Get("Content-Type"), Filename: part.FileName()}
		p.MultipartContentTypes[name] = mp.ContentType
		if mp.Filename != "" {
			// File part: keep metadata + a bounded content preview.
			p.FilesCount++
			p.MultipartFilenames[name] = mp.Filename
			preview, _ := io.ReadAll(io.LimitReader(part, maxFilePreviewBytes))
			mp.Value = string(preview)
		} else {
			value, _ := io.ReadAll(io.LimitReader(part, maxPartValueBytes))
			mp.Value = string(value)
		}
		joinMapEntry(p.Multipart, name, mp.Value)
		p.MultipartParts = append(p.MultipartParts, mp)
		_ = part.Close() // drains the part; never fails
	}
}

// joinMapEntry comma-joins duplicate multipart field values (form semantics).
func joinMapEntry(m map[string]string, key, value string) {
	if prev, ok := m[key]; ok && prev != "" {
		m[key] = prev + "," + value
		return
	}
	m[key] = value
}

// scalarToString stringifies JSON scalars. Numbers keep their literal form
// (json.Number); null is NOT a scalar for join purposes.
func scalarToString(v any) (string, bool) {
	switch t := v.(type) {
	case string:
		return t, true
	case bool:
		return strconv.FormatBool(t), true
	case json.Number:
		return t.String(), true
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64), true
	case float32:
		return strconv.FormatFloat(float64(t), 'f', -1, 32), true
	case int:
		return strconv.Itoa(t), true
	case int64:
		return strconv.FormatInt(t, 10), true
	}
	return "", false
}

// joinMapValues joins map values (keys sorted for determinism). Empty values
// are skipped when skipEmpty is set.
func joinMapValues(m map[string]string, skipEmpty bool) string {
	if len(m) == 0 {
		return ""
	}
	keys := make([]string, 0, len(m))
	for k, v := range m {
		if skipEmpty && v == "" {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, m[k])
	}
	return strings.Join(out, "\n")
}
