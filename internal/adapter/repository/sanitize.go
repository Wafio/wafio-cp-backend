package repository

import (
	"bytes"
	"encoding/json"
	"math"
	"strconv"
	"strings"
	"unicode/utf8"
)

// PostgreSQL refuses a NUL byte in text and in jsonb alike. Confirmed against
// PostgreSQL 16.15, where the wording depends on how it arrives: a parameter
// bound by pgx, which is this code's path, is rejected with
//
//	invalid byte sequence for encoding "UTF8": 0x00 (SQLSTATE 22021)
//
// while a literal chr(0) in a query gives "null character not permitted". The
// U+FFFD written in its place is accepted by both columns.
//
// It is not a UTF-8 problem: U+0000 is perfectly valid UTF-8, so the sanitiser
// the agent applies before marshaling proto lets it through untouched.
//
// Every string on a WAF decision is attacker-chosen, and COPY is
// all-or-nothing inside its transaction, so one NUL takes a whole batch of
// decisions with it. The constraint belongs to the database rather than to the
// wire, so it is enforced here: this is the one point both ingest paths pass
// through, the gRPC stream and the legacy HTTP endpoint alike.
//
// NUL becomes U+FFFD rather than being stripped. A NUL in a path is itself an
// attack -- "/etc/passwd\x00.jpg" is the classic null-byte truncation -- and
// deleting it would write "/etc/passwd.jpg" into the log, which reads as a
// request nobody made. Invalid UTF-8 is folded in for the same reason the agent
// does it, so a decision arriving over the HTTP path is held to the same
// standard as one arriving over gRPC.
func sanitizeStoredText(s string) string {
	if strings.IndexByte(s, 0) >= 0 {
		s = strings.ReplaceAll(s, "\x00", "�")
	}
	return strings.ToValidUTF8(s, "�")
}

func sanitizeStoredSlice(in []string) []string {
	for i, v := range in {
		if clean := sanitizeStoredText(v); clean != v {
			out := make([]string, len(in))
			copy(out, in)
			out[i] = clean
			for j := i + 1; j < len(out); j++ {
				out[j] = sanitizeStoredText(out[j])
			}
			return out
		}
	}
	return in
}

// sanitizeStoredMap cleans keys as well as values: the map is stored as jsonb,
// and a NUL in an object key is rejected exactly like one in a value.
func sanitizeStoredMap(in map[string]string) map[string]string {
	if in == nil {
		return nil
	}
	for k, v := range in {
		if sanitizeStoredText(k) != k || sanitizeStoredText(v) != v {
			out := make(map[string]string, len(in))
			for k2, v2 := range in {
				out[sanitizeStoredText(k2)] = sanitizeStoredText(v2)
			}
			return out
		}
	}
	return in
}

// maxStoredCoverageLen bounds the coverage column. Agents emit a short
// comma-separated flag list ("field_cap,body_decompress_error"); the legacy
// HTTP ingest accepts any JSON string, so it is capped rather than trusted.
const maxStoredCoverageLen = 512

// capStoredText truncates s to at most n bytes without splitting a rune.
func capStoredText(s string, n int) string {
	if len(s) <= n {
		return s
	}
	s = s[:n]
	for len(s) > 0 {
		if r, size := utf8.DecodeLastRuneInString(s); r != utf8.RuneError || size != 1 {
			break
		}
		s = s[:len(s)-1]
	}
	return s
}

// sanitizeDecision returns d with every stored string made storable.
func sanitizeDecision(d WAFDecision) WAFDecision {
	d.Host = sanitizeStoredText(d.Host)
	d.Method = sanitizeStoredText(d.Method)
	d.URI = sanitizeStoredText(d.URI)
	d.RemoteAddr = sanitizeStoredText(d.RemoteAddr)
	d.CountryCode = sanitizeStoredText(d.CountryCode)
	d.UserAgent = sanitizeStoredText(d.UserAgent)
	d.ContentType = sanitizeStoredText(d.ContentType)
	d.Action = sanitizeStoredText(d.Action)
	d.CWE = sanitizeStoredText(d.CWE)
	d.MatchDetail = sanitizeStoredText(d.MatchDetail)
	d.AnalyzeMethod = sanitizeStoredText(d.AnalyzeMethod)
	d.BodyPreview = sanitizeStoredText(d.BodyPreview)
	d.MatchSource = sanitizeStoredText(d.MatchSource)
	d.RequestBody = sanitizeStoredText(d.RequestBody)
	d.QueryParams = sanitizeStoredText(d.QueryParams)
	d.PayloadType = sanitizeStoredText(d.PayloadType)
	d.BotSigns = sanitizeStoredText(d.BotSigns)
	d.GoodBot = sanitizeStoredText(d.GoodBot)
	d.RequestID = sanitizeStoredText(d.RequestID)
	d.Coverage = capStoredText(sanitizeStoredText(d.Coverage), maxStoredCoverageLen)
	if d.Status < 0 || d.Status > 999 {
		d.Status = 0 // not an HTTP status: not recorded
	}
	d.BotScore = max(int4(d.BotScore), 0)
	d.Categories = sanitizeStoredSlice(d.Categories)
	d.TuningComponents = sanitizeStoredSlice(d.TuningComponents)
	d.TuningEngines = sanitizeStoredSlice(d.TuningEngines)
	d.RequestHeaders = sanitizeStoredMap(d.RequestHeaders)
	return d
}

// sanitizeStoredJSON is sanitizeStoredText for a jsonb value, which also refuses \u0000, a lone
// surrogate written as an escape and a number outside numeric. Text that is not JSON gives nil.
func sanitizeStoredJSON(raw json.RawMessage) json.RawMessage {
	if !json.Valid(raw) {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if dec.Decode(&v) != nil {
		return nil
	}
	out, err := json.Marshal(sanitizeStoredValue(v))
	if err != nil {
		return nil
	}
	return out
}

// storableNumber reports whether jsonb, which holds numbers as numeric, can hold n.
func storableNumber(n string) bool {
	mantissa, exponent, scientific := strings.Cut(strings.ToLower(n), "e")
	if len(mantissa) > 1000 {
		return false
	}
	e, err := strconv.Atoi(exponent)
	return !scientific || (err == nil && e >= -1000 && e <= 1000)
}

func sanitizeStoredValue(v any) any {
	switch x := v.(type) {
	case string:
		return sanitizeStoredText(x)
	case json.Number:
		if !storableNumber(string(x)) {
			return string(x) // kept as text
		}
	case []any:
		for i := range x {
			x[i] = sanitizeStoredValue(x[i])
		}
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			out[sanitizeStoredText(k)] = sanitizeStoredValue(e)
		}
		return out
	}
	return v
}

// maxIndexedTextLen caps agent text that a btree index holds: an index row over about 2.7 kB is
// refused. Real values are far shorter.
const maxIndexedTextLen = 256

// exeColumns are the values of exe_path and exe_on_host: NULL both when no path was sent.
func exeColumns(path string, onHost bool) (*string, *bool) {
	if path == "" {
		return nil, nil
	}
	return &path, &onHost
}

// int4 holds n to the range of an integer column. It saturates, so that a large uid never reads as 0.
func int4(n int) int { return min(max(n, math.MinInt32), math.MaxInt32) }

// sanitizeTraceEvent returns e with every value storable in host_security_events.
func sanitizeTraceEvent(e TraceEventRow) TraceEventRow {
	for _, s := range []*string{
		&e.EventID, &e.EventName, &e.Category, &e.SeverityName, &e.Comm, &e.Filename, &e.Args,
		&e.Addr, &e.Description, &e.ActionName, &e.SignalOutcome, &e.ActivityOutcome,
		&e.ProcessStartNS, &e.ParentComm, &e.GrandparentComm, &e.ContainerID,
		&e.ContainerImage, &e.ContainerName, &e.K8sPod, &e.K8sNamespace, &e.ExePath,
	} {
		*s = sanitizeStoredText(*s)
	}
	e.Category = capStoredText(e.Category, maxIndexedTextLen)
	e.EventID = capStoredText(e.EventID, maxIndexedTextLen)
	for _, n := range []*int{
		&e.PID, &e.TID, &e.PPID, &e.UID, &e.GID, &e.EventType, &e.Severity, &e.RetVal,
		&e.Port, &e.AddrFamily, &e.Action, &e.PolicyID,
	} {
		*n = int4(*n)
	}
	return e
}

// sanitizeEnforcement returns e with every value storable in host_enforcement_events.
func sanitizeEnforcement(e EnforcementLogRow) EnforcementLogRow {
	for _, s := range []*string{
		&e.PolicyName, &e.Action, &e.Mode, &e.FailureReason, &e.MITRETechniqueID,
		&e.MITRETechniqueName, &e.MITRETactic, &e.Severity,
	} {
		*s = sanitizeStoredText(*s)
	}
	e.Action = capStoredText(e.Action, maxIndexedTextLen)
	e.PolicyID = int4(e.PolicyID)
	e.EventData = sanitizeStoredJSON(e.EventData)
	e.Tags = sanitizeStoredJSON(e.Tags)
	return e
}
