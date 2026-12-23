package engine_test

import (
	"bytes"
	"encoding/json"
	"mime/multipart"
	"reflect"
	"strings"
	"testing"

	"github.com/wafio/wafio-cp-backend/internal/engine"
)

func TestParseRequestBody_JSONNested(t *testing.T) {
	p := engine.ParseRequestBody("application/json", []byte(`{"a":{"b":["x",1,true]},"n":null,"top":"str"}`))
	if p.ParseError != "" {
		t.Fatalf("unexpected ParseError: %q", p.ParseError)
	}
	if p.ContentType != "application/json" {
		t.Errorf("ContentType = %q, want application/json", p.ContentType)
	}
	num := func(s string) json.Number { return json.Number(s) }
	want := engine.JSONObject{
		{Name: "a", Value: engine.JSONObject{{Name: "b", Value: []any{"x", num("1"), true}}}},
		{Name: "n", Value: nil},
		{Name: "top", Value: "str"},
	}
	if !reflect.DeepEqual(p.JSON, want) {
		t.Errorf("JSON = %#v, want %#v", p.JSON, want)
	}
}

func TestParseRequestBody_JSONScalars(t *testing.T) {
	tests := []struct {
		raw  string
		want any
	}{
		{`42`, json.Number("42")},
		{`1.50`, json.Number("1.50")}, // json.Number keeps the literal
		{`1e3`, json.Number("1e3")},
		{`"txt"`, "txt"},
		{`true`, true},
		{`[{"b":2}]`, []any{engine.JSONObject{{Name: "b", Value: json.Number("2")}}}},
	}
	for _, tt := range tests {
		p := engine.ParseRequestBody("application/json", []byte(tt.raw))
		if p.ParseError != "" || !reflect.DeepEqual(p.JSON, tt.want) {
			t.Errorf("ParseRequestBody(%s): %#v, ParseError %q", tt.raw, p.JSON, p.ParseError)
		}
	}
}

func TestParseRequestBody_JSONMembers(t *testing.T) {
	// Every member of a repeated name is kept, but not a member equal to the one before it.
	p := engine.ParseRequestBody("application/json", []byte(`{"b":1,"a":1,"a":1,"a":2}`))
	want := engine.JSONObject{
		{Name: "a", Value: json.Number("1")},
		{Name: "a", Value: json.Number("2")},
		{Name: "b", Value: json.Number("1")},
	}
	if !p.Repeats || !reflect.DeepEqual(p.JSON, want) {
		t.Errorf("repeats %v, JSON %#v", p.Repeats, p.JSON)
	}
}

func TestParseRequestBody_JSONParseError(t *testing.T) {
	p := engine.ParseRequestBody("application/json", []byte(`{"a":`))
	if p.ParseError == "" || !p.Unread || p.JSON != nil {
		t.Errorf("truncated JSON: %+v", p)
	}
	// The first document of a body with data after it is read, and the body counts as unread.
	p = engine.ParseRequestBody("application/json", []byte("\ufeff{}{}"))
	if p.ParseError == "" || !p.Unread || !p.Trailing || p.JSON == nil {
		t.Errorf("data after the document: %+v", p)
	}
}

func TestParseRequestBody_ContentTypeNormalization(t *testing.T) {
	want := engine.JSONObject{{Name: "ok", Value: json.Number("1")}}
	for _, ct := range []string{"Application/JSON; charset=utf-8", "application/vnd.api+json"} {
		p := engine.ParseRequestBody(ct, []byte(`{"ok":1}`))
		if p.ParseError != "" || !reflect.DeepEqual(p.JSON, want) {
			t.Errorf("%s: %+v", ct, p)
		}
	}
	if p := engine.ParseRequestBody("Application/JSON; charset=utf-8", nil); p.ContentType != "application/json" {
		t.Errorf("ContentType = %q", p.ContentType)
	}
}

func TestParseRequestBody_Form(t *testing.T) {
	p := engine.ParseRequestBody("application/x-www-form-urlencoded", []byte("a=1&a=2&msg=hi+there&z=%2Fslash"))
	if p.ParseError != "" {
		t.Fatalf("ParseError: %q", p.ParseError)
	}
	if p.Form["a"] != "1,2" {
		t.Errorf("duplicate keys comma-joined: Form[a] = %q, want \"1,2\"", p.Form["a"])
	}
	if p.Form["msg"] != "hi there" {
		t.Errorf("Form[msg] = %q, want \"hi there\"", p.Form["msg"])
	}
	if p.Form["z"] != "/slash" {
		t.Errorf("Form[z] = %q, want \"/slash\"", p.Form["z"])
	}
}

// An invalid escape is read literally, as PHP and Node do, and never hides the
// other fields (url.ParseQuery failed on the whole body: "&x=%zz" turned every
// form condition off).
func TestParseRequestBody_FormInvalidEscapeIsLiteral(t *testing.T) {
	p := engine.ParseRequestBody("application/x-www-form-urlencoded", []byte("a=%zz&cmd=id"))
	if p.ParseError != "" || p.Form["a"] != "%zz" || p.Form["cmd"] != "id" {
		t.Errorf("ParseError %q, Form %v", p.ParseError, p.Form)
	}
}

// buildMultipart constructs a valid multipart/form-data body with one value
// part and two file parts (custom + writer-default content types).
func buildMultipart(t *testing.T) (contentType string, body []byte) {
	t.Helper()
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	if err := w.WriteField("note", "hello world"); err != nil {
		t.Fatal(err)
	}
	h := map[string][]string{
		"Content-Disposition": {`form-data; name="upload"; filename="shell.php"`},
		"Content-Type":        {"application/x-php"},
	}
	part, err := w.CreatePart(h)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write([]byte("<?php system($_GET['c']); ?>")); err != nil {
		t.Fatal(err)
	}
	fw, err := w.CreateFormFile("doc", "report.pdf") // CT application/octet-stream
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fw.Write([]byte("%PDF-1.4 fake")); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return w.FormDataContentType(), buf.Bytes()
}

func TestParseRequestBody_Multipart(t *testing.T) {
	ct, raw := buildMultipart(t)
	p := engine.ParseRequestBody(ct, raw)
	if p.ParseError != "" {
		t.Fatalf("ParseError: %q", p.ParseError)
	}
	if p.Multipart["note"] != "hello world" {
		t.Errorf("Multipart[note] = %q", p.Multipart["note"])
	}
	if fn := p.MultipartFilenames["upload"]; fn != "shell.php" {
		t.Errorf("MultipartFilenames[upload] = %q, want shell.php", fn)
	}
	if c := p.MultipartContentTypes["upload"]; c != "application/x-php" {
		t.Errorf("MultipartContentTypes[upload] = %q, want application/x-php", c)
	}
	if p.FilesCount != 2 {
		t.Errorf("FilesCount = %d, want 2", p.FilesCount)
	}
	if !strings.Contains(p.Multipart["upload"], "<?php") {
		t.Errorf("file part content preview missing: %q", p.Multipart["upload"])
	}
	if fn := p.MultipartFilenames["doc"]; fn != "report.pdf" {
		t.Errorf("MultipartFilenames[doc] = %q, want report.pdf", fn)
	}
}

func TestParseRequestBody_MultipartErrors(t *testing.T) {
	// missing boundary
	p := engine.ParseRequestBody("multipart/form-data", []byte("x"))
	if p.ParseError == "" {
		t.Error("expected ParseError for missing boundary")
	}
	// malformed body with a boundary
	p = engine.ParseRequestBody("multipart/form-data; boundary=xyz", []byte("not a multipart body"))
	if p.ParseError == "" {
		t.Error("expected ParseError for malformed multipart body")
	}
}

func TestParseRequestBody_UnknownAndEmptyContentType(t *testing.T) {
	for _, ct := range []string{"text/plain", "application/octet-stream", ""} {
		p := engine.ParseRequestBody(ct, []byte("some raw bytes"))
		if p.ParseError != "" {
			t.Errorf("ct %q: unexpected ParseError %q", ct, p.ParseError)
		}
		if p.JSON != nil || p.Form != nil || p.Multipart != nil ||
			p.MultipartFilenames != nil || p.MultipartContentTypes != nil || p.FilesCount != 0 {
			t.Errorf("ct %q: collections must be nil for unknown content types: %+v", ct, p)
		}
	}
}

func TestParseRequestBody_Limits(t *testing.T) {
	long := func(n int) []byte { return []byte(`{"a":"` + strings.Repeat("x", n) + `"}`) }
	if p := engine.ParseRequestBody("application/json", long(engine.MaxBodyParseBytes)); p.JSON == nil || p.Unread {
		t.Errorf("over MaxBodyParseBytes: %q", p.ParseError)
	}
	p := engine.ParseRequestBody("application/json", long(engine.MaxJSONParseBytes))
	if p.ParseError == "" || !p.Unread || p.JSON != nil {
		t.Errorf("over MaxJSONParseBytes: %q", p.ParseError)
	}
	// A longer body is read when its first bytes hold the whole document.
	padded := append([]byte(`{"a":1}`), bytes.Repeat([]byte(" "), engine.MaxJSONParseBytes)...)
	if p := engine.ParseRequestBody("application/json", padded); p.JSON == nil || !p.Unread {
		t.Errorf("padded body: %+v", p.ParseError)
	}
	if engine.MaxBodyParseBytes != 64*1024 || engine.MaxJSONParseBytes != 1<<20 {
		t.Errorf("limits %d, %d", engine.MaxBodyParseBytes, engine.MaxJSONParseBytes)
	}
}

func TestParseRequestBody_EmptyBody(t *testing.T) {
	p := engine.ParseRequestBody("application/json", nil)
	if p.ParseError != "" || p.JSON != nil {
		t.Errorf("empty body must not parse: %+v", p)
	}
	if p.ContentType != "application/json" {
		t.Errorf("ContentType = %q", p.ContentType)
	}
}
