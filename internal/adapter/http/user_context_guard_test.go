package httpadapter

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// passesFiberContext matches two contexts without a deadline handed to a call:
// c.RequestCtx() (fasthttp's) as any argument, and c itself, which satisfies
// context.Context but is never cancelled and is reused by later requests, as
// the context of a repository, service or context.With call. Uses such as
// c.RequestCtx().SetBodyStreamWriter in the SSE plumbing do not match, nor
// does c handed to a helper that takes a fiber.Ctx.
var passesFiberContext = regexp.MustCompile(`[(,]\s*c\.RequestCtx\(\)\s*[,)]|(?:(?i:repo|svc|store|db|pool|tx|recovery|enrollment)(?:\.\w+)*|\bcontext)\.\w+\(c\s*[,)]`)

func TestPassesFiberContextPattern(t *testing.T) {
	for line, want := range map[string]bool{
		`rows, err := h.Repo.Hosts.List(c, projectID)`:               true,
		`res, err := h.Svc.Enroll(c, in)`:                            true,
		`ctx, cancel := context.WithTimeout(c, time.Second)`:         true,
		`n, err := load(c.RequestCtx(), id)`:                         true,
		`rows, err := h.Repo.Hosts.List(c.Context(), projectID)`:     false,
		`return deleteAgentChecked(c, h.Repo, c.Params("id"))`:       false,
		`c.RequestCtx().SetBodyStreamWriter(func(w *bufio.Writer) {`: false,
		`return h.refused(c, err)`:                                   false,
	} {
		if got := passesFiberContext.MatchString(line); got != want {
			t.Errorf("%s: %v, want %v", line, got, want)
		}
	}
}

// Request work runs on c.Context(), which requestContext gives a deadline.
func TestHTTPAdapterPassesContextWithDeadline(t *testing.T) {
	var offenders []string
	err := filepath.WalkDir(".", func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for i, line := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "//") {
				continue
			}
			if passesFiberContext.MatchString(line) {
				offenders = append(offenders, path+":"+strconv.Itoa(i+1))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(offenders) > 0 {
		t.Fatalf("a context without a deadline passed to a call; use c.Context():\n  %s", strings.Join(offenders, "\n  "))
	}
}
