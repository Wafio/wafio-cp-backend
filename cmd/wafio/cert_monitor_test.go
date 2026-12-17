package main

import (
	"bytes"
	"log"
	"os"
	"strings"
	"testing"
	"time"
)

func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	return &buf
}

func TestWarnCredentialExpiry(t *testing.T) {
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	window := 30 * 24 * time.Hour
	cases := []struct {
		name     string
		notAfter time.Time
		want     string
	}{
		{"expired", now.Add(-time.Hour), "[cert-monitor] credential web (project p1) EXPIRED on 2026-03-01"},
		{"expiring", now.Add(10 * 24 * time.Hour), "[cert-monitor] credential web (project p1) expires in "},
		{"healthy", now.Add(90 * 24 * time.Hour), ""},
	}
	for _, c := range cases {
		buf := captureLog(t)
		warnCredentialExpiry("web", "p1", c.notAfter, now, window)
		if c.want == "" {
			if buf.Len() != 0 {
				t.Errorf("%s: logged %q, want nothing", c.name, buf.String())
			}
			continue
		}
		if !strings.Contains(buf.String(), c.want) {
			t.Errorf("%s: logged %q, want it to contain %q", c.name, buf.String(), c.want)
		}
	}
}

func TestWarnCAExpiry(t *testing.T) {
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	window := 30 * 24 * time.Hour
	buf := captureLog(t)
	warnCAExpiry(now.Add(-time.Minute), now, window)
	if got := buf.String(); !strings.Contains(got, "[cert-monitor] agent CA EXPIRED on 2026-03-01") {
		t.Errorf("expired CA logged %q", got)
	}
	buf = captureLog(t)
	warnCAExpiry(now.Add(5*24*time.Hour), now, window)
	if got := buf.String(); !strings.Contains(got, "[cert-monitor] agent CA expires in ") || !strings.Contains(got, "(2026-03-06)") {
		t.Errorf("expiring CA logged %q", got)
	}
	buf = captureLog(t)
	warnCAExpiry(now.Add(365*24*time.Hour), now, window)
	if buf.Len() != 0 {
		t.Errorf("healthy CA logged %q", buf.String())
	}
}
