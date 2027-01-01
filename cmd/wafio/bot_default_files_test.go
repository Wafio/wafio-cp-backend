package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/wafio/wafio-cp-backend/internal/config"
)

// The list files named under bot_defaults in config.yaml are the ones that are read; a variable of the environment wins.
func TestBotDefaultFilesOfTheConfiguration(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	yaml := "bot_defaults:\n  ua_bad_bot_file: /srv/lists/ua.txt\n  ja4_blacklist_file: /srv/lists/ja4.txt\n"
	if err := os.WriteFile(filepath.Join(dir, "config", "config.yaml"), []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	t.Setenv("WAFIO_UA_BAD_BOT_FILE", "")
	t.Setenv("WAFIO_JA3_BLACKLIST_FILE", "")
	t.Setenv("WAFIO_JA4_BLACKLIST_FILE", "/set/by/the/operator.txt")
	t.Setenv("WAFIO_JA4_ALLOWLIST_FILE", "")
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	exportBotDefaultFiles(cfg)
	if got := os.Getenv("WAFIO_UA_BAD_BOT_FILE"); got != "/srv/lists/ua.txt" {
		t.Errorf("user agent list = %q, want the file of config.yaml", got)
	}
	if got := os.Getenv("WAFIO_JA4_BLACKLIST_FILE"); got != "/set/by/the/operator.txt" {
		t.Errorf("JA4 list = %q, want the file of the environment", got)
	}
}
