package handlers

import (
	"strings"
	"testing"

	"github.com/wafio/wafio-cp-backend/internal/adapter/repository"
)

func TestCheckRouteFields(t *testing.T) {
	long := strings.Repeat("é", 65)
	root := func(s string) *string { return &s }
	stored := &repository.App{Name: long, FCGIDocRoot: "relative"}
	for _, tc := range []struct {
		what   string
		name   string
		root   *string
		stored *repository.App
		ok     bool
	}{
		{"64 characters, full path", strings.Repeat("é", 64), root("/srv/www"), nil, true},
		{"empty document root", "shop", root(""), nil, true},
		{"65 characters", long, nil, nil, false},
		{"relative document root", "shop", root("relative"), nil, false},
		{"line break in the document root", "shop", root("/srv/\nwww"), nil, false},
		{"stored values sent again", long, root("relative"), stored, true},
		{"another relative document root", "", root("other"), stored, false},
		{"another long name", long + "x", nil, stored, false},
	} {
		if err := checkRouteFields(tc.name, tc.root, tc.stored); (err == nil) != tc.ok {
			t.Errorf("%s: %v", tc.what, err)
		}
	}
}
