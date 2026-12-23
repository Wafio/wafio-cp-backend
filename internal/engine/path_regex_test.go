package engine

import "testing"

// The kept program matches as the pattern does and is compiled once.
func TestPathRegex(t *testing.T) {
	for _, tc := range []struct {
		src, path string
		want      bool
	}{
		{`^/a/[0-9]+$`, "/a/12", true},
		{`^/a/[0-9]+$`, "/x/a/12", false},
		{`(?i)^/admin|^/root`, "/ROOT/x", true},
		{`^/a\Q.php`, "/a.php", true},
		{`login`, "/x/login/y", true},
		{`(`, "/(", false},
	} {
		re := pathRegex(tc.src)
		if got := re != nil && re.MatchString(tc.path); got != tc.want {
			t.Errorf("%q on %q: %v", tc.src, tc.path, got)
		}
		if pathRegex(tc.src) != re {
			t.Errorf("%q was compiled twice", tc.src)
		}
	}
}
