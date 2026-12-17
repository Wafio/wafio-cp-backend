package agentserver

import "testing"

func TestBundleUpstream(t *testing.T) {
	for stored, want := range map[string]string{
		"fcgi:127.0.0.1:9000":             "fcgi://127.0.0.1:9000",
		"fcgi:php":                        "fcgi://php",
		"fcgi:[::1]:9000?root=/srv/www":   "fcgi://[::1]:9000?root=/srv/www",
		"fcgi://127.0.0.1:9000":           "fcgi://127.0.0.1:9000",
		"fcgi:unix:/run/php/php-fpm.sock": "fcgi:unix:/run/php/php-fpm.sock",
		"fcgi:/run/php/php-fpm.sock":      "fcgi:/run/php/php-fpm.sock",
		"fcgi:":                           "fcgi:",
		"http://127.0.0.1:8080":           "http://127.0.0.1:8080",
		"unix:/run/app.sock":              "unix:/run/app.sock",
	} {
		if got := bundleUpstream(stored); got != want {
			t.Errorf("bundleUpstream(%q) = %q, want %q", stored, got, want)
		}
	}
}
