package handlers

import "testing"

func TestConnectionLimitFromBody(t *testing.T) {
	for _, body := range []string{``, `not json`, `null`, `12000`, `{}`, `{"max_connections":}`, `{"max_connections":1e4}`} {
		if _, ok := connectionLimitFromBody([]byte(body)); ok {
			t.Errorf("%q accepted", body)
		}
	}
	if limit, ok := connectionLimitFromBody([]byte(`{"max_connections": null}`)); !ok || limit != nil {
		t.Errorf("null = %v %v, want automatic", limit, ok)
	}
	if limit, ok := connectionLimitFromBody([]byte(`{"max_connections": 12000 }`)); !ok || limit == nil || *limit != 12000 {
		t.Errorf("12000 = %v %v", limit, ok)
	}
}
