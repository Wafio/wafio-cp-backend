package application

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// An update checks its fields in a fixed order and saves nothing when one is refused.
func TestMailSettingsUpdateReportsTheFirstRefusedField(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name   string
		update MailSettingsUpdate
		field  string
	}{
		{"host before port", MailSettingsUpdate{Host: str("bad host"), Port: num(99999)}, "host"},
		{"port before security", MailSettingsUpdate{Port: num(-1), Security: str("ssl3")}, "port"},
		{"security before username", MailSettingsUpdate{Security: str("ssl3"), Username: str("a\nb")}, "security"},
		{"username before password", MailSettingsUpdate{Username: str("a\nb"), Password: str("p\nw")}, "username"},
		{"both password actions", MailSettingsUpdate{Password: str("pw"), ClearPassword: true, FromAddress: str("bad")}, "password"},
		{"password before sender", MailSettingsUpdate{Password: str("p\nw"), FromAddress: str("bad")}, "password"},
		{"password too long", MailSettingsUpdate{Password: str(strings.Repeat("p", maxMailPassword+1))}, "password"},
		{"sender before name", MailSettingsUpdate{FromAddress: str("bad"), FromName: str("a\nb")}, "from_address"},
		{"name before base url", MailSettingsUpdate{FromName: str("a\nb"), BaseURL: str("nope")}, "from_name"},
		{"base url", MailSettingsUpdate{BaseURL: str("ftp://dash.example.test")}, "base_url"},
		{"sender too long", MailSettingsUpdate{FromAddress: str(strings.Repeat("a", maxMailAddress) + "@example.test")}, "from_address"},
		{"name too long", MailSettingsUpdate{FromName: str(strings.Repeat("n", maxMailFromName+1))}, "from_name"},
		{"username too long", MailSettingsUpdate{Username: str(strings.Repeat("u", maxMailUsername+1))}, "username"},
		{"host too long", MailSettingsUpdate{Host: str(strings.Repeat("a", maxMailHost+1))}, "host"},
		{"sender needed with a host", MailSettingsUpdate{Host: str("smtp.example.test"), Port: num(25)}, "from_address"},
	} {
		store := &mailStore{}
		s := &MailSettings{Store: store, Crypto: testEncryptor(t)}
		var inv *MailSettingsInvalid
		if _, err := s.Update(ctx, tc.update); !errors.As(err, &inv) || inv.Field != tc.field {
			t.Errorf("%s: %v, want field %s", tc.name, err, tc.field)
		}
		if store.snapshot() != "" {
			t.Errorf("%s: saved %s", tc.name, store.snapshot())
		}
	}
}

// With the mail server set in the configuration, each field of the server is refused by name;
// an empty password that clears nothing and the base URL are not server fields.
func TestMailSettingsUpdateRefusesManagedFields(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name   string
		update MailSettingsUpdate
		field  string
	}{
		{"host", MailSettingsUpdate{Host: str("x.example.test")}, "host"},
		{"port", MailSettingsUpdate{Port: num(25)}, "port"},
		{"security", MailSettingsUpdate{Security: str("tls")}, "security"},
		{"username", MailSettingsUpdate{Username: str("u")}, "username"},
		{"password", MailSettingsUpdate{Password: str("pw")}, "password"},
		{"clear password", MailSettingsUpdate{ClearPassword: true}, "password"},
		{"sender", MailSettingsUpdate{FromAddress: str("a@example.test")}, "from_address"},
		{"name", MailSettingsUpdate{FromName: str("n")}, "from_name"},
		{"first of several", MailSettingsUpdate{FromName: str("n"), Port: num(25)}, "port"},
	} {
		s := &MailSettings{Store: &mailStore{}, Crypto: testEncryptor(t), Server: MailServerConfig{Host: "mail.config.test"}}
		var managed *MailSettingsManaged
		if _, err := s.Update(ctx, tc.update); !errors.As(err, &managed) || managed.Field != tc.field {
			t.Errorf("%s: %v, want field %s", tc.name, err, tc.field)
		}
	}
	s := &MailSettings{Store: &mailStore{}, Crypto: testEncryptor(t), Server: MailServerConfig{Host: "mail.config.test"}}
	if ch, err := s.Update(ctx, MailSettingsUpdate{Password: str("")}); err != nil || len(ch.Fields) != 0 {
		t.Errorf("empty password: %v %+v", err, ch)
	}
	both := &MailSettings{Store: &mailStore{}, Crypto: testEncryptor(t), Server: MailServerConfig{Host: "mail.config.test", BaseURL: "https://cfg.example.test"}}
	if _, err := both.Update(ctx, MailSettingsUpdate{Host: str("x.example.test"), BaseURL: str("https://a.example.test")}); !errors.Is(err, ErrMailSettingsManaged) {
		t.Errorf("host and base url: %v", err)
	}
}

// Values are normalized before they are saved.
func TestMailSettingsUpdateNormalizesValues(t *testing.T) {
	ctx := context.Background()
	store := &mailStore{}
	s := &MailSettings{Store: store, Crypto: testEncryptor(t)}
	ch, err := s.Update(ctx, MailSettingsUpdate{
		Host: str("  SMTP.Example.Test "), Port: num(65535), Security: str(" STARTTLS "), Username: str(" mailer "),
		FromAddress: str(" noreply@example.test "), FromName: str("  Ops  "), BaseURL: str(" https://dash.example.test/ "),
	})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"host": "smtp.example.test", "port": 65535, "security": "starttls", "username": "mailer",
		"from_address": "noreply@example.test", "from_name": "Ops", "base_url": "https://dash.example.test"}
	for k, v := range want {
		if ch.Values[k] != v {
			t.Errorf("%s = %v, want %v", k, ch.Values[k], v)
		}
	}
	if len(ch.Fields) != 7 || ch.Password != "" {
		t.Errorf("change: %+v", ch)
	}
	// "auto" and an empty value both mean the automatic mode, saved as "".
	for _, sec := range []string{"auto", "AUTO", " "} {
		ch, err := s.Update(ctx, MailSettingsUpdate{Security: str(sec)})
		if err != nil || ch.Values["security"] != "" {
			t.Errorf("security %q: %v %+v", sec, err, ch)
		}
		if _, err := s.Update(ctx, MailSettingsUpdate{Security: str("tls")}); err != nil {
			t.Fatal(err)
		}
	}
	// The sender of a saved host cannot be emptied; the base URL can.
	if ch, err := s.Update(ctx, MailSettingsUpdate{FromAddress: str("")}); err == nil {
		t.Errorf("a host without a sender was saved: %+v", ch)
	}
	if ch, err := s.Update(ctx, MailSettingsUpdate{BaseURL: str("")}); err != nil || ch.Values["base_url"] != "" {
		t.Errorf("base url cleared: %v %+v", err, ch)
	}
}

// A storage error is reported as unavailable, and the stored record is read before any field is checked.
func TestMailSettingsUpdateStorageErrors(t *testing.T) {
	ctx := context.Background()
	store := &mailStore{fail: true}
	s := &MailSettings{Store: store, Crypto: testEncryptor(t)}
	if _, err := s.Update(ctx, MailSettingsUpdate{Port: num(25)}); !errors.Is(err, ErrMailSettingsUnavailable) {
		t.Errorf("read failure: %v", err)
	}
	if _, err := s.Update(ctx, MailSettingsUpdate{Port: num(-5)}); !errors.Is(err, ErrMailSettingsUnavailable) {
		t.Errorf("validation needs the stored record first: %v", err)
	}
	var nilSettings *MailSettings
	if _, err := nilSettings.Update(ctx, MailSettingsUpdate{}); !errors.Is(err, ErrMailSettingsUnavailable) {
		t.Errorf("nil settings: %v", err)
	}
}
