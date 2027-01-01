package certutil

import (
	"errors"
	"testing"
	"time"
)

func TestParseNotAfter(t *testing.T) {
	caPEM, caKey, err := GenerateCA(24 * time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	certPEM, _, err := GenerateClientCert(caPEM, caKey, 2*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	na, err := ParseNotAfter(certPEM)
	if err != nil {
		t.Fatalf("ParseNotAfter: %v", err)
	}
	if d := time.Until(na); d <= 0 || d > 3*time.Hour {
		t.Fatalf("unexpected NotAfter delta: %v", d)
	}
}

func TestParseNotAfterBad(t *testing.T) {
	if _, err := ParseNotAfter([]byte("not a pem")); err == nil {
		t.Fatal("expected error on malformed PEM")
	}
}

// A connection checks the whole chain, so a certificate ends with the CA at the latest and an expired CA signs none.
func TestClientCertEndsWithTheCA(t *testing.T) {
	caPEM, caKey, err := GenerateCA(time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ends, err := ParseNotAfter(caPEM)
	if err != nil {
		t.Fatal(err)
	}
	certPEM, _, err := GenerateClientCert(caPEM, caKey, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := ParseNotAfter(certPEM); err != nil || !got.Equal(ends) {
		t.Errorf("the certificate ends %s, the CA %s (%v)", got, ends, err)
	}
	caPEM, caKey, err = GenerateCA(time.Second)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(1100 * time.Millisecond)
	if _, _, err := GenerateClientCert(caPEM, caKey, time.Hour); !errors.Is(err, ErrCAExpired) {
		t.Errorf("signed by an expired CA: %v", err)
	}
}
