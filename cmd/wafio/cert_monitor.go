package main

import (
	"context"
	"log"
	"time"

	"github.com/wafio/wafio-cp-backend/internal/adapter/repository"
	"github.com/wafio/wafio-cp-backend/internal/certutil"
	"github.com/wafio/wafio-cp-backend/internal/config"
)

// monitorAgentCertificates logs a warning when agent client certs or the CA are expiring or
// expired, once at startup and then every six hours. Detection only: nothing renews them.
func monitorAgentCertificates(ctx context.Context, repo *repository.Repository, cfg *config.Config) {
	warnDays := cfg.MTLS.CertWarnBeforeDays
	if warnDays <= 0 {
		warnDays = 30
	}
	window := time.Duration(warnDays) * 24 * time.Hour
	check := func() { checkAgentCertificates(repo, time.Now(), window) }
	check()
	t := time.NewTicker(6 * time.Hour)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			check()
		}
	}
}

func checkAgentCertificates(repo *repository.Repository, now time.Time, window time.Duration) {
	creds, err := repo.AgentGRPC.ListAllAgentCredentials(context.Background())
	if err != nil {
		log.Printf("[cert-monitor] list credentials: %v", err)
		return
	}
	for _, c := range creds {
		na, perr := certutil.ParseNotAfter([]byte(c.ClientCertPEM))
		if perr != nil {
			log.Printf("[cert-monitor] credential %s (project %s): unparseable cert: %v", c.Name, c.ProjectID, perr)
			continue
		}
		warnCredentialExpiry(c.Name, c.ProjectID, na, now, window)
	}
	if ca, cerr := repo.AgentGRPC.GetGlobalCA(context.Background()); cerr == nil && ca != nil {
		warnCAExpiry(ca.NotAfter, now, window)
	}
}

func warnCredentialExpiry(name, projectID string, notAfter, now time.Time, window time.Duration) {
	switch {
	case !notAfter.After(now):
		log.Printf("[cert-monitor] credential %s (project %s) EXPIRED on %s", name, projectID, notAfter.Format("2006-01-02"))
	case notAfter.Before(now.Add(window)):
		log.Printf("[cert-monitor] credential %s (project %s) expires in %dd (%s)", name, projectID, int(time.Until(notAfter).Hours()/24), notAfter.Format("2006-01-02"))
	}
}

func warnCAExpiry(notAfter, now time.Time, window time.Duration) {
	switch {
	case !notAfter.After(now):
		log.Printf("[cert-monitor] agent CA EXPIRED on %s", notAfter.Format("2006-01-02"))
	case notAfter.Before(now.Add(window)):
		log.Printf("[cert-monitor] agent CA expires in %dd (%s)", int(time.Until(notAfter).Hours()/24), notAfter.Format("2006-01-02"))
	}
}
