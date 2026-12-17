package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log"
	"time"

	httpadapter "github.com/wafio/wafio-cp-backend/internal/adapter/http"
	"github.com/wafio/wafio-cp-backend/internal/adapter/http/handlers"
	"github.com/wafio/wafio-cp-backend/internal/adapter/repository"
	"github.com/wafio/wafio-cp-backend/internal/agentserver"
	"github.com/wafio/wafio-cp-backend/internal/application"
	"github.com/wafio/wafio-cp-backend/internal/certutil"
	"github.com/wafio/wafio-cp-backend/internal/config"
	"github.com/wafio/wafio-cp-backend/internal/domain"
)

// agentGRPC is what the agent gRPC server adds to the process. The zero value means it is
// not running: no address configured, or the CA or the server certificate was unusable.
type agentGRPC struct {
	srv             *agentserver.Server
	broker          *agentserver.DecisionBroker
	onConfigUpdated httpadapter.OnConfigUpdated
	// done is closed when the server has stopped.
	done chan struct{}
}

// startAgentGRPC starts the agent gRPC mTLS control plane. One global CA (auto-generated on first
// boot) signs all per-agent client certs. The bidirectional stream on AgentGRPCAddr lets agents
// receive bundle pushes and emit live WAF decisions.
func startAgentGRPC(runCtx context.Context, cfg *config.Config, repo *repository.Repository, geoLookup domain.GeoLookup) agentGRPC {
	var g agentGRPC
	if cfg.Server.AgentGRPCAddr == "" {
		return g
	}
	ca := loadAgentCA(runCtx, repo)
	if ca == nil {
		return g
	}
	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM([]byte(ca.CertPEM)) {
		log.Printf("agent gRPC: append CA failed (gRPC disabled)")
		return g
	}
	serverEndpoint := cfg.Server.GRPCDomain
	if serverEndpoint == "" {
		serverEndpoint = "localhost"
	}
	certValidity := time.Duration(cfg.MTLS.CertValidityDays) * 24 * time.Hour
	srvCertPEM, srvKeyPEM, err := certutil.GenerateServerCert([]byte(ca.CertPEM), []byte(ca.KeyPEM), certValidity, serverEndpoint)
	if err != nil {
		log.Printf("agent gRPC: generate server cert failed: %v (gRPC disabled)", err)
		return g
	}
	srvCert, err := tls.X509KeyPair(srvCertPEM, srvKeyPEM)
	if err != nil {
		log.Printf("agent gRPC: load server cert failed: %v (gRPC disabled)", err)
		return g
	}
	certProvider := agentserver.NewCertProvider(srvCert)

	// Auto-renew: background goroutine rotates the server cert before expiry.
	if cfg.MTLS.ServerCertAutoRenew && cfg.MTLS.ServerCertRenewBefore > 0 {
		renewBefore := time.Duration(cfg.MTLS.ServerCertRenewBefore) * 24 * time.Hour
		certNotAfter := time.Now().Add(certValidity)
		go renewServerCert(runCtx, certProvider, ca, serverEndpoint, certValidity, renewBefore, certNotAfter)
	}

	g.broker = agentserver.NewDecisionBroker()
	// Start good-bot IP fetcher: fetches Googlebot/Bingbot IP ranges and includes them in agent bundles.
	goodBotFetcher := agentserver.NewGoodBotFetcher(runCtx)
	loader := agentserver.NewProjectBundleLoaderWithGoodBot(repo, goodBotFetcher)
	srv := agentserver.NewServer(repo, loader, g.broker)
	g.srv = srv
	// The sealed keys of uploaded certificates open with the same key as the TOTP secrets.
	srv.KeyCrypto = repo.User.TOTPCrypto
	g.onConfigUpdated = func(projectID string) {
		go srv.PushBundleToProject(projectID)
	}
	// Decisions are queued and written in batches; the writer is drained by orderedShutdown,
	// after the gRPC server has stopped.
	srv.GeoLookup = geoLookup
	// Agent receive budget: per account, and the process-wide total shared fairly.
	recvAccount, recvTotal := cfg.Server.AgentRecvLimits()
	srv.SetRecvLimits(recvAccount, recvTotal)
	log.Printf("agent receive budget: %d MiB/s per account, %d MiB/s shared by all accounts",
		recvAccount>>20, recvTotal>>20)
	wireHostTelemetry(repo, srv)

	tlsCfg := agentserver.BuildTLSConfig(certProvider, caPool)
	addr := cfg.Server.AgentGRPCAddr
	done := make(chan struct{})
	g.done = done
	go func() {
		defer close(done)
		if err := srv.ListenAndServe(runCtx, addr, tlsCfg); err != nil {
			log.Printf("agent gRPC server error: %v", err)
		}
	}()
	return g
}

// loadAgentCA returns the global agent CA, creating it on first boot. It returns nil, after
// logging why, when gRPC cannot start.
func loadAgentCA(ctx context.Context, repo *repository.Repository) *repository.AgentGRPCCA {
	ca, err := repo.AgentGRPC.GetGlobalCA(ctx)
	if errors.Is(err, repository.ErrAgentGRPCCANotFound) {
		caValidity := 10 * 365 * 24 * time.Hour
		caPEM, caKeyPEM, genErr := certutil.GenerateCA(caValidity)
		if genErr != nil {
			log.Printf("agent gRPC: generate CA failed: %v (gRPC disabled)", genErr)
			return nil
		}
		notAfter := time.Now().Add(caValidity)
		if ca, err = repo.AgentGRPC.CreateGlobalCA(ctx, string(caPEM), string(caKeyPEM), notAfter); err != nil {
			// Race: another instance inserted; re-fetch.
			ca, err = repo.AgentGRPC.GetGlobalCA(ctx)
		}
		if ca != nil {
			log.Printf("agent gRPC: CA generated (id=%s, validity 10y)", ca.ID)
		}
	}
	if err != nil {
		if !errors.Is(err, repository.ErrAgentGRPCCANotFound) {
			log.Printf("agent gRPC: load CA failed: %v (gRPC disabled)", err)
		}
		return nil
	}
	return ca
}

// renewServerCert replaces the server certificate shortly before it expires, until ctx ends.
func renewServerCert(ctx context.Context, provider *agentserver.CertProvider, ca *repository.AgentGRPCCA, serverEndpoint string, validity, renewBefore time.Duration, expiry time.Time) {
	checkEvery := validity / 10
	if checkEvery > 6*time.Hour {
		checkEvery = 6 * time.Hour
	}
	if checkEvery < time.Minute {
		checkEvery = time.Minute
	}
	ticker := time.NewTicker(checkEvery)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if time.Until(expiry) > renewBefore {
				continue
			}
			log.Printf("agent gRPC: server cert expiring in %v — renewing", time.Until(expiry).Round(time.Hour))
			newPEM, newKey, err := certutil.GenerateServerCert([]byte(ca.CertPEM), []byte(ca.KeyPEM), validity, serverEndpoint)
			if err != nil {
				log.Printf("agent gRPC: server cert auto-renew failed: %v", err)
				continue
			}
			newCert, err := tls.X509KeyPair(newPEM, newKey)
			if err != nil {
				log.Printf("agent gRPC: server cert auto-renew: parse failed: %v", err)
				continue
			}
			provider.Set(newCert)
			expiry = time.Now().Add(validity)
			log.Printf("agent gRPC: server cert renewed (next expiry ~%s)", expiry.Format("2006-01-02"))
		}
	}
}

// wireHostTelemetry connects the stream to application.HostTelemetryIngest, so the gRPC server
// stores eBPF telemetry without importing the application package.
func wireHostTelemetry(repo *repository.Repository, srv *agentserver.Server) {
	hostTelemetry := &application.HostTelemetryIngest{
		Telemetry:    repo.EBPF,
		Hosts:        repo.Host,
		Rules:        repo.DetectionRules,
		Incidents:    repo.Incident,
		FirewallHits: handlers.NewFirewallRuleHitMerger(repo),
		Policies:     srv,
		// Trace forwarding filters go to host agents over their gRPC streams.
		ForwardFilters: srv,
	}
	// A detection rule or correlation chain write sends the new filter to connected agents at
	// once, not with their next batch.
	repo.DetectionRules.SetChangeHook(hostTelemetry.RefreshTraceForwardFilters)
	application.Correlations().SetChangeHook(func(projectID string) {
		hostTelemetry.RefreshTraceForwardFilters(projectID, "")
		srv.PushCorrelationEnforcement(projectID)
	})
	srv.CorrelationEnforcement = application.Correlations().Enforcement
	srv.EBPFIngest = hostTelemetry.IngestJSON
	srv.EBPFPrepare = func(payload []byte) (agentserver.PreparedHostTelemetry, error) {
		return hostTelemetry.Prepare(payload)
	}
}
