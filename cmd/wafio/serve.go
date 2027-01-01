package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/gofiber/fiber/v3"
	httpadapter "github.com/wafio/wafio-cp-backend/internal/adapter/http"
	"github.com/wafio/wafio-cp-backend/internal/adapter/http/handlers"
	"github.com/wafio/wafio-cp-backend/internal/adapter/repository"
	"github.com/wafio/wafio-cp-backend/internal/application"
	"github.com/wafio/wafio-cp-backend/internal/config"
	"github.com/wafio/wafio-cp-backend/internal/otp"
	"github.com/wafio/wafio-cp-backend/shared/metrics"

	"github.com/spf13/cobra"
)

var serveCmd = &cobra.Command{
	Use:   "serve",
	Short: "Start API server",
	RunE:  runServe,
}

var (
	flagMigrate    bool
	migrationsPath string
)

func init() {
	serveCmd.Flags().BoolVar(&flagMigrate, "migrate", false, "run migrations before starting")
	serveCmd.Flags().StringVar(&migrationsPath, "migrations", "migrations", "path to migrations directory")
}

func runServe(*cobra.Command, []string) error {
	runCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	cfg, err := loadServeConfig()
	if err != nil {
		return err
	}
	if err := checkMetricsAddr(); err != nil {
		return err
	}
	closeDiagnostics, err := startDiagnosticsFromEnv()
	if err != nil {
		return err
	}
	defer closeDiagnostics()

	if flagMigrate {
		if err := runMigrateUp(nil, nil); err != nil {
			return err
		}
	}

	ctx := context.Background()
	repo, err := repository.NewWithPool(ctx, cfg.Database.DSN(), repository.PoolOptions{
		MaxConns: cfg.Database.MaxConns,
		MinConns: cfg.Database.MinConns,
		// The database cancels a statement past this bound.
		StatementTimeout: time.Duration(cfg.Database.StatementTimeoutMs) * time.Millisecond,
	})
	if err != nil {
		// The setup wizard is gone; there is no degraded mode left to serve.
		// Bootstrap is `wafio migrate up` followed by `wafio admin create`.
		return fmt.Errorf("connect to database: %w", err)
	}
	defer repo.Close()
	warnOldSchema(ctx, repo.DB)
	keyHold, err := sealSecretsWithConfiguredKey(ctx, repo, cfg)
	if err != nil {
		return err
	}
	defer keyHold.Close()
	// keyLost reports that the encryption key of the database changed while this process ran.
	keyLost := keyHold.Lost()

	// Correlation rules: install every project's stored rule set before
	// ingest starts, so a restart does not bring disabled built-ins back
	// or drop custom chains until the next rule edit.
	loadCorrelationRules(ctx, repo.CorrelationRules)
	go cleanupLoginAttempts(runCtx, repo, cfg)
	go monitorAgentCertificates(runCtx, repo, cfg)

	exportBotDefaultFiles(cfg)
	warnDeprecatedEnvUsage("WAFIO_GEOIP_DB_PATH", "WAFIO_GEO_COUNTRY_DB_PATH")
	warnDeprecatedEnvUsage("WAFIO_GEOIP_CITY_DB_PATH", "WAFIO_GEO_CITY_DB_PATH")
	warnDeprecatedEnvUsage("WAFIO_GEOIP_ASN_DB_PATH", "WAFIO_GEO_ASN_DB_PATH")

	hostStore := repository.NewHostEventStore(repo.DB)
	repo.EBPF.SetHostEventStore(hostStore)
	geoSvc := openGeoServices(cfg)
	defer geoSvc.close()
	grpc := startAgentGRPC(runCtx, cfg, repo, geoSvc.lookup)
	secDataH := &handlers.SecurityDataHandler{
		MalwareCredentials:  &application.MalwareCredentials{Store: repo.SystemSettings, Crypto: repo.User.TOTPCrypto},
		Repo:                repo,
		Cfg:                 cfg,
		GeoLookupReloader:   geoSvc.lookupReloader,
		GeoEnricherReloader: geoSvc.enricherReloader,
	}
	// A nil *agentserver.Server in the AgentFetcher interface would pass
	// the handler's nil check (gRPC disabled or not configured).
	if grpc.srv != nil {
		secDataH.AgentSrv = grpc.srv
	}

	metricsReg := metrics.NewRegistry()
	registerControlPlaneMetrics(metricsReg, repo.DB, grpc.srv, grpc.broker)
	app := httpadapter.NewFiberApp(runCtx, cfg, repo, grpc.onConfigUpdated, geoSvc.enricher, grpc.broker, grpc.srv, secDataH, Version,
		httpadapter.WithMetrics(metricsReg), httpadapter.WithGeoRanges(geoSvc.ranges))
	closeMetrics, err := startMetricsListener(metricsReg)
	if err != nil {
		return err
	}
	defer closeMetrics()
	httpErrCh := make(chan error, 1)
	go func() {
		log.Printf("Wafio: WAF engine v0.0.1")
		log.Printf("HTTP API listening on %s", cfg.Server.HTTPAddr)
		if err := app.Listen(cfg.Server.HTTPAddr, fiber.ListenConfig{DisableStartupMessage: true}); err != nil {
			select {
			case httpErrCh <- err:
			default:
			}
		}
	}()

	// Background sweeper: clears expired rotation grace windows on hosts/apps
	// and flips stale hosts to `offline` when heartbeats stop. Bound to
	// runCtx so it terminates cleanly on SIGTERM.
	go repository.RunKeySweeper(runCtx, repo.KeySweeperDeps())

	var keyErr error
	select {
	case err := <-httpErrCh:
		if err != nil && !isExpectedServerStopError(err) {
			return fmt.Errorf("http listen: %w", err)
		}
	case keyErr = <-keyLost:
		log.Printf("stopping: %v", keyErr)
	case <-runCtx.Done():
		log.Printf("shutdown signal received, stopping services")
	}

	// runCtx may still be live when HTTP failed on its own; stop the gRPC
	// server and every runCtx-bound loop before draining.
	stop()
	var drains []func()
	if grpc.srv != nil {
		drains = append(drains, grpc.srv.StopDecisionWriter)
	}
	drains = append(drains, hostStore.Close)
	// repo.Close (deferred above) runs after this returns.
	shutdownErr := orderedShutdown(app.ShutdownWithContext, grpc.done, grpcShutdownWait, drains...)
	if keyErr != nil {
		return fmt.Errorf("totp.enc_key: %w", keyErr)
	}
	return shutdownErr
}

// loadServeConfig loads the configuration and halts on an unusable one rather than starting with
// a broken security control (a placeholder JWT secret, plaintext TOTP secrets, a wildcard CORS
// origin with credentials). See internal/config/validate.go.
func loadServeConfig() (*config.Config, error) {
	cfg, err := config.Load()
	if err != nil {
		return nil, err
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	// log.level: validated by cfg.Validate above.
	if level, ok := cfg.Log.SlogLevel(); ok {
		slog.SetLogLoggerLevel(level)
	}
	return cfg, nil
}

// checkMetricsAddr rejects a bad WAFIO_METRICS_ADDR before anything starts; the listener binds
// once the series are registered.
func checkMetricsAddr() error {
	if addr := os.Getenv(metrics.EnvAddr); addr != "" {
		if err := metrics.ValidateLoopbackAddr(addr); err != nil {
			return fmt.Errorf("%s: %w", metrics.EnvAddr, err)
		}
	}
	return nil
}

// startDiagnosticsFromEnv serves the pprof listener named by WAFIO_PPROF_ADDR, if any. The
// returned func stops it and is always safe to call.
func startDiagnosticsFromEnv() (func(), error) {
	addr := os.Getenv("WAFIO_PPROF_ADDR")
	if addr == "" {
		return func() {}, nil
	}
	server, listener, err := newDiagnosticsServer(addr)
	if err != nil {
		return nil, err
	}
	go func() {
		if err := server.Serve(listener); err != nil && !errors.Is(err, net.ErrClosed) && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("diagnostics server: %v", err)
		}
	}()
	return func() { _ = server.Close() }, nil // shutdown path; nothing left to report
}

// sealSecretsWithConfiguredKey wires TOTP secret encryption at rest and holds the encryption key
// lock for as long as the caller keeps the returned hold open. wafio rekey --apply refuses while
// any control plane holds the lock, and a key that is not the stored one would seal new secrets
// beside the old ones.
func sealSecretsWithConfiguredKey(ctx context.Context, repo *repository.Repository, cfg *config.Config) (*repository.EncryptionKeyHold, error) {
	// cfg.Validate guarantees the key is present, so a nil encryptor here
	// would silently reintroduce plaintext storage of second-factor secrets.
	totpEnc, err := otp.NewEncryptor(cfg.TOTP.EncKey)
	if err != nil {
		return nil, fmt.Errorf("invalid totp.enc_key (env WAFIO_TOTP_ENC_KEY): %w", err)
	}
	if totpEnc == nil {
		return nil, errors.New("totp.enc_key produced no encryptor; refusing to store TOTP secrets in plaintext")
	}
	repo.User.TOTPCrypto = totpEnc
	keyHold, err := repo.HoldEncryptionKey(ctx, totpEnc)
	if err != nil {
		return nil, fmt.Errorf("totp.enc_key: %w", err)
	}
	return keyHold, nil
}

// cleanupLoginAttempts removes stale login_attempts rows every hour until ctx ends.
func cleanupLoginAttempts(ctx context.Context, repo *repository.Repository, cfg *config.Config) {
	la := repository.NewLoginAttemptRepo(repo.DB, cfg.Server.LoginMaxAttempts, cfg.Server.LoginLockMinutes)
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := la.CleanupExpired(context.Background()); err != nil {
				log.Printf("login_attempts cleanup: %v", err)
			}
		}
	}
}

// exportBotDefaultFiles passes the configured bot list paths to the engine, which reads them
// from the environment. A variable that is set already wins over the configuration file.
func exportBotDefaultFiles(cfg *config.Config) {
	for _, f := range []struct{ env, path string }{
		{"WAFIO_UA_BAD_BOT_FILE", cfg.BotDefaults.UABadBotFile},
		{"WAFIO_JA3_BLACKLIST_FILE", cfg.BotDefaults.JA3BlacklistFile},
		{"WAFIO_JA4_BLACKLIST_FILE", cfg.BotDefaults.JA4BlacklistFile},
		{"WAFIO_JA4_ALLOWLIST_FILE", cfg.BotDefaults.JA4AllowlistFile},
	} {
		if f.path != "" && os.Getenv(f.env) == "" {
			_ = os.Setenv(f.env, f.path)
		}
	}
}

const (
	httpShutdownTimeout = 10 * time.Second
	// grpcShutdownWait covers the gRPC server's own bounded GracefulStop
	// (agentserver.defaultGracefulStopWait) with margin.
	grpcShutdownWait = 15 * time.Second
)

// orderedShutdown stops the services in the order that keeps queued data: stop accepting
// HTTP (SSE loops end with runCtx) → wait for the
// agent gRPC server, whose GracefulStop is bounded and then forced → drain
// the writers the streams fed (decision writer, host event store). The pool
// is closed by the caller afterwards. An HTTP shutdown error is reported but
// does not skip the drains.
func orderedShutdown(stopHTTP func(context.Context) error, grpcDone <-chan struct{}, grpcWait time.Duration, drains ...func()) error {
	shutdownCtx, cancel := context.WithTimeout(context.Background(), httpShutdownTimeout)
	defer cancel()
	var httpErr error
	if err := stopHTTP(shutdownCtx); err != nil && !isExpectedServerStopError(err) {
		httpErr = fmt.Errorf("http shutdown: %w", err)
	}
	if grpcDone != nil {
		select {
		case <-grpcDone:
		case <-time.After(grpcWait):
			log.Printf("agent gRPC server did not stop within %v; draining writers anyway", grpcWait)
		}
	}
	for _, drain := range drains {
		drain()
	}
	return httpErr
}

func warnDeprecatedEnvUsage(legacyKey, replacementKey string) {
	if legacyKey == "" || replacementKey == "" {
		return
	}
	legacyVal := os.Getenv(legacyKey)
	if legacyVal == "" {
		return
	}
	if os.Getenv(replacementKey) != "" {
		return
	}
	log.Printf("deprecated env %s is in use; please migrate to %s", legacyKey, replacementKey)
}

func isExpectedServerStopError(err error) bool {
	if err == nil {
		return true
	}
	if errors.Is(err, net.ErrClosed) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "server closed") ||
		strings.Contains(msg, "use of closed network connection") ||
		strings.Contains(msg, "server is not running")
}
