// Package agentserver implements the bidirectional gRPC stream between the
// control plane and each running WAF agent. It replaces the legacy model
// where agents listened on :18090 and the server called back over HTTP.
//
// Authentication: mTLS only. The client cert's SHA-256 fingerprint is
// looked up in mtls_credentials (purpose='agent_grpc') to resolve the
// project_id. There is no second auth layer: owning a valid client cert
// (signed by the wafio agent CA) is sufficient.
//
// Lifecycle:
//
//  1. agent dials with client cert
//  2. server's TLS handler verifies cert via ClientCAs pool
//  3. unary auth interceptor extracts the cert, looks up project_id,
//     and stores it in the request context
//  4. Stream() runs: receives Hello, replies with Welcome + initial bundle,
//     then loops on agent messages while a per-stream goroutine pushes
//     server messages from the dispatcher
//
// Live WAF decisions flow into the broker so the HTTP SSE handler can
// fan them out to the dashboard in real time.
package agentserver

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wafio/wafio-cp-backend/internal/adapter/repository"
	"github.com/wafio/wafio-cp-backend/internal/domain"
	"github.com/wafio/wafio-cp-backend/internal/fairshare"
	"github.com/wafio/wafio-cp-backend/internal/otp"
	agentv1 "github.com/wafio/wafio-cp-backend/shared/agentpb"
)

// ProjectIDKey is the context key under which the resolved project_id from
// the client cert is stored. Used by the Stream RPC and any future RPCs.
type contextKey string

const (
	ctxKeyProjectID    contextKey = "agentserver.project_id"
	ctxKeyCredentialID contextKey = "agentserver.credential_id"
	ctxKeyFingerprint  contextKey = "agentserver.fingerprint"
	// ctxKeyBinding carries the credentialBinding of a credential enrolled
	// for one host (migration 000108); absent for project-wide credentials.
	ctxKeyBinding contextKey = "agentserver.binding"
)

// BundleLoader returns the WAF bundle JSON + generation for a given project.
// We deliberately accept []byte (raw JSON) so the gRPC layer doesn't have
// to know the schema, keeps the existing bundle code path untouched.
type BundleLoader interface {
	LoadBundle(ctx context.Context, projectID, agentName string) (json []byte, generation int64, err error)
}

// Server is the gRPC AgentControl service implementation.
type Server struct {
	// MalwareDatabasePath is the shared corpus served over authenticated gRPC.
	MalwareDatabasePath string
	tracePush           tracePushScheduler
	bundlePush          tracePushScheduler // key: project id
	builtSizes          sync.Map           // agent ID to builtSize
	tracePushGeneration atomic.Int64
	telemetryReceipts   hostTelemetryReceipts
	agentv1.UnimplementedAgentControlServer

	Repo         *repository.Repository
	BundleLoader BundleLoader
	Broker       *DecisionBroker

	// CrawlerCIDRs gives the published ranges of a search engine crawler as the bundles carry them; nil
	// when nothing fetches them.
	CrawlerCIDRs func(name string) []string
	// GeoLookup enriches incoming WAF decisions with country codes before persistence.
	GeoLookup domain.GeoLookup

	// EBPFIngest is called when an eBPF agent sends a telemetry batch over
	// the gRPC stream. Wired in cmd/wafio/serve.go to avoid an import cycle
	// (handlers imports agentserver for DecisionBroker).
	EBPFIngest func(ctx context.Context, projectID, agentID, hostID string, payload []byte) error
	// EBPFPrepare decodes a v2 batch once before receipt deduplication. If
	// decoding fails, the legacy callback preserves malformed-batch behavior.
	EBPFPrepare func(payload []byte) (PreparedHostTelemetry, error)
	// CorrelationEnforcement returns the correlation enforcement message of
	// a project (correlation_enforce.go). Wired in cmd/wafio/serve.go; nil
	// sends none.
	CorrelationEnforcement func(projectID string) []byte

	// KeyCrypto opens the sealed private keys of uploaded certificates for delivery to an agent
	// (certificate_install.go). With none, no key can be opened and no delivery happens.
	KeyCrypto *otp.Encryptor
	// certInstalls holds the CertificateInstall messages that wait for their ack, by command id.
	certMu       sync.Mutex
	certInstalls map[string]*certInstall
	// certs, audit and clock replace the TLS repository, the audit repository and the wall clock,
	// certTimeout the time an install waits for its ack, and afterWipe is called with the key buffer
	// once it was zeroed after a send (tests only); nil or 0 means Repo.TLS, Repo.Audit, time.Now,
	// 30 seconds and nothing.
	certs       certificateStore
	audit       auditSink
	clock       func() time.Time
	certTimeout time.Duration
	afterWipe   func(key []byte)

	// edge replaces the edge repository (the reports, features and removals of the cache; tests
	// only), purgeRetry the time a busy purge waits before it is sent again; nil or 0 means
	// Repo.Edge and 10 seconds.
	edge       edgeStore
	purgeRetry time.Duration

	// BlockWindow tracks active block events so operators can see and clear them.
	BlockWindow *BlockWindowStore
	unblockMu   sync.Mutex
	unblocks    map[string]*UnblockOperation
	// unblockLedger counts unblocks per project for the fair share of the
	// table; unblockCapacity overrides the cap (tests).
	unblockLedger   fairshare.Tiered
	unblockCapacity int
	// blocks is the bounded queue for block-window work; lockouts
	// caches parsed login-protection rules per (project, app).
	blocks   blockQueue
	lockouts lockoutCache

	// ownerOf replaces the project -> owning account lookup (tests only);
	// nil means Repo.Project (see projectOwner).
	ownerOf func(projectID string) string

	// wafHealth overrides the heartbeat health-counter store (tests only);
	// nil means Repo.EBPF.
	wafHealth wafHealthWriter

	// writer batches decisions into waf_decisions. Nil until NewServer runs,
	// and nil-safe throughout, so a Server built as a bare literal in a test
	// simply does not persist.
	writer *decisionWriter

	// Connections holds active streams keyed by credential_id so we can
	// fan out commands (e.g. force bundle refresh on UI action). For now
	// only used for monitoring; future PRs can add command push.
	// Pushes copy handles under mu and send after releasing it.
	mu      sync.RWMutex
	streams map[string]*streamHandle // newest stream of each agent, key: streamHandle.pushKey
	// pushSendTimeout bounds one pushed Send; 0 means defaultPushSendTimeout.
	pushSendTimeout time.Duration
	// pushFailed counts pushed Sends that failed or missed their deadline;
	// serving is true while the gRPC server accepts connections.
	pushFailed atomic.Uint64
	serving    atomic.Bool
	// GracefulStopWait bounds GracefulStop on shutdown before streams are
	// cut; 0 means defaultGracefulStopWait.
	GracefulStopWait time.Duration

	// live tracks every open Stream per credential_id (not only the push
	// target in streams) so DisconnectCredential can end all of them.
	liveMu sync.Mutex
	live   map[string]map[*liveStream]struct{}
	// connects counts the streams of each credential and agent (admit), under liveMu.
	connects map[string]*connectWindow
	sweepAt  int
	// credentialRecheck is how often an open stream re-reads its credential;
	// 0 means defaultCredentialRecheck.
	credentialRecheck time.Duration

	// helloTimeout overrides defaultHelloTimeout (tests).
	helloTimeout time.Duration
	// heartbeats holds what agents' heartbeats wait to write. heartbeatInterval
	// is the shortest time between two writes of one agent; 0 means
	// heartbeatMinInterval.
	heartbeats        heartbeatWrites
	heartbeatInterval time.Duration
	// traceRestoreDelay is the first wait for a connected host to confirm its trace policies; 0
	// means defaultTraceRestoreDelay. Tests only.
	traceRestoreDelay time.Duration
	// tracePushPerProject and tracePushRetryDelay override the defaults of push_trace.go; 0 means
	// the default. Tests only.
	tracePushPerProject int
	tracePushRetryDelay time.Duration
	// credLookup and helloValidator replace the database lookups (tests
	// only); nil means Repo.AgentGRPC and validateHello.
	credLookup     func(ctx context.Context, fp string) (*repository.MTLSCredential, error)
	helloValidator func(ctx context.Context, projectID string, hello *agentv1.Hello) (agentKind, agentID, hostID string, err error)
	// hostRevokedLookup replaces Repo.Host.HostRevoked and agentHostLookup
	// Repo.EBPF.AgentHost (tests only).
	hostRevokedLookup func(ctx context.Context, projectID, hostID string) (bool, error)
	agentHostLookup   func(agentID string) (hostID string, bound bool)

	// Lookup caches for live-decision enrichment + persistence.
	// listenCache maps project_id → (host:port → app_id) so we can resolve
	// the canonical app_id when an agent in --static-upstream mode reports
	// app_id="static" (or empty). Refreshed per project on a TTL.
	listenMu     sync.RWMutex
	listenCache  map[string]listenCacheEntry
	agentIDMu    sync.RWMutex
	agentIDCache map[string]string // key: project_id|agent_name
	// agentIDMissed holds until when a key is known to have no agent row.
	agentIDMissed map[string]time.Time

	// recvBudget limits the decompressed bytes each owning account's agent
	// streams hand the control plane, and shares a process-wide total among
	// the active accounts (ingest_budget.go).
	recvBudget recvBudget
	// liveDemand: when a viewer last asked for live snapshots of an agent,
	// per "project|agent" (telemetry_demand.go).
	liveDemand sync.Map
	// liveStatus: when a viewer last asked for live status and metrics of
	// an agent (a live snapshot request counts too), per "project|agent".
	liveStatus sync.Map
	liveSweeps atomic.Uint64
}

type listenCacheEntry struct {
	hosts    map[string]string
	loadedAt time.Time
}

const (
	listenCacheTTL = 30 * time.Second
)

type streamHandle struct {
	agentID      string
	bundleMu     sync.Mutex
	bundleSendMu sync.Mutex
	bundleStates map[string]HostBundleApplyStatus
	// traceChanged is set by a change of trace policies while the stream was up; what it is sent
	// before that is only what every connect sends.
	traceChanged atomic.Bool
	// untraced is set once the host answered that it has no tracing, which it starts only when it
	// starts itself.
	untraced atomic.Bool
	// restoreTurn numbers the trace policy restore loops of the stream; only the latest goes on.
	restoreTurn  atomic.Uint64
	projectID    string
	credentialID string
	agentName    string
	hostname     string
	agentVersion string
	connectedAt  time.Time
	send         func(*agentv1.ServerMessage) error
	// agentKind is "waf" (default) or "ebpf". Set after Hello validation.
	agentKind string
	// ebpfAgentID / hostID are only set for eBPF agents (resolved during
	// validateHello via UpsertAgentForHost).
	ebpfAgentID string
	hostID      string
	// linkedHost is the host of an agent that Hello bound to none, read on
	// connect and at the stream's periodic re-check (nil: hostID holds); read
	// by other goroutines (TraceForwardAgents).
	linkedHost atomic.Pointer[string]
	// disconnect ends this stream (its Stream handler returns); used when a
	// pushed Send misses its deadline. Nil for handles built in tests.
	disconnect func()
	// features is Hello.features: capabilities the agent binary reports
	// (script_rules, no_script_rules; see engine.AgentScriptRules).
	features []string
	// otherProtocols is what the stream's last host info said about the firewall feature
	// other_protocols; nil before the first one (other_protocols.go).
	otherProtocols atomic.Pointer[bool]
	// correlationMu orders the correlation enforcement sends of the stream.
	correlationMu sync.Mutex
	// legacyLogged holds the legacy-setting rewrites already logged on this
	// connection (one line per scope and rewrite).
	legacyLogged sync.Map
	// binding and bound are what the mTLS credential of the stream was enrolled for (host, kind and
	// name), taken from the authenticated context when the stream was made; bound is false for a
	// project-wide credential. hostID above does not tell: a project-wide credential connecting
	// under the name of an agent that has a host carries that host too. Only these decide whether
	// the stream may be sent a private key (certificate_install.go).
	binding credentialBinding
	bound   bool
	// peerIP is the address of the agent as the transport saw it, for audit rows.
	peerIP string
	// older and newer link the open streams of one agent, and components is the last component
	// status this stream reported; all three under Server.mu.
	older, newer *streamHandle
	components   map[string]AgentComponentInfo
	// The worker that delivers keys on this stream is started by the first request and ended with the
	// stream (certificate_install.go). queued counts the requests that wait or are being served.
	workerMu        sync.Mutex
	deliveries      chan deliveryRequest
	workerCancel    context.CancelFunc
	workerDone      chan struct{}
	workerStopped   bool
	pendingCerts    map[string]struct{} // certificate ids queued or being served, under workerMu
	queued          atomic.Int64
	queueFullLogged atomic.Bool
	// installsDropped is set under Server.certMu when the installs of the stream were dropped, after
	// which none is added.
	installsDropped bool
	// tlsApps are the ids of the apps whose entry in the last WAF bundle sent on this stream turns TLS
	// on, under bundleMu. A status for any other app is dropped before it costs a query.
	tlsApps map[string]struct{}
	// open reports whether the stream is still taking part: not ended, revoked, or cut after a push
	// that missed its deadline. Nil for handles built in tests, which count as open.
	open func() bool
	// certClaims tracks the certificates already sent on this stream (claimCertificateDelivery).
	certMu     sync.Mutex
	certClaims map[string]certClaim
	// statusBudgets limits the statuses and chain parses per app (certificate_status.go).
	statusMu      sync.Mutex
	statusBudgets map[string]*appBudget
	// edgeSeen limits the edge reports per app (edge_status.go).
	edgeMu   sync.Mutex
	edgeSeen map[string]edgeSeen
	// purges are the cache purges sent on this stream that wait for their ack (cache_purge.go);
	// purgesDropped is set when the stream ends, after which none is added.
	purgeMu       sync.Mutex
	purges        map[string]*purgeFlight
	purgesDropped bool
}

func NewServer(repo *repository.Repository, loader BundleLoader, broker *DecisionBroker) *Server {
	s := &Server{
		Repo:         repo,
		BundleLoader: loader,
		Broker:       broker,
		BlockWindow:  NewBlockWindowStore(),
		writer:       newDecisionWriterFor(repo),
		streams:      make(map[string]*streamHandle),
		listenCache:  make(map[string]listenCacheEntry),
		agentIDCache: make(map[string]string),
	}
	if s.writer != nil {
		s.writer.onGoneAgent = s.ForgetAgent
		s.writer.onWritten = s.notifyStored
	}
	return s
}
