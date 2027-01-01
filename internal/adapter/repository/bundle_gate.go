package repository

import (
	"context"
	"errors"
	"log/slog"
	"strconv"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/wafio/wafio-cp-backend/internal/engine"
)

// ErrBundleTooLarge stops a change that makes the bundle of a WAF agent larger than the agent
// accepts. BundleReport says which agent and how large.
var ErrBundleTooLarge = errors.New("the bundle would be larger than the agent accepts")

// ErrBundleBusy stops a change that waited too long for the other changes of its project.
var ErrBundleBusy = errors.New("other changes of the project are still being saved")

// BundleReport is filled by the changes made with a context from WithBundleReport.
type BundleReport struct {
	// Agent and Size describe a bundle over engine.MaxAgentBundleBytes; Agent is "" when none is.
	Agent string
	Size  int
	// Refused says that the change was not stored because it made that bundle larger.
	Refused bool
	// Busy says that the change was not stored because it gave up waiting for other changes.
	Busy bool
}

type (
	bundleReportKey struct{}
	bundleTxKey     struct{}
)

// WithBundleReport returns a context whose changes tell r about bundles over the limit.
func WithBundleReport(ctx context.Context, r *BundleReport) context.Context {
	return context.WithValue(ctx, bundleReportKey{}, r)
}

// bundleReader is what the reads that build a bundle use: the pool, or the transaction of the
// change that is being measured, so that they see what it has written, or the pool kept for the size
// before it.
func bundleReader(ctx context.Context, pool *pgxpool.Pool) queryer {
	if q, ok := ctx.Value(bundleTxKey{}).(queryer); ok {
		return q
	}
	return pool
}

// bundleLockWait is how long a change waits for the other changes of its project: for its turn on
// this control plane, and then for the lock. It is shorter than the statement timeout.
const bundleLockWait = 10 * time.Second

// The error codes of a wait that ran out of time: lock_timeout, and a shorter statement timeout.
const (
	pgLockNotAvailable = "55P03"
	pgQueryCanceled    = "57014"
)

// bundleGate is shared by the repositories that write what a bundle is built from.
type bundleGate struct {
	pool *pgxpool.Pool
	// committed reads the bundle as it is while a change holds a connection of pool. Nothing that
	// holds a connection of committed waits for anything else, so a full pool cannot stop it.
	committed *pgxpool.Pool
	size      func(ctx context.Context, projectID, agentID string) (int, error)
	turns     sync.Map // project ID to chan struct{}
}

// MeasureBundlesWith makes every change to what a bundle is built from measure the bundles of the
// project before it commits. size must read through this repository with the context it is given.
// It is called before the repository serves requests; without it nothing is measured.
func (r *Repository) MeasureBundlesWith(size func(ctx context.Context, projectID, agentID string) (int, error)) {
	g := r.App.gate
	g.size = size
	if g.committed != nil {
		return
	}
	config := g.pool.Config()
	config.MaxConns, config.MinConns, config.MinIdleConns = 2, 0, 0
	var err error
	if g.committed, err = pgxpool.NewWithConfig(context.Background(), config); err != nil {
		slog.Error("bundle_measure_pool_failed", "err", err)
		g.committed = g.pool
	}
}

func busy(ctx context.Context) error {
	if report, ok := ctx.Value(bundleReportKey{}).(*BundleReport); ok {
		report.Busy = true
	}
	return ErrBundleBusy
}

// turn lets the changes that measure run one at a time for a project on this control plane, so that
// those that wait hold no connection and build nothing. It returns ErrBundleBusy after bundleLockWait.
func (g *bundleGate) turn(ctx context.Context, projectID string) (done func(), err error) {
	if g == nil || g.size == nil || projectID == "" {
		return func() {}, nil
	}
	v, _ := g.turns.LoadOrStore(projectID, make(chan struct{}, 1))
	turn := v.(chan struct{})
	select {
	case turn <- struct{}{}:
		return func() { <-turn }, nil
	case <-time.After(bundleLockWait):
		return nil, ErrBundleBusy
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// turnToSave is turn for a change that is not stored when its turn does not come.
func (g *bundleGate) turnToSave(ctx context.Context, projectID string) (done func(), err error) {
	if done, err = g.turn(ctx, projectID); errors.Is(err, ErrBundleBusy) {
		return nil, busy(ctx)
	}
	return done, err
}

type bundleAgent struct{ ID, Name string }

// agents returns the WAF agents of the project whose bundle holds the application, or did before it
// was moved; appID "" is all of them.
func (g *bundleGate) agents(ctx context.Context, q queryer, projectID, appID string) ([]bundleAgent, error) {
	rows, err := q.Query(ctx, `SELECT a.id::text, a.name FROM agents a WHERE a.project_id = $1 AND a.kind = 'waf' AND a.deleted_at IS NULL
		AND ($2 = '' OR EXISTS (SELECT 1 FROM waf_agent_apps w WHERE w.agent_id = a.id AND w.app_id = NULLIF($2, '')::uuid))
		ORDER BY a.id`, projectID, appID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[bundleAgent])
}

// warn tells the report of ctx about a bundle that is still over the limit after a change that can
// only have made it smaller. It runs after the commit: a failure is logged and the change stays.
func (g *bundleGate) warn(ctx context.Context, projectID string, agents []bundleAgent) {
	report, _ := ctx.Value(bundleReportKey{}).(*BundleReport)
	if g == nil || g.size == nil || report == nil || report.Agent != "" || len(agents) == 0 {
		return
	}
	// The change is saved, so a turn that does not come is no answer to it.
	done, err := g.turn(ctx, projectID)
	if err != nil {
		slog.Warn("bundle_measure_failed", "project_id", projectID, "err", err)
		return
	}
	defer done()
	for _, a := range agents {
		size, err := g.size(ctx, projectID, a.ID)
		if err != nil {
			slog.Warn("bundle_measure_failed", "agent_id", a.ID, "err", err)
			continue
		}
		if size > engine.MaxAgentBundleBytes {
			report.Agent, report.Size = a.Name, size
			return
		}
	}
}

// warnApp is warn for the agents of one application; projectID "" is read from the application.
func (g *bundleGate) warnApp(ctx context.Context, projectID, appID string) {
	if g == nil || g.size == nil {
		return
	}
	var err error
	if projectID == "" {
		projectID, err = projectOfApp(ctx, g.pool, appID)
	}
	var agents []bundleAgent
	if err == nil {
		agents, err = g.agents(ctx, g.pool, projectID, appID)
	}
	if err != nil {
		slog.Warn("bundle_measure_failed", "app_id", appID, "err", err)
		return
	}
	g.warn(ctx, projectID, agents)
}

// admit is the last step before the commit of a transaction that changed what the bundles of the
// project are built from. appID names the only application that changed, "" says that all of them
// may have. It returns ErrBundleTooLarge when the change makes a bundle larger and that bundle is
// over the limit; a change that leaves it as large or makes it smaller passes. Changes of one project
// are measured one after the other, on this and on any other control plane, because the lock is held
// until the commit. It is taken after every row lock of the transaction.
func (g *bundleGate) admit(ctx context.Context, tx pgx.Tx, projectID, appID string) error {
	// projectID is "" for a write that found nothing to change.
	if g == nil || g.size == nil || projectID == "" {
		return nil
	}
	agents, err := g.agents(ctx, tx, projectID, appID)
	if err != nil || len(agents) == 0 {
		return err
	}
	// The lock is the last one the transaction waits for, so the bound on the wait is set for it.
	if _, err := tx.Exec(ctx, `SELECT set_config('lock_timeout', $1, true)`, strconv.FormatInt(bundleLockWait.Milliseconds(), 10)); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, "waf-project-bundle:"+projectID); err != nil {
		var pg *pgconn.PgError
		if errors.As(err, &pg) && (pg.Code == pgLockNotAvailable || pg.Code == pgQueryCanceled) {
			return busy(ctx)
		}
		return err
	}
	report, _ := ctx.Value(bundleReportKey{}).(*BundleReport)
	changed := context.WithValue(ctx, bundleTxKey{}, tx)
	for _, a := range agents {
		after, afterContent, err := g.measure(changed, projectID, a.ID)
		if err != nil {
			return err
		}
		if after <= engine.MaxAgentBundleBytes {
			continue
		}
		_, beforeContent, err := g.measure(context.WithValue(ctx, bundleTxKey{}, g.committed), projectID, a.ID)
		if err != nil {
			return err
		}
		grew := afterContent > beforeContent
		if report != nil && !report.Refused && (grew || report.Agent == "") {
			*report = BundleReport{Agent: a.Name, Size: after, Refused: grew}
		}
		if grew {
			return ErrBundleTooLarge
		}
	}
	return nil
}

// measure returns the size of the bundle of the agent, and that size without the digits of its
// generation, which a change raises whether or not it adds anything.
func (g *bundleGate) measure(ctx context.Context, projectID, agentID string) (size, content int, err error) {
	if size, err = g.size(ctx, projectID, agentID); err != nil {
		return 0, 0, err
	}
	var generation int64
	err = bundleReader(ctx, g.pool).QueryRow(ctx, `SELECT generation FROM waf_agent_bundles WHERE agent_id = $1`, agentID).Scan(&generation)
	if errors.Is(err, pgx.ErrNoRows) {
		err = nil
	}
	return size, size - len(strconv.FormatInt(generation, 10)), err
}

// admitted runs write in a transaction that commits only when admit passes for what it changed.
func admitted(ctx context.Context, pool *pgxpool.Pool, g *bundleGate, projectID, appID string, write func(tx pgx.Tx) error) error {
	done, err := g.turnToSave(ctx, projectID)
	if err != nil {
		return err
	}
	defer done()
	return pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if err := write(tx); err != nil {
			return err
		}
		return g.admit(ctx, tx, projectID, appID)
	})
}

// projectOfApp reads the project of an application.
func projectOfApp(ctx context.Context, q queryer, appID string) (projectID string, err error) {
	err = q.QueryRow(ctx, `SELECT project_id::text FROM apps WHERE id = $1`, appID).Scan(&projectID)
	return projectID, err
}
