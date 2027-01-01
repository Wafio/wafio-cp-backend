package repository

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/wafio/wafio-cp-backend/internal/domain"
	"github.com/wafio/wafio-cp-backend/shared/tracefilter"
)

const (
	// behaviourGroupWindow is how long the new harmless things of a service join one incident.
	behaviourGroupWindow = 10 * time.Minute
	// behaviourForgotten is how long a host whose list is nearly full keeps a service it does not see, and
	// behaviourNearlyFull the starts and writes, of 2,000, that make it so.
	behaviourForgotten  = 90 * 24 * time.Hour
	behaviourNearlyFull = 1800
)

// BehaviourRepo keeps the lists of what services do, their accepts and their incidents (migration 000147).
type BehaviourRepo struct {
	pool *pgxpool.Pool
}

// acceptCovers joins an accept a to the entry e it covers.
const acceptCovers = `a.project_id=e.project_id AND (a.host_id IS NULL OR a.host_id=e.host_id)
 AND a.service=e.service AND a.question=e.question AND a.target=e.target`

// eachRow runs a query and calls fn for every row it returns, scanned into scans.
func eachRow(ctx context.Context, db interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}, scans []any, fn func() error, sql string, args ...any) error {
	rows, err := db.Query(ctx, sql, args...)
	if err != nil {
		return err
	}
	if _, err := pgx.ForEachRow(rows, scans, fn); err != nil {
		return err
	}
	return rows.Err()
}

func zeroIfNil(t *time.Time) time.Time {
	if t == nil {
		return time.Time{}
	}
	return *t
}

func nilIfZero(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

func keyColumns(keys []tracefilter.ListKey) (services, questions, targets []string) {
	for _, k := range keys {
		services, questions, targets = append(services, k.Service), append(questions, string(k.Question)), append(targets, k.Target)
	}
	return services, questions, targets
}

// Behaviour reads what q asks for, lets decide change it and stores the result, all under one lock of the
// host, so that two control planes neither lose an entry nor open a second incident. A value the database
// refuses is left out and the rest is stored; decide is then called a second time.
func (r *BehaviourRepo) Behaviour(ctx context.Context, q domain.BehaviourQuery, decide func(*domain.BehaviourState) []*domain.BehaviourReport) error {
	err := r.behaviour(ctx, q, decide, false)
	if !refusedValue(err) {
		return err
	}
	log.Printf("[behaviour] host %s: %v; storing one write at a time", q.HostID, err)
	if err = r.behaviour(ctx, q, decide, true); refusedValue(err) {
		return fmt.Errorf("%w: %w", domain.ErrBehaviourRefused, err)
	}
	return err
}

// refusedValue reports an error that the same values meet every time: data, constraint and limit errors.
func refusedValue(err error) bool {
	var pg *pgconn.PgError
	return errors.As(err, &pg) && (strings.HasPrefix(pg.Code, "22") || strings.HasPrefix(pg.Code, "23") || strings.HasPrefix(pg.Code, "54"))
}

// writeOne runs write. When careful it has a savepoint of its own, so that a refused value costs this write only.
func writeOne(ctx context.Context, tx pgx.Tx, careful bool, what any, write func(pgx.Tx) error) error {
	if !careful {
		return write(tx)
	}
	sp, err := tx.Begin(ctx)
	if err != nil {
		return err
	}
	if err := write(sp); err != nil {
		if rollback := sp.Rollback(ctx); rollback != nil || !refusedValue(err) {
			return errors.Join(err, rollback)
		}
		log.Printf("[behaviour] left out %q: %v", what, err)
		return nil
	}
	return sp.Commit(ctx)
}

func (r *BehaviourRepo) behaviour(ctx context.Context, q domain.BehaviourQuery, decide func(*domain.BehaviourState) []*domain.BehaviourReport, careful bool) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('behaviour:'||$1,0))`, q.HostID); err != nil {
		return err
	}
	st, ids, err := loadBehaviour(ctx, tx, q)
	if err != nil {
		return fmt.Errorf("load: %w", err)
	}
	reports := decide(st)
	if err := storeBehaviour(ctx, tx, q, st, ids, careful); err != nil {
		return fmt.Errorf("store: %w", err)
	}
	for _, report := range reports {
		if err := writeOne(ctx, tx, careful, report.Text, func(tx pgx.Tx) error { return storeReport(ctx, tx, q, report, ids) }); err != nil {
			return fmt.Errorf("report: %w", err)
		}
	}
	return tx.Commit(ctx)
}

// loadBehaviour reads what q asks for, with the ids of the entries found.
func loadBehaviour(ctx context.Context, tx pgx.Tx, q domain.BehaviourQuery) (*domain.BehaviourState, map[tracefilter.ListKey]string, error) {
	st := &domain.BehaviourState{
		Services: map[string]*domain.BehaviourService{}, Entries: map[tracefilter.ListKey]*domain.BehaviourEntry{},
		Accepted: map[tracefilter.ListKey]bool{}, Groups: map[string]*domain.BehaviourOpenGroup{},
	}
	ids := map[tracefilter.ListKey]string{}
	// The same statement makes room: a host whose list is nearly full forgets the services it has not seen
	// for long. Elsewhere a service that is quiet for months keeps what it did.
	if err := tx.QueryRow(ctx, `WITH held AS (
			SELECT count(*) FILTER (WHERE question<>'connect') AS other, count(*) FILTER (WHERE question='connect') AS connections
			FROM behaviour_entries WHERE host_id=$2),
		forgotten AS (
			DELETE FROM behaviour_services WHERE host_id=$2 AND seen_at < now() - $4::interval AND NOT service=ANY($3)
			  AND (SELECT other FROM held) >= $5)
		SELECT p.behaviour_alerts, held.other, held.connections FROM projects p, held WHERE p.id=$1`,
		q.ProjectID, q.HostID, q.Services, behaviourForgotten, behaviourNearlyFull).Scan(&st.Alerts, &st.HostEntries, &st.HostConnections); err != nil {
		return nil, nil, err
	}
	var name string
	var svc domain.BehaviourService
	var kind int16
	var fresh, began, graced *time.Time
	if err := eachRow(ctx, tx, []any{&name, &kind, &svc.WatchedSince, &svc.Unlisted, &fresh, &began, &graced, &svc.SeenAt, &svc.Entries, &svc.Connections}, func() error {
		s := svc
		s.Kind, s.LastFreshAt, s.GraceBegan, s.GracedAt = tracefilter.ServiceKind(kind), zeroIfNil(fresh), zeroIfNil(began), zeroIfNil(graced)
		st.Services[name] = &s
		return nil
	}, `SELECT s.service, s.kind, s.watched_since, s.unlisted, s.last_fresh_at, s.grace_began_at, s.graced_at, s.seen_at, e.other, e.connections
		FROM behaviour_services s CROSS JOIN LATERAL (
		  SELECT count(*) FILTER (WHERE question<>'connect') AS other, count(*) FILTER (WHERE question='connect') AS connections
		  FROM behaviour_entries WHERE host_id=s.host_id AND service=s.service) e
		WHERE s.host_id=$1 AND s.service=ANY($2)`, q.HostID, q.Services); err != nil {
		return nil, nil, err
	}

	services, questions, targets := keyColumns(q.Keys)
	var key tracefilter.ListKey
	var id, question string
	var entry domain.BehaviourEntry
	var state string
	if err := eachRow(ctx, tx, []any{&key.Service, &question, &key.Target, &id, &state, &entry.LastSeen, &entry.Incident}, func() error {
		key.Question = tracefilter.Question(question)
		e := entry
		e.State = tracefilter.EntryState(state)
		st.Entries[key], ids[key] = &e, id
		return nil
	}, `SELECT e.service, e.question, e.target, e.id::text, e.state, e.last_seen_at,
		COALESCE((SELECT i.id::text FROM behaviour_incident_entries l JOIN host_incidents i ON i.id=l.incident_id
		  WHERE l.entry_id=e.id AND i.agent_id=$5 AND i.status<>'resolved' ORDER BY i.first_seen_at DESC LIMIT 1),'')
		FROM unnest($2::text[],$3::text[],$4::text[]) k(service,question,target)
		JOIN behaviour_entries e ON e.host_id=$1 AND e.service=k.service AND e.question=k.question AND e.target=k.target`,
		q.HostID, services, questions, targets, q.AgentID); err != nil {
		return nil, nil, err
	}

	if err := eachRow(ctx, tx, []any{&key.Service, &question, &key.Target}, func() error {
		key.Question = tracefilter.Question(question)
		st.Accepted[key] = true
		return nil
	}, `SELECT DISTINCT k.service, k.question, k.target
		FROM unnest($3::text[],$4::text[],$5::text[]) k(service,question,target)
		JOIN behaviour_accepts a ON a.project_id=$1 AND (a.host_id IS NULL OR a.host_id=$2)
		  AND a.service=k.service AND a.question=k.question AND a.target=k.target`,
		q.ProjectID, q.HostID, services, questions, targets); err != nil {
		return nil, nil, err
	}

	var group domain.BehaviourOpenGroup
	if err := eachRow(ctx, tx, []any{&name, &group.Incident, &group.Targets}, func() error {
		g := group
		g.Targets = slices.Clone(group.Targets)
		st.Groups[name] = &g
		return nil
	}, `SELECT i.comm, i.id::text, array_agg(e.target ORDER BY e.first_seen_at, e.target)
		FROM host_incidents i
		JOIN behaviour_incident_entries l ON l.incident_id=i.id
		JOIN behaviour_entries e ON e.id=l.entry_id
		WHERE i.project_id=$1 AND i.agent_id=$2 AND i.behaviour=$3 AND i.status='open' AND i.comm=ANY($4)
		  AND i.first_seen_at > now() - $5::interval
		GROUP BY i.comm, i.id ORDER BY i.first_seen_at`,
		q.ProjectID, q.AgentID, domain.BehaviourGroup, q.Services, behaviourGroupWindow); err != nil {
		return nil, nil, err
	}
	return st, ids, nil
}

// storeBehaviour writes the services and entries the decision changed, and adds the ids of new entries.
func storeBehaviour(ctx context.Context, tx pgx.Tx, q domain.BehaviourQuery, st *domain.BehaviourState, ids map[tracefilter.ListKey]string, careful bool) error {
	for name, svc := range st.Services {
		if !svc.Changed {
			continue
		}
		if err := writeOne(ctx, tx, careful, name, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `INSERT INTO behaviour_services(project_id,host_id,service,kind,watched_since,unlisted,last_fresh_at,grace_began_at,graced_at,seen_at)
				VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
				ON CONFLICT (host_id,service) DO UPDATE SET kind=behaviour_services.kind|EXCLUDED.kind, unlisted=behaviour_services.unlisted OR EXCLUDED.unlisted,
				  watched_since=EXCLUDED.watched_since, last_fresh_at=EXCLUDED.last_fresh_at, grace_began_at=EXCLUDED.grace_began_at, graced_at=EXCLUDED.graced_at, seen_at=EXCLUDED.seen_at`,
				q.ProjectID, q.HostID, name, int16(svc.Kind), svc.WatchedSince, svc.Unlisted,
				nilIfZero(svc.LastFreshAt), nilIfZero(svc.GraceBegan), nilIfZero(svc.GracedAt), svc.SeenAt)
			return err
		}); err != nil {
			return err
		}
	}
	for key, e := range st.Entries {
		if !e.Changed {
			continue
		}
		if err := writeOne(ctx, tx, careful, key, func(tx pgx.Tx) error {
			var id string
			err := tx.QueryRow(ctx, `INSERT INTO behaviour_entries AS b (project_id,host_id,service,question,target,state,first_seen_at,last_seen_at,reported_at)
				VALUES($1,$2,$3,$4,$5,$6,$7,$7,CASE WHEN $8::boolean THEN now() END)
				ON CONFLICT (host_id,service,question,target) DO UPDATE SET last_seen_at=GREATEST(b.last_seen_at,EXCLUDED.last_seen_at),
				  reported_at=COALESCE(b.reported_at,EXCLUDED.reported_at)
				RETURNING id::text`,
				q.ProjectID, q.HostID, key.Service, string(key.Question), key.Target, string(e.State), e.LastSeen, e.Reported).Scan(&id)
			if err == nil {
				ids[key] = id
			}
			return err
		}); err != nil {
			return err
		}
		if _, stored := ids[key]; !stored {
			delete(st.Entries, key) // ingest must not remember it as listed
		}
	}
	return nil
}

// storeReport opens the incident of a report or adds to it, and links its entries. An incident resolved
// while the batch was judged takes nothing: a new one opens.
func storeReport(ctx context.Context, tx pgx.Tx, q domain.BehaviourQuery, report *domain.BehaviourReport, ids map[tracefilter.ListKey]string) error {
	id := report.Incident
	if id != "" {
		text := report.Text
		if report.Repeat {
			text = ""
		}
		tag, err := tx.Exec(ctx, `UPDATE host_incidents SET event_count=event_count+$2, last_seen_at=now(), updated_at=now(),
			sample_description=COALESCE(NULLIF($3,''),sample_description) WHERE id=$1 AND status<>'resolved'`, id, report.Count, text)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			id = ""
		}
	}
	if id == "" {
		var err error
		if id, err = openBehaviourIncident(ctx, tx, q, report); err != nil {
			return err
		}
	}
	var entries []string
	for _, key := range report.Entries {
		if entry := ids[key]; entry != "" {
			entries = append(entries, entry)
		}
	}
	if len(entries) == 0 {
		return nil
	}
	_, err := tx.Exec(ctx, `INSERT INTO behaviour_incident_entries(incident_id,entry_id)
		SELECT $1, unnest($2::uuid[]) ON CONFLICT DO NOTHING`, id, entries)
	return err
}

// openBehaviourIncident is Upsert for a behaviour incident: the service is its process name and the first
// target its program path. A service with incidentMaxPaths open ones has its further things in one without
// a path, and without a button that accepts them.
func openBehaviourIncident(ctx context.Context, tx pgx.Tx, q domain.BehaviourQuery, report *domain.BehaviourReport) (string, error) {
	kind, path := report.Kind, &report.Target
	if kind != domain.BehaviourOverflow {
		var open int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM host_incidents WHERE project_id=$1 AND agent_id=$2 AND technique_id=$3
			AND comm=$4 AND status<>'resolved' AND exe_path IS NOT NULL AND `+incidentPathKey("exe_path")+`<>`+incidentPathKey("$5::text"),
			q.ProjectID, q.AgentID, report.Technique, report.Service, report.Target).Scan(&open); err != nil {
			return "", err
		}
		if open >= incidentMaxPaths {
			kind = domain.BehaviourOverflow
		}
	}
	if kind == domain.BehaviourOverflow {
		path = nil
	}
	var id string
	err := tx.QueryRow(ctx, `INSERT INTO host_incidents AS h
		(project_id,agent_id,technique_id,comm,tactic,severity,severity_name,event_count,sample_description,exe_path,behaviour)
		VALUES($1,$2,$3,$4,$5,3,'high',$6,$7,$8,$9)
		ON CONFLICT(project_id,agent_id,technique_id,comm,(`+incidentPathKey("exe_path")+`)) WHERE status <> 'resolved'
		DO UPDATE SET event_count=h.event_count+EXCLUDED.event_count, last_seen_at=now(), updated_at=now(),
		  behaviour=COALESCE(h.behaviour, EXCLUDED.behaviour),
		  sample_description=CASE WHEN EXCLUDED.behaviour=$10 AND h.behaviour IS NOT NULL THEN EXCLUDED.sample_description ELSE h.sample_description END
		RETURNING id::text`,
		q.ProjectID, q.AgentID, report.Technique, report.Service, report.Tactic, report.Count, report.Text, path, kind, domain.BehaviourOverflow).Scan(&id)
	return id, err
}

// Page is the list of what services do, please check first, then new, then learned, accepted last.
func (r *BehaviourRepo) Page(ctx context.Context, projectID string, f domain.BehaviourFilter) (domain.BehaviourPage, error) {
	page := domain.BehaviourPage{Unlisted: []domain.BehaviourUnlisted{}, Data: []domain.BehaviourEntryRow{}, ProjectAccepts: []domain.BehaviourAccept{}}
	const from = `FROM behaviour_entries e LEFT JOIN LATERAL (
		SELECT a.id, a.host_id, a.accepted_by, a.accepted_at FROM behaviour_accepts a WHERE ` + acceptCovers + `
		ORDER BY a.host_id NULLS LAST LIMIT 1) a ON true
		WHERE e.project_id=$1 AND ($2='' OR e.host_id=NULLIF($2,'')::uuid)`
	// The entries of an incident are found from the incident, not by a look at every entry of the project.
	incident := `$4=''`
	if f.IncidentID != "" {
		incident = `e.id IN (SELECT entry_id FROM behaviour_incident_entries WHERE incident_id=NULLIF($4,'')::uuid)`
	}
	filtered := from + ` AND ($3='' OR ($3='accepted' AND a.id IS NOT NULL) OR (a.id IS NULL AND e.state=$3)) AND ` + incident
	if err := r.pool.QueryRow(ctx, `SELECT behaviour_alerts FROM projects WHERE id=$1`, projectID).Scan(&page.Alerts); err != nil {
		return page, err
	}
	// The counts read every entry of the project: not for the entries of one incident.
	if f.IncidentID == "" {
		if err := r.pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE e.state='please_check' AND a.id IS NULL),
			count(*) FILTER (WHERE e.reported_at IS NOT NULL AND a.id IS NULL) `+from, projectID, f.HostID).Scan(&page.PleaseCheck, &page.WouldReport); err != nil {
			return page, err
		}
	}
	if err := r.pool.QueryRow(ctx, `SELECT count(*) `+filtered, projectID, f.HostID, f.State, f.IncidentID).Scan(&page.Total); err != nil {
		return page, err
	}
	var row domain.BehaviourEntryRow
	var reported, acceptedAt *time.Time
	var acceptID, acceptHost, acceptedBy *string
	if err := eachRow(ctx, r.pool, []any{&row.ID, &row.HostID, &row.Service, &row.Question, &row.Target, &row.State,
		&row.FirstSeenAt, &row.LastSeenAt, &reported, &acceptID, &acceptHost, &acceptedBy, &acceptedAt}, func() error {
		v := row
		v.ReportedAt = reported
		if acceptID != nil {
			v.State = domain.BehaviourAccepted
			v.Accept = &domain.BehaviourAccept{ID: *acceptID, HostID: acceptHost, Service: v.Service, Question: v.Question,
				Target: v.Target, AcceptedBy: acceptedBy, AcceptedAt: *acceptedAt}
		}
		page.Data = append(page.Data, v)
		return nil
	}, `SELECT e.id::text, e.host_id::text, e.service, e.question, e.target, e.state, e.first_seen_at, e.last_seen_at,
		e.reported_at, a.id::text, a.host_id::text, a.accepted_by::text, a.accepted_at `+filtered+`
		ORDER BY (a.id IS NOT NULL), CASE e.state WHEN 'please_check' THEN 0 WHEN 'new' THEN 1 ELSE 2 END,
		  e.service, e.question, e.target, e.host_id
		LIMIT $5 OFFSET $6`, projectID, f.HostID, f.State, f.IncidentID, f.Limit, f.Offset); err != nil {
		return page, err
	}

	var unlisted domain.BehaviourUnlisted
	if err := eachRow(ctx, r.pool, []any{&unlisted.HostID, &unlisted.Service}, func() error {
		page.Unlisted = append(page.Unlisted, unlisted)
		return nil
	}, `SELECT host_id::text, service FROM behaviour_services
		WHERE project_id=$1 AND unlisted AND ($2='' OR host_id=NULLIF($2,'')::uuid) ORDER BY service, host_id LIMIT 200`, projectID, f.HostID); err != nil {
		return page, err
	}
	var accept domain.BehaviourAccept
	if err := eachRow(ctx, r.pool, []any{&accept.ID, &accept.Service, &accept.Question, &accept.Target, &accept.AcceptedBy, &accept.AcceptedAt}, func() error {
		page.ProjectAccepts = append(page.ProjectAccepts, accept)
		return nil
	}, `SELECT id::text, service, question, target, accepted_by::text, accepted_at FROM behaviour_accepts
		WHERE project_id=$1 AND host_id IS NULL ORDER BY accepted_at DESC, id LIMIT 500`, projectID); err != nil {
		return page, err
	}
	return page, nil
}

// ErrBehaviourEntry reports an entry id that the project has no entry for.
var ErrBehaviourEntry = errors.New("no such entry")

// Accept accepts exactly these entries, for their host or for every host of the project, and resolves the
// incidents whose entries are then all accepted. It returns the new accepts and the incidents resolved.
func (r *BehaviourRepo) Accept(ctx context.Context, projectID, userID string, entryIDs []string, allHosts bool) ([]domain.BehaviourAccept, []string, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	entryIDs = slices.Compact(slices.Sorted(slices.Values(entryIDs)))
	var found int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM behaviour_entries WHERE project_id=$1 AND id=ANY($2::uuid[])`,
		projectID, entryIDs).Scan(&found); err != nil {
		return nil, nil, err
	}
	if found != len(entryIDs) {
		return nil, nil, ErrBehaviourEntry
	}
	// Ingest writes under this lock of a host. Accept takes those of every host it writes for, in one order,
	// so that the two cannot wait for each other.
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('behaviour:'||host_id::text,0)) FROM (
		SELECT DISTINCT e.host_id FROM behaviour_entries x JOIN behaviour_entries e
		  ON e.project_id=x.project_id AND e.service=x.service AND e.question=x.question AND e.target=x.target AND ($3::boolean OR e.host_id=x.host_id)
		WHERE x.project_id=$1 AND x.id=ANY($2::uuid[]) ORDER BY e.host_id) hosts`, projectID, entryIDs, allHosts); err != nil {
		return nil, nil, err
	}
	accepts, resolved := []domain.BehaviourAccept{}, []string{}
	var accept domain.BehaviourAccept
	if err := eachRow(ctx, tx, []any{&accept.ID, &accept.HostID, &accept.Service, &accept.Question, &accept.Target, &accept.AcceptedBy, &accept.AcceptedAt}, func() error {
		accepts = append(accepts, accept)
		return nil
	}, `INSERT INTO behaviour_accepts(project_id,host_id,service,question,target,accepted_by)
		SELECT project_id, CASE WHEN $3::boolean THEN NULL ELSE host_id END, service, question, target, $4::uuid
		FROM behaviour_entries WHERE project_id=$1 AND id=ANY($2::uuid[])
		ON CONFLICT DO NOTHING
		RETURNING id::text, host_id::text, service, question, target, accepted_by::text, accepted_at`,
		projectID, entryIDs, allHosts, userID); err != nil {
		return nil, nil, err
	}
	var incident string
	if err := eachRow(ctx, tx, []any{&incident}, func() error {
		resolved = append(resolved, incident)
		return nil
	}, `UPDATE host_incidents i SET status='resolved', resolved_at=now(), resolved_by=$4, updated_at=now()
		WHERE i.project_id=$1 AND i.status<>'resolved' AND i.behaviour IN ($5,$6)
		  AND i.id IN (SELECT l.incident_id FROM behaviour_entries x
		    JOIN behaviour_entries e ON e.project_id=x.project_id AND e.service=x.service AND e.question=x.question
		      AND e.target=x.target AND ($3::boolean OR e.host_id=x.host_id)
		    JOIN behaviour_incident_entries l ON l.entry_id=e.id
		    WHERE x.project_id=$1 AND x.id=ANY($2::uuid[]))
		  AND NOT EXISTS (SELECT 1 FROM behaviour_incident_entries l JOIN behaviour_entries e ON e.id=l.entry_id
		    WHERE l.incident_id=i.id AND NOT EXISTS (SELECT 1 FROM behaviour_accepts a WHERE `+acceptCovers+`))
		RETURNING i.id::text`, projectID, entryIDs, allHosts, userID, domain.BehaviourOne, domain.BehaviourGroup); err != nil {
		return nil, nil, err
	}
	return accepts, resolved, tx.Commit(ctx)
}

// TakeBack removes an accept; the entry keeps the state it was seen with. pgx.ErrNoRows when the project
// has no such accept.
func (r *BehaviourRepo) TakeBack(ctx context.Context, projectID, acceptID string) (domain.BehaviourAccept, error) {
	var a domain.BehaviourAccept
	err := r.pool.QueryRow(ctx, `DELETE FROM behaviour_accepts WHERE id=$1 AND project_id=$2
		RETURNING id::text, host_id::text, service, question, target, accepted_by::text, accepted_at`,
		acceptID, projectID).Scan(&a.ID, &a.HostID, &a.Service, &a.Question, &a.Target, &a.AcceptedBy, &a.AcceptedAt)
	return a, err
}

// behaviourRefs is the entries each incident reports, as JSON, in the query of the incident list.
const behaviourRefs = `CASE WHEN behaviour IS NOT NULL THEN
 (SELECT json_agg(json_build_object('id',e.id,'question',e.question,'target',e.target,
   'accepted',EXISTS (SELECT 1 FROM behaviour_accepts a WHERE ` + acceptCovers + `)) ORDER BY e.first_seen_at, e.target)
  FROM behaviour_incident_entries l JOIN behaviour_entries e ON e.id=l.entry_id WHERE l.incident_id=host_incidents.id) END`

func scanBehaviourRefs(raw []byte) ([]domain.BehaviourRef, error) {
	var refs []domain.BehaviourRef
	if len(raw) == 0 {
		return nil, nil
	}
	err := json.Unmarshal(raw, &refs)
	return refs, err
}
