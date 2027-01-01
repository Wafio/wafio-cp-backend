package repository

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/wafio/wafio-cp-backend/internal/domain"
)

// IncidentStaleAfter is how long an open incident may go without an event before the control plane
// resolves it, in a project that has incident_auto_close on.
const IncidentStaleAfter = 14 * 24 * time.Hour

// incidentResolveBatch bounds the rows one statement of ResolveStale locks.
const incidentResolveBatch = 1000

type IncidentRepo struct {
	pool *pgxpool.Pool
}

// incidentTakesSample is when an incident takes the sample of the event that is added to it: a higher
// severity, or the same severity and the first one that names a completed chain.
const incidentTakesSample = `(EXCLUDED.severity>host_incidents.severity OR (EXCLUDED.severity=host_incidents.severity
 AND EXCLUDED.sample_description LIKE '%` + domain.CorrelationMark + `%' AND host_incidents.sample_description NOT LIKE '%` + domain.CorrelationMark + `%'))`

// incidentMaxPaths bounds the unresolved incidents that one agent, technique and process name have for
// different program paths, so that a program started from ever new paths does not fill the queue.
const incidentMaxPaths = 20

// incidentPathKey is the program part of the grouping key, the same expression as in the index
// host_incidents_active_program: the path without the kernel's mark of a deleted file, empty for none.
func incidentPathKey(path string) string {
	return `md5(regexp_replace(COALESCE(` + path + `,''),' \(deleted\)$',''))`
}

// Upsert atomically inserts or increments the active grouping key, including concurrent first sightings.
// The key holds the program path, so a program at another path has an incident of its own. Events without
// a path are grouped by name alone. Past incidentMaxPaths, events of further paths join them.
func (r *IncidentRepo) Upsert(ctx context.Context, in domain.HostIncident, count int64) error {
	exePath, exeOnHost := exeColumns(in.ExePath, in.ExeOnHost)
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if exePath != nil {
		// One writer at a time for this name, so that the bound holds.
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended(concat_ws(chr(31),$1::text,$2::text,$3::text,$4::text),0))`,
			in.ProjectID, in.AgentID, in.TechniqueID, in.Comm); err != nil {
			return err
		}
		var paths int
		var known bool
		if err := tx.QueryRow(ctx, `
 SELECT count(*), COALESCE(bool_or(`+incidentPathKey("exe_path")+`=`+incidentPathKey("$5::text")+`),false) FROM host_incidents
  WHERE project_id=$1 AND agent_id=$2 AND technique_id=$3 AND comm=$4 AND status <> 'resolved' AND exe_path IS NOT NULL`,
			in.ProjectID, in.AgentID, in.TechniqueID, in.Comm, *exePath).Scan(&paths, &known); err != nil {
			return err
		}
		if !known && paths >= incidentMaxPaths {
			exePath, exeOnHost = nil, nil
		}
	}
	if _, err := tx.Exec(ctx, `
 INSERT INTO host_incidents(project_id,agent_id,technique_id,comm,tactic,severity,severity_name,event_count,sample_description,exe_path,exe_on_host)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
 ON CONFLICT(project_id,agent_id,technique_id,comm,(`+incidentPathKey("exe_path")+`)) WHERE status <> 'resolved'
 DO UPDATE SET event_count=host_incidents.event_count+EXCLUDED.event_count,
 last_seen_at=now(),updated_at=now(),severity=GREATEST(host_incidents.severity,EXCLUDED.severity),
 severity_name=CASE WHEN EXCLUDED.severity>host_incidents.severity THEN EXCLUDED.severity_name ELSE host_incidents.severity_name END,
 sample_description=CASE WHEN `+incidentTakesSample+` THEN EXCLUDED.sample_description ELSE host_incidents.sample_description END,
 exe_path=CASE WHEN `+incidentTakesSample+` THEN EXCLUDED.exe_path ELSE host_incidents.exe_path END,
 exe_on_host=CASE WHEN `+incidentTakesSample+` THEN EXCLUDED.exe_on_host ELSE host_incidents.exe_on_host END`,
		in.ProjectID, in.AgentID, in.TechniqueID, in.Comm, in.Tactic, in.Severity, in.SeverityName, count, in.SampleDesc, exePath, exeOnHost); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// ResolveStale resolves, as "auto", the open (not acknowledged) incidents with no event for
// IncidentStaleAfter in every project that has incident_auto_close on, and writes one audit entry
// without an actor for each. It returns how many it resolved. Instances that run it at the same
// time take different rows. A project that is being deleted is left out: the audit entries need its
// row, and the deletion waits for the incidents.
func (r *IncidentRepo) ResolveStale(ctx context.Context) (int64, error) {
	var total int64
	for {
		// The LATERAL walks host_incidents_project_status_seen once per project that asks for it.
		tag, err := r.pool.Exec(ctx, `
			WITH stale AS MATERIALIZED (
			  SELECT s.id FROM projects p
			  CROSS JOIN LATERAL (
			    SELECT h.id FROM host_incidents h
			     WHERE h.project_id = p.id AND h.status = 'open' AND h.last_seen_at < now() - $1::interval
			     LIMIT $2 FOR UPDATE SKIP LOCKED
			  ) s
			  WHERE p.incident_auto_close
			  LIMIT $2
			  FOR KEY SHARE OF p SKIP LOCKED
			), closed AS (
			  UPDATE host_incidents h SET status = 'resolved', resolved_at = now(), resolved_by = 'auto', updated_at = now()
			    FROM stale WHERE h.id = stale.id
			  RETURNING h.id, h.project_id
			)
			INSERT INTO agent_audit (project_id, action, target_type, target_id, metadata)
			SELECT project_id, $3, 'incident', id::text, '{"resolved_by":"auto"}'::jsonb FROM closed`,
			IncidentStaleAfter, incidentResolveBatch, AuditIncidentResolved)
		if err != nil {
			return total, err
		}
		total += tag.RowsAffected()
		if tag.RowsAffected() < incidentResolveBatch {
			return total, nil
		}
	}
}

// List returns incidents for a project, optionally filtered by status (empty =
// all), open-first then severity desc then most-recent, plus the total count.
func (r *IncidentRepo) List(ctx context.Context, projectID, status string, limit, offset int, hostIDs ...string) ([]domain.HostIncident, int, error) {
	hostID := ""
	if len(hostIDs) > 0 {
		hostID = hostIDs[0]
	}
	var total int
	if err := r.pool.QueryRow(ctx,
		`SELECT COUNT(*) FROM host_incidents WHERE project_id=$1 AND ($2='' OR status=$2 OR ($2='unresolved' AND status IN ('open','acknowledged'))) AND ($3='' OR EXISTS (SELECT 1 FROM agents a WHERE a.deleted_at IS NULL AND a.id::text=host_incidents.agent_id AND a.project_id=host_incidents.project_id AND a.host_id=NULLIF($3,'')::uuid))`,
		projectID, status, hostID).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := r.pool.Query(ctx, `
		SELECT id, project_id, agent_id, technique_id, tactic, comm, severity, severity_name,
		       status, event_count, first_seen_at, last_seen_at, acknowledged_at, acknowledged_by,
		       resolved_at, resolved_by, sample_description, COALESCE(exe_path,''), COALESCE(exe_on_host,false), created_at, updated_at,
		       COALESCE(behaviour,''), `+behaviourRefs+`
		  FROM host_incidents
		 WHERE project_id=$1 AND ($2='' OR status=$2 OR ($2='unresolved' AND status IN ('open','acknowledged'))) AND ($3='' OR EXISTS (SELECT 1 FROM agents a WHERE a.deleted_at IS NULL AND a.id::text=host_incidents.agent_id AND a.project_id=host_incidents.project_id AND a.host_id=NULLIF($3,'')::uuid))
		 ORDER BY (status='open') DESC, severity DESC, last_seen_at DESC
		 LIMIT $4 OFFSET $5`, projectID, status, hostID, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []domain.HostIncident{}
	for rows.Next() {
		var i domain.HostIncident
		var refs []byte
		if err := rows.Scan(&i.ID, &i.ProjectID, &i.AgentID, &i.TechniqueID, &i.Tactic, &i.Comm,
			&i.Severity, &i.SeverityName, &i.Status, &i.EventCount, &i.FirstSeenAt, &i.LastSeenAt,
			&i.AcknowledgedAt, &i.AcknowledgedBy, &i.ResolvedAt, &i.ResolvedBy, &i.SampleDesc,
			&i.ExePath, &i.ExeOnHost, &i.CreatedAt, &i.UpdatedAt, &i.Behaviour, &refs); err != nil {
			return nil, 0, err
		}
		if i.BehaviourEntries, err = scanBehaviourRefs(refs); err != nil {
			return nil, 0, err
		}
		out = append(out, i)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	return out, total, nil
}

// Stats computes the overview triage summary over incidents whose first_seen is
// within the window. MTTA/MTTR are over acked/resolved (non-auto) samples.
func (r *IncidentRepo) Stats(ctx context.Context, projectID string, since time.Time) (domain.IncidentStats, error) {
	s := domain.IncidentStats{OpenBySeverity: map[string]int{"critical": 0, "high": 0}}
	// Active-state counts (open/acknowledged) reflect CURRENT state and are not
	// time-windowed; an open incident is open regardless of when it started.
	// Only MTTA/MTTR below use the window. This keeps the "Open Incidents"
	// headline consistent with the (un-windowed) active-incident list.
	rows, err := r.pool.Query(ctx, `
		SELECT status, severity_name, count(*)
		  FROM host_incidents
		 WHERE project_id=$1 AND status <> 'resolved'
		 GROUP BY status, severity_name`, projectID)
	if err != nil {
		return s, err
	}
	for rows.Next() {
		var status, sevName string
		var n int
		if err := rows.Scan(&status, &sevName, &n); err != nil {
			rows.Close()
			return s, err
		}
		switch status {
		case "open":
			s.Open += n
			s.Unacknowledged += n
			if _, ok := s.OpenBySeverity[sevName]; ok {
				s.OpenBySeverity[sevName] += n
			}
		case "acknowledged":
			s.Acknowledged += n
			if _, ok := s.OpenBySeverity[sevName]; ok {
				s.OpenBySeverity[sevName] += n
			}
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return s, err
	}

	var mtta, mttr *float64
	if err := r.pool.QueryRow(ctx, `
		SELECT EXTRACT(EPOCH FROM avg(acknowledged_at - first_seen_at))
		  FROM host_incidents
		 WHERE project_id=$1 AND first_seen_at >= $2 AND acknowledged_at IS NOT NULL`,
		projectID, since).Scan(&mtta); err != nil {
		return s, err
	}
	if err := r.pool.QueryRow(ctx, `
		SELECT EXTRACT(EPOCH FROM avg(resolved_at - first_seen_at))
		  FROM host_incidents
		 WHERE project_id=$1 AND first_seen_at >= $2 AND resolved_at IS NOT NULL AND resolved_by <> 'auto'`,
		projectID, since).Scan(&mttr); err != nil {
		return s, err
	}
	if mtta != nil {
		v := int64(*mtta)
		s.MTTASeconds = &v
	}
	if mttr != nil {
		v := int64(*mttr)
		s.MTTRSeconds = &v
	}
	return s, nil
}

// Acknowledge sets an OPEN incident to acknowledged. Returns whether a row changed.
func (r *IncidentRepo) Acknowledge(ctx context.Context, projectID, id, userID string) (bool, error) {
	tag, err := r.pool.Exec(ctx, `
		UPDATE host_incidents
		   SET status='acknowledged', acknowledged_at=now(), acknowledged_by=$3, updated_at=now()
		 WHERE project_id=$1 AND id=$2 AND status='open'`, projectID, id, userID)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

// Resolve sets an incident (open or acknowledged) to resolved.
func (r *IncidentRepo) Resolve(ctx context.Context, projectID, id, userID string) (bool, error) {
	tag, err := r.pool.Exec(ctx, `
		UPDATE host_incidents
		   SET status='resolved', resolved_at=now(), resolved_by=$3, updated_at=now()
		 WHERE project_id=$1 AND id=$2 AND status <> 'resolved'`, projectID, id, userID)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

// Exists reports whether an incident id belongs to the project.
func (r *IncidentRepo) Exists(ctx context.Context, projectID, id string) (bool, error) {
	var n int
	err := r.pool.QueryRow(ctx,
		`SELECT count(*) FROM host_incidents WHERE project_id=$1 AND id=$2`, projectID, id).Scan(&n)
	return n > 0, err
}
