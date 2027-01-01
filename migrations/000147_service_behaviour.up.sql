-- 000147_service_behaviour
--
-- What each service of a host starts, writes and connects to, and the incidents for what a check reports
-- and for what is new. Projects that exist now only record until somebody turns the alerts on; new ones
-- start with them. The five checks are built-in rules, on or off for each host like the others; hosts
-- seeded after this migration get them from builtinRules. A rerun is safe.

SET lock_timeout = '5s';

ALTER TABLE projects ADD COLUMN IF NOT EXISTS behaviour_alerts BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE projects ALTER COLUMN behaviour_alerts SET DEFAULT true;

CREATE TABLE IF NOT EXISTS behaviour_services (
    project_id     UUID        NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    host_id        UUID        NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    service        TEXT        NOT NULL,
    kind           SMALLINT    NOT NULL DEFAULT 0,
    watched_since  TIMESTAMPTZ NOT NULL,
    -- Started too much while it was learned to have a list; the checks still look at it.
    unlisted       BOOLEAN     NOT NULL DEFAULT false,
    -- By the agent's time: the newest start of the service, and the first and newest of the last starts
    -- that learned new harmless programs without an incident: one a week or more after the start before
    -- it, and those that follow it closely.
    last_fresh_at  TIMESTAMPTZ,
    grace_began_at TIMESTAMPTZ,
    graced_at      TIMESTAMPTZ,
    -- To the day. A host whose list is nearly full removes a service not seen for 90 days, with its entries.
    seen_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (host_id, service)
);

CREATE TABLE IF NOT EXISTS behaviour_entries (
    id             UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id     UUID        NOT NULL,
    host_id        UUID        NOT NULL,
    service        TEXT        NOT NULL,
    question       TEXT        NOT NULL,
    target         TEXT        NOT NULL,
    state          TEXT        NOT NULL,
    first_seen_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    reported_at    TIMESTAMPTZ,
    UNIQUE (host_id, service, question, target),
    FOREIGN KEY (host_id, service) REFERENCES behaviour_services (host_id, service) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS behaviour_entries_project ON behaviour_entries (project_id);

-- A person's "accept as normal", for one host or, without one, for every host of the project.
CREATE TABLE IF NOT EXISTS behaviour_accepts (
    id          UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id  UUID        NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    host_id     UUID        REFERENCES hosts(id) ON DELETE CASCADE,
    service     TEXT        NOT NULL,
    question    TEXT        NOT NULL,
    target      TEXT        NOT NULL,
    accepted_by UUID        REFERENCES users(id) ON DELETE SET NULL,
    accepted_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS behaviour_accepts_key
    ON behaviour_accepts (project_id, service, question, target, COALESCE(host_id, '00000000-0000-0000-0000-000000000000'));

-- The incident: what kind of behaviour incident it is (one, group, overflow; empty for any other) and
-- the entries it reports.
ALTER TABLE host_incidents ADD COLUMN IF NOT EXISTS behaviour TEXT;
CREATE TABLE IF NOT EXISTS behaviour_incident_entries (
    incident_id UUID NOT NULL REFERENCES host_incidents(id) ON DELETE CASCADE,
    entry_id    UUID NOT NULL REFERENCES behaviour_entries(id) ON DELETE CASCADE,
    PRIMARY KEY (incident_id, entry_id)
);
CREATE INDEX IF NOT EXISTS behaviour_incident_entries_entry ON behaviour_incident_entries (entry_id);

INSERT INTO trace_detection_rules
  (project_id, host_id, name, description, built_in, action, conditions, severity_override, priority, tags)
SELECT s.project_id, s.host_id, r.name, r.description, true, 'escalate',
       jsonb_build_array(jsonb_build_object('field', 'behaviour', 'op', 'eq', 'value', r.value)),
       3, r.priority, ARRAY['behaviour']
FROM (SELECT DISTINCT project_id, host_id FROM trace_detection_rules WHERE built_in AND host_id IS NOT NULL) s
CROSS JOIN (VALUES
  ('Login service starts a program', 'sshd, as root and outside a login session, starts a program other than itself, the password check or a key command. Opens an incident; nothing is stopped.', 'login_service', -5),
  ('Web server or database starts a program', 'A web server, database, cache or name server starts a program other than its own. Opens an incident; nothing is stopped.', 'server_start', -4),
  ('PHP, Apache, PostgreSQL or mail starts a tool', 'A service that runs PHP, Apache, PostgreSQL or a mail server starts, as a user other than root, a downloader, a script runner, a program from a temporary folder or in memory, or a shell other than one /bin/sh -c; or one of its shells opens a connection. Opens an incident; nothing is stopped.', 'script_host', -3),
  ('Service starts a temporary file or a bare shell', 'A service starts a file from /tmp, /var/tmp or /dev/shm, a program held in memory, or a shell without a command, which takes its commands from a pipe, a socket or a keyboard. Opens an incident; nothing is stopped.', 'temporary_start', -2),
  ('Server or PHP service makes a file that runs again', 'A service with a web server, database, PHP or mail server writes, moves or links a file into cron, a systemd unit folder, ld.so.preload, profile.d, the SSH folder of root or sudoers.d. Opens an incident; nothing is stopped.', 'made_permanent', -1)
) AS r(name, description, value, priority)
WHERE NOT EXISTS (SELECT 1 FROM trace_detection_rules e WHERE e.project_id = s.project_id AND e.host_id = s.host_id AND e.name = r.name AND e.built_in);

RESET lock_timeout;
