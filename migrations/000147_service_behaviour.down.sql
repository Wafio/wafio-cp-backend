-- Removes the lists, the accepts, the five checks and the switch. The incidents stay, as ordinary ones.
SET lock_timeout = '5s';

DELETE FROM trace_detection_rules WHERE built_in = true AND name IN (
  'Login service starts a program',
  'Web server or database starts a program',
  'PHP, Apache, PostgreSQL or mail starts a tool',
  'Service starts a temporary file or a bare shell',
  'Server or PHP service makes a file that runs again');
DROP TABLE IF EXISTS behaviour_incident_entries;
ALTER TABLE host_incidents DROP COLUMN IF EXISTS behaviour;
DROP TABLE IF EXISTS behaviour_accepts;
DROP TABLE IF EXISTS behaviour_entries;
DROP TABLE IF EXISTS behaviour_services;
ALTER TABLE projects DROP COLUMN IF EXISTS behaviour_alerts;

RESET lock_timeout;
