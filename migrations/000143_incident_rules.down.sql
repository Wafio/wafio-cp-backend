-- Removes the built-ins of 000143 and restores the two it changed. Custom rules are not touched.
DELETE FROM trace_detection_rules WHERE built_in = true AND name IN (
  'Downgrade tar service reads under /etc',
  'Downgrade PostgreSQL server TLS key reads');
UPDATE trace_detection_rules SET description = 'pg_isready health checks touch the account database through libwrap resolution. The read is bounded and expected.', conditions = '[{"field":"comm","op":"eq","value":"pg_isready"},{"field":"event_name","op":"eq","value":"openat"},{"field":"filename","op":"eq","value":"/etc/shadow"},{"field":"event_name","op":"eq","value":"openat"},{"field":"flags","op":"bit_none","value":579}]'::jsonb, updated_at = NOW() WHERE built_in AND name = 'Downgrade pg_isready shadow read';
UPDATE trace_detection_rules SET name = 'Downgrade verified Tencent Cloud security agent reads', updated_at = NOW() WHERE built_in AND name = 'Downgrade protected process reads under Tencent agent thread names';
