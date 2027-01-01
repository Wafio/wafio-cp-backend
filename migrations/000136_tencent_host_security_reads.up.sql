-- 000136_tencent_host_security_reads (runtime-security noise)
--
-- Tencent Cloud machines run the provider's host security agent (YDService) by default. It reads
-- /etc/shadow and /proc/<pid>/environ for its checks, and each of those opened a CRITICAL or HIGH
-- incident.
--
-- One new built-in (priority 0, so it runs before the rules that raise a read of a credential file,
-- which start at 33): reads by the thread names YDService, ParseLoop, FileMonLoop and PollLoop are
-- kept at LOW and tagged, only for a root process of the host agent's verified set (exe_verified)
-- under one of those names. The flag a user can edit on a built-in is never
-- written; new rows take the column default (on). Custom rules are not touched. Hosts seeded after
-- this migration get the same rule from builtinRules (trace_rules_builtin.go).

INSERT INTO trace_detection_rules
  (project_id, host_id, name, description, built_in, action, conditions, severity_override, priority, tags)
SELECT s.project_id, s.host_id, 'Downgrade verified Tencent Cloud security agent reads', 'Tencent Cloud''s host security agent (YDService), which its machines run by default, reads credential files and process environments for its checks. Kept at LOW and tagged, only for reads by a root process in the agent''s verified set, under one of the thread names YDService, ParseLoop, FileMonLoop and PollLoop. A write, an unverified or non-root process and any other name keep their severity.', true, 'downgrade', '[{"field":"comm","op":"in","value":["YDService","ParseLoop","FileMonLoop","PollLoop"]},{"field":"uid","op":"eq","value":0},{"field":"exe_verified","op":"eq","value":true},{"field":"event_name","op":"eq","value":"openat"},{"field":"flags","op":"bit_none","value":579}]'::jsonb, 1, 0, ARRAY(SELECT jsonb_array_elements_text('["tencent-cloud","security-agent","expected"]'::jsonb))
FROM (SELECT DISTINCT project_id, host_id FROM trace_detection_rules WHERE built_in AND host_id IS NOT NULL) s
WHERE NOT EXISTS (SELECT 1 FROM trace_detection_rules r WHERE r.project_id = s.project_id AND r.host_id = s.host_id AND r.name = 'Downgrade verified Tencent Cloud security agent reads' AND r.built_in);
