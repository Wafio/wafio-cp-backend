-- 000129_systemd_credential_mounts (runtime-security noise)
--
-- systemd sets up the credentials of a unit with LoadCredential or
-- ImportCredential in a grandchild of PID 1 named "(sd-mkdcreds)": it mounts a
-- tmpfs (ramfs where tmpfs is missing) on a descriptor, so the target shows as
-- /proc/self/fd/N, changes its propagation, and moves the store it prepared on
-- /dev/shm into place (MS_MOVE). systemd-tmpfiles-clean does it every day on
-- Ubuntu 24.04, and each run opened a HIGH "Privilege Escalation" incident. The
-- unit sandbox rule of 000111 does not match: the parent is the unit's own
-- forked child, not PID 1.
--
-- Two new built-ins (priorities 78 and 79): those mounts are kept at MEDIUM and tagged
-- unverified-identity (names and lineage are set by the processes, so never
-- lower and never a suppress), only for root on the host, that name, a
-- parenthesised parent and a systemd grandparent; the first for a tmpfs, a
-- ramfs or no source, the second for a move from /dev/shm. The flag a user can edit on a built-in is never written; new rows
-- take the column default (on). Custom rules are not touched. Hosts seeded
-- after this migration get the same rules from builtinRules
-- (trace_rules_builtin.go).

INSERT INTO trace_detection_rules
  (project_id, host_id, name, description, built_in, action, conditions, severity_override, priority, tags)
SELECT s.project_id, s.host_id, 'Downgrade systemd unit credential mounts', 'systemd sets up a unit''s credentials (LoadCredential, ImportCredential) in a grandchild it names "(sd-mkdcreds)": a tmpfs or ramfs mounted on a descriptor (/proc/self/fd/N) and a propagation change on it. systemd-tmpfiles-clean does this every day. Kept at MEDIUM and tagged, only for root on the host, that name, a parenthesised parent and a systemd grandparent.', true, 'downgrade', '[{"field":"event_name","op":"eq","value":"mount"},{"field":"comm","op":"eq","value":"(sd-mkdcreds)"},{"field":"parent_comm","op":"glob","value":"(*)"},{"field":"grandparent_comm","op":"eq","value":"systemd"},{"field":"filename","op":"in","value":["","tmpfs","ramfs"]},{"field":"uid","op":"eq","value":0},{"field":"is_container","op":"eq","value":false}]'::jsonb, 2, 78, ARRAY(SELECT jsonb_array_elements_text('["systemd","credentials","unverified-identity","expected"]'::jsonb))
FROM (SELECT DISTINCT project_id, host_id FROM trace_detection_rules WHERE built_in AND host_id IS NOT NULL) s
WHERE NOT EXISTS (SELECT 1 FROM trace_detection_rules r WHERE r.project_id = s.project_id AND r.host_id = s.host_id AND r.name = 'Downgrade systemd unit credential mounts' AND r.built_in);
INSERT INTO trace_detection_rules
  (project_id, host_id, name, description, built_in, action, conditions, severity_override, priority, tags)
SELECT s.project_id, s.host_id, 'Downgrade systemd unit credential moves', 'systemd prepares a unit''s credentials on /dev/shm in a mount namespace of their own, then a grandchild it names "(sd-mkdcreds)" moves that mount into place (MS_MOVE onto /proc/self/fd/N). Kept at MEDIUM and tagged, only for root on the host, that name, a parenthesised parent, a systemd grandparent, a move and the source /dev/shm.', true, 'downgrade', '[{"field":"event_name","op":"eq","value":"mount"},{"field":"comm","op":"eq","value":"(sd-mkdcreds)"},{"field":"parent_comm","op":"glob","value":"(*)"},{"field":"grandparent_comm","op":"eq","value":"systemd"},{"field":"filename","op":"eq","value":"/dev/shm"},{"field":"flags","op":"bit_and","value":8192},{"field":"uid","op":"eq","value":0},{"field":"is_container","op":"eq","value":false}]'::jsonb, 2, 79, ARRAY(SELECT jsonb_array_elements_text('["systemd","credentials","unverified-identity","expected"]'::jsonb))
FROM (SELECT DISTINCT project_id, host_id FROM trace_detection_rules WHERE built_in AND host_id IS NOT NULL) s
WHERE NOT EXISTS (SELECT 1 FROM trace_detection_rules r WHERE r.project_id = s.project_id AND r.host_id = s.host_id AND r.name = 'Downgrade systemd unit credential moves' AND r.built_in);
