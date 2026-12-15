-- Reverse 000129: remove the two systemd credential built-ins it added. The
-- flag a user can edit on the remaining rows is never written.

DELETE FROM trace_detection_rules WHERE built_in = true AND name IN (
  'Downgrade systemd unit credential mounts',
  'Downgrade systemd unit credential moves'
);
