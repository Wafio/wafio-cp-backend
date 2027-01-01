-- Removes the built-ins of 000142. Other rules are not touched.
DELETE FROM trace_detection_rules WHERE built_in = true AND name IN (
  'Downgrade PostgreSQL client account reads by root',
  'Downgrade refused PostgreSQL client account reads',
  'Downgrade process viewer thread environment reads');
