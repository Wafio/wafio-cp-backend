-- Removes the built-in of 000136. Custom rules are not touched.
DELETE FROM trace_detection_rules WHERE built_in = true AND name = 'Downgrade verified Tencent Cloud security agent reads';
