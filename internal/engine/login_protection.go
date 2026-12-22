package engine

// LoginProtectionScope is the rate-limit scope of a path exception's login
// protection buckets: the project and the exception's configured path
// pattern. The WAF agent counts attempts under it (with "\x00f", "\x00ip",
// "\x00ua" or "\x00u" appended per bucket type) and the control plane's
// unblock clears it, so every spelling of the path, query string, case,
// escapes, dot segments, path parameters: shares one bucket. The key
// is bounded by the configuration, never by the request.
func LoginProtectionScope(projectID, pattern string) string {
	return "login:" + projectID + ":" + pattern
}
