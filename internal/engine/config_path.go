package engine

import (
	"path"
	"regexp"
	"strings"
)

// MatchPathException returns the first PathExceptionConfig that governs a request known
// only by its raw request-target uri, with no proxy between the WAF and the host
// (RequestPathFor: the normalized path plus the decoded-but-unresolved one). Returns nil
// if no exception matches. Path parameters are stripped from every segment (e.g.
// /admin;jsessionid=1 matches as /admin), see cleanPathInterpretations.
func MatchPathException(uri string, exceptions []PathExceptionConfig) *PathExceptionConfig {
	if len(exceptions) == 0 {
		return nil
	}
	return firstMatchingPathException(RequestPathFor(uri), exceptions)
}

// firstMatchingPathException is the matching loop of MatchPathException: disabled exceptions are
// skipped. An exception that restricts access matches when ANY reading of the path matches; every
// other one only when ALL readings match and exemptions are allowed at all (RequestPath.NoExemption).
func firstMatchingPathException(rp RequestPath, exceptions []PathExceptionConfig) *PathExceptionConfig {
	if len(exceptions) == 0 {
		return nil
	}
	return firstMatchingPathExceptionOn(rp, pathExceptionReadings(rp), exceptions)
}

// firstMatchingPathExceptionOn is firstMatchingPathException on readings computed
// by the caller (pathExceptionReadings(rp)).
func firstMatchingPathExceptionOn(rp RequestPath, readings []pathReading, exceptions []PathExceptionConfig) *PathExceptionConfig {
	for i := range exceptions {
		exc := &exceptions[i]
		if exc.Disabled {
			continue
		}
		restricts := exc.restrictsAccess()
		if !restricts && rp.NoExemption {
			continue
		}
		matched := !restricts
		for _, r := range readings {
			hit := matchesPathException(r.path, r.folded, exc)
			if restricts && hit {
				matched = true
				break
			}
			if !restricts && !hit {
				matched = false
				break
			}
		}
		if matched {
			return exc
		}
	}
	return nil
}

// pathReading is one reading of the request path, cleaned for matching, with its
// lower-cased form for case-insensitive exceptions.
type pathReading struct{ path, folded string }

// pathExceptionReadings returns the distinct readings of rp that path exceptions match
// on: the servlet and literal readings of the forwarded path (cleanPathInterpretations)
// and, for a non-proxy request, the unresolved reading (unresolvedExceptionPath).
func pathExceptionReadings(rp RequestPath) []pathReading {
	servlet, literal := cleanPathInterpretations(rp.Forwarded)
	readings := make([]pathReading, 0, 3)
	add := func(p string) {
		for _, r := range readings {
			if r.path == p {
				return
			}
		}
		// ToLower does not allocate when the path has no upper-case letters.
		readings = append(readings, pathReading{path: p, folded: strings.ToLower(p)})
	}
	add(servlet)
	add(literal)
	if rp.Unresolved != "" {
		add(unresolvedExceptionPath(rp.Unresolved))
	}
	return readings
}

// unresolvedExceptionPath is the reading of a host that routes the decoded raw path
// without resolving dot segments: duplicate slashes collapsed, path parameters
// stripped from every segment and a trailing slash dropped, as path exceptions always
// did, but "." and ".." kept — they are what moves a request across an exception's
// prefix.
func unresolvedExceptionPath(p string) string {
	for strings.Contains(p, "//") {
		p = strings.ReplaceAll(p, "//", "/")
	}
	p = stripPathParams(p)
	if len(p) > 1 {
		p = strings.TrimRight(p, "/")
		if p == "" {
			p = "/"
		}
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return p
}

// restrictsAccess reports whether the exception only blocks, filters or limits
// requests: block or ip_rules, or — with no exempting or weakening setting beside
// them — rate_limit, login_protection or body_size_limit. Such an exception applies
// when ANY reading of the path matches (cleanPathInterpretations, RequestPath), so
// no ambiguous spelling reaches the protected resource around it or sheds its limit.
// Every other exception exempts or tunes (engine disable, overrides, tuning, field
// rules) and applies only when ALL readings match, so it is never wider than on any
// backend: a "..;" or ".." segment must not walk into or out of an exempted prefix.
func (e *PathExceptionConfig) restrictsAccess() bool {
	if e.Block != nil || e.IPRules != nil {
		return true
	}
	return e.hasLimits() && !e.exempts()
}

// hasLimits reports whether the exception carries a per-path limit: rate_limit,
// login_protection or body_size_limit.
func (e *PathExceptionConfig) hasLimits() bool {
	return e.RateLimit != nil || e.LoginProtection != nil || e.BodySizeLimit > 0
}

// exempts reports whether the exception disables, overrides or weakens inspection or
// rewrites the request for the engines (anything a wider match would turn into a
// bypass).
func (e *PathExceptionConfig) exempts() bool {
	return e.InspectionIsOff() || e.SemanticOverride != nil ||
		e.RuleOverride != nil || e.Tuning != nil || len(e.FieldRules) > 0
}

// cleanPathInterpretations returns the two readings of the forwarded path (see
// ForwardedPath) that the two families of backends route to, cleaned for matching.
// Both start from the forwarded path — the decoded path the upstream receives —
// never from the raw request-target, so no reading can name a resource the proxy
// did not forward to. They differ only when the path carries ';'.
//
//   - servlet: path parameters stripped from every segment before path.Clean, the
//     way Tomcat, Jetty and Spring route it, so "..;" resolves as "..". The proxy
//     re-quotes the path without escaping ';' or '/', so a servlet container that
//     splits parameters before decoding sees the same segments.
//   - literal: nginx, Express, PHP front controllers and most others keep "..;" as
//     a literal segment: the path is cleaned as-is, and only then are parameters
//     removed from segment names, so "/admin;jsessionid=1" still names /admin but a
//     "..;" segment stays in the path unresolved.
//
// path.Clean also drops what the forwarded path may still carry that a backend
// treats as the same resource: a trailing "/." or "/".
func cleanPathInterpretations(forwardedPath string) (servlet, literal string) {
	servlet = cleanRootedPath(stripPathParams(forwardedPath))
	if strings.IndexByte(forwardedPath, ';') < 0 {
		return servlet, servlet
	}
	return servlet, stripPathParams(cleanRootedPath(forwardedPath))
}

// cleanRootedPath is path.Clean for a request path: always rooted, "" is "/".
func cleanRootedPath(p string) string {
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return path.Clean(p)
}

// stripPathParams removes path parameters (RFC 3986 §3.3 ";name=value", e.g.
// ";jsessionid=…" or Spring matrix variables) from every segment: each ';' drops
// the rest of its segment up to the next '/'. Servlet containers route
// "/admin;x/panel" as /admin/panel, so matching must see the same segment names.
func stripPathParams(p string) string {
	if strings.IndexByte(p, ';') < 0 {
		return p
	}
	var b strings.Builder
	b.Grow(len(p))
	for i := 0; i < len(p); {
		if p[i] != ';' {
			b.WriteByte(p[i])
			i++
			continue
		}
		next := strings.IndexByte(p[i:], '/')
		if next < 0 {
			break // parameter runs to the end of the path
		}
		i += next
	}
	return b.String()
}

// matchesPathException checks whether a cleaned URI path matches a single exception rule.
// foldedPath is cleanPath lower-cased, used when the exception matches case-insensitively
// (see CaseInsensitiveMatch).
func matchesPathException(cleanPath, foldedPath string, exc *PathExceptionConfig) bool {
	return matchesPathExceptionFold(cleanPath, foldedPath, exc, exc.CaseInsensitiveMatch())
}

// matchesPathExceptionFold is matchesPathException with the case folding given by the
// caller: the exception's own (CaseInsensitiveMatch) or its limits' (limitCaseInsensitive).
func matchesPathExceptionFold(cleanPath, foldedPath string, exc *PathExceptionConfig, fold bool) bool {
	switch exc.Match {
	case "exact":
		if fold {
			return foldedPath == strings.ToLower(exc.Path)
		}
		return cleanPath == exc.Path
	case "regex":
		// Use the regex pre-compiled at load time when it was built with the same folding.
		if exc.compiledRegex != nil && exc.compiledRegexFold == fold {
			return exc.compiledRegex.MatchString(cleanPath)
		}
		if fold && exc.compiledFoldRegex != nil {
			return exc.compiledFoldRegex.MatchString(cleanPath)
		}
		// Fallback: compile on demand (should not normally reach here).
		re, err := regexp.Compile(pathExceptionRegexSource(exc.Path, fold))
		if err != nil {
			return false
		}
		return re.MatchString(cleanPath)
	default: // "prefix" is the default
		// Trim trailing slashes so "/uploads/" behaves like "/uploads".
		p := strings.TrimRight(exc.Path, "/")
		if p == "" {
			return true // "/" or empty matches everything
		}
		reqPath := cleanPath
		if fold {
			p, reqPath = strings.ToLower(p), foldedPath
		}
		// "/api/editor" matches "/api/editor" and "/api/editor/..." but NOT "/api/editorX"
		return reqPath == p || strings.HasPrefix(reqPath, p+"/")
	}
}
