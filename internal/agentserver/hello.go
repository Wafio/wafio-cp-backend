package agentserver

import (
	"context"
	"errors"
	"log"
	"slices"
	"strings"
	"time"

	"github.com/wafio/wafio-cp-backend/internal/adapter/repository"
	"github.com/wafio/wafio-cp-backend/internal/validate"
	agentv1 "github.com/wafio/wafio-cp-backend/shared/agentpb"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// validateHello rejects any agent whose Hello credentials don't pass all of:
//
//  0. a credential enrolled with a host key (host-bound, migration 000108)
//     is held to its one agent on its one host instead
//     (validateBoundHello); the rules below are for project-wide
//     credentials.
//  1. agent_name (mandatory) - an agent already registered in this project
//     reconnects under its row; an unknown name is registered automatically
//     (both kinds; the install scripts rely on it), at most
//     repository.MaxAgentsPerProject agents per project (ResourceExhausted
//     past it). A name that is enrolled on a host belongs to that agent and
//     is not registered again, and a WAF agent does not get the name of a
//     host agent (PermissionDenied).
//  2. host_key (optional for both kinds) - when non-empty, must verify
//     against the hosts table (a revoked host's key does not) and the host's
//     project_id must match, for a known agent too (it used to be
//     ignored for a known host agent). Providing it binds the agent to that
//     host row; omitting it registers an unattached agent instead.
//  3. host - an agent bound to a revoked host is refused with
//     PermissionDenied "host revoked".
//
// Returns (agentKind, agentID, hostID, err). hostID is the host the agent is
// bound to, "" for one that is only linked to a host by its hostname. agentID
// is only non-empty for host agents. WAF agents resolve their agentID lazily
// via resolveAgentID.
func (s *Server) validateHello(ctx context.Context, projectID string, hello *agentv1.Hello) (agentKind, agentID, hostID string, err error) {
	if s == nil || s.Repo == nil {
		return "", "", "", status.Error(codes.Internal, "server not initialized")
	}
	// A credential enrolled with a host key speaks for one agent on one
	// host only (hello_enrolled.go).
	if b, ok := bindingFrom(ctx); ok {
		return s.validateBoundHello(ctx, projectID, hello, b)
	}

	keyCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	name, err := helloAgentName(hello)
	if err != nil {
		return "", "", "", err
	}
	hostKey := strings.TrimSpace(hello.GetHostKey())
	hostname := hello.GetHostname()

	var keyHostID string
	if hostKey != "" {
		host, verr := s.verifyHostKey(keyCtx, projectID, hostKey)
		if verr != nil {
			return "", "", "", verr
		}
		keyHostID = host.ID
	}

	for retry := false; ; retry = true {
		// Determine agent kind by looking up the name in the agents table.
		existingID, existingKind, lerr := s.Repo.EBPF.LookupAgentByName(keyCtx, projectID, name, keyHostID)
		if lerr != nil {
			log.Printf("[agentserver] agent lookup failed project=%s: %v", projectID, lerr)
			return "", "", "", status.Error(codes.Unavailable, "agent lookup unavailable; retry")
		}

		// kind='waf' (or legacy rows with no kind) is a WAF agent; kind='ebpf'
		// and kind='host' are both host/eBPF agents ('host' is the
		// post-migration 000031 name for what was 'ebpf'). The existing row is
		// reused, never re-upserted. A WAF agent is no agent of a name that
		// only a host agent has: registering it says so (errHelloNameTaken).
		wafOfHostName := existingKind != "waf" && strings.TrimSpace(hello.GetAgentKind()) == "waf"
		if existingID != "" && !wafOfHostName && (existingKind == "waf" || existingKind == "ebpf" || existingKind == "host") {
			return s.knownAgentHello(keyCtx, projectID, name, existingID, existingKind, keyHostID, hostname)
		}
		agentKind, agentID, hostID, err = s.newAgentHello(keyCtx, projectID, name, hello, hostKey, hostname)
		// Another stream of the agent may have registered the name since the lookup.
		if retry || !errors.Is(err, errHelloNameTaken) {
			return agentKind, agentID, hostID, err
		}
	}
}

// boundHello cuts the texts of a Hello that are kept while the stream is open. The features are a new list: a shorter view
// of the old one keeps all of it.
func boundHello(hello *agentv1.Hello) {
	hello.Hostname, hello.AgentVersion = clipBytes(hello.Hostname, 255), clipBytes(hello.AgentVersion, 64)
	features := slices.DeleteFunc(hello.Features[:min(len(hello.Features), 128)], func(f string) bool { return len(f) > 64 })
	hello.Features = slices.Clone(features)
}

// helloAgentName is the name an agent registers under.
func helloAgentName(hello *agentv1.Hello) (string, error) {
	name := strings.TrimSpace(hello.GetAgentName())
	if name == "" {
		// Fallback: use hostname@ebpf if the agent didn't supply a name.
		// This only works for eBPF agents that provide a host_key.
		name = hello.GetHostname() + "@ebpf"
	}
	// An unknown name is registered and then shown in the dashboard
	// (and by anything printing agent names): no control, format or bidi
	// characters, at most agents.name's 255.
	if len(name) > 255 || !validate.PlainText(name) {
		return "", status.Error(codes.InvalidArgument, "agent_name must be at most 255 characters without control, formatting or bidi characters")
	}
	return name, nil
}

// verifyHostKey checks a presented host_key: valid, not revoked (a
// revoked host's key does not verify) and of this project.
func (s *Server) verifyHostKey(ctx context.Context, projectID, hostKey string) (*repository.Host, error) {
	host, herr := s.Repo.Host.VerifyKey(ctx, hostKey)
	if errors.Is(herr, repository.ErrHostKeyInvalid) {
		return nil, status.Error(codes.PermissionDenied, "invalid host_key")
	}
	if herr != nil {
		// A database error or no verification slot before the Hello
		// deadline says nothing about the key: the agent retries
		// (a WAF agent exits on PermissionDenied at start).
		log.Printf("[agentserver] host_key check failed project=%s: %v", projectID, herr)
		return nil, status.Error(codes.Unavailable, "host_key check unavailable; retry")
	}
	if host.ProjectID != projectID {
		return nil, status.Error(codes.PermissionDenied, "host_key not valid for this project")
	}
	return host, nil
}

// knownAgentHello admits an agent that already has a row in the project. keyHostID is the host
// whose key it presented, "" for none.
func (s *Server) knownAgentHello(ctx context.Context, projectID, name, existingID, existingKind, keyHostID, hostname string) (agentKind, agentID, hostID string, err error) {
	kind := "host"
	if existingKind == "waf" {
		kind = "waf"
	}
	boundHost := keyHostID
	if keyHostID != "" {
		// Before the Welcome: a revoke must find the agent bound, also when it
		// leaves the key out from now on.
		if serr := s.Repo.EBPF.SetAgentHostID(ctx, projectID, existingID, keyHostID); serr != nil {
			log.Printf("[agentserver] agent not bound to its host project=%s agent=%s: %v", projectID, existingID, serr)
			return "", "", "", status.Error(codes.Unavailable, "agent host unavailable; retry")
		}
	} else {
		// A lookup error lets the agent in: a database blip must not refuse the
		// fleet, and the stream's periodic re-check catches up.
		linked, bound, lerr := s.Repo.EBPF.AgentHost(ctx, existingID)
		if lerr != nil {
			log.Printf("[agentserver] hello host check failed project=%s agent=%s: %v (admitted)", projectID, existingID, lerr)
		}
		// Not known (nil) counts as bound here: it was linked before that was
		// recorded, and a revoke since then has made it false.
		if bound == nil || *bound {
			if !s.hostStillActive(ctx, projectID, linked) {
				return "", "", "", errHelloHostRevoked
			}
		}
		if bound == nil && linked != "" {
			// Both agents send a configured host key in every Hello, so this one has none.
			if merr := s.Repo.EBPF.MarkAgentLinked(ctx, projectID, existingID, name); merr != nil {
				log.Printf("[agentserver] agent link not recorded project=%s agent=%s: %v", projectID, existingID, merr)
			}
		}
		if bound != nil && *bound {
			boundHost = linked
		}
		if linked == "" && lerr == nil {
			go func() { //nolint:gosec // G118: best-effort link must outlive the Hello request context
				defer recoverPanic("link-agent-host")
				lCtx, lCancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer lCancel()
				s.linkAgentByName(lCtx, projectID, existingID, kind, hostname)
			}()
		}
	}
	if kind == "waf" {
		return "waf", "", boundHost, nil
	}
	return "host", existingID, boundHost, nil
}

// newAgentHello registers an agent that is not in the database yet, using the kind hint from
// Hello. host_key is optional: mTLS already proves project membership. With one, the agent is
// bound to that host row (the host detail page and host-level telemetry); without, it registers
// as an unattached agent scoped to the project.
func (s *Server) newAgentHello(ctx context.Context, projectID, name string, hello *agentv1.Hello, hostKey, hostname string) (agentKind, agentID, hostID string, err error) {
	// WAF agents self-identify by sending agent_kind="waf" in Hello.
	// Host/eBPF agents send "host" or "ebpf" (or omit the field entirely).
	hintKind := strings.TrimSpace(hello.GetAgentKind())
	if hintKind != "waf" && hintKind != "host" && hintKind != "ebpf" {
		hintKind = "host" // default: treat unknown as host
	}
	if hintKind == "ebpf" {
		hintKind = "host" // normalise legacy name
	}

	var aid, boundHost string
	if hostKey != "" {
		// With host_key: verify and bind to the host row.
		host, verr := s.verifyHostKey(ctx, projectID, hostKey)
		if verr != nil {
			return "", "", "", verr
		}
		var uerr error
		aid, uerr = s.Repo.EBPF.UpsertAgentForHost(ctx, host.ID, host.UserID, host.ProjectID, hintKind, name)
		if uerr != nil {
			return "", "", "", registerErr("upsert agent", uerr)
		}
		boundHost = host.ID
	} else {
		var uerr error
		aid, uerr = s.Repo.EBPF.UpsertUnattachedAgent(ctx, projectID, name, hintKind)
		if uerr != nil {
			return "", "", "", registerErr("register agent", uerr)
		}
		s.linkAgentByName(ctx, projectID, aid, hintKind, hostname)
	}
	if hintKind == "waf" {
		s.cacheAgentID(projectID, name, aid)
		return "waf", "", boundHost, nil
	}
	return "host", aid, boundHost, nil
}

// cacheAgentID remembers the row of a WAF agent for resolveAgentID.
func (s *Server) cacheAgentID(projectID, name, agentID string) {
	s.agentIDMu.Lock()
	s.agentIDCache[projectID+"|"+name] = agentID
	s.agentIDMu.Unlock()
}
