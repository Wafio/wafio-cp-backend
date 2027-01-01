package agentserver

import (
	"context"
	"errors"

	"github.com/wafio/wafio-cp-backend/internal/adapter/repository"
	"github.com/wafio/wafio-cp-backend/internal/domain"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Host checks at Hello. Revoking a host used to only mark its row:
// Hello never looked at it for an agent it already knew (and ignored a
// host_key such an agent presented), so the host's agents reconnected and
// kept receiving desired state. Now an agent bound to a revoked host is
// refused and a presented host_key is always verified. A hostname proves
// nothing, so an agent that is only linked by it is not refused. A revoke or
// delete also revokes every credential enrolled for the host, so its machine
// cannot reconnect under another name; a project-wide credential is not tied to
// one machine and stays valid until it is revoked on the Credentials page.

// errHelloHostRevoked refuses an agent of a revoked host.
var errHelloHostRevoked = status.Error(codes.PermissionDenied, "host revoked")

// errHelloAgentLimit refuses registering one more agent in a full project.
var errHelloAgentLimit = status.Errorf(codes.ResourceExhausted,
	"agent limit reached: at most %d agents per project", repository.MaxAgentsPerProject)

// errHelloNameTaken refuses registering a name that belongs to another agent.
var errHelloNameTaken = status.Error(codes.PermissionDenied, "agent name is used by another agent of the project")

// registerErr maps an agent registration failure to its gRPC status.
func registerErr(what string, err error) error {
	if errors.Is(err, repository.ErrAgentLimit) {
		return errHelloAgentLimit
	}
	if errors.Is(err, domain.ErrEnrollAgentNameTaken) {
		return errHelloNameTaken
	}
	return status.Errorf(codes.Internal, "%s: %v", what, err)
}

// linkAgentByName groups an agent without a host with the host its hostname
// names (best effort). A host agent gets the rules and firewall commands of its
// host, so only the name that was given in the dashboard links one, not the
// hostname that other agents report.
func (s *Server) linkAgentByName(ctx context.Context, projectID, agentID, kind, hostname string) {
	if hostname == "" {
		return
	}
	hostID, err := s.Repo.Host.HostIDForHostname(ctx, projectID, hostname, kind == domain.AgentKindWAF)
	if err == nil && hostID != "" {
		_ = s.Repo.EBPF.LinkAgentToHost(ctx, projectID, agentID, hostID)
	}
}
