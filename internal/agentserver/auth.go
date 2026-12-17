package agentserver

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"log"
	"sync"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

// BuildTLSConfig produces a tls.Config with ClientCAs = caPool and
// ClientAuth = RequireAndVerifyClientCert. server cert must be valid for
// the listening address.
func BuildTLSConfig(provider *CertProvider, caPool *x509.CertPool) *tls.Config {
	return &tls.Config{
		GetCertificate: provider.GetCertificate,
		ClientAuth:     tls.RequireAndVerifyClientCert,
		ClientCAs:      caPool,
		// TLS 1.3 floor: all agents are Go binaries (TLS 1.3 capable) on a
		// private VPN, so there is no legacy-client compatibility concern.
		MinVersion: tls.VersionTLS13,
		NextProtos: []string{"h2"},
	}
}

// CertProvider holds the current server TLS certificate and allows it to be
// swapped atomically at runtime (for auto-renew without gRPC server restart).
type CertProvider struct {
	mu   sync.RWMutex
	cert *tls.Certificate
}

// NewCertProvider creates a CertProvider with an initial certificate.
func NewCertProvider(cert tls.Certificate) *CertProvider {
	return &CertProvider{cert: &cert}
}

// Set atomically replaces the active certificate.
func (p *CertProvider) Set(cert tls.Certificate) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.cert = &cert
}

// GetCertificate implements the tls.Config.GetCertificate callback.
func (p *CertProvider) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.cert, nil
}

// authUnaryInterceptor / authStreamInterceptor extract project_id from the
// peer's TLS certificate fingerprint and inject it into ctx.
func (s *Server) authStreamInterceptor() grpc.StreamServerInterceptor {
	return func(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		ctx, err := s.authenticate(ss.Context())
		if err != nil {
			return err
		}
		return handler(srv, &authedServerStream{ServerStream: ss, ctx: ctx})
	}
}

type authedServerStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (s *authedServerStream) Context() context.Context { return s.ctx }

func (s *Server) authenticate(ctx context.Context) (context.Context, error) {
	p, ok := peer.FromContext(ctx)
	if !ok || p == nil {
		return nil, status.Error(codes.Unauthenticated, "no peer info")
	}
	tlsInfo, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok {
		return nil, status.Error(codes.Unauthenticated, "non-TLS connection")
	}
	if len(tlsInfo.State.PeerCertificates) == 0 {
		return nil, status.Error(codes.Unauthenticated, "client cert required")
	}
	cert := tlsInfo.State.PeerCertificates[0]
	sum := sha256.Sum256(cert.Raw)
	fp := hex.EncodeToString(sum[:])

	cred, err := s.lookupCredential(ctx, fp)
	if err != nil {
		log.Printf("[agentserver] stream rejected: client cert %s: %v", fp[:16], err)
		return nil, status.Error(codes.Unauthenticated, "unknown client certificate")
	}
	ctx = context.WithValue(ctx, ctxKeyProjectID, cred.ProjectID)
	ctx = context.WithValue(ctx, ctxKeyCredentialID, cred.ID)
	ctx = context.WithValue(ctx, ctxKeyFingerprint, fp)
	if cred.HostBound() {
		ctx = withBinding(ctx, credentialBinding{hostID: cred.HostID, kind: cred.AgentKind, name: cred.AgentName})
	}
	return ctx, nil
}

// projectIDFrom returns the project_id from a context populated by the
// auth interceptor, or "" if missing.
func projectIDFrom(ctx context.Context) string {
	v, _ := ctx.Value(ctxKeyProjectID).(string)
	return v
}

func credentialIDFrom(ctx context.Context) string {
	v, _ := ctx.Value(ctxKeyCredentialID).(string)
	return v
}
