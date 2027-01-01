package agentserver

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"time"

	agentv1 "github.com/wafio/wafio-cp-backend/shared/agentpb"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
)

// ListenAndServe binds to addr with the supplied TLS config and serves
// the AgentControl service until ctx is canceled.
func (s *Server) ListenAndServe(ctx context.Context, addr string, tlsCfg *tls.Config) error {
	gs := s.newGRPCServer(tlsCfg)
	agentv1.RegisterAgentControlServer(gs, s)

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("agentserver listen %s: %w", addr, err)
	}
	log.Printf("agent gRPC mTLS listening on %s", addr)
	return s.serve(ctx, gs, ln)
}

func (s *Server) newGRPCServer(tlsCfg *tls.Config) *grpc.Server {
	return grpc.NewServer(
		grpc.Creds(newLimitedHandshakes(credentials.NewTLS(tlsCfg))),
		grpc.ConnectionTimeout(handshakeTime),
		grpc.ForceServerCodecV2(newExactCodec()),
		// Recovery first so it also covers auth.
		grpc.ChainStreamInterceptor(recoveryStreamInterceptor(), s.authStreamInterceptor()),
		grpc.ChainUnaryInterceptor(recoveryUnaryInterceptor()),
		// 8 MB after decompression (grpc-go applies it to the decompressed
		// size): host telemetry batches and rule hit-count lists.
		grpc.MaxRecvMsgSize(8<<20),
		// An agent needs its Stream plus a few downloads per connection;
		// more streams only multiply what one connection can hold
		// (receive budget).
		grpc.MaxConcurrentStreams(16),
		// Backstop for credential revocation: every connection is
		// re-authenticated at least once a day.
		grpc.KeepaliveParams(keepalive.ServerParameters{
			MaxConnectionAge:      grpcMaxConnectionAge,
			MaxConnectionAgeGrace: grpcMaxConnectionAgeGrace,
			// Ping an agent that has gone quiet, and drop the
			// connection if it does not answer, so a dead path (NAT or LB
			// timeout, host gone) does not hold a stream slot forever.
			Time:    grpcServerKeepaliveTime,
			Timeout: grpcServerKeepaliveTimeout,
		}),
		// Agents ping every 30 s (shared/agentcore/grpc_reconnect.go); allow
		// that with margin, and close a client pinging far faster.
		grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{
			MinTime:             grpcKeepaliveMinClientPing,
			PermitWithoutStream: true,
		}),
	)
}

// Serve is ListenAndServe on an existing listener (tests bind port 0).
func (s *Server) Serve(ctx context.Context, ln net.Listener, tlsCfg *tls.Config) error {
	gs := s.newGRPCServer(tlsCfg)
	agentv1.RegisterAgentControlServer(gs, s)
	return s.serve(ctx, gs, ln)
}

func (s *Server) serve(ctx context.Context, gs *grpc.Server, ln net.Listener) error {
	stopped := make(chan struct{})
	go func() {
		defer recoverPanic("grpc-graceful-stop")
		defer close(stopped)
		<-ctx.Done()
		stopGRPC(gs, s.gracefulStopWait())
	}()
	s.serving.Store(true)
	err := gs.Serve(ln)
	s.serving.Store(false)
	if ctx.Err() != nil {
		// Serve returns as soon as the listener closes; wait until the open
		// streams are gone too, so the caller can drain the writers behind
		// them.
		<-stopped
	}
	if err != nil && !errors.Is(err, grpc.ErrServerStopped) {
		return err
	}
	return nil
}

// defaultGracefulStopWait bounds GracefulStop. Agent streams are long-lived
// and never finish on their own, so an unbounded GracefulStop waited forever
// while shutdown closed the writers and the pool underneath them.
const defaultGracefulStopWait = 10 * time.Second

// gRPC keepalive.
const (
	grpcServerKeepaliveTime    = 60 * time.Second
	grpcServerKeepaliveTimeout = 20 * time.Second
	grpcKeepaliveMinClientPing = 15 * time.Second
)

func (s *Server) gracefulStopWait() time.Duration {
	if s != nil && s.GracefulStopWait > 0 {
		return s.GracefulStopWait
	}
	return defaultGracefulStopWait
}

// stopGRPC tries GracefulStop for up to wait, then forces Stop.
func stopGRPC(gs *grpc.Server, wait time.Duration) {
	done := make(chan struct{})
	go func() {
		gs.GracefulStop()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(wait):
		log.Printf("agent gRPC: graceful stop exceeded %v, closing remaining streams", wait)
		gs.Stop()
		<-done
	}
}
