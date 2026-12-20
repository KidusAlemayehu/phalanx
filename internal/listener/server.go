package listener

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/KidusAlemayehu/phalanx/internal/cert"
	"github.com/KidusAlemayehu/phalanx/internal/config"
	"github.com/KidusAlemayehu/phalanx/internal/router"
	"github.com/KidusAlemayehu/phalanx/internal/tunnel"
)

const (
	initialAcceptBackoff = 5 * time.Millisecond
	maxAcceptBackoff     = 1 * time.Second
	tcpKeepAlivePeriod   = 30 * time.Second
)

// Server accepts TLS connections, enforces concurrency limits, and drains gracefully on shutdown.
type Server struct {
	cfg      *config.Config
	router   *router.Router
	certMgr  *cert.Manager
	connSem  chan struct{}
	hsSem    chan struct{}
	dialer   net.Dialer
	mu       sync.Mutex
	listener net.Listener
	wg       sync.WaitGroup
	conns    sync.Map
	closing  atomic.Bool
}

// NewServer constructs a Server configured with limits, routing, and certificate management.
func NewServer(cfg *config.Config, r *router.Router, certMgr *cert.Manager) *Server {
	var connSem chan struct{}
	if cfg.Limits.MaxConnections > 0 {
		connSem = make(chan struct{}, cfg.Limits.MaxConnections)
	}
	var hsSem chan struct{}
	if cfg.Limits.MaxHandshakes > 0 {
		hsSem = make(chan struct{}, cfg.Limits.MaxHandshakes)
	}

	return &Server{
		cfg:     cfg,
		router:  r,
		certMgr: certMgr,
		connSem: connSem,
		hsSem:   hsSem,
		dialer: net.Dialer{
			Timeout:   cfg.Limits.DialTimeout,
			KeepAlive: tcpKeepAlivePeriod,
		},
	}
}

// Serve accepts connections on ln until ctx is cancelled or ln is closed.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	s.mu.Lock()
	s.listener = ln
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		if s.listener == ln {
			s.listener = nil
		}
		s.mu.Unlock()
	}()

	go func() {
		<-ctx.Done()
		s.closing.Store(true)
		_ = ln.Close()
	}()

	tlsCfg := s.certMgr.TLSConfig(func(normalizedSNI string) ([]string, bool) {
		route, ok := s.router.Lookup(normalizedSNI)
		if !ok {
			return nil, false
		}
		return route.Allow, true
	})

	var backoff time.Duration
	for {
		rawConn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) || s.closing.Load() || ctx.Err() != nil {
				return nil
			}
			if backoff == 0 {
				backoff = initialAcceptBackoff
			} else {
				backoff = min(backoff*2, maxAcceptBackoff)
			}
			log.Printf("accept error (retrying in %v): %v", backoff, err)
			timer := time.NewTimer(backoff)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil
			case <-timer.C:
			}
			continue
		}
		backoff = 0

		if s.connSem != nil {
			select {
			case s.connSem <- struct{}{}:
			default:
				log.Printf("connection limit reached (%d): dropping %s", cap(s.connSem), rawConn.RemoteAddr())
				_ = rawConn.Close()
				continue
			}
		}

		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			if s.connSem != nil {
				defer func() { <-s.connSem }()
			}
			s.handleConn(ctx, c, tlsCfg)
		}(rawConn)
	}
}

// Shutdown stops accepting new connections and waits up to ctx deadline for active streams to drain.
func (s *Server) Shutdown(ctx context.Context) error {
	s.closing.Store(true)
	s.mu.Lock()
	ln := s.listener
	s.mu.Unlock()

	if ln != nil {
		_ = ln.Close()
	}

	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()

	select {
	case <-done:
		return nil
	case <-ctx.Done():
		s.conns.Range(func(key, _ any) bool {
			if c, ok := key.(net.Conn); ok {
				_ = c.Close()
			}
			return true
		})
		<-done
		return fmt.Errorf("shutdown drain deadline exceeded: %w", ctx.Err())
	}
}

func (s *Server) handleConn(ctx context.Context, rawConn net.Conn, tlsCfg *tls.Config) {
	s.conns.Store(rawConn, struct{}{})
	defer func() {
		s.conns.Delete(rawConn)
		_ = rawConn.Close()
	}()

	if tcpConn, ok := rawConn.(*net.TCPConn); ok {
		_ = tcpConn.SetKeepAlive(true)
		_ = tcpConn.SetKeepAlivePeriod(tcpKeepAlivePeriod)
	}

	tlsConn := tls.Server(rawConn, tlsCfg)

	if s.hsSem != nil {
		select {
		case s.hsSem <- struct{}{}:
		case <-ctx.Done():
			return
		}
	}

	if s.cfg.Limits.HandshakeTimeout > 0 {
		_ = tlsConn.SetDeadline(time.Now().Add(s.cfg.Limits.HandshakeTimeout))
	}
	hsErr := tlsConn.HandshakeContext(ctx)
	if s.hsSem != nil {
		<-s.hsSem
	}
	if hsErr != nil {
		if !tunnel.IsExpectedCloseError(hsErr) {
			log.Printf("TLS handshake failed from %s: %v", rawConn.RemoteAddr(), hsErr)
		}
		return
	}

	if err := tlsConn.SetDeadline(time.Time{}); err != nil {
		log.Printf("failed to clear handshake deadline: %v", err)
		return
	}

	serverName := tlsConn.ConnectionState().ServerName
	route, ok := s.router.Lookup(serverName)
	if !ok {
		log.Printf("no backend route found for SNI %q", serverName)
		return
	}

	backendConn, selected, err := s.dialRoute(ctx, route)
	if err != nil {
		log.Printf("failed to reach any backend for SNI %q: %v", serverName, err)
		return
	}
	defer backendConn.Close()

	s.conns.Store(backendConn, struct{}{})
	defer s.conns.Delete(backendConn)

	clientErr, backendErr := tunnel.Splice(tlsConn, backendConn, s.cfg.Limits.IdleTimeout)
	if backendErr != nil {
		log.Printf("stream to backend (%s) error: %v", selected.Addr, backendErr)
	}
	if clientErr != nil {
		log.Printf("stream to client (%s) error: %v", rawConn.RemoteAddr(), clientErr)
	}
}

func (s *Server) dialRoute(ctx context.Context, route *router.Route) (net.Conn, *router.Endpoint, error) {
	candidates := route.SelectOrder(time.Now())
	if len(candidates) == 0 {
		return nil, nil, fmt.Errorf("route %q has no configured endpoints", route.SNI)
	}

	var lastErr error
	for _, ep := range candidates {
		conn, err := s.dialer.DialContext(ctx, "tcp", ep.Addr)
		if err == nil {
			ep.MarkSuccess()
			return conn, ep, nil
		}
		ep.MarkFailure(time.Now(), 0, 0)
		lastErr = err
	}
	return nil, nil, lastErr
}
