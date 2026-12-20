package proxy

import (
	"context"
	"fmt"
	"net"

	"github.com/KidusAlemayehu/phalanx/internal/cert"
	"github.com/KidusAlemayehu/phalanx/internal/config"
	"github.com/KidusAlemayehu/phalanx/internal/listener"
	"github.com/KidusAlemayehu/phalanx/internal/router"
)

// Start runs the proxy using cfg until ctx is cancelled or the listener closes.
func Start(cfg *config.Config) error {
	return Serve(context.Background(), cfg)
}

// Serve binds cfg.ListenAddr and serves connections until ctx is cancelled, then drains gracefully.
func Serve(ctx context.Context, cfg *config.Config) error {
	certMgr, err := cert.NewManager(cfg.TLS)
	if err != nil {
		return fmt.Errorf("initialize certificate manager: %w", err)
	}

	r := router.NewRouter(cfg.EffectiveRoutes())
	srv := listener.NewServer(cfg, r, certMgr)

	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", cfg.ListenAddr, err)
	}

	serveErr := srv.Serve(ctx, ln)

	shutdownCtx, cancel := context.WithTimeout(context.Background(), cfg.Limits.DrainTimeout)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil && serveErr == nil {
		return err
	}
	return serveErr
}
