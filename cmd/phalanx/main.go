package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/KidusAlemayehu/phalanx/internal/cert"
	"github.com/KidusAlemayehu/phalanx/internal/config"
	"github.com/KidusAlemayehu/phalanx/internal/listener"
	"github.com/KidusAlemayehu/phalanx/internal/router"
)

var (
	version = "dev"
	commit  = "none"
)

//var exitFunc = os.Exit

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	fs := flag.NewFlagSet("phalanx", flag.ContinueOnError)
	configFilePath := fs.String("conf", config.DEFAULT_CONFIG_FILE_PATH, "Path to proxy config file")
	showVersion := fs.Bool("version", false, "Print version information and exit")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	if *showVersion {
		fmt.Printf("phalanx %s (commit %s)\n", version, commit)
		return 0
	}

	cfg, err := config.LoadConfig(*configFilePath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %s\n", err)
		return 1
	}

	certMgr, err := cert.NewManager(cfg.TLS)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %s\n", err)
		return 1
	}

	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: listen on %s: %s\n", cfg.ListenAddr, err)
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	reloadCh := make(chan struct{}, 1)
	sighupCh := make(chan os.Signal, 1)
	signal.Notify(sighupCh, syscall.SIGHUP)
	defer signal.Stop(sighupCh)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-sighupCh:
				select {
				case reloadCh <- struct{}{}:
				default:
				}
			}
		}
	}()

	go certMgr.Watch(ctx, 30*time.Second, reloadCh)

	r := router.NewRouter(cfg.EffectiveRoutes())
	srv := listener.NewServer(cfg, r, certMgr)

	log.Printf("phalanx %s listening on %s", version, ln.Addr())

	serveErr := srv.Serve(ctx, ln)

	shutdownCtx, cancel := context.WithTimeout(context.Background(), cfg.Limits.DrainTimeout)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		log.Printf("shutdown error: %v", err)
		return 1
	}
	if serveErr != nil {
		log.Printf("server error: %v", serveErr)
		return 1
	}
	return 0
}
