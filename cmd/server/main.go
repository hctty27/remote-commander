package main

import (
	"context"
	"errors"
	"log"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/hctty27/remote-commander/internal/config"
	"github.com/hctty27/remote-commander/internal/server"
	"github.com/hctty27/remote-commander/internal/store"
)

func main() {
	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("configuration error: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	startupCtx, cancelStartup := context.WithTimeout(ctx, 30*time.Second)
	persistence, err := store.Open(startupCtx, cfg.DatabaseURL)
	if err != nil {
		cancelStartup()
		log.Fatalf("database connection failed: %v", err)
	}
	if err := persistence.Migrate(startupCtx); err != nil {
		cancelStartup()
		persistence.Close()
		log.Fatalf("database migration failed: %v", err)
	}
	if err := persistence.MarkAllDisconnected(startupCtx); err != nil {
		cancelStartup()
		persistence.Close()
		log.Fatalf("unable to reset stale device connection states: %v", err)
	}
	cancelStartup()
	defer persistence.Close()

	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	app := server.New(cfg, persistence)
	httpServer := &http.Server{
		Addr:              cfg.HTTPAddr,
		Handler:           app.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	serverErrors := make(chan error, 1)
	go func() {
		logger.Info("control plane listening", "addr", cfg.HTTPAddr, "public_url", cfg.PublicBaseURL)
		serverErrors <- httpServer.ListenAndServe()
	}()

	select {
	case err := <-serverErrors:
		if !errors.Is(err, http.ErrServerClosed) {
			logger.Error("HTTP server stopped", "error", err)
			os.Exit(1)
		}
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := httpServer.Shutdown(shutdownCtx); err != nil {
			logger.Error("graceful shutdown failed", "error", err)
			_ = httpServer.Close()
		}
	}
}
