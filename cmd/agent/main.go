package main

import (
	"context"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/hctty27/remote-commander/internal/agent"
)

func main() {
	hostname, _ := os.Hostname()
	interval := 15 * time.Second
	if raw := os.Getenv("AGENT_HEARTBEAT_INTERVAL"); raw != "" {
		parsed, err := time.ParseDuration(raw)
		if err != nil {
			log.Fatalf("invalid AGENT_HEARTBEAT_INTERVAL: %v", err)
		}
		interval = parsed
	}

	cfg := agent.Config{
		ServerURL:         os.Getenv("SERVER_URL"),
		DeviceID:          os.Getenv("DEVICE_ID"),
		DeviceName:        env("DEVICE_NAME", hostname),
		Token:             os.Getenv("AGENT_TOKEN"),
		HeartbeatInterval: interval,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := agent.Run(ctx, cfg, log.Printf); err != nil {
		log.Fatal(err)
	}
}

func env(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}
