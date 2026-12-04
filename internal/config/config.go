package config

import (
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"
)

type Config struct {
	Environment           string
	HTTPAddr              string
	PublicBaseURL         string
	MCPAccessToken        string
	AgentBootstrapToken   string
	AgentHeartbeatInterval time.Duration
}

func Load() (Config, error) {
	cfg := Config{
		Environment:            env("APP_ENV", "development"),
		HTTPAddr:               env("HTTP_ADDR", ":8080"),
		PublicBaseURL:          env("PUBLIC_BASE_URL", "http://localhost:8080"),
		MCPAccessToken:         strings.TrimSpace(os.Getenv("MCP_ACCESS_TOKEN")),
		AgentBootstrapToken:    strings.TrimSpace(os.Getenv("AGENT_BOOTSTRAP_TOKEN")),
		AgentHeartbeatInterval: 15 * time.Second,
	}

	if raw := strings.TrimSpace(os.Getenv("AGENT_HEARTBEAT_INTERVAL")); raw != "" {
		interval, err := time.ParseDuration(raw)
		if err != nil {
			return Config{}, fmt.Errorf("parse AGENT_HEARTBEAT_INTERVAL: %w", err)
		}
		cfg.AgentHeartbeatInterval = interval
	}

	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func (c Config) Validate() error {
	if strings.TrimSpace(c.HTTPAddr) == "" {
		return fmt.Errorf("HTTP_ADDR must not be empty")
	}
	if len(c.MCPAccessToken) < 32 {
		return fmt.Errorf("MCP_ACCESS_TOKEN must contain at least 32 characters")
	}
	if len(c.AgentBootstrapToken) < 32 {
		return fmt.Errorf("AGENT_BOOTSTRAP_TOKEN must contain at least 32 characters")
	}
	if c.AgentHeartbeatInterval < 5*time.Second || c.AgentHeartbeatInterval > time.Minute {
		return fmt.Errorf("AGENT_HEARTBEAT_INTERVAL must be between 5s and 1m")
	}

	publicURL, err := url.ParseRequestURI(c.PublicBaseURL)
	if err != nil || publicURL.Host == "" || (publicURL.Scheme != "http" && publicURL.Scheme != "https") {
		return fmt.Errorf("PUBLIC_BASE_URL must be an absolute http or https URL")
	}
	if c.Environment == "production" && publicURL.Scheme != "https" {
		return fmt.Errorf("PUBLIC_BASE_URL must use https in production")
	}
	return nil
}

func env(key, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(key)); value != "" {
		return value
	}
	return fallback
}
