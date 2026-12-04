package config

import (
	"testing"
	"time"
)

func validConfig() Config {
	return Config{
		Environment:            "development",
		HTTPAddr:               ":8080",
		PublicBaseURL:          "http://localhost:8080",
		MCPAccessToken:         "mcp-token-with-at-least-32-characters",
		AgentBootstrapToken:    "agent-token-with-at-least-32-characters",
		AgentHeartbeatInterval: 15 * time.Second,
	}
}

func TestConfigValidate(t *testing.T) {
	if err := validConfig().Validate(); err != nil {
		t.Fatalf("expected valid config, got %v", err)
	}
}

func TestConfigRejectsShortSecrets(t *testing.T) {
	cfg := validConfig()
	cfg.MCPAccessToken = "short"
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected short MCP token to be rejected")
	}
}

func TestProductionRequiresHTTPS(t *testing.T) {
	cfg := validConfig()
	cfg.Environment = "production"
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected production http URL to be rejected")
	}
	cfg.PublicBaseURL = "https://remote-commander.hcsi.cc"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected production https URL to pass, got %v", err)
	}
}
