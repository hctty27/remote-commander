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
		DatabaseURL:            "postgres://remote:secret@localhost:5432/remote_commander",
		MCPAccessToken:         "mcp-token-with-at-least-32-characters",
		AdminAPIToken:          "admin-token-with-at-least-32-characters",
		AgentHeartbeatInterval: 15 * time.Second,
		PairingTokenTTL:        10 * time.Minute,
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
	cfg = validConfig()
	cfg.AdminAPIToken = "short"
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected short admin token to be rejected")
	}
}

func TestProductionRequiresHTTPS(t *testing.T) {
	cfg := validConfig()
	cfg.Environment = "production"
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected production http URL to be rejected")
	}
	cfg.PublicBaseURL = "https://remote-commander.hcsi.cc"
	if err := cfg.Validate(); err == nil {
		t.Fatal("production must reject static MCP authentication")
	}
	cfg.OAuthIssuer = "https://auth.example.com"
	cfg.OAuthIntrospectionURL = "https://auth.example.com/oauth/introspect"
	cfg.OAuthClientID = "resource"
	cfg.OAuthClientSecret = "test-only-secret"
	cfg.MCPAccessToken = ""
	if err := cfg.Validate(); err == nil {t.Fatal("production must reject shared admin credentials")}
	cfg.AdminAPIToken=""
	cfg.AdminSubjects=[]string{"administrator-subject"}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected production https URL to pass, got %v", err)
	}
}

func TestPairingTTLBounds(t *testing.T) {
	cfg := validConfig()
	cfg.PairingTokenTTL = 31 * time.Minute
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected excessive pairing TTL to be rejected")
	}
}

func TestRejectPartialOAuthConfiguration(t *testing.T) {
	cfg := validConfig()
	cfg.OAuthIssuer = "https://auth.example.com"
	if err := cfg.Validate(); err == nil {
		t.Fatal("partial OAuth config must fail")
	}
}
