package agent

import (
	"net/url"
	"testing"
	"time"
)

func TestAgentEndpointUsesSecureWebSocket(t *testing.T) {
	cfg := Config{
		ServerURL:         "https://remote-commander.hcsi.cc",
		DeviceID:          "work-win",
		DeviceName:        "Work Windows",
		Token:             "agent-token-with-at-least-32-characters",
		HeartbeatInterval: 15 * time.Second,
	}

	raw, err := agentEndpoint(cfg.ServerURL, cfg)
	if err != nil {
		t.Fatalf("build agent endpoint: %v", err)
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("parse agent endpoint: %v", err)
	}
	if parsed.Scheme != "wss" {
		t.Fatalf("expected wss scheme, got %q", parsed.Scheme)
	}
	if parsed.Path != "/agent/connect" {
		t.Fatalf("unexpected path %q", parsed.Path)
	}
	if parsed.Query().Get("device_id") != "work-win" {
		t.Fatalf("device_id query was not preserved")
	}
	if parsed.Query().Get("device_name") != "Work Windows" {
		t.Fatalf("device_name query was not URL encoded")
	}
}

func TestAgentEndpointRejectsUnsupportedScheme(t *testing.T) {
	cfg := Config{DeviceID: "test", DeviceName: "Test"}
	if _, err := agentEndpoint("ftp://example.com", cfg); err == nil {
		t.Fatal("expected unsupported scheme to be rejected")
	}
}
