package agent

import (
	"net/url"
	"testing"
)

func TestAgentEndpointUsesSecureWebSocket(t *testing.T) {
	raw, err := agentEndpoint("https://remote-commander.hcsi.cc")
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
	if parsed.RawQuery != "" {
		t.Fatalf("device metadata must not be placed in the URL query: %q", parsed.RawQuery)
	}
}

func TestAgentEndpointRejectsUnsupportedScheme(t *testing.T) {
	if _, err := agentEndpoint("ftp://example.com"); err == nil {
		t.Fatal("expected unsupported scheme to be rejected")
	}
}

func TestAgentEndpointRejectsInsecureRemoteWebSocket(t *testing.T) {
	if _, err := agentEndpoint("http://example.com"); err == nil {
		t.Fatal("expected insecure remote websocket to be rejected")
	}
	if _, err := agentEndpoint("http://localhost:8080"); err != nil {
		t.Fatalf("localhost development endpoint should be allowed: %v", err)
	}
}
