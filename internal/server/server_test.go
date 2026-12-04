package server

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/hctty27/remote-commander/internal/config"
	"time"
)

func testConfig() config.Config {
	return config.Config{
		Environment:            "development",
		HTTPAddr:               ":8080",
		PublicBaseURL:          "http://localhost:8080",
		MCPAccessToken:         "mcp-token-with-at-least-32-characters",
		AgentBootstrapToken:    "agent-token-with-at-least-32-characters",
		AgentHeartbeatInterval: 15 * time.Second,
	}
}

func TestHealthEndpoint(t *testing.T) {
	handler := New(testConfig()).Handler()
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d", rec.Code)
	}
	if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("expected nosniff security header, got %q", got)
	}
}

func TestMCPRequiresBearerToken(t *testing.T) {
	handler := New(testConfig()).Handler()
	req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected status 401, got %d", rec.Code)
	}
}

func TestAgentEndpointRequiresBearerToken(t *testing.T) {
	handler := New(testConfig()).Handler()
	req := httptest.NewRequest(http.MethodGet, "/agent/connect?device_id=work-win&device_name=Work", nil)
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected status 401, got %d", rec.Code)
	}
}
