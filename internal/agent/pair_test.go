package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestPairRequestsDeviceCredential(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/agent/pair" {
			t.Fatalf("unexpected path %q", r.URL.Path)
		}
		var request pairRequest
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Fatalf("decode pairing request: %v", err)
		}
		if request.DeviceID != "work-win" || request.PairingToken == "" {
			t.Fatalf("unexpected pairing request: %+v", request)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(pairResponse{
			DeviceID: "work-win",
			DeviceToken: "device-token-with-at-least-32-characters",
		})
	}))
	defer server.Close()

	token, err := Pair(context.Background(), PairConfig{
		ServerURL: server.URL,
		DeviceID: "work-win",
		DeviceName: "Work Windows",
		PairingToken: "pairing-token-with-at-least-32-characters",
	})
	if err != nil {
		t.Fatalf("pair device: %v", err)
	}
	if token != "device-token-with-at-least-32-characters" {
		t.Fatalf("unexpected device token %q", token)
	}
}

func TestPairRequiresHTTPSOutsideLocalhost(t *testing.T) {
	if _, err := pairingEndpoint("http://example.com"); err == nil {
		t.Fatal("expected insecure pairing endpoint to be rejected")
	}
	if _, err := pairingEndpoint("http://localhost:8080"); err != nil {
		t.Fatalf("localhost pairing endpoint should be allowed: %v", err)
	}
}
