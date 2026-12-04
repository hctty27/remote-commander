package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hctty27/remote-commander/internal/device"
	"github.com/hctty27/remote-commander/internal/store"
)

type fakePairing struct {
	*device.MemoryRepository
	mu          sync.Mutex
	pairings    map[string]pairingEntry
	devices     map[string]fakeDevice
	credentials map[string]device.Info
}

type pairingEntry struct {
	expiresAt time.Time
	used      bool
}

type fakeDevice struct {
	info     device.Info
	credHash string
	revoked  bool
}

func newFakePairing() *fakePairing {
	return &fakePairing{
		MemoryRepository: device.NewMemoryRepository(),
		pairings: make(map[string]pairingEntry),
		devices: make(map[string]fakeDevice),
		credentials: make(map[string]device.Info),
	}
}

func (f *fakePairing) Ping(context.Context) error { return nil }
func (f *fakePairing) MarkAllDisconnected(context.Context) error { return nil }

func (f *fakePairing) CreatePairing(_ context.Context, tokenHash []byte, expiresAt time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pairings[hex.EncodeToString(tokenHash)] = pairingEntry{expiresAt: expiresAt}
	return nil
}

func (f *fakePairing) RedeemPairing(_ context.Context, tokenHash []byte, info device.Info, credentialHash []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := hex.EncodeToString(tokenHash)
	entry, ok := f.pairings[key]
	if !ok || entry.used || !entry.expiresAt.After(time.Now()) {
		return store.ErrInvalidPairing
	}
	if existing, ok := f.devices[info.ID]; ok && !existing.revoked {
		return store.ErrDeviceAlreadyExists
	}
	entry.used = true
	f.pairings[key] = entry
	credentialKey := hex.EncodeToString(credentialHash)
	f.devices[info.ID] = fakeDevice{info: info, credHash: credentialKey}
	f.credentials[credentialKey] = info
	return nil
}

func (f *fakePairing) AuthenticateDevice(_ context.Context, credentialHash []byte) (device.Info, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	info, ok := f.credentials[hex.EncodeToString(credentialHash)]
	return info, ok, nil
}

func (f *fakePairing) RevokeDevice(_ context.Context, deviceID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	entry, ok := f.devices[deviceID]
	if !ok {
		return store.ErrDeviceNotFound
	}
	delete(f.credentials, entry.credHash)
	entry.revoked = true
	f.devices[deviceID] = entry
	return nil
}

func TestAdminPairingIssuesSingleUseCredentialAndQR(t *testing.T) {
	cfg := testConfig()
	persistence := newFakePairing()
	handler := New(cfg, persistence).Handler()

	create := httptest.NewRequest(http.MethodPost, "/api/pairings", nil)
	create.Header.Set("Authorization", "Bearer "+cfg.AdminAPIToken)
	createResponse := httptest.NewRecorder()
	handler.ServeHTTP(createResponse, create)
	if createResponse.Code != http.StatusCreated {
		t.Fatalf("create pairing: status=%d body=%s", createResponse.Code, createResponse.Body.String())
	}

	var created struct {
		PairingToken string `json:"pairing_token"`
		PairingURL string `json:"pairing_url"`
		QRDataURL string `json:"qr_png_data_url"`
	}
	if err := json.NewDecoder(createResponse.Body).Decode(&created); err != nil {
		t.Fatalf("decode create response: %v", err)
	}
	if len(created.PairingToken) < 32 || !strings.HasPrefix(created.QRDataURL, "data:image/png;base64,") {
		t.Fatalf("pairing response is missing token or QR image: %+v", created)
	}
	if !strings.Contains(created.PairingURL, "/pair#token=") || strings.Contains(created.PairingURL, "?token=") {
		t.Fatalf("pairing URL must keep token in fragment: %q", created.PairingURL)
	}

	body, err := json.Marshal(map[string]string{
		"pairing_token": created.PairingToken,
		"device_id": "work-win",
		"device_name": "Work Windows",
		"os": "windows",
		"architecture": "amd64",
		"agent_version": "test",
	})
	if err != nil {
		t.Fatal(err)
	}
	pairRequest := httptest.NewRequest(http.MethodPost, "/api/agent/pair", bytes.NewReader(body))
	pairRequest.Header.Set("Content-Type", "application/json")
	pairResponse := httptest.NewRecorder()
	handler.ServeHTTP(pairResponse, pairRequest)
	if pairResponse.Code != http.StatusCreated {
		t.Fatalf("redeem pairing: status=%d body=%s", pairResponse.Code, pairResponse.Body.String())
	}

	var paired struct {
		DeviceID string `json:"device_id"`
		DeviceToken string `json:"device_token"`
	}
	if err := json.NewDecoder(pairResponse.Body).Decode(&paired); err != nil {
		t.Fatalf("decode pair response: %v", err)
	}
	if paired.DeviceID != "work-win" || len(paired.DeviceToken) < 32 {
		t.Fatalf("invalid device credential response: %+v", paired)
	}
	hash := sha256.Sum256([]byte(paired.DeviceToken))
	if _, ok, err := persistence.AuthenticateDevice(context.Background(), hash[:]); err != nil || !ok {
		t.Fatalf("new device credential should authenticate: ok=%v err=%v", ok, err)
	}

	replayRequest := httptest.NewRequest(http.MethodPost, "/api/agent/pair", bytes.NewReader(body))
	replayRequest.Header.Set("Content-Type", "application/json")
	replayResponse := httptest.NewRecorder()
	handler.ServeHTTP(replayResponse, replayRequest)
	if replayResponse.Code != http.StatusUnauthorized {
		t.Fatalf("pairing token replay should be rejected, got %d", replayResponse.Code)
	}

	revokeRequest := httptest.NewRequest(http.MethodPost, "/api/devices/work-win/revoke", nil)
	revokeRequest.Header.Set("Authorization", "Bearer "+cfg.AdminAPIToken)
	revokeResponse := httptest.NewRecorder()
	handler.ServeHTTP(revokeResponse, revokeRequest)
	if revokeResponse.Code != http.StatusOK {
		t.Fatalf("revoke device: status=%d body=%s", revokeResponse.Code, revokeResponse.Body.String())
	}
	if _, ok, err := persistence.AuthenticateDevice(context.Background(), hash[:]); err != nil || ok {
		t.Fatalf("revoked credential must no longer authenticate: ok=%v err=%v", ok, err)
	}
}

func TestAdminAndPairPagesSetSecurityHeaders(t *testing.T) {
	handler := New(testConfig()).Handler()
	for _, path := range []string{"/admin", "/pair"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: expected 200, got %d", path, rec.Code)
		}
		if rec.Header().Get("Content-Security-Policy") == "" || rec.Header().Get("X-Frame-Options") != "DENY" {
			t.Fatalf("%s: missing page security headers", path)
		}
		if strings.Contains(rec.Body.String(), "__NONCE__") {
			t.Fatalf("%s: CSP nonce placeholder was not replaced", path)
		}
	}
}
