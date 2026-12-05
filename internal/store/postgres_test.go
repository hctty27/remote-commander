package store

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/hctty27/remote-commander/internal/device"
)

func TestPostgresPairingPersistenceAndRevocation(t *testing.T) {
	databaseURL := os.Getenv("TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("TEST_DATABASE_URL is not configured")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	persistence, err := Open(ctx, databaseURL)
	if err != nil {
		t.Fatalf("open PostgreSQL: %v", err)
	}
	defer persistence.Close()
	if err := persistence.Migrate(ctx); err != nil {
		t.Fatalf("run migrations: %v", err)
	}
	if err := persistence.Migrate(ctx); err != nil {
		t.Fatalf("migrations must be idempotent: %v", err)
	}

	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	deviceID := "ci-" + suffix
	pairingHash := sha256.Sum256([]byte("pairing-" + suffix))
	credentialHash := sha256.Sum256([]byte("credential-" + suffix))
	newPairingHash := sha256.Sum256([]byte("pairing-again-" + suffix))
	newCredentialHash := sha256.Sum256([]byte("credential-again-" + suffix))
	info := device.Info{
		ID: deviceID, Name: "CI Device", OS: "linux",
		Architecture: "amd64", AgentVersion: "test",
	}
	defer func() {
		_, _ = persistence.pool.Exec(context.Background(), "DELETE FROM devices WHERE id = $1", deviceID)
		_, _ = persistence.pool.Exec(context.Background(), "DELETE FROM pairing_codes WHERE token_hash = $1 OR token_hash = $2", pairingHash[:], newPairingHash[:])
	}()

	if err := persistence.CreatePairing(ctx, pairingHash[:], time.Now().Add(time.Minute)); err != nil {
		t.Fatalf("create pairing token: %v", err)
	}
	if err := persistence.RedeemPairing(ctx, pairingHash[:], info, credentialHash[:]); err != nil {
		t.Fatalf("redeem pairing token: %v", err)
	}
	if err := persistence.RedeemPairing(ctx, pairingHash[:], info, credentialHash[:]); !errors.Is(err, ErrInvalidPairing) {
		t.Fatalf("expected one-time token to reject second redemption, got %v", err)
	}

	if fresh, ok, err := persistence.GetDevice(ctx, deviceID); err != nil || !ok || fresh.Connected || !fresh.LastSeenAt.IsZero() {
        t.Fatalf("new paired device must be readable before first connection: %+v %v %v", fresh, ok, err)
    }
    if _, err := persistence.ListDevices(ctx); err != nil { t.Fatal(err) }

    registered, ok, err := persistence.AuthenticateDevice(ctx, credentialHash[:])
	if err != nil || !ok {
		t.Fatalf("authenticate paired device: ok=%v err=%v", ok, err)
	}
	if registered.ID != deviceID {
		t.Fatalf("unexpected registered device ID %q", registered.ID)
	}

	registry := device.NewRegistryWithRepository(persistence)
	sessionID, connected, err := registry.Connect(ctx, registered)
	if err != nil {
		t.Fatalf("connect persisted device: %v", err)
	}
	if !connected.Connected || !registry.Heartbeat(ctx, deviceID, sessionID) {
		t.Fatal("persisted device should connect and heartbeat")
	}
	registry.Disconnect(ctx, deviceID, sessionID)
	offline, ok, err := registry.Get(ctx, deviceID)
	if err != nil || !ok || offline.Connected {
		t.Fatalf("expected device to be persisted as offline: ok=%v device=%+v err=%v", ok, offline, err)
	}

	oldSession, _, err := registry.Connect(ctx, registered)
    if err != nil { t.Fatal(err) }

    if err := persistence.RevokeDevice(ctx, deviceID); err != nil {
		t.Fatalf("revoke device: %v", err)
	}
	if _, ok, err := persistence.AuthenticateDevice(ctx, credentialHash[:]); err != nil || ok {
		t.Fatalf("revoked device credential must no longer authenticate: ok=%v err=%v", ok, err)
	}

	if err := persistence.CreatePairing(ctx, newPairingHash[:], time.Now().Add(time.Minute)); err != nil {
		t.Fatalf("create replacement pairing token: %v", err)
	}
	if err := persistence.RedeemPairing(ctx, newPairingHash[:], info, newCredentialHash[:]); err != nil {
		t.Fatalf("re-pair revoked device ID: %v", err)
	}
	if _, ok, err := persistence.AuthenticateDevice(ctx, credentialHash[:]); err != nil || ok {
		t.Fatalf("old credential must stay invalid after re-pair: ok=%v err=%v", ok, err)
	}
	if registry.Heartbeat(ctx, deviceID, oldSession) { t.Fatal("old live session accepted after re-pair") }
    if _, _, err := registry.Connect(ctx, registered); err == nil { t.Fatal("old authenticated identity reconnected") }
    if paired, ok, err := persistence.AuthenticateDevice(ctx, newCredentialHash[:]); err != nil || !ok || paired.ID != deviceID {
		t.Fatalf("new credential should authenticate after re-pair: paired=%+v ok=%v err=%v", paired, ok, err)
	}
}
