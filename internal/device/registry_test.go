package device

import (
	"context"
	"testing"
)

func TestRegistrySessionLifecycle(t *testing.T) {
	ctx := context.Background()
	registry := NewRegistry()
	info := Info{ID: "work-win", Name: "Work Windows", OS: "windows", Architecture: "amd64", AgentVersion: "dev"}

	sessionID, connected, err := registry.Connect(ctx, info)
	if err != nil {
		t.Fatalf("connect device: %v", err)
	}
	if !connected.Connected {
		t.Fatal("device should be connected")
	}
	if !registry.Heartbeat(ctx, info.ID, sessionID) {
		t.Fatal("heartbeat should be accepted for active session")
	}

	registry.Disconnect(ctx, info.ID, sessionID)
	disconnected, ok, err := registry.Get(ctx, info.ID)
	if err != nil {
		t.Fatalf("get disconnected device: %v", err)
	}
	if !ok {
		t.Fatal("device should remain in registry after disconnect")
	}
	if disconnected.Connected {
		t.Fatal("device should be offline after disconnect")
	}
}

func TestOldSessionCannotDisconnectNewSession(t *testing.T) {
	ctx := context.Background()
	registry := NewRegistry()
	info := Info{ID: "us-server", Name: "US Server", OS: "linux", Architecture: "amd64"}

	oldSession, _, err := registry.Connect(ctx, info)
	if err != nil {
		t.Fatal(err)
	}
	newSession, _, err := registry.Connect(ctx, info)
	if err != nil {
		t.Fatal(err)
	}

	registry.Disconnect(ctx, info.ID, oldSession)
	current, ok, err := registry.Get(ctx, info.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !ok || !current.Connected {
		t.Fatal("old session must not mark the replacement connection offline")
	}
	if !registry.Heartbeat(ctx, info.ID, newSession) {
		t.Fatal("new session heartbeat should be accepted")
	}
	if registry.Heartbeat(ctx, info.ID, oldSession) {
		t.Fatal("old session heartbeat must be rejected")
	}
}
