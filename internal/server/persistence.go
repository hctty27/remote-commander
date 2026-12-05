package server

import (
	"context"
	"time"

	"github.com/hctty27/remote-commander/internal/device"
)

type IdentityStore interface {
	CreatePairing(ctx context.Context, tokenHash []byte, expiresAt time.Time) error
	RedeemPairing(ctx context.Context, tokenHash []byte, info device.Info, credentialHash []byte) error
	AuthenticateDevice(ctx context.Context, credentialHash []byte) (device.Info, bool, error)
	RevokeDevice(ctx context.Context, deviceID string) error
}

type Persistence interface {
	device.Repository
	IdentityStore
	Ping(ctx context.Context) error
	MarkAllDisconnected(ctx context.Context) error
}
