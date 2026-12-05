package store

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/hctty27/remote-commander/internal/device"
)

//go:embed migrations/*.sql
var migrationFiles embed.FS

var ErrInvalidPairing = errors.New("pairing token is invalid, expired, or already used")
var ErrDeviceNotFound = errors.New("device not found")
var ErrDeviceAlreadyExists = errors.New("device ID is already registered")

type Postgres struct {
	pool *pgxpool.Pool
}

func Open(ctx context.Context, databaseURL string) (*Postgres, error) {
	pool, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		return nil, fmt.Errorf("create PostgreSQL pool: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("connect to PostgreSQL: %w", err)
	}
	return &Postgres{pool: pool}, nil
}

func (p *Postgres) Close() {
	p.pool.Close()
}

func (p *Postgres) Ping(ctx context.Context) error {
	return p.pool.Ping(ctx)
}

func (p *Postgres) Migrate(ctx context.Context) error {
	tx,err:=p.pool.Begin(ctx)
	if err!=nil{return fmt.Errorf("begin migration: %w",err)}
	defer tx.Rollback(ctx)
	if _,err:=tx.Exec(ctx,"SELECT pg_advisory_xact_lock(70462385148921124)");err!=nil{return fmt.Errorf("lock migrations: %w",err)}
	if _, err := tx.Exec(ctx, "CREATE TABLE IF NOT EXISTS schema_migrations (version TEXT PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW())"); err != nil {
		return fmt.Errorf("create schema_migrations: %w", err)
	}
	entries, err := fs.ReadDir(migrationFiles, "migrations")
	if err != nil {
		return fmt.Errorf("read migrations: %w", err)
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".sql") {
			names = append(names, entry.Name())
		}
	}
	sort.Strings(names)
	for _, name := range names {
		var applied bool
		if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM schema_migrations WHERE version = $1)", name).Scan(&applied); err != nil {
			return fmt.Errorf("check migration %s: %w", name, err)
		}
		if applied {
			continue
		}
		script, err := migrationFiles.ReadFile(filepath.ToSlash(filepath.Join("migrations", name)))
		if err != nil {
			return fmt.Errorf("read migration %s: %w", name, err)
		}
		for _, statement := range strings.Split(string(script), ";") {
			statement = strings.TrimSpace(statement)
			if statement == "" {
				continue
			}
			if _, err = tx.Exec(ctx, statement); err != nil {
				break
			}
		}
		if err == nil {
			_, err = tx.Exec(ctx, "INSERT INTO schema_migrations(version) VALUES ($1)", name)
		}
		if err != nil {
			return fmt.Errorf("apply migration %s: %w", name, err)
		}
	}
	return tx.Commit(ctx)
}

func (p *Postgres) MarkAllDisconnected(ctx context.Context) error {
	_, err := p.pool.Exec(ctx, "UPDATE devices SET connected = FALSE, updated_at = NOW() WHERE connected = TRUE")
	return err
}

func (p *Postgres) CreatePairing(ctx context.Context, tokenHash []byte, expiresAt time.Time) error {
	if _, err := p.pool.Exec(ctx, "DELETE FROM pairing_codes WHERE expires_at < NOW() - INTERVAL '1 day' OR used_at < NOW() - INTERVAL '1 day'"); err != nil {
		return fmt.Errorf("clean expired pairing codes: %w", err)
	}
	issuer,subject:=adminActorFrom(ctx)
	_, err := p.pool.Exec(ctx, "WITH inserted AS (INSERT INTO pairing_codes(token_hash, expires_at) VALUES ($1,$2) RETURNING 1) INSERT INTO audit_events(actor_kind,issuer,subject,action,outcome) SELECT 'admin',$3,$4,'pairing.create','success' FROM inserted", tokenHash, expiresAt.UTC(),issuer,subject)
	if err != nil {
		return fmt.Errorf("create pairing code: %w", err)
	}
	return nil
}

func (p *Postgres) RedeemPairing(ctx context.Context, tokenHash []byte, info device.Info, credentialHash []byte) error {
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin pairing transaction: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	tag, err := tx.Exec(ctx, "UPDATE pairing_codes SET used_at = NOW() WHERE token_hash = $1 AND used_at IS NULL AND expires_at > NOW()", tokenHash)
	if err != nil {
		return fmt.Errorf("consume pairing token: %w", err)
	}
	if tag.RowsAffected() != 1 {
		return ErrInvalidPairing
	}
	tag, err = tx.Exec(ctx, "INSERT INTO devices (id, name, os, architecture, agent_version, credential_hash) VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (id) DO UPDATE SET name = EXCLUDED.name, os = EXCLUDED.os, architecture = EXCLUDED.architecture, agent_version = EXCLUDED.agent_version, credential_hash = EXCLUDED.credential_hash, connected = FALSE, connected_at = NULL, last_seen_at = NULL, revoked_at = NULL, updated_at = NOW() WHERE devices.revoked_at IS NOT NULL",
		info.ID, info.Name, info.OS, info.Architecture, info.AgentVersion, credentialHash)
	if err != nil {
		return fmt.Errorf("register paired device: %w", err)
	}
	if tag.RowsAffected() != 1 {
		return ErrDeviceAlreadyExists
	}
	if _,err:=tx.Exec(ctx,"INSERT INTO audit_events(actor_kind,action,device_id,outcome) VALUES ('agent','device.pair',$1,'success')",info.ID);err!=nil{return fmt.Errorf("audit pairing: %w",err)}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit device pairing: %w", err)
	}
	return nil
}

func (p *Postgres) AuthenticateDevice(ctx context.Context, credentialHash []byte) (device.Info, bool, error) {
	var info device.Info
	err := p.pool.QueryRow(ctx, "SELECT id, name, os, architecture, agent_version, credential_hash FROM devices WHERE credential_hash = $1 AND revoked_at IS NULL", credentialHash).Scan(
		&info.ID, &info.Name, &info.OS, &info.Architecture, &info.AgentVersion, &info.CredentialHash,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return device.Info{}, false, nil
	}
	if err != nil {
		return device.Info{}, false, fmt.Errorf("authenticate device: %w", err)
	}
	return info, true, nil
}

func (p *Postgres) RevokeDevice(ctx context.Context, deviceID string) error {
	issuer,subject:=adminActorFrom(ctx)
	tag, err := p.pool.Exec(ctx, "WITH changed AS (UPDATE devices SET revoked_at=COALESCE(revoked_at,NOW()),connected=FALSE,updated_at=NOW() WHERE id=$1 RETURNING id) INSERT INTO audit_events(actor_kind,issuer,subject,action,device_id,outcome) SELECT 'admin',$2,$3,'device.revoke',id,'success' FROM changed", deviceID,issuer,subject)
	if err != nil {
		return fmt.Errorf("revoke device credential: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrDeviceNotFound
	}
	return nil
}

func (p *Postgres) UpsertDevice(ctx context.Context, info device.Info, now time.Time) (device.Device, error) {
	var d device.Device
	err := p.pool.QueryRow(ctx, "UPDATE devices SET name = $2, os = $3, architecture = $4, agent_version = $5, connected = TRUE, connected_at = $6, last_seen_at = $6, updated_at = $6 WHERE id = $1 AND credential_hash = $7 AND revoked_at IS NULL RETURNING id, name, os, architecture, agent_version, connected, connected_at, last_seen_at, created_at",
		info.ID, info.Name, info.OS, info.Architecture, info.AgentVersion, now.UTC(), info.CredentialHash).Scan(
		&d.ID, &d.Name, &d.OS, &d.Architecture, &d.AgentVersion,
		&d.Connected, &d.ConnectedAt, &d.LastSeenAt, &d.CreatedAt,
	)
	if err != nil {
		return device.Device{}, fmt.Errorf("update connected device: %w", err)
	}
	return d, nil
}

func (p *Postgres) TouchDevice(ctx context.Context, deviceID string, credentialHash []byte, now time.Time) error {
	tag, err := p.pool.Exec(ctx, "UPDATE devices SET last_seen_at = $2, connected = TRUE, updated_at = $2 WHERE id = $1 AND credential_hash = $3 AND revoked_at IS NULL", deviceID, now.UTC(), credentialHash)
	if err != nil {
		return fmt.Errorf("update device heartbeat: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrDeviceNotFound
	}
	return nil
}

func (p *Postgres) DisconnectDevice(ctx context.Context, deviceID string, credentialHash []byte, now time.Time) error {
	_, err := p.pool.Exec(ctx, "UPDATE devices SET connected = FALSE, updated_at = $2 WHERE id = $1 AND credential_hash = $3", deviceID, now.UTC(), credentialHash)
	if err != nil {
		return fmt.Errorf("mark device disconnected: %w", err)
	}
	return nil
}

func (p *Postgres) GetDevice(ctx context.Context, deviceID string) (device.Device, bool, error) {
	var d device.Device
	err := p.pool.QueryRow(ctx, "SELECT id, name, os, architecture, agent_version, connected, COALESCE(connected_at, '0001-01-01T00:00:00Z'::timestamptz), COALESCE(last_seen_at, '0001-01-01T00:00:00Z'::timestamptz), created_at, revoked_at IS NOT NULL FROM devices WHERE id = $1", deviceID).Scan(
		&d.ID, &d.Name, &d.OS, &d.Architecture, &d.AgentVersion,
		&d.Connected, &d.ConnectedAt, &d.LastSeenAt, &d.CreatedAt, &d.Revoked,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return device.Device{}, false, nil
	}
	if err != nil {
		return device.Device{}, false, fmt.Errorf("get device: %w", err)
	}
	return d, true, nil
}

func (p *Postgres) ListDevices(ctx context.Context) ([]device.Device, error) {
	rows, err := p.pool.Query(ctx, "SELECT id, name, os, architecture, agent_version, connected, COALESCE(connected_at, '0001-01-01T00:00:00Z'::timestamptz), COALESCE(last_seen_at, '0001-01-01T00:00:00Z'::timestamptz), created_at, revoked_at IS NOT NULL FROM devices ORDER BY id")
	if err != nil {
		return nil, fmt.Errorf("list devices: %w", err)
	}
	defer rows.Close()
	devices := make([]device.Device, 0)
	for rows.Next() {
		var d device.Device
		if err := rows.Scan(
			&d.ID, &d.Name, &d.OS, &d.Architecture, &d.AgentVersion,
			&d.Connected, &d.ConnectedAt, &d.LastSeenAt, &d.CreatedAt, &d.Revoked,
		); err != nil {
			return nil, fmt.Errorf("scan device: %w", err)
		}
		devices = append(devices, d)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate devices: %w", err)
	}
	return devices, nil
}
