package device

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sort"
	"sync"
	"time"
)

type Info struct {
	ID           string
	Name         string
	OS           string
	Architecture string
	AgentVersion string
	CredentialHash []byte `json:"-"`
}

type Device struct {
	ID           string    `json:"id"`
	Name         string    `json:"name"`
	OS           string    `json:"os"`
	Architecture string    `json:"architecture"`
	AgentVersion string    `json:"agent_version"`
	Connected    bool      `json:"connected"`
	Revoked bool `json:"revoked"`
	ConnectedAt  time.Time `json:"connected_at,omitempty"`
	LastSeenAt   time.Time `json:"last_seen_at,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
}

type Repository interface {
	UpsertDevice(ctx context.Context, info Info, now time.Time) (Device, error)
	TouchDevice(ctx context.Context, deviceID string, credentialHash []byte, now time.Time) error
	DisconnectDevice(ctx context.Context, deviceID string, credentialHash []byte, now time.Time) error
	GetDevice(ctx context.Context, deviceID string) (Device, bool, error)
	ListDevices(ctx context.Context) ([]Device, error)
}

type session struct { id string; credentialHash []byte }

type Registry struct {
	mu       sync.RWMutex
	sessions map[string]session
	repo     Repository
}

func NewRegistry() *Registry {
	return NewRegistryWithRepository(NewMemoryRepository())
}

func NewRegistryWithRepository(repo Repository) *Registry {
	if repo == nil {
		repo = NewMemoryRepository()
	}
	return &Registry{sessions: make(map[string]session), repo: repo}
}

func (r *Registry) Connect(ctx context.Context, info Info) (string, Device, error) {
	sessionID, err := randomID()
	if err != nil {
		return "", Device{}, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now().UTC()
	d, err := r.repo.UpsertDevice(ctx, info, now)
	if err != nil {
		return "", Device{}, fmt.Errorf("persist connected device: %w", err)
	}
	r.sessions[info.ID] = session{id:sessionID, credentialHash:append([]byte(nil), info.CredentialHash...)}
	return sessionID, d, nil
}

func (r *Registry) Heartbeat(ctx context.Context, deviceID, sessionID string) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	current, ok := r.sessions[deviceID]
	if !ok || current.id != sessionID {
		return false
	}
	return r.repo.TouchDevice(ctx, deviceID, current.credentialHash, time.Now().UTC()) == nil
}

func (r *Registry) Disconnect(ctx context.Context, deviceID, sessionID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	current, ok := r.sessions[deviceID]
	if !ok || current.id != sessionID {
		return
	}
	delete(r.sessions, deviceID)
	_ = r.repo.DisconnectDevice(ctx, deviceID, current.credentialHash, time.Now().UTC())
}

func (r *Registry) Get(ctx context.Context, deviceID string) (Device, bool, error) {
	return r.repo.GetDevice(ctx, deviceID)
}

func (r *Registry) List(ctx context.Context) ([]Device, error) {
	return r.repo.ListDevices(ctx)
}

type MemoryRepository struct {
	mu      sync.RWMutex
	devices map[string]Device
}

func NewMemoryRepository() *MemoryRepository {
	return &MemoryRepository{devices: make(map[string]Device)}
}

func (m *MemoryRepository) UpsertDevice(_ context.Context, info Info, now time.Time) (Device, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	createdAt := now
	if previous, ok := m.devices[info.ID]; ok {
		createdAt = previous.CreatedAt
	}
	d := Device{
		ID: info.ID, Name: info.Name, OS: info.OS,
		Architecture: info.Architecture, AgentVersion: info.AgentVersion,
		Connected: true, ConnectedAt: now, LastSeenAt: now, CreatedAt: createdAt,
	}
	m.devices[info.ID] = d
	return d, nil
}

func (m *MemoryRepository) TouchDevice(_ context.Context, deviceID string, credentialHash []byte, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.devices[deviceID]
	if !ok {
		return fmt.Errorf("device %q not found", deviceID)
	}
	d.LastSeenAt = now
	d.Connected = true
	m.devices[deviceID] = d
	return nil
}

func (m *MemoryRepository) DisconnectDevice(_ context.Context, deviceID string, _ []byte, _ time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.devices[deviceID]
	if !ok {
		return fmt.Errorf("device %q not found", deviceID)
	}
	d.Connected = false
	m.devices[deviceID] = d
	return nil
}

func (m *MemoryRepository) GetDevice(_ context.Context, deviceID string) (Device, bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	d, ok := m.devices[deviceID]
	return d, ok, nil
}

func (m *MemoryRepository) ListDevices(_ context.Context) ([]Device, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	result := make([]Device, 0, len(m.devices))
	for _, d := range m.devices {
		result = append(result, d)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].ID < result[j].ID })
	return result, nil
}

func randomID() (string, error) {
	value := make([]byte, 16)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	return hex.EncodeToString(value), nil
}

// CurrentSession returns a copy of the active credential generation.
func(r *Registry) CurrentSession(deviceID string)(string,[]byte,bool){
 r.mu.RLock();defer r.mu.RUnlock()
 s,ok:=r.sessions[deviceID];return s.id,append([]byte(nil),s.credentialHash...),ok
}
