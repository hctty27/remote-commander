package device

import (
	"crypto/rand"
	"encoding/hex"
	"sort"
	"sync"
	"time"
)

type Info struct {
	ID            string
	Name          string
	OS            string
	Architecture  string
	AgentVersion  string
}

type Device struct {
	ID            string    `json:"id"`
	Name          string    `json:"name"`
	OS            string    `json:"os"`
	Architecture  string    `json:"architecture"`
	AgentVersion  string    `json:"agent_version"`
	Connected     bool      `json:"connected"`
	ConnectedAt   time.Time `json:"connected_at,omitempty"`
	LastSeenAt    time.Time `json:"last_seen_at,omitempty"`
	CreatedAt     time.Time `json:"created_at"`
}

type entry struct {
	device    Device
	sessionID string
}

type Registry struct {
	mu      sync.RWMutex
	devices map[string]entry
}

func NewRegistry() *Registry {
	return &Registry{devices: make(map[string]entry)}
}

func (r *Registry) Connect(info Info) (string, Device, error) {
	sessionID, err := randomID()
	if err != nil {
		return "", Device{}, err
	}
	now := time.Now().UTC()

	r.mu.Lock()
	defer r.mu.Unlock()

	createdAt := now
	if previous, ok := r.devices[info.ID]; ok {
		createdAt = previous.device.CreatedAt
	}
	d := Device{
		ID:           info.ID,
		Name:         info.Name,
		OS:           info.OS,
		Architecture: info.Architecture,
		AgentVersion: info.AgentVersion,
		Connected:    true,
		ConnectedAt:  now,
		LastSeenAt:   now,
		CreatedAt:    createdAt,
	}
	r.devices[info.ID] = entry{device: d, sessionID: sessionID}
	return sessionID, d, nil
}

func (r *Registry) Heartbeat(deviceID, sessionID string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()

	current, ok := r.devices[deviceID]
	if !ok || current.sessionID != sessionID {
		return false
	}
	current.device.LastSeenAt = time.Now().UTC()
	r.devices[deviceID] = current
	return true
}

func (r *Registry) Disconnect(deviceID, sessionID string) {
	r.mu.Lock()
	defer r.mu.Unlock()

	current, ok := r.devices[deviceID]
	if !ok || current.sessionID != sessionID {
		return
	}
	current.device.Connected = false
	r.devices[deviceID] = current
}

func (r *Registry) Get(deviceID string) (Device, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	current, ok := r.devices[deviceID]
	return current.device, ok
}

func (r *Registry) List() []Device {
	r.mu.RLock()
	defer r.mu.RUnlock()

	result := make([]Device, 0, len(r.devices))
	for _, current := range r.devices {
		result = append(result, current.device)
	}
	sort.Slice(result, func(i, j int) bool {
		return result[i].ID < result[j].ID
	})
	return result
}

func randomID() (string, error) {
	value := make([]byte, 16)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	return hex.EncodeToString(value), nil
}
