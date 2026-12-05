package server

import (
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/hctty27/remote-commander/internal/device"
	"github.com/hctty27/remote-commander/internal/store"
	"github.com/skip2/go-qrcode"
)

var pairingDeviceIDPattern = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")

type pairDeviceRequest struct {
	PairingToken string `json:"pairing_token"`
	DeviceID     string `json:"device_id"`
	DeviceName   string `json:"device_name"`
	OS           string `json:"os"`
	Architecture string `json:"architecture"`
	AgentVersion string `json:"agent_version"`
}

func (s *Server) handleCreatePairing(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.identities == nil {
		http.Error(w, "persistence is not configured", http.StatusServiceUnavailable)
		return
	}

	token, err := newSecret()
	if err != nil {
		http.Error(w, "unable to generate pairing token", http.StatusInternalServerError)
		return
	}
	expiresAt := time.Now().UTC().Add(s.cfg.PairingTokenTTL)
	if err := s.identities.CreatePairing(r.Context(), hashSecret(token), expiresAt); err != nil {
		http.Error(w, "unable to create pairing token", http.StatusInternalServerError)
		return
	}
	pairingURL := strings.TrimRight(s.cfg.PublicBaseURL, "/") + "/pair#token=" + url.QueryEscape(token)
	qrPNG, err := qrcode.Encode(pairingURL, qrcode.Medium, 256)
	if err != nil {
		http.Error(w, "unable to generate pairing QR code", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"pairing_token": token,
		"pairing_url": pairingURL,
		"qr_png_data_url": "data:image/png;base64," + base64.StdEncoding.EncodeToString(qrPNG),
		"expires_at": expiresAt,
	})
}

func (s *Server) handlePairDevice(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.identities == nil {
		http.Error(w, "persistence is not configured", http.StatusServiceUnavailable)
		return
	}

	var request pairDeviceRequest
	if err := decodeJSON(w, r, &request, 16<<10); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	request.PairingToken = strings.TrimSpace(request.PairingToken)
	info := device.Info{
		ID: strings.TrimSpace(request.DeviceID), Name: strings.TrimSpace(request.DeviceName),
		OS: strings.TrimSpace(request.OS), Architecture: strings.TrimSpace(request.Architecture),
		AgentVersion: strings.TrimSpace(request.AgentVersion),
	}
	if len(request.PairingToken) < 32 || len(request.PairingToken) > 256 {
		http.Error(w, "invalid pairing token", http.StatusUnauthorized)
		return
	}
	if !pairingDeviceIDPattern.MatchString(info.ID) {
		http.Error(w, "device_id must be 1 to 64 alphanumeric, dot, underscore or hyphen characters", http.StatusBadRequest)
		return
	}
	if info.Name == "" || len(info.Name) > 128 || len(info.OS) > 32 || len(info.Architecture) > 32 || len(info.AgentVersion) > 64 {
		http.Error(w, "invalid device metadata", http.StatusBadRequest)
		return
	}

	credential, err := newSecret()
	if err != nil {
		http.Error(w, "unable to generate device credential", http.StatusInternalServerError)
		return
	}
	if err := s.identities.RedeemPairing(r.Context(), hashSecret(request.PairingToken), info, hashSecret(credential)); err != nil {
		if errors.Is(err, store.ErrInvalidPairing) {
			http.Error(w, "pairing token is invalid, expired, or already used", http.StatusUnauthorized)
			return
		}
		if errors.Is(err, store.ErrDeviceAlreadyExists) {
			http.Error(w, "device ID is already registered", http.StatusConflict)
			return
		}
		http.Error(w, "unable to complete device pairing", http.StatusInternalServerError)
		return
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"device_id": info.ID, "device_token": credential,
		"created_at": time.Now().UTC(),
		"message": "Save this device token now. It will not be shown again.",
	})
}

func (s *Server) handleDeviceAdmin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || !strings.HasSuffix(r.URL.Path, "/revoke") {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if s.identities == nil {
		http.Error(w, "persistence is not configured", http.StatusServiceUnavailable)
		return
	}
	deviceID := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/devices/"), "/revoke")
	if !pairingDeviceIDPattern.MatchString(deviceID) {
		http.Error(w, "invalid device ID", http.StatusBadRequest)
		return
	}
	if err := s.identities.RevokeDevice(r.Context(), deviceID); err != nil {
		if errors.Is(err, store.ErrDeviceNotFound) {
			http.Error(w, "device not found", http.StatusNotFound)
			return
		}
		http.Error(w, "unable to revoke device credential", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"device_id": deviceID, "revoked": true})
}
