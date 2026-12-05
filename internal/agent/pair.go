package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"runtime"
	"strings"
	"time"
)

type PairConfig struct {
	ServerURL    string
	DeviceID     string
	DeviceName   string
	PairingToken string
}

type pairRequest struct {
	PairingToken string `json:"pairing_token"`
	DeviceID     string `json:"device_id"`
	DeviceName   string `json:"device_name"`
	OS           string `json:"os"`
	Architecture string `json:"architecture"`
	AgentVersion string `json:"agent_version"`
}

type pairResponse struct {
	DeviceID    string `json:"device_id"`
	DeviceToken string `json:"device_token"`
}

func Pair(ctx context.Context, cfg PairConfig) (string, error) {
	cfg.ServerURL = strings.TrimSpace(cfg.ServerURL)
	cfg.DeviceID = strings.TrimSpace(cfg.DeviceID)
	cfg.DeviceName = strings.TrimSpace(cfg.DeviceName)
	cfg.PairingToken = strings.TrimSpace(cfg.PairingToken)
	if cfg.ServerURL == "" || cfg.DeviceID == "" || cfg.DeviceName == "" {
		return "", fmt.Errorf("SERVER_URL, DEVICE_ID and DEVICE_NAME are required for pairing")
	}
	if len(cfg.PairingToken) < 32 {
		return "", fmt.Errorf("PAIRING_TOKEN is invalid or too short")
	}

	endpoint, err := pairingEndpoint(cfg.ServerURL)
	if err != nil {
		return "", err
	}
	payload := pairRequest{
		PairingToken: cfg.PairingToken,
		DeviceID: cfg.DeviceID,
		DeviceName: cfg.DeviceName,
		OS: runtime.GOOS,
		Architecture: runtime.GOARCH,
		AgentVersion: "0.2.0-dev",
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("encode pairing request: %w", err)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return "", fmt.Errorf("create pairing request: %w", err)
	}
	request.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := client.Do(request)
	if err != nil {
		return "", fmt.Errorf("send pairing request: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusCreated {
		message, _ := io.ReadAll(io.LimitReader(response.Body, 2048))
		return "", fmt.Errorf("pairing failed (%s): %s", response.Status, strings.TrimSpace(string(message)))
	}
	var result pairResponse
	if err := json.NewDecoder(io.LimitReader(response.Body, 16<<10)).Decode(&result); err != nil {
		return "", fmt.Errorf("decode pairing response: %w", err)
	}
	if result.DeviceID != cfg.DeviceID || len(result.DeviceToken) < 32 {
		return "", fmt.Errorf("pairing server returned an invalid device credential")
	}
	return result.DeviceToken, nil
}

func pairingEndpoint(baseURL string) (string, error) {
	u, err := url.Parse(baseURL)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("SERVER_URL must be an absolute URL")
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && isLoopbackHost(u.Hostname())) {
		return "", fmt.Errorf("device pairing requires HTTPS (HTTP is allowed only for localhost development)")
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/api/agent/pair"
	u.RawQuery = ""
	u.Fragment = ""
	return u.String(), nil
}

func isLoopbackHost(host string) bool {
	switch strings.ToLower(host) {
	case "localhost", "127.0.0.1", "::1":
		return true
	default:
		return false
	}
}
