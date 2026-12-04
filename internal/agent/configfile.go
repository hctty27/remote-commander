package agent

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

type SavedCredentials struct {
	ServerURL string `json:"server_url"`
	DeviceID  string `json:"device_id"`
	Token     string `json:"token"`
}

func CredentialsPath() (string, error) {
	if path := os.Getenv("AGENT_CONFIG_PATH"); path != "" {
		if !filepath.IsAbs(path) { return "", fmt.Errorf("AGENT_CONFIG_PATH must be absolute") }
		return filepath.Clean(path), nil
	}
	base, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("resolve user config directory: %w", err)
	}
	return filepath.Join(base, "RemoteCommander", "agent.json"), nil
}

func SaveCredentials(credentials SavedCredentials) (string, error) {
	if credentials.ServerURL == "" || credentials.DeviceID == "" || len(credentials.Token) < 32 {
		return "", fmt.Errorf("refusing to save incomplete agent credentials")
	}
	path, err := CredentialsPath()
	if err != nil {
		return "", err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", fmt.Errorf("create agent config directory: %w", err)
	}
	file, err := os.CreateTemp(dir, ".agent-*.tmp")
	if err != nil {
		return "", fmt.Errorf("create temporary credential file: %w", err)
	}
	tmp := file.Name()
	defer os.Remove(tmp)

	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		return "", fmt.Errorf("secure temporary credential file: %w", err)
	}
	encoder := json.NewEncoder(file)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(credentials); err != nil {
		_ = file.Close()
		return "", fmt.Errorf("write agent credentials: %w", err)
	}
	if err := file.Close(); err != nil {
		return "", fmt.Errorf("close agent credentials: %w", err)
	}

	backup := path + ".bak"
	_ = os.Remove(backup)
	hadPrevious := false
	if _, err := os.Stat(path); err == nil {
		if err := os.Rename(path, backup); err != nil {
			return "", fmt.Errorf("backup previous agent credentials: %w", err)
		}
		hadPrevious = true
	} else if !os.IsNotExist(err) {
		return "", fmt.Errorf("inspect previous agent credentials: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		if hadPrevious {
			_ = os.Rename(backup, path)
		}
		return "", fmt.Errorf("install agent credentials: %w", err)
	}
	if hadPrevious {
		_ = os.Remove(backup)
	}
	if err := os.Chmod(path, 0600); err != nil {
		return "", fmt.Errorf("set agent credential file permissions: %w", err)
	}
	return path, nil
}

func LoadCredentials() (SavedCredentials, error) {
	path, err := CredentialsPath()
	if err != nil {
		return SavedCredentials{}, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return SavedCredentials{}, err
	}
	var credentials SavedCredentials
	if err := json.Unmarshal(data, &credentials); err != nil {
		return SavedCredentials{}, fmt.Errorf("decode agent credentials: %w", err)
	}
	if credentials.ServerURL == "" || credentials.DeviceID == "" || len(credentials.Token) < 32 {
		return SavedCredentials{}, fmt.Errorf("saved agent credentials are incomplete")
	}
	return credentials, nil
}
