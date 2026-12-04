package agent

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"github.com/hctty27/remote-commander/internal/protocol"
)

type Config struct {
	ServerURL        string
	DeviceID         string
	DeviceName       string
	Token            string
	HeartbeatInterval time.Duration
}

func Run(ctx context.Context, cfg Config, logf func(string, ...any)) error {
	if cfg.ServerURL == "" || cfg.DeviceID == "" || cfg.Token == "" {
		return fmt.Errorf("SERVER_URL, DEVICE_ID and AGENT_TOKEN are required")
	}
	if cfg.DeviceName == "" {
		hostname, err := os.Hostname()
		if err != nil {
			return fmt.Errorf("resolve hostname: %w", err)
		}
		cfg.DeviceName = hostname
	}
	if cfg.HeartbeatInterval == 0 {
		cfg.HeartbeatInterval = 15 * time.Second
	}
	if cfg.HeartbeatInterval < 5*time.Second || cfg.HeartbeatInterval > time.Minute {
		return fmt.Errorf("heartbeat interval must be between 5s and 1m")
	}
	if len(cfg.Token) < 32 {
		return fmt.Errorf("AGENT_TOKEN must contain at least 32 characters")
	}
	if logf == nil {
		logf = func(string, ...any) {}
	}

	backoff := time.Second
	for {
		err := runSession(ctx, cfg)
		if ctx.Err() != nil {
			return nil
		}
		logf("connection ended: %v; retrying in %s", err, backoff)

		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
		if backoff < 30*time.Second {
			backoff *= 2
			if backoff > 30*time.Second {
				backoff = 30 * time.Second
			}
		}
	}
}

func runSession(ctx context.Context, cfg Config) error {
	endpoint, err := agentEndpoint(cfg.ServerURL, cfg)
	if err != nil {
		return err
	}
	header := make(http.Header)
	header.Set("Authorization", "Bearer "+cfg.Token)

	conn, _, err := websocket.Dial(ctx, endpoint, &websocket.DialOptions{HTTPHeader: header})
	if err != nil {
		return fmt.Errorf("connect to control plane: %w", err)
	}
	defer conn.Close(websocket.StatusNormalClosure, "agent stopping")

	for {
		if err := wsjson.Write(ctx, conn, protocol.AgentMessage{
			Type:   protocol.MessageHeartbeat,
			SentAt: time.Now().UTC(),
		}); err != nil {
			return fmt.Errorf("send heartbeat: %w", err)
		}

		readCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		var ack protocol.AgentMessage
		err := wsjson.Read(readCtx, conn, &ack)
		cancel()
		if err != nil {
			return fmt.Errorf("read heartbeat acknowledgement: %w", err)
		}
		if ack.Type != protocol.MessageHeartbeatAck {
			return fmt.Errorf("unexpected control-plane message %q", ack.Type)
		}

		timer := time.NewTimer(cfg.HeartbeatInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
	}
}

func agentEndpoint(baseURL string, cfg Config) (string, error) {
	u, err := url.Parse(baseURL)
	if err != nil {
		return "", fmt.Errorf("parse SERVER_URL: %w", err)
	}
	switch u.Scheme {
	case "http":
		u.Scheme = "ws"
	case "https":
		u.Scheme = "wss"
	case "ws", "wss":
	default:
		return "", fmt.Errorf("SERVER_URL must use http, https, ws or wss")
	}
	if u.Path == "" || u.Path == "/" {
		u.Path = "/agent/connect"
	} else {
		u.Path = strings.TrimRight(u.Path, "/") + "/agent/connect"
	}
	query := u.Query()
	query.Set("device_id", cfg.DeviceID)
	query.Set("device_name", cfg.DeviceName)
	query.Set("os", runtime.GOOS)
	query.Set("arch", runtime.GOARCH)
	query.Set("agent_version", "0.1.0-dev")
	u.RawQuery = query.Encode()
	return u.String(), nil
}
