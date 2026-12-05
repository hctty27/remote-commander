package agent

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"github.com/hctty27/remote-commander/internal/protocol"
)

type Config struct {
	ServerURL         string
	DeviceID          string
	Token             string
	HeartbeatInterval time.Duration
	EnableRuntimeInfo bool
 SharedDirectory string
 FileReadDirectory string
 FileTreeDirectory string
 FileCreateDirectory string
}

func Run(ctx context.Context, cfg Config, logf func(string, ...any)) error {
	if cfg.ServerURL == "" || cfg.DeviceID == "" || cfg.Token == "" {
		return fmt.Errorf("SERVER_URL, DEVICE_ID and device token are required")
	}
	if cfg.HeartbeatInterval == 0 {
		cfg.HeartbeatInterval = 15 * time.Second
	}
	if cfg.HeartbeatInterval < 5*time.Second || cfg.HeartbeatInterval > time.Minute {
		return fmt.Errorf("heartbeat interval must be between 5s and 1m")
	}
	if len(cfg.Token) < 32 {
		return fmt.Errorf("device token must contain at least 32 characters")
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
		logf("device %s connection ended: %v; retrying in %s", cfg.DeviceID, err, backoff)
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
	endpoint, err := agentEndpoint(cfg.ServerURL)
	if err != nil {
		return err
	}
	header := make(http.Header)
	header.Set("Authorization", "Bearer "+cfg.Token)
	options:=&websocket.DialOptions{HTTPHeader: header, HTTPClient: &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	if cfg.EnableRuntimeInfo || cfg.SharedDirectory!="" || cfg.FileReadDirectory!="" || cfg.FileTreeDirectory!="" || cfg.FileCreateDirectory!="" {options.Subprotocols=[]string{protocol.RPCSubprotocol}}
	conn, _, err := websocket.Dial(ctx, endpoint, options)
	if err != nil {
		return fmt.Errorf("connect to control plane: %w", err)
	}
	defer conn.Close(websocket.StatusNormalClosure, "agent stopping")
	conn.SetReadLimit(64<<10)
	if conn.Subprotocol()==protocol.RPCSubprotocol && (cfg.EnableRuntimeInfo||cfg.SharedDirectory!=""||cfg.FileReadDirectory!=""||cfg.FileTreeDirectory!=""||cfg.FileCreateDirectory!="") {return runRealtime(ctx,conn,cfg)}

	for {
		if err := wsjson.Write(ctx, conn, protocol.AgentMessage{
			Type: protocol.MessageHeartbeat, SentAt: time.Now().UTC(),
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
		if ack.Type != protocol.MessageHeartbeatAck || ack.Response != nil {
			return fmt.Errorf("unexpected control-plane message %q", ack.Type)
		}
		if ack.Request != nil {
			if !cfg.EnableRuntimeInfo {return fmt.Errorf("RPC capability disabled")}
			if !protocol.ValidRequestID(ack.Request.ID) {return fmt.Errorf("invalid RPC request ID")}
			response:=runtimeRPC(*ack.Request)
			writeCtx,stop:=context.WithTimeout(ctx,5*time.Second)
			err:=wsjson.Write(writeCtx,conn,protocol.AgentMessage{Type:protocol.MessageRPCResponse,Response:&response})
			stop()
			if err!=nil{return fmt.Errorf("send RPC response: %w",err)}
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

func agentEndpoint(baseURL string) (string, error) {
	u, err := url.Parse(baseURL)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("SERVER_URL must be an absolute URL")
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
	u.Path = strings.TrimRight(u.Path, "/") + "/agent/connect"
	u.RawQuery = ""
	u.Fragment = ""
	if u.Scheme == "ws" && !isLoopbackHost(u.Hostname()) {
		return "", fmt.Errorf("unencrypted websocket is allowed only for localhost development")
	}
	return u.String(), nil
}

