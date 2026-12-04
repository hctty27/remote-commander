package server

import (
	"context"
	"log"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"github.com/hctty27/remote-commander/internal/device"
	"github.com/hctty27/remote-commander/internal/protocol"
)

var deviceIDPattern = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")

func (s *Server) handleAgentConnection(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !validBearer(r, s.cfg.AgentBootstrapToken) {
		w.Header().Set("WWW-Authenticate", "Bearer realm=\"Remote Commander Agent\"")
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	query := r.URL.Query()
	info := device.Info{
		ID:           strings.TrimSpace(query.Get("device_id")),
		Name:         strings.TrimSpace(query.Get("device_name")),
		OS:           strings.TrimSpace(query.Get("os")),
		Architecture: strings.TrimSpace(query.Get("arch")),
		AgentVersion: strings.TrimSpace(query.Get("agent_version")),
	}
	if !deviceIDPattern.MatchString(info.ID) {
		http.Error(w, "invalid device_id", http.StatusBadRequest)
		return
	}
	if info.Name == "" || len(info.Name) > 128 {
		http.Error(w, "device_name must contain 1 to 128 characters", http.StatusBadRequest)
		return
	}
	if len(info.OS) > 32 || len(info.Architecture) > 32 || len(info.AgentVersion) > 64 {
		http.Error(w, "device metadata is too long", http.StatusBadRequest)
		return
	}

	conn, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	defer conn.Close(websocket.StatusNormalClosure, "connection closed")
	conn.SetReadLimit(64 << 10)

	sessionID, registered, err := s.devices.Connect(info)
	if err != nil {
		_ = conn.Close(websocket.StatusInternalError, "unable to register device")
		return
	}
	log.Printf("agent connected: device_id=%s os=%s arch=%s", registered.ID, registered.OS, registered.Architecture)
	defer func() {
		s.devices.Disconnect(info.ID, sessionID)
		log.Printf("agent disconnected: device_id=%s", info.ID)
	}()

	for {
		readCtx, cancel := context.WithTimeout(r.Context(), 3*s.cfg.AgentHeartbeatInterval+5*time.Second)
		var message protocol.AgentMessage
		err := wsjson.Read(readCtx, conn, &message)
		cancel()
		if err != nil {
			return
		}
		if message.Type != protocol.MessageHeartbeat {
			_ = conn.Close(websocket.StatusPolicyViolation, "unsupported agent message")
			return
		}
		if !s.devices.Heartbeat(info.ID, sessionID) {
			_ = conn.Close(websocket.StatusPolicyViolation, "agent session is no longer active")
			return
		}
		ack := protocol.AgentMessage{
			Type:     protocol.MessageHeartbeatAck,
			ServerAt: time.Now().UTC(),
		}
		if err := wsjson.Write(r.Context(), conn, ack); err != nil {
			return
		}
	}
}
