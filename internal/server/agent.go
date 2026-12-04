package server

import (
	"context"
	"log"
	"net/http"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"github.com/hctty27/remote-commander/internal/protocol"
)

func (s *Server) handleAgentConnection(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	token, ok := bearerToken(r)
	if !ok {
		w.Header().Set("WWW-Authenticate", "Bearer realm=\"Remote Commander Agent\"")
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if s.identities == nil {
		http.Error(w, "persistence is not configured", http.StatusServiceUnavailable)
		return
	}
	info, found, err := s.identities.AuthenticateDevice(r.Context(), hashSecret(token))
	if err != nil {
		http.Error(w, "unable to authenticate device", http.StatusInternalServerError)
		return
	}
	if !found {
		w.Header().Set("WWW-Authenticate", "Bearer realm=\"Remote Commander Agent\"")
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	conn, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	defer conn.Close(websocket.StatusNormalClosure, "connection closed")
	conn.SetReadLimit(64 << 10)

	sessionID, registered, err := s.devices.Connect(r.Context(), info)
	if err != nil {
		_ = conn.Close(websocket.StatusInternalError, "unable to register device")
		return
	}
	log.Printf("agent connected: device_id=%s os=%s arch=%s", registered.ID, registered.OS, registered.Architecture)
	defer func() {
		disconnectCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		s.devices.Disconnect(disconnectCtx, info.ID, sessionID)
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
		if !s.devices.Heartbeat(r.Context(), info.ID, sessionID) {
			_ = conn.Close(websocket.StatusPolicyViolation, "agent session is no longer active")
			return
		}
		ack := protocol.AgentMessage{Type: protocol.MessageHeartbeatAck, ServerAt: time.Now().UTC()}
		if err := wsjson.Write(r.Context(), conn, ack); err != nil {
			return
		}
	}
}
