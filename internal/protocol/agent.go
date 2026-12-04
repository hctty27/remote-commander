package protocol

import "time"

const (
	MessageHeartbeat    = "heartbeat"
	MessageHeartbeatAck = "heartbeat_ack"
	MessageRPCResponse = "rpc_response"
)

type AgentMessage struct {
	Type      string    `json:"type"`
	SentAt    time.Time `json:"sent_at,omitempty"`
	ServerAt  time.Time `json:"server_at,omitempty"`
	Request *RPCRequest `json:"request,omitempty"`
	Response *RPCResponse `json:"response,omitempty"`
}
