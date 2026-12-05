//go:build !linux

package agent
import "github.com/hctty27/remote-commander/internal/protocol"
func createSharedTextRPC(directory string,q protocol.RPCRequest)protocol.RPCResponse{return protocol.RPCResponse{ID:q.ID,Error:"unsupported_method"}}
