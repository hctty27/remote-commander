package agent

import (
 "runtime"
 "github.com/hctty27/remote-commander/internal/protocol"
)

// Only a fixed, non-sensitive runtime probe is supported. No arbitrary
// commands, paths, environment values or user-supplied arguments are accepted.
func runtimeRPC(request protocol.RPCRequest)protocol.RPCResponse{
 response:=protocol.RPCResponse{ID:request.ID}
 if request.Method!=protocol.MethodRuntimeInfo{
  response.Error="unsupported_method"
  return response
 }
 response.Runtime=&protocol.RuntimeInfo{OS:runtime.GOOS,Architecture:runtime.GOARCH,LogicalCPU:runtime.NumCPU(),GoVersion:runtime.Version(),Metrics:collectSystemMetrics()}
 return response
}
