package agent

import (
 "testing"
 "runtime"
 "github.com/hctty27/remote-commander/internal/protocol"
)
func TestRuntimeRPC(t *testing.T){
 id:="0123456789abcdef0123456789abcdef"
 r:=runtimeRPC(protocol.RPCRequest{ID:id,Method:protocol.MethodRuntimeInfo})
 if !r.Valid()||r.Runtime.OS!=runtime.GOOS||r.Runtime.Architecture!=runtime.GOARCH||r.Runtime.LogicalCPU!=runtime.NumCPU(){t.Fatal("invalid runtime probe")}
 r=runtimeRPC(protocol.RPCRequest{ID:id,Method:"shell"})
 if !r.Valid()||r.Error!="unsupported_method"||r.Runtime!=nil{t.Fatal("unsupported method not rejected")}
}
