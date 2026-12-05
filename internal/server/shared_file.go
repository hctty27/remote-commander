package server

import (
 "context"
 "errors"
 "time"
 "github.com/hctty27/remote-commander/internal/protocol"
)
const sharedFileScope="files:read"
type sharedFileScopeKey struct{}
func(s *Server) readSharedFile(ctx context.Context,id,name string)(*protocol.SharedFile,error){
 const action="mcp.read_shared_file"
 expiry,ok:=ctx.Value(sharedFileScopeKey{}).(time.Time)
 if !ok||!time.Now().Before(expiry)||!protocol.ValidSharedFileName(name){
  if err:=s.auditRead(ctx,action,id,"denied");err!=nil{return nil,errors.New("audit unavailable")}
  return nil,errors.New("file read scope and valid name required")
 }
 ctx,cancel:=context.WithDeadline(ctx,expiry);defer cancel()
 response,err:=s.readAgentRPCNamed(ctx,id,protocol.MethodSharedFile,action,nil,name)
 if err!=nil{return nil,err}
 if !time.Now().Before(expiry)||response.File==nil||response.File.Name!=name{return nil,errors.New("file read unavailable")}
 return response.File,nil
}
