package server

import (
 "context"
 "errors"
 "time"
 "github.com/hctty27/remote-commander/internal/protocol"
)
const sharedTreeScope="files:tree"
type sharedTreeScopeKey struct{}
func(s *Server) sharedTreeRPC(ctx context.Context,id,method,path,query,action string)(*protocol.RPCResponse,error){
 expiry,ok:=ctx.Value(sharedTreeScopeKey{}).(time.Time)
 if !ok||!time.Now().Before(expiry)||!(protocol.RPCRequest{ID:"00000000000000000000000000000000",Method:method,Name:path,Query:query}).Valid(){
  if err:=s.auditRead(ctx,action,id,"denied");err!=nil{return nil,errors.New("audit unavailable")}
  return nil,errors.New("tree scope and valid relative path required")
 }
 ctx,cancel:=context.WithDeadline(ctx,expiry);defer cancel()
 result,err:=s.readAgentRPCQuery(ctx,id,method,action,nil,path,query)
 if err!=nil{return nil,err}
 if !time.Now().Before(expiry){return nil,errors.New("authorization expired")}
 return result,nil
}
