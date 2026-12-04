package server

import (
 "context"
 "errors"
 "github.com/hctty27/remote-commander/internal/protocol"
)

const sharedCatalogScope="files:catalog"
type sharedCatalogScopeKey struct{}

func(s *Server) sharedCatalog(ctx context.Context,id string)(*protocol.SharedCatalog,error){
 if allowed,_:=ctx.Value(sharedCatalogScopeKey{}).(bool);!allowed{
  if err:=s.auditRead(ctx,"mcp.list_shared_directory",id,"denied");err!=nil{return nil,errors.New("audit unavailable")}
  return nil,errors.New("shared catalog scope required")
 }
 response,err:=s.readAgentRPC(ctx,id,protocol.MethodSharedCatalog,"mcp.list_shared_directory")
 if err!=nil{return nil,err}
 return response.Catalog,nil
}
