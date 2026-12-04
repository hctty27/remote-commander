package server

import (
 "context"
 "errors"
 "strings"
 "unicode"
 "unicode/utf8"
 "github.com/hctty27/remote-commander/internal/protocol"
)

const sharedCatalogScope="files:catalog"
type sharedCatalogScopeKey struct{}

func(s *Server) sharedCatalog(ctx context.Context,id string)(*protocol.SharedCatalog,error){
 return s.sharedCatalogForAction(ctx,id,"mcp.list_shared_directory")
}

func(s *Server) sharedCatalogForAction(ctx context.Context,id,action string)(*protocol.SharedCatalog,error){
 if allowed,_:=ctx.Value(sharedCatalogScopeKey{}).(bool);!allowed{
  if err:=s.auditRead(ctx,action,id,"denied");err!=nil{return nil,errors.New("audit unavailable")}
  return nil,errors.New("shared catalog scope required")
 }
 response,err:=s.readAgentRPC(ctx,id,protocol.MethodSharedCatalog,action)
 if err!=nil{return nil,err}
 return response.Catalog,nil
}

// Search only the bounded, already-authorized metadata snapshot. No query is
// forwarded as a filesystem path and no file contents are read.
func(s *Server) searchSharedDirectory(ctx context.Context,id,query string)(*protocol.SharedCatalog,error){
 const action="mcp.search_shared_directory"
 if !validCatalogQuery(query){
  if err:=s.auditRead(ctx,action,id,"denied");err!=nil{return nil,errors.New("audit unavailable")}
  return nil,errors.New("query must be a nonempty filename fragment of at most 255 bytes")
 }
 catalog,err:=s.sharedCatalogForAction(ctx,id,action)
 if err!=nil{return nil,err}
 return filterCatalog(catalog,query),nil
}
func validCatalogQuery(query string)bool{
 return strings.TrimSpace(query)!=""&&len(query)<=255&&utf8.ValidString(query)&&!strings.ContainsAny(query,"/\\:")&&strings.IndexFunc(query,unicode.IsControl)<0
}
func filterCatalog(catalog *protocol.SharedCatalog,query string)*protocol.SharedCatalog{
 result:=&protocol.SharedCatalog{Entries:make([]protocol.CatalogEntry,0),Truncated:catalog.Truncated}
 query=strings.ToLower(query)
 for _,entry:=range catalog.Entries{
  if strings.Contains(strings.ToLower(entry.Name),query){result.Entries=append(result.Entries,entry)}
 }
 return result
}
