package server

import (
 "context"
 "bytes"
 "errors"
 "time"
 "github.com/hctty27/remote-commander/internal/protocol"
 "github.com/hctty27/remote-commander/internal/rpc"
 "github.com/hctty27/remote-commander/internal/store"
)

type generationAccessStore interface {
 HasDeviceCapabilityGeneration(context.Context,string,string,string,[]byte,string)(bool,error)
}

func(s *Server) runtimeInfo(ctx context.Context,id string)(*protocol.RuntimeInfo,error){
 response,err:=s.readAgentRPC(ctx,id,protocol.MethodRuntimeInfo,"mcp.get_system_info")
 if err!=nil{return nil,err}
 return response.Runtime,nil
}

func(s *Server) readAgentRPC(ctx context.Context,id,method,action string)(*protocol.RPCResponse,error){
 if method==protocol.MethodRuntimeInfo&&s.cfg.RuntimeApprovalRequired{return nil,errors.New("runtime approval required")}
 return s.readAgentRPCBound(ctx,id,method,action,nil)
}

func(s *Server) readAgentRPCBound(ctx context.Context,id,method,action string,expectedGeneration []byte)(*protocol.RPCResponse,error){
 return s.readAgentRPCNamed(ctx,id,method,action,expectedGeneration,"")
}
func(s *Server) readAgentRPCNamed(ctx context.Context,id,method,action string,expectedGeneration []byte,name string)(*protocol.RPCResponse,error){
 return s.readAgentRPCQuery(ctx,id,method,action,expectedGeneration,name,"")
}
func(s *Server) readAgentRPCQuery(ctx context.Context,id,method,action string,expectedGeneration []byte,name,query string)(result *protocol.RPCResponse,err error){
 outcome:="denied"
 defer func(){
  if e:=s.auditRead(ctx,action,id,outcome);e!=nil{result=nil;err=errors.New("audit unavailable")}
 }()
 account,ok:=ctx.Value(accountContextKey{}).(accountIdentity)
 if !ok||s.cfg.OAuthIssuer==""||account.Issuer!=s.cfg.OAuthIssuer||!validSubject(account.Subject)||!pairingDeviceIDPattern.MatchString(id){return nil,errors.New("device unavailable or access denied")}
 capability:=""
 switch method {case protocol.MethodRuntimeInfo:capability=store.CapabilityRuntimeRead;case protocol.MethodSharedCatalog:capability=store.CapabilityCatalogRead;case protocol.MethodSharedFile:capability=store.CapabilityFileRead;if !protocol.ValidSharedFileName(name){return nil,errors.New("invalid file name")};case protocol.MethodTreeRead,protocol.MethodTreeList,protocol.MethodTreeFind,protocol.MethodTreeSearch:capability=store.CapabilityTreeRead;if !(protocol.RPCRequest{ID:"00000000000000000000000000000000",Method:method,Name:name,Query:query}).Valid(){return nil,errors.New("invalid tree request")};default:return nil,errors.New("unsupported operation")}
 access,ok:=s.persistence.(generationAccessStore)
 if !ok{return nil,errors.New("access store unavailable")}
 sessionID,generation,ok:=s.devices.CurrentSession(id)
 if !ok||len(generation)!=32||(expectedGeneration!=nil&&!bytes.Equal(generation,expectedGeneration)){return nil,errors.New("device unavailable or access denied")}
 verify:=func()(bool,error){
  current,_,exists:=s.devices.CurrentSession(id)
  if !exists||current!=sessionID{return false,nil}
  return access.HasDeviceCapabilityGeneration(ctx,account.Issuer,account.Subject,id,generation,capability)
 }
 allowed,e:=verify()
 if e!=nil{outcome="error";return nil,errors.New("access verification unavailable")}
 if !allowed{return nil,errors.New("device unavailable or access denied")}
 raw,ok:=s.rpcSessions.Load(sessionID)
 if !ok{return nil,errors.New("device has not enabled runtime information")}
 session,ok:=raw.(*rpc.Session)
 if !ok{return nil,errors.New("device unavailable")}
 // Audit intent before dispatch; successful reads require a second audit write.
 if e:=s.auditRead(ctx,action+".request",id,"success");e!=nil{outcome="error";return nil,errors.New("audit unavailable")}
 callCtx,cancel:=context.WithTimeout(ctx,10*time.Second);defer cancel()
 var response protocol.RPCResponse
 if method==protocol.MethodSharedFile{response,e=session.CallFile(callCtx,name)}else if capability==store.CapabilityTreeRead{response,e=session.CallTree(callCtx,method,name,query)}else{response,e=session.Call(callCtx,method)}
 if e!=nil||!response.Matches(method)||response.Error!=""{outcome="error";return nil,errors.New("device read request failed")}
 allowed,e=verify()
 if e!=nil{outcome="error";return nil,errors.New("access verification unavailable")}
 if !allowed{return nil,errors.New("device unavailable or access denied")}
 outcome="success"
 return &response,nil
}
