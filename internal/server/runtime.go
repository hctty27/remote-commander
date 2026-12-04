package server

import (
 "context"
 "errors"
 "time"
 "github.com/hctty27/remote-commander/internal/protocol"
 "github.com/hctty27/remote-commander/internal/rpc"
)

type generationAccessStore interface {
 HasDeviceReadGeneration(context.Context,string,string,string,[]byte)(bool,error)
}

func(s *Server) runtimeInfo(ctx context.Context,id string)(result *protocol.RuntimeInfo,err error){
 outcome:="denied"
 defer func(){
  if e:=s.auditRead(ctx,"mcp.get_system_info",id,outcome);e!=nil{result=nil;err=errors.New("audit unavailable")}
 }()
 account,ok:=ctx.Value(accountContextKey{}).(accountIdentity)
 if !ok||s.cfg.OAuthIssuer==""||account.Issuer!=s.cfg.OAuthIssuer||!validSubject(account.Subject)||!pairingDeviceIDPattern.MatchString(id){return nil,errors.New("device unavailable or access denied")}
 access,ok:=s.persistence.(generationAccessStore)
 if !ok{return nil,errors.New("access store unavailable")}
 sessionID,generation,ok:=s.devices.CurrentSession(id)
 if !ok||len(generation)!=32{return nil,errors.New("device unavailable or access denied")}
 verify:=func()(bool,error){
  current,_,exists:=s.devices.CurrentSession(id)
  if !exists||current!=sessionID{return false,nil}
  return access.HasDeviceReadGeneration(ctx,account.Issuer,account.Subject,id,generation)
 }
 allowed,e:=verify()
 if e!=nil{outcome="error";return nil,errors.New("access verification unavailable")}
 if !allowed{return nil,errors.New("device unavailable or access denied")}
 raw,ok:=s.rpcSessions.Load(sessionID)
 if !ok{return nil,errors.New("device has not enabled runtime information")}
 session,ok:=raw.(*rpc.Session)
 if !ok{return nil,errors.New("device unavailable")}
 // Audit intent before dispatch; successful reads require a second audit write.
 if e:=s.auditRead(ctx,"mcp.get_system_info.request",id,"success");e!=nil{outcome="error";return nil,errors.New("audit unavailable")}
 callCtx,cancel:=context.WithTimeout(ctx,10*time.Second);defer cancel()
 response,e:=session.Call(callCtx,protocol.MethodRuntimeInfo)
 if e!=nil||response.Runtime==nil||response.Error!=""{outcome="error";return nil,errors.New("device runtime request failed")}
 allowed,e=verify()
 if e!=nil{outcome="error";return nil,errors.New("access verification unavailable")}
 if !allowed{return nil,errors.New("device unavailable or access denied")}
 outcome="success"
 return response.Runtime,nil
}
