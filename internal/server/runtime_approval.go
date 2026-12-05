package server

import (
 "context"
 "encoding/hex"
 "errors"
 "net/http"
 "time"

 "github.com/hctty27/remote-commander/internal/approval"
 "github.com/hctty27/remote-commander/internal/protocol"
 "github.com/hctty27/remote-commander/internal/store"
)

const runtimeApprovalKind="runtime.info"
type runtimeApprovalStore interface{
 CreateApproval(context.Context,approval.Operation,time.Duration)(store.ApprovalRecord,error)
 GetApproval(context.Context,string)(store.ApprovalRecord,bool,error)
 DecideApproval(context.Context,string,approval.Operation,string,bool)error
 ConsumeApproval(context.Context,string,approval.Operation)error
}
func validRuntimeApprovalID(id string)bool{
 if len(id)!=32{return false};_,err:=hex.DecodeString(id);return err==nil
}
func(s *Server) approvalAccount(ctx context.Context)(accountIdentity,bool){
 a,ok:=ctx.Value(accountContextKey{}).(accountIdentity)
 return a,ok&&s.cfg.OAuthIssuer!=""&&a.Issuer==s.cfg.OAuthIssuer&&validSubject(a.Subject)
}
// The sole supported operation has no user-supplied command, path or arguments.
// Its immutable fingerprint binds requester, device and credential generation.
func(s *Server) runtimeApprovalOperation(ctx context.Context,a accountIdentity,id string)(approval.Operation,[]byte,error){
 if !s.cfg.RuntimeApprovalRequired||a.Issuer!=s.cfg.OAuthIssuer||!validSubject(a.Subject)||!pairingDeviceIDPattern.MatchString(id){return approval.Operation{},nil,errors.New("approval unavailable")}
 sessionID,generation,ok:=s.devices.CurrentSession(id)
 if !ok||len(generation)!=32{return approval.Operation{},nil,errors.New("device unavailable or access denied")}
 access,ok:=s.persistence.(generationAccessStore);if !ok{return approval.Operation{},nil,errors.New("access store unavailable")}
 allowed,err:=access.HasDeviceCapabilityGeneration(ctx,a.Issuer,a.Subject,id,generation,store.CapabilityRuntimeRead)
 if err!=nil||!allowed{return approval.Operation{},nil,errors.New("device unavailable or access denied")}
 current,_,ok:=s.devices.CurrentSession(id);if !ok||current!=sessionID{return approval.Operation{},nil,errors.New("device connection changed")}
 return approval.Operation{Issuer:a.Issuer,Subject:a.Subject,DeviceID:id,DeviceGeneration:hex.EncodeToString(generation),Kind:runtimeApprovalKind,Arguments:[]byte("{}")},generation,nil
}
func runtimeApprovalSummary(r store.ApprovalRecord)approvalSummary{
 return approvalSummary{ID:r.ID,Issuer:r.Issuer,Subject:r.Subject,DeviceID:r.DeviceID,Kind:r.Kind,State:string(r.State),Reviewer:r.Reviewer,CreatedAt:r.CreatedAt,ExpiresAt:r.ExpiresAt}
}
func(s *Server) requestRuntimeApproval(ctx context.Context,id string)(approvalSummary,error){
 a,ok:=s.approvalAccount(ctx);if !ok{return approvalSummary{},errors.New("account authorization required")}
 p,ok:=s.persistence.(runtimeApprovalStore);if !ok{return approvalSummary{},errors.New("approval store unavailable")}
 ctx,cancel:=context.WithTimeout(ctx,5*time.Second);defer cancel()
 op,_,err:=s.runtimeApprovalOperation(ctx,a,id);if err!=nil{return approvalSummary{},err}
 record,err:=p.CreateApproval(ctx,op,5*time.Minute);if err!=nil{return approvalSummary{},errors.New("approval creation failed")}
 return runtimeApprovalSummary(record),nil
}
func(s *Server) ownRuntimeApproval(ctx context.Context,id string)(approvalSummary,error){
 a,ok:=s.approvalAccount(ctx);if !ok||!s.cfg.RuntimeApprovalRequired||!validRuntimeApprovalID(id){return approvalSummary{},errors.New("approval unavailable")}
 p,ok:=s.persistence.(runtimeApprovalStore);if !ok{return approvalSummary{},errors.New("approval store unavailable")}
 ctx,cancel:=context.WithTimeout(ctx,5*time.Second);defer cancel()
 record,found,err:=p.GetApproval(ctx,id)
 if err!=nil||!found||record.Issuer!=a.Issuer||record.Subject!=a.Subject||record.Kind!=runtimeApprovalKind{return approvalSummary{},errors.New("approval unavailable")}
 return runtimeApprovalSummary(record),nil
}
func(s *Server) runtimeInfoWithApproval(ctx context.Context,id,approvalID string)(*protocol.RuntimeInfo,error){
 if !s.cfg.RuntimeApprovalRequired{
  if approvalID!=""{return nil,errors.New("runtime approvals disabled")}
  return s.runtimeInfo(ctx,id)
 }
 a,ok:=s.approvalAccount(ctx);if !ok||!validRuntimeApprovalID(approvalID){return nil,errors.New("valid runtime approval required")}
 p,ok:=s.persistence.(runtimeApprovalStore);if !ok{return nil,errors.New("approval store unavailable")}
 op,generation,err:=s.runtimeApprovalOperation(ctx,a,id);if err!=nil{return nil,err}
 // Consume before dispatch. The existing RPC checks live grants before and
 // after the read and must use the same credential generation. A failed read
 // is not retried or refunded. This is not a mutation dispatch transaction.
 consumeCtx,cancel:=context.WithTimeout(ctx,5*time.Second)
 err=p.ConsumeApproval(consumeCtx,approvalID,op);cancel()
 if err!=nil{return nil,errors.New("approval missing, expired, consumed or mismatched")}
 response,err:=s.readAgentRPCBound(ctx,id,protocol.MethodRuntimeInfo,"mcp.get_system_info.approved",generation)
 if err!=nil{return nil,err};return response.Runtime,nil
}
type runtimeApprovalDecision struct{ID string `json:"id"`;Allow *bool `json:"allow"`}
func(s *Server) handleRuntimeApprovalDecision(w http.ResponseWriter,r *http.Request){
 if r.Method!=http.MethodPost{w.Header().Set("Allow","POST");http.Error(w,"method not allowed",405);return}
 reviewer,ok:=s.approvalAccount(r.Context());if !ok||!s.cfg.RuntimeApprovalRequired{http.Error(w,"review unavailable",403);return}
 p,ok:=s.persistence.(runtimeApprovalStore);if !ok{http.Error(w,"approval store unavailable",503);return}
 var input runtimeApprovalDecision
 if err:=decodeJSON(w,r,&input,4096);err!=nil||input.Allow==nil||!validRuntimeApprovalID(input.ID){http.Error(w,"invalid decision",400);return}
 ctx,cancel:=context.WithTimeout(r.Context(),5*time.Second);defer cancel()
 record,found,err:=p.GetApproval(ctx,input.ID)
 if err!=nil{http.Error(w,"approval store unavailable",503);return}
 if !found||record.Issuer!=reviewer.Issuer||record.Kind!=runtimeApprovalKind||record.State!=approval.Pending{http.Error(w,"approval unavailable",409);return}
 op,_,err:=s.runtimeApprovalOperation(ctx,accountIdentity{Issuer:record.Issuer,Subject:record.Subject},record.DeviceID)
 if err!=nil{http.Error(w,"operation no longer authorized",409);return}
 if err:=p.DecideApproval(ctx,input.ID,op,reviewer.Subject,*input.Allow);err!=nil{if errors.Is(err,approval.ErrDenied){http.Error(w,"approval no longer pending",409)}else{http.Error(w,"decision unavailable",503)};return}
 w.WriteHeader(204)
}
