package server

import (
 "context"
 "encoding/hex"
 "encoding/json"
 "errors"
 "net/http"
 "sync"
 "time"

 "github.com/hctty27/remote-commander/internal/approval"
 "github.com/hctty27/remote-commander/internal/protocol"
 "github.com/hctty27/remote-commander/internal/rpc"
 "github.com/hctty27/remote-commander/internal/store"
)
const sharedCreateScope="files:create"
type sharedCreateScopeKey struct{}
const fileCreateKind="file.create"

type fileCreateStore interface{
 runtimeApprovalStore
 ConsumeFileCreateApproval(context.Context,string,approval.Operation,[]byte)error
}
type createArgs struct{ Name string `json:"name"`;Text string `json:"text"` }
type createDraft struct{op approval.Operation;args createArgs;sessionID string;expires time.Time}
type createDraftStore struct{mu sync.Mutex;items map[string]createDraft}
func(d *createDraftStore)prune(now time.Time){for k,v:=range d.items{if !now.Before(v.expires){delete(d.items,k)}}}
func(d *createDraftStore)get(id string)(createDraft,bool){d.mu.Lock();defer d.mu.Unlock();d.prune(time.Now());v,ok:=d.items[id];return v,ok}
func(d *createDraftStore)remove(id string){d.mu.Lock();defer d.mu.Unlock();delete(d.items,id)}
// Bound unreviewed plaintext in memory; no raw contents are persisted or audited.
func(d *createDraftStore)add(ctx context.Context,p fileCreateStore,draft createDraft,ttl time.Duration)(store.ApprovalRecord,error){
 d.mu.Lock();defer d.mu.Unlock();d.prune(time.Now())
 count:=0;for _,v:=range d.items{if v.op.Issuer==draft.op.Issuer&&v.op.Subject==draft.op.Subject{count++}}
 if len(d.items)>=64||count>=4{return store.ApprovalRecord{},errors.New("pending file creation limit reached")}
 record,err:=p.CreateApproval(ctx,draft.op,ttl);if err!=nil{return record,err}
 draft.expires=record.ExpiresAt
 if d.items==nil{d.items=make(map[string]createDraft)}
 d.items[record.ID]=draft
 return record,nil
}
func(s *Server) createAccount(ctx context.Context)(accountIdentity,time.Time,bool){
 a,ok:=s.approvalAccount(ctx);expiry,scoped:=ctx.Value(sharedCreateScopeKey{}).(time.Time)
 return a,expiry,ok&&s.cfg.FileCreateEnabled&&scoped&&time.Now().Before(expiry)&&ctx.Err()==nil
}
func(s *Server) createOperation(ctx context.Context,a accountIdentity,id string,args createArgs)(createDraft,[]byte,error){
 if !s.cfg.FileCreateEnabled||a.Issuer!=s.cfg.OAuthIssuer||!validSubject(a.Subject)||!pairingDeviceIDPattern.MatchString(id)||!protocol.ValidCreateText(args.Name,args.Text){return createDraft{},nil,errors.New("invalid file creation operation")}
 sid,generation,ok:=s.devices.CurrentSession(id)
 if !ok||len(generation)!=32{return createDraft{},nil,errors.New("device unavailable or access denied")}
 access,ok:=s.persistence.(generationAccessStore);if !ok{return createDraft{},nil,errors.New("access store unavailable")}
 allowed,err:=access.HasDeviceCapabilityGeneration(ctx,a.Issuer,a.Subject,id,generation,store.CapabilityFileCreate)
 if err!=nil||!allowed{return createDraft{},nil,errors.New("device unavailable or access denied")}
 current,_,ok:=s.devices.CurrentSession(id);if !ok||current!=sid{return createDraft{},nil,errors.New("device connection changed")}
 raw,err:=json.Marshal(args);if err!=nil{return createDraft{},nil,err}
 return createDraft{op:approval.Operation{Issuer:a.Issuer,Subject:a.Subject,DeviceID:id,DeviceGeneration:hex.EncodeToString(generation),Kind:fileCreateKind,Arguments:raw},args:args,sessionID:sid},generation,nil
}
func(s *Server) requestFileCreate(ctx context.Context,id,name,text string)(approvalSummary,error){
 a,expiry,ok:=s.createAccount(ctx);if !ok{return approvalSummary{},errors.New("file creation scope required")}
 p,ok:=s.persistence.(fileCreateStore);if !ok{return approvalSummary{},errors.New("approval store unavailable")}
 ctx,cancel:=context.WithDeadline(ctx,expiry);defer cancel()
 ctx,stop:=context.WithTimeout(ctx,5*time.Second);defer stop()
 draft,_,err:=s.createOperation(ctx,a,id,createArgs{Name:name,Text:text});if err!=nil{return approvalSummary{},err}
 ttl:=min(5*time.Minute,time.Until(expiry));if ttl<time.Second{return approvalSummary{},errors.New("authorization expired")}
 record,err:=s.fileCreateDrafts.add(ctx,p,draft,ttl);if err!=nil{return approvalSummary{},errors.New("approval creation unavailable")}
 return runtimeApprovalSummary(record),nil
}
func(s *Server) ownFileCreate(ctx context.Context,id string)(approvalSummary,error){
 a,expiry,ok:=s.createAccount(ctx);if !ok||!validRuntimeApprovalID(id){return approvalSummary{},errors.New("approval unavailable")}
 p,ok:=s.persistence.(fileCreateStore);if !ok{return approvalSummary{},errors.New("approval unavailable")}
 ctx,cancel:=context.WithDeadline(ctx,expiry);defer cancel()
 ctx,stop:=context.WithTimeout(ctx,5*time.Second);defer stop()
 record,found,err:=p.GetApproval(ctx,id)
 if err!=nil||!found||record.Issuer!=a.Issuer||record.Subject!=a.Subject||record.Kind!=fileCreateKind{return approvalSummary{},errors.New("approval unavailable")}
 return runtimeApprovalSummary(record),nil
}
func(s *Server) currentCreateDraft(ctx context.Context,id string)(createDraft,[]byte,error){
 saved,ok:=s.fileCreateDrafts.get(id);if !ok{return createDraft{},nil,errors.New("draft unavailable; request a new approval")}
 fresh,generation,err:=s.createOperation(ctx,accountIdentity{Issuer:saved.op.Issuer,Subject:saved.op.Subject},saved.op.DeviceID,saved.args)
 oldFP,e1:=approval.Fingerprint(saved.op);newFP,e2:=approval.Fingerprint(fresh.op)
 if err!=nil||e1!=nil||e2!=nil||oldFP!=newFP||fresh.sessionID!=saved.sessionID{return createDraft{},nil,errors.New("operation no longer authorized")}
 return saved,generation,nil
}
type createReviewInput struct{ID string `json:"id"`;Fingerprint string `json:"fingerprint"`;Allow *bool `json:"allow"`}
func(s *Server) handleFileCreateReview(w http.ResponseWriter,r *http.Request){
 if r.Method!=http.MethodGet&&r.Method!=http.MethodPost{w.Header().Set("Allow","GET, POST");http.Error(w,"method not allowed",405);return}
 reviewer,ok:=s.approvalAccount(r.Context());if !ok||!s.cfg.FileCreateEnabled{http.Error(w,"review unavailable",403);return}
 // The outer reviewer middleware validates bearer audience and allowlist.
 p,ok:=s.persistence.(fileCreateStore);a,auditOK:=s.persistence.(auditStore);if !ok||!auditOK{http.Error(w,"review unavailable",503);return}
 ctx,cancel:=context.WithTimeout(r.Context(),5*time.Second);defer cancel()
 var input createReviewInput
 if r.Method==http.MethodGet{if len(r.URL.Query()["id"])!=1{http.Error(w,"invalid ID",400);return};input.ID=r.URL.Query().Get("id")}else if err:=decodeJSON(w,r,&input,4096);err!=nil||input.Allow==nil{http.Error(w,"invalid decision",400);return}
 if !validRuntimeApprovalID(input.ID){http.Error(w,"invalid ID",400);return}
 record,found,err:=p.GetApproval(ctx,input.ID)
 if err!=nil{http.Error(w,"approval unavailable",503);return}
 if !found||record.Issuer!=reviewer.Issuer||record.Kind!=fileCreateKind||record.State!=approval.Pending{http.Error(w,"approval unavailable",409);return}
 draft,_,err:=s.currentCreateDraft(ctx,input.ID);if err!=nil||draft.op.Subject!=record.Subject||draft.op.DeviceID!=record.DeviceID||draft.op.Issuer!=record.Issuer{http.Error(w,"draft no longer authorized",409);return}
 fp,err:=approval.Fingerprint(draft.op);if err!=nil{http.Error(w,"approval unavailable",503);return};digest:=hex.EncodeToString(fp[:])
 if r.Method==http.MethodGet{
  if err:=a.RecordAudit(ctx,store.AuditEvent{ActorKind:"admin",Issuer:reviewer.Issuer,Subject:reviewer.Subject,Action:"approval.preview.file.create",DeviceID:record.DeviceID,TargetSubject:record.Subject,Outcome:"success"});err!=nil{http.Error(w,"audit unavailable",503);return}
  writeJSON(w,200,map[string]any{"approval":runtimeApprovalSummary(record),"name":draft.args.Name,"text":draft.args.Text,"bytes":len(draft.args.Text),"sha256":protocol.TextSHA256(draft.args.Text),"fingerprint":digest});return
 }
 if input.Fingerprint!=digest{http.Error(w,"review fingerprint mismatch",409);return}
 if err:=p.DecideApproval(ctx,input.ID,draft.op,reviewer.Subject,*input.Allow);err!=nil{if errors.Is(err,approval.ErrDenied){http.Error(w,"approval no longer pending",409)}else{http.Error(w,"decision unavailable",503)};return}
 if !*input.Allow{s.fileCreateDrafts.remove(input.ID)}
 w.WriteHeader(204)
}
type createOutcome struct{ApprovalID string `json:"approval_id"`;Status string `json:"status"`;Receipt *protocol.FileCreationReceipt `json:"receipt,omitempty"`;Message string `json:"message,omitempty"`}
func(s *Server) executeFileCreate(ctx context.Context,id string)(createOutcome,error){
 a,expiry,ok:=s.createAccount(ctx);if !ok||!validRuntimeApprovalID(id){return createOutcome{},errors.New("file creation scope and approval required")}
 p,ok:=s.persistence.(fileCreateStore);if !ok{return createOutcome{},errors.New("approval store unavailable")}
 ctx,cancel:=context.WithDeadline(ctx,expiry);defer cancel()
 draft,ok:=s.fileCreateDrafts.get(id)
 if !ok||draft.op.Issuer!=a.Issuer||draft.op.Subject!=a.Subject{return createOutcome{},errors.New("approval unavailable")}
 authCtx,stop:=context.WithTimeout(ctx,5*time.Second);defer stop()
 draft,generation,err:=s.currentCreateDraft(authCtx,id);if err!=nil{return createOutcome{},err}
 record,found,err:=p.GetApproval(authCtx,id)
 if err!=nil||!found||record.State!=approval.Approved||record.Subject!=a.Subject||record.Issuer!=a.Issuer||record.DeviceID!=draft.op.DeviceID||record.Kind!=fileCreateKind{return createOutcome{},errors.New("approved operation required")}
 raw,ok:=s.rpcSessions.Load(draft.sessionID);session,sessionOK:=raw.(*rpc.Session)
 if !ok||!sessionOK{return createOutcome{},errors.New("device unavailable")}
 deadline:=time.Now().Add(10*time.Second)
 if expiry.Before(deadline){deadline=expiry};if record.ExpiresAt.Before(deadline){deadline=record.ExpiresAt}
 if time.Until(deadline)<time.Second{return createOutcome{},errors.New("approval or authorization expired")}
 // This transaction is the authorization linearization point. After commit
 // a revocation cannot recall a command already authorized for dispatch.
 if err:=p.ConsumeFileCreateApproval(authCtx,id,draft.op,generation);err!=nil{return createOutcome{},errors.New("authorization or approval consumption failed; no dispatch")}
 s.fileCreateDrafts.remove(id)
 outcome:=createOutcome{ApprovalID:id,Status:"not_created"}
 current,_,live:=s.devices.CurrentSession(draft.op.DeviceID)
 if !live||current!=draft.sessionID||ctx.Err()!=nil||!time.Now().Before(deadline){outcome.Message="connection or authorization expired before dispatch";_ = s.auditRead(ctx,"mcp.create_file.not_dispatched",draft.op.DeviceID,"error");return outcome,nil}
 // Best-effort final live check narrows the gap after the commit.
 access,ok:=s.persistence.(generationAccessStore)
 if !ok{outcome.Message="access unavailable before dispatch";return outcome,nil}
 allowed,e:=access.HasDeviceCapabilityGeneration(authCtx,a.Issuer,a.Subject,draft.op.DeviceID,generation,store.CapabilityFileCreate)
 if e!=nil||!allowed{outcome.Message="access revoked before dispatch";_ = s.auditRead(ctx,"mcp.create_file.not_dispatched",draft.op.DeviceID,"error");return outcome,nil}
 if e=s.auditRead(ctx,"mcp.create_file.dispatch",draft.op.DeviceID,"success");e!=nil{outcome.Message="audit unavailable before dispatch";return outcome,nil}
 callCtx,end:=context.WithDeadline(ctx,deadline);defer end()
 response,e:=session.CallCreate(callCtx,protocol.FileCreateRequest{Name:draft.args.Name,Text:draft.args.Text,DeadlineMillis:deadline.UnixMilli()})
 auditOutcome:="error"
 switch{
 case e!=nil||response.Error=="create_unknown":outcome.Status="unknown";outcome.Message="outcome unknown; inspect device before any new request"
 case response.Error=="create_not_committed"||response.Error=="unsupported_method":outcome.Message="agent rejected creation or target exists"
 case response.Creation!=nil:outcome.Status="created";outcome.Receipt=response.Creation;auditOutcome="success"
 default:outcome.Status="unknown";outcome.Message="unconfirmed agent result; inspect device before any new request"
 }
 if e=s.auditRead(ctx,"mcp.create_file."+outcome.Status,draft.op.DeviceID,auditOutcome);e!=nil{outcome.Status="unknown";outcome.Receipt=nil;outcome.Message="result audit unavailable; inspect device before any new request"}
 return outcome,nil
}
