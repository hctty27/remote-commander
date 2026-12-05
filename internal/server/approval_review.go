package server

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/hctty27/remote-commander/internal/store"
)

const approvalReviewScope="approvals:review"

type approvalReviewStore interface {
	ListApprovals(context.Context,int)([]store.ApprovalRecord,error)
}

func(s *Server) requireApprovalReviewer(next http.Handler)http.Handler{
	client:=&http.Client{Timeout:5*time.Second,CheckRedirect:func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse}}
	return http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
		// Disabled by default; no shared admin token or MCP token fallback.
		if s.cfg.OAuthIssuer==""||len(s.cfg.ApprovalReviewerSubjects)==0{http.NotFound(w,r);return}
		token,ok:=bearerToken(r)
		if !ok||len(token)>8192{w.Header().Set("WWW-Authenticate","Bearer");http.Error(w,"unauthorized",401);return}
		result,err:=s.introspect(r.Context(),client,token)
		if err!=nil{http.Error(w,"authorization unavailable",503);return}
		resource:=strings.TrimRight(s.cfg.PublicBaseURL,"/")+"/api/approval-review"
		valid,scoped:=result.authorizedScope(resource,s.cfg.OAuthIssuer,approvalReviewScope,time.Now())
		if !valid||!validSubject(result.Subject)||result.Issuer!=s.cfg.OAuthIssuer||result.Expires==0 {
			w.Header().Set("WWW-Authenticate","Bearer error=\"invalid_token\"");http.Error(w,"unauthorized",401);return
		}
		allowed:=false
		for _,subject:=range s.cfg.ApprovalReviewerSubjects{if subject==result.Subject{allowed=true;break}}
		if !scoped||!allowed{http.Error(w,"reviewer access denied",403);return}
		principal:=accountIdentity{Issuer:result.Issuer,Subject:result.Subject}
		ctx,cancel:=context.WithDeadline(r.Context(),time.Unix(result.Expires,0));defer cancel()
		next.ServeHTTP(w,r.WithContext(context.WithValue(ctx,accountContextKey{},principal)))
	})
}

type approvalSummary struct {
	ID string `json:"id"`
	Issuer string `json:"issuer"`
	Subject string `json:"subject"`
	DeviceID string `json:"device_id"`
	Kind string `json:"kind"`
	State string `json:"state"`
	Reviewer string `json:"reviewer,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

func(s *Server) handleApprovalReview(w http.ResponseWriter,r *http.Request){
	if r.Method!=http.MethodGet{w.Header().Set("Allow","GET");http.Error(w,"method not allowed",405);return}
	reviewer,ok:=r.Context().Value(accountContextKey{}).(accountIdentity)
	if !ok{http.Error(w,"reviewer access denied",403);return}
	p,ok:=s.persistence.(approvalReviewStore)
	a,auditOK:=s.persistence.(auditStore)
	if !ok||!auditOK{http.Error(w,"approval store unavailable",503);return}
	limit:=50
	if raw:=r.URL.Query().Get("limit");raw!=""{v,err:=strconv.Atoi(raw);if err!=nil||v<1||v>100{http.Error(w,"invalid limit",400);return};limit=v}
	ctx,cancel:=context.WithTimeout(r.Context(),5*time.Second);defer cancel()
	records,err:=p.ListApprovals(ctx,limit)
	outcome:="success";if err!=nil{outcome="error"}
	auditCtx,stop:=context.WithTimeout(context.WithoutCancel(ctx),3*time.Second);defer stop()
	if auditErr:=a.RecordAudit(auditCtx,store.AuditEvent{ActorKind:"admin",Issuer:reviewer.Issuer,Subject:reviewer.Subject,Action:"approval.list",Outcome:outcome});auditErr!=nil||err!=nil{http.Error(w,"approval review unavailable",503);return}
	out:=make([]approvalSummary,0,len(records))
	for _,r:=range records{out=append(out,approvalSummary{ID:r.ID,Issuer:r.Issuer,Subject:r.Subject,DeviceID:r.DeviceID,Kind:r.Kind,State:string(r.State),Reviewer:r.Reviewer,CreatedAt:r.CreatedAt,ExpiresAt:r.ExpiresAt})}
	writeJSON(w,200,out)
}
