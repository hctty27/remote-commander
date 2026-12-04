package server

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/hctty27/remote-commander/internal/store"
)

type auditStore interface {
	RecordAudit(context.Context,store.AuditEvent)error
	ListAudit(context.Context,int64,int)([]store.AuditEvent,error)
}

func(s *Server) auditRead(ctx context.Context,action,id,outcome string)error{
	a,ok:=s.persistence.(auditStore)
	if !ok {
		if s.cfg.Environment=="production" {return errors.New("audit store unavailable")}
		return nil
	}
	event:=store.AuditEvent{ActorKind:"development",Action:action,DeviceID:id,Outcome:outcome}
	if p,ok:=ctx.Value(accountContextKey{}).(accountIdentity);ok{
		event.ActorKind="account";event.Issuer=p.Issuer;event.Subject=p.Subject
	}
	// Never record request bodies, tokens, raw tool output or arbitrary input.
	if id!="" && !pairingDeviceIDPattern.MatchString(id){event.DeviceID=""}
	auditCtx,cancel:=context.WithTimeout(context.WithoutCancel(ctx),3*time.Second);defer cancel()
	return a.RecordAudit(auditCtx,event)
}

func(s *Server) handleAudit(w http.ResponseWriter,r *http.Request){
	if r.Method!=http.MethodGet{w.Header().Set("Allow","GET");http.Error(w,"method not allowed",405);return}
	a,ok:=s.persistence.(auditStore);if !ok{http.Error(w,"audit store unavailable",503);return}
	before:=int64(0);limit:=100
	var err error
	if raw:=r.URL.Query().Get("before");raw!=""{before,err=strconv.ParseInt(raw,10,64);if err!=nil||before<=0{http.Error(w,"invalid before cursor",400);return}}
	if raw:=r.URL.Query().Get("limit");raw!=""{limit,err=strconv.Atoi(raw);if err!=nil||limit<1||limit>200{http.Error(w,"invalid limit",400);return}}
	ctx,cancel:=context.WithTimeout(r.Context(),5*time.Second);defer cancel()
	events,err:=a.ListAudit(ctx,before,limit);if err!=nil{http.Error(w,"audit store unavailable",503);return}
	writeJSON(w,200,events)
}
