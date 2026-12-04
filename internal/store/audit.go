package store

import (
	"context"
	"time"
)

type AuditEvent struct {
	ID int64 `json:"id"`
	OccurredAt time.Time `json:"occurred_at"`
	ActorKind string `json:"actor_kind"`
	Issuer string `json:"issuer,omitempty"`
	Subject string `json:"subject,omitempty"`
	Action string `json:"action"`
	DeviceID string `json:"device_id,omitempty"`
	TargetSubject string `json:"target_subject,omitempty"`
	Outcome string `json:"outcome"`
}

func (p *Postgres) RecordAudit(ctx context.Context, e AuditEvent) error {
	_,err:=p.pool.Exec(ctx,"INSERT INTO audit_events(actor_kind,issuer,subject,action,device_id,target_subject,outcome) VALUES ($1,$2,$3,$4,$5,$6,$7)",e.ActorKind,e.Issuer,e.Subject,e.Action,e.DeviceID,e.TargetSubject,e.Outcome)
	return err
}

func (p *Postgres) ListAudit(ctx context.Context,before int64,limit int)([]AuditEvent,error){
	if limit<1 || limit>200 {limit=100}
	rows,err:=p.pool.Query(ctx,"SELECT id,occurred_at,actor_kind,issuer,subject,action,device_id,target_subject,outcome FROM audit_events WHERE ($1::bigint=0 OR id<$1) ORDER BY id DESC LIMIT $2",before,limit)
	if err!=nil{return nil,err}
	defer rows.Close()
	out:=make([]AuditEvent,0)
	for rows.Next(){var e AuditEvent;if err:=rows.Scan(&e.ID,&e.OccurredAt,&e.ActorKind,&e.Issuer,&e.Subject,&e.Action,&e.DeviceID,&e.TargetSubject,&e.Outcome);err!=nil{return nil,err};out=append(out,e)}
	return out,rows.Err()
}
