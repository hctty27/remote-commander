package store

import (
 "context"
 "crypto/rand"
 "encoding/hex"
 "errors"
 "strings"
 "time"
 "unicode"

 "github.com/hctty27/remote-commander/internal/approval"
 "github.com/jackc/pgx/v5"
)

type ApprovalRecord struct {
 ID, Issuer, Subject, DeviceID, Kind string
 State approval.State
 Reviewer string
 CreatedAt, ExpiresAt time.Time
}

// Internal repository only. Callers must authenticate identities and validate
// operations. This does not grant permission to dispatch or execute anything.
func(p *Postgres) CreateApproval(ctx context.Context, op approval.Operation, ttl time.Duration)(ApprovalRecord,error){
 fp,err:=approval.Fingerprint(op)
 if err!=nil||ttl<time.Second||ttl>10*time.Minute{return ApprovalRecord{},approval.ErrInvalid}
 random:=make([]byte,16)
 if _,err:=rand.Read(random);err!=nil{return ApprovalRecord{},err}
 id:=hex.EncodeToString(random)
 var r ApprovalRecord
 q:=`WITH created AS (
 INSERT INTO operation_approvals(id,issuer,subject,device_id,operation_kind,fingerprint,expires_at)
 VALUES ($1,$2,$3,$4,$5,$6,clock_timestamp()+$7::bigint*interval '1 millisecond')
 RETURNING id,issuer,subject,device_id,operation_kind,state,reviewer,created_at,expires_at
 ), logged AS (
 INSERT INTO audit_events(actor_kind,issuer,subject,action,device_id,outcome)
 SELECT 'account',issuer,subject,'approval.create',device_id,'success' FROM created
 )
 SELECT id,issuer,subject,device_id,operation_kind,state,reviewer,created_at,expires_at FROM created`
 err=p.pool.QueryRow(ctx,q,id,op.Issuer,op.Subject,op.DeviceID,op.Kind,fp[:],ttl.Milliseconds()).Scan(&r.ID,&r.Issuer,&r.Subject,&r.DeviceID,&r.Kind,&r.State,&r.Reviewer,&r.CreatedAt,&r.ExpiresAt)
 return r,err
}

// Reviewer must be supplied by a trusted authenticated review layer.
func(p *Postgres) DecideApproval(ctx context.Context,id string,op approval.Operation,reviewer string,allow bool)error{
 fp,err:=approval.Fingerprint(op)
 if err!=nil||!validApprovalID(id)||reviewer==""||len(reviewer)>255||strings.TrimSpace(reviewer)!=reviewer||strings.IndexFunc(reviewer,unicode.IsControl)>=0{return approval.ErrInvalid}
 state,action:="rejected","approval.reject"
 if allow{state,action="approved","approval.approve"}
 q:=`WITH changed AS (
 UPDATE operation_approvals SET state=$3,reviewer=$4,decided_at=clock_timestamp()
 WHERE id=$1 AND fingerprint=$2 AND state='pending' AND expires_at>clock_timestamp()
 RETURNING issuer,subject,device_id
 )
 INSERT INTO audit_events(actor_kind,issuer,subject,action,device_id,target_subject,outcome)
 SELECT 'admin',issuer,$4,$5,device_id,subject,'success' FROM changed`
 tag,err:=p.pool.Exec(ctx,q,id,fp[:],state,reviewer,action)
 if err!=nil{return err}
 if tag.RowsAffected()!=1{return approval.ErrDenied}
 return nil
}

// Consume is a state transition only. A future dispatch transaction must
// additionally recheck live grants, credential generation and local policy.
func(p *Postgres) ConsumeApproval(ctx context.Context,id string,op approval.Operation)error{
 fp,err:=approval.Fingerprint(op)
 if err!=nil||!validApprovalID(id){return approval.ErrInvalid}
 q:=`WITH changed AS (
 UPDATE operation_approvals SET state='consumed',consumed_at=clock_timestamp()
 WHERE id=$1 AND fingerprint=$2 AND state='approved' AND expires_at>clock_timestamp()
 RETURNING issuer,subject,device_id
 )
 INSERT INTO audit_events(actor_kind,issuer,subject,action,device_id,outcome)
 SELECT 'account',issuer,subject,'approval.consume',device_id,'success' FROM changed`
 tag,err:=p.pool.Exec(ctx,q,id,fp[:])
 if err!=nil{return err}
 if tag.RowsAffected()!=1{return approval.ErrDenied}
 return nil
}

func(p *Postgres) GetApproval(ctx context.Context,id string)(ApprovalRecord,bool,error){
 if !validApprovalID(id){return ApprovalRecord{},false,approval.ErrInvalid}
 var r ApprovalRecord
 err:=p.pool.QueryRow(ctx,`SELECT id,issuer,subject,device_id,operation_kind,
 CASE WHEN state IN ('pending','approved') AND expires_at<=clock_timestamp() THEN 'expired' ELSE state END,
 reviewer,created_at,expires_at FROM operation_approvals WHERE id=$1`,id).Scan(&r.ID,&r.Issuer,&r.Subject,&r.DeviceID,&r.Kind,&r.State,&r.Reviewer,&r.CreatedAt,&r.ExpiresAt)
 if errors.Is(err,pgx.ErrNoRows){return ApprovalRecord{},false,nil}
 return r,err==nil,err
}
// ListApprovals exposes metadata only; raw operations and fingerprints are not returned.
func(p *Postgres) ListApprovals(ctx context.Context,limit int)([]ApprovalRecord,error){
	if limit<1||limit>100 {limit=50}
	rows,err:=p.pool.Query(ctx,`SELECT id,issuer,subject,device_id,operation_kind,
	CASE WHEN state IN ('pending','approved') AND expires_at<=clock_timestamp() THEN 'expired' ELSE state END,
	reviewer,created_at,expires_at FROM operation_approvals ORDER BY created_at DESC,id DESC LIMIT $1`,limit)
	if err!=nil{return nil,err}
	defer rows.Close()
	out:=make([]ApprovalRecord,0)
	for rows.Next(){
		var r ApprovalRecord
		if err:=rows.Scan(&r.ID,&r.Issuer,&r.Subject,&r.DeviceID,&r.Kind,&r.State,&r.Reviewer,&r.CreatedAt,&r.ExpiresAt);err!=nil{return nil,err}
		out=append(out,r)
	}
	return out,rows.Err()
}

func validApprovalID(id string)bool{
 if len(id)!=32{return false}
 _,err:=hex.DecodeString(id);return err==nil
}
