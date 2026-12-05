package store

import (
 "context"
 "encoding/hex"
 "github.com/hctty27/remote-commander/internal/approval"
)

// Authorize a single dispatch transaction: lock the exact live device, base
// grant and capability, then consume the exact approval and audit atomically.
// Never hold a database transaction across the remote RPC.
func(p *Postgres) ConsumeFileCreateApproval(ctx context.Context,id string,op approval.Operation,generation []byte)error{
 fp,err:=approval.Fingerprint(op)
 if err!=nil||!validApprovalID(id)||op.Kind!="file.create"||len(generation)!=32||op.DeviceGeneration!=hex.EncodeToString(generation){return approval.ErrInvalid}
 tx,err:=p.pool.Begin(ctx);if err!=nil{return err}
 defer tx.Rollback(context.Background())
 var one int
 err=tx.QueryRow(ctx,`SELECT 1 FROM devices d JOIN account_device_grants g ON g.device_id=d.id AND g.credential_hash=d.credential_hash
 JOIN account_device_capabilities c ON c.issuer=g.issuer AND c.subject=g.subject AND c.device_id=g.device_id AND c.credential_hash=d.credential_hash
 WHERE d.id=$1 AND d.credential_hash=$2 AND d.revoked_at IS NULL AND d.connected AND g.issuer=$3 AND g.subject=$4 AND c.capability=$5
 FOR UPDATE OF d,g,c`,op.DeviceID,generation,op.Issuer,op.Subject,CapabilityFileCreate).Scan(&one)
 if err!=nil{return err}
 tag,err:=tx.Exec(ctx,`WITH changed AS (
 UPDATE operation_approvals SET state='consumed',consumed_at=clock_timestamp()
 WHERE id=$1 AND fingerprint=$2 AND state='approved' AND expires_at>clock_timestamp()
 RETURNING issuer,subject,device_id
 ) INSERT INTO audit_events(actor_kind,issuer,subject,action,device_id,outcome)
 SELECT 'account',issuer,subject,'approval.consume.file.create',device_id,'success' FROM changed`,id,fp[:])
 if err!=nil{return err}
 if tag.RowsAffected()!=1{return approval.ErrDenied}
 return tx.Commit(ctx)
}
