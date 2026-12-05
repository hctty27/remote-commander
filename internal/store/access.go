package store

import (
	"context"
	"github.com/hctty27/remote-commander/internal/device"
)

// The grant is bound to the device credential generation. Re-pairing a revoked
// device never implicitly restores the previous generation's permissions.
func (p *Postgres) GrantDeviceRead(ctx context.Context, issuer,subject,id string) error {
	actorIssuer,actorSubject:=adminActorFrom(ctx)
	if actorIssuer==""{actorIssuer=issuer}
	tag,err:=p.pool.Exec(ctx,"WITH changed AS (INSERT INTO account_device_grants(issuer,subject,device_id,credential_hash) SELECT $1,$2,id,credential_hash FROM devices WHERE id=$3 AND revoked_at IS NULL ON CONFLICT(issuer,subject,device_id) DO UPDATE SET credential_hash=EXCLUDED.credential_hash,created_at=NOW() RETURNING device_id) INSERT INTO audit_events(actor_kind,issuer,subject,action,device_id,target_subject,outcome) SELECT 'admin',$4,$5,'grant.read',device_id,$2,'success' FROM changed",issuer,subject,id,actorIssuer,actorSubject)
	if err!=nil{return err}
	if tag.RowsAffected()!=1{return ErrDeviceNotFound}
	return nil
}
func (p *Postgres) RevokeDeviceRead(ctx context.Context, issuer,subject,id string) error {
	actorIssuer,actorSubject:=adminActorFrom(ctx)
	if actorIssuer==""{actorIssuer=issuer}
	_,err:=p.pool.Exec(ctx,"WITH changed AS (DELETE FROM account_device_grants WHERE issuer=$1 AND subject=$2 AND device_id=$3 RETURNING device_id) INSERT INTO audit_events(actor_kind,issuer,subject,action,device_id,target_subject,outcome) SELECT 'admin',$4,$5,'grant.revoke',$3,$2,'success'",issuer,subject,id,actorIssuer,actorSubject)
	return err
}
func (p *Postgres) ListGrantedDevices(ctx context.Context,issuer,subject string)([]device.Device,error){
	rows,err:=p.pool.Query(ctx,"SELECT d.id,d.name,d.os,d.architecture,d.agent_version,d.connected,COALESCE(d.connected_at,'0001-01-01T00:00:00Z'::timestamptz),COALESCE(d.last_seen_at,'0001-01-01T00:00:00Z'::timestamptz),d.created_at,FALSE FROM devices d JOIN account_device_grants g ON g.device_id=d.id AND g.credential_hash=d.credential_hash WHERE g.issuer=$1 AND g.subject=$2 AND d.revoked_at IS NULL ORDER BY d.id",issuer,subject)
	if err!=nil{return nil,err}
	defer rows.Close()
	out:=make([]device.Device,0)
	for rows.Next(){var d device.Device;if err:=rows.Scan(&d.ID,&d.Name,&d.OS,&d.Architecture,&d.AgentVersion,&d.Connected,&d.ConnectedAt,&d.LastSeenAt,&d.CreatedAt,&d.Revoked);err!=nil{return nil,err};out=append(out,d)}
	return out,rows.Err()
}

// HasDeviceReadGeneration checks live grant and exact credential generation.
func(p *Postgres) HasDeviceReadGeneration(ctx context.Context,issuer,subject,id string,generation []byte)(bool,error){
 var ok bool
 err:=p.pool.QueryRow(ctx,"SELECT EXISTS(SELECT 1 FROM devices d JOIN account_device_grants g ON d.id=g.device_id AND d.credential_hash=g.credential_hash WHERE d.id=$1 AND d.credential_hash=$2 AND d.revoked_at IS NULL AND d.connected AND g.issuer=$3 AND g.subject=$4)",id,generation,issuer,subject).Scan(&ok)
 return ok,err
}
