package store

import (
 "context"
 "errors"
)

const (
 CapabilityRuntimeRead = "runtime:read"
 CapabilityCatalogRead = "catalog:read"
 CapabilityFileRead = "file:read"
 CapabilityTreeRead = "tree:read"
 CapabilityFileCreate = "file:create"
)
var ErrInvalidCapability=errors.New("invalid device capability")
func ValidCapability(capability string)bool{
 return capability==CapabilityRuntimeRead||capability==CapabilityCatalogRead||capability==CapabilityFileRead||capability==CapabilityTreeRead||capability==CapabilityFileCreate
}

// A capability requires a current base device grant and is generation-bound.
// A fresh base grant does not restore capabilities from an old generation.
func(p *Postgres) GrantDeviceCapability(ctx context.Context,issuer,subject,id,capability string)error{
 if !ValidCapability(capability){return ErrInvalidCapability}
 actorIssuer,actorSubject:=adminActorFrom(ctx)
 if actorIssuer==""{actorIssuer=issuer}
 tag,err:=p.pool.Exec(ctx,`WITH changed AS (
 INSERT INTO account_device_capabilities(issuer,subject,device_id,credential_hash,capability)
 SELECT g.issuer,g.subject,g.device_id,g.credential_hash,$4 FROM account_device_grants g
 JOIN devices d ON d.id=g.device_id AND d.credential_hash=g.credential_hash
 WHERE g.issuer=$1 AND g.subject=$2 AND g.device_id=$3 AND d.revoked_at IS NULL
 ON CONFLICT(issuer,subject,device_id,capability) DO UPDATE SET credential_hash=EXCLUDED.credential_hash,created_at=NOW()
 RETURNING device_id
 ) INSERT INTO audit_events(actor_kind,issuer,subject,action,device_id,target_subject,outcome)
 SELECT 'admin',$5,$6,'capability.grant.'||$4,device_id,$2,'success' FROM changed`,issuer,subject,id,capability,actorIssuer,actorSubject)
 if err!=nil{return err}
 if tag.RowsAffected()!=1{return ErrDeviceNotFound}
 return nil
}
func(p *Postgres) RevokeDeviceCapability(ctx context.Context,issuer,subject,id,capability string)error{
 if !ValidCapability(capability){return ErrInvalidCapability}
 actorIssuer,actorSubject:=adminActorFrom(ctx)
 if actorIssuer==""{actorIssuer=issuer}
 _,err:=p.pool.Exec(ctx,`WITH changed AS (
 DELETE FROM account_device_capabilities WHERE issuer=$1 AND subject=$2 AND device_id=$3 AND capability=$4 RETURNING device_id
 ) INSERT INTO audit_events(actor_kind,issuer,subject,action,device_id,target_subject,outcome)
 VALUES ('admin',$5,$6,'capability.revoke.'||$4,$3,$2,'success')`,issuer,subject,id,capability,actorIssuer,actorSubject)
 return err
}
func(p *Postgres) HasDeviceCapabilityGeneration(ctx context.Context,issuer,subject,id string,generation []byte,capability string)(bool,error){
 if !ValidCapability(capability)||len(generation)!=32{return false,nil}
 var ok bool
 err:=p.pool.QueryRow(ctx,`SELECT EXISTS(
 SELECT 1 FROM devices d JOIN account_device_grants g ON d.id=g.device_id AND d.credential_hash=g.credential_hash
 JOIN account_device_capabilities c ON c.issuer=g.issuer AND c.subject=g.subject AND c.device_id=g.device_id AND c.credential_hash=d.credential_hash
 WHERE d.id=$1 AND d.credential_hash=$2 AND d.revoked_at IS NULL AND d.connected AND g.issuer=$3 AND g.subject=$4 AND c.capability=$5
 )`,id,generation,issuer,subject,capability).Scan(&ok)
 return ok,err
}

type DeviceCapabilities struct {
 DeviceRead bool `json:"device_read"`
 Capabilities []string `json:"capabilities"`
}

// Return only current grants; an offline device retains its permissions.
// Credential hashes and other account data are deliberately excluded.
func(p *Postgres) GetDeviceCapabilities(ctx context.Context,issuer,subject,id string)(DeviceCapabilities,error){
 result:=DeviceCapabilities{Capabilities:make([]string,0)}
 err:=p.pool.QueryRow(ctx,`SELECT EXISTS(
 SELECT 1 FROM devices d JOIN account_device_grants g ON d.id=g.device_id AND d.credential_hash=g.credential_hash
 WHERE d.id=$3 AND d.revoked_at IS NULL AND g.issuer=$1 AND g.subject=$2
 ),ARRAY(
 SELECT c.capability FROM devices d JOIN account_device_grants g ON d.id=g.device_id AND d.credential_hash=g.credential_hash
 JOIN account_device_capabilities c ON c.issuer=g.issuer AND c.subject=g.subject AND c.device_id=g.device_id AND c.credential_hash=d.credential_hash
 WHERE d.id=$3 AND d.revoked_at IS NULL AND g.issuer=$1 AND g.subject=$2 ORDER BY c.capability
 )`,issuer,subject,id).Scan(&result.DeviceRead,&result.Capabilities)
 return result,err
}
