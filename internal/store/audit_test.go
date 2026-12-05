package store

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"testing"
	"time"
	"github.com/hctty27/remote-commander/internal/device"
)

func TestAuditPersistence(t *testing.T){
	url:=os.Getenv("TEST_DATABASE_URL");if url==""{t.Skip("TEST_DATABASE_URL not set")}
	ctx,cancel:=context.WithTimeout(context.Background(),30*time.Second);defer cancel()
	p,err:=Open(ctx,url);if err!=nil{t.Fatal(err)};defer p.Close()
	if err:=p.Migrate(ctx);err!=nil{t.Fatal(err)}
	id:=fmt.Sprintf("audit-ci-%d",time.Now().UnixNano())
	code:=sha256.Sum256([]byte(id+"pair"));cred:=sha256.Sum256([]byte(id+"cred"))
	defer func(){_,_=p.pool.Exec(context.Background(),"DELETE FROM devices WHERE id=$1",id);_,_=p.pool.Exec(context.Background(),"DELETE FROM audit_events WHERE device_id=$1",id)}()
	if err:=p.CreatePairing(ctx,code[:],time.Now().Add(time.Minute));err!=nil{t.Fatal(err)}
	if err:=p.RedeemPairing(ctx,code[:],device.Info{ID:id,Name:"Audit test"},cred[:]);err!=nil{t.Fatal(err)}
	if err:=p.GrantDeviceRead(ctx,"https://auth.example.com","alice",id);err!=nil{t.Fatal(err)}
	if err:=p.RecordAudit(ctx,AuditEvent{ActorKind:"account",Issuer:"https://auth.example.com",Subject:"alice",Action:"mcp.get_device_status",DeviceID:id,Outcome:"success"});err!=nil{t.Fatal(err)}
	if err:=p.RevokeDeviceRead(ctx,"https://auth.example.com","alice",id);err!=nil{t.Fatal(err)}
	if err:=p.RevokeDevice(ctx,id);err!=nil{t.Fatal(err)}
	events,err:=p.ListAudit(ctx,0,200);if err!=nil{t.Fatal(err)}
	var actions []string
	for _,e:=range events{if e.DeviceID==id{actions=append(actions,e.Action)}}
	want:=[]string{"device.revoke","grant.revoke","mcp.get_device_status","grant.read","device.pair"}
	if fmt.Sprint(actions)!=fmt.Sprint(want){t.Fatalf("events %v want %v",actions,want)}
	first,err:=p.ListAudit(ctx,0,1);if err!=nil||len(first)!=1{t.Fatalf("page %v %v",first,err)}
	second,err:=p.ListAudit(ctx,first[0].ID,1);if err!=nil||len(second)!=1||second[0].ID>=first[0].ID{t.Fatalf("cursor page %v %v",second,err)}
}

func TestNamedAdminMutationAudit(t *testing.T){
 url:=os.Getenv("TEST_DATABASE_URL");if url==""{t.Skip("TEST_DATABASE_URL not configured")}
 ctx,cancel:=context.WithTimeout(context.Background(),30*time.Second);defer cancel()
 p,err:=Open(ctx,url);if err!=nil{t.Fatal(err)};defer p.Close()
 if err:=p.Migrate(ctx);err!=nil{t.Fatal(err)}
 id:=fmt.Sprintf("named-admin-ci-%d",time.Now().UnixNano())
 actor:="administrator-"+id
 issuer:="https://auth.example.com"
 adminCtx:=WithAdminActor(ctx,issuer,actor)
 code:=sha256.Sum256([]byte(id+"pair"));cred:=sha256.Sum256([]byte(id+"cred"))
 defer func(){_,_=p.pool.Exec(context.Background(),"DELETE FROM devices WHERE id=$1",id);_,_=p.pool.Exec(context.Background(),"DELETE FROM audit_events WHERE device_id=$1 OR subject=$2",id,actor)}()
 if err:=p.CreatePairing(adminCtx,code[:],time.Now().Add(time.Minute));err!=nil{t.Fatal(err)}
 if err:=p.RedeemPairing(ctx,code[:],device.Info{ID:id,Name:"Named admin test"},cred[:]);err!=nil{t.Fatal(err)}
 if err:=p.GrantDeviceRead(adminCtx,issuer,"alice",id);err!=nil{t.Fatal(err)}
 if err:=p.RevokeDeviceRead(adminCtx,issuer,"alice",id);err!=nil{t.Fatal(err)}
 if err:=p.RevokeDevice(adminCtx,id);err!=nil{t.Fatal(err)}
 for _,action:=range []string{"pairing.create","grant.read","grant.revoke","device.revoke"}{
  var count int
  if err:=p.pool.QueryRow(ctx,"SELECT count(*) FROM audit_events WHERE actor_kind='admin' AND issuer=$1 AND subject=$2 AND action=$3",issuer,actor,action).Scan(&count);err!=nil||count!=1{t.Fatalf("action %s count %d err %v",action,count,err)}
 }
}
