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

func TestAccountDeviceGrants(t *testing.T){
	url:=os.Getenv("TEST_DATABASE_URL");if url==""{t.Skip("TEST_DATABASE_URL not set")}
	ctx,cancel:=context.WithTimeout(context.Background(),30*time.Second);defer cancel()
	p,err:=Open(ctx,url);if err!=nil{t.Fatal(err)};defer p.Close()
	if err=p.Migrate(ctx);err!=nil{t.Fatal(err)}
	id:=fmt.Sprintf("grant-ci-%d",time.Now().UnixNano())
	issuer:="https://auth.example.com"
	sub:=id+"-alice"
	info:=device.Info{ID:id,Name:"Test"}
	pair:=func(suffix string){
		code:=sha256.Sum256([]byte(id+suffix+"code"));cred:=sha256.Sum256([]byte(id+suffix+"cred"))
		if err:=p.CreatePairing(ctx,code[:],time.Now().Add(time.Minute));err!=nil{t.Fatal(err)}
		if err:=p.RedeemPairing(ctx,code[:],info,cred[:]);err!=nil{t.Fatal(err)}
	}
	defer func(){_,_=p.pool.Exec(context.Background(),"DELETE FROM devices WHERE id=$1",id)}()
	count:=func(iss,subject string,want int){
		list,err:=p.ListGrantedDevices(ctx,iss,subject);if err!=nil||len(list)!=want{t.Fatalf("grant count=%d want=%d err=%v",len(list),want,err)}
	}
	pair("first")
	count(issuer,sub,0)
	if err:=p.GrantDeviceRead(ctx,issuer,sub,id);err!=nil{t.Fatal(err)}
	count(issuer,sub,1);count(issuer,sub+"-bob",0);count(issuer+"/other",sub,0)
	if err:=p.RevokeDeviceRead(ctx,issuer,sub,id);err!=nil{t.Fatal(err)};count(issuer,sub,0)
	if err:=p.GrantDeviceRead(ctx,issuer,sub,id);err!=nil{t.Fatal(err)}
	if err:=p.RevokeDevice(ctx,id);err!=nil{t.Fatal(err)};count(issuer,sub,0)
	pair("second");count(issuer,sub,0)
	if err:=p.GrantDeviceRead(ctx,issuer,sub,id);err!=nil{t.Fatal(err)};count(issuer,sub,1)
}
