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
func TestDeviceCapabilities(t *testing.T){
 url:=os.Getenv("TEST_DATABASE_URL");if url==""{t.Skip("TEST_DATABASE_URL not set")}
 ctx,cancel:=context.WithTimeout(context.Background(),30*time.Second);defer cancel()
 p,err:=Open(ctx,url);if err!=nil{t.Fatal(err)};defer p.Close()
 if err=p.Migrate(ctx);err!=nil{t.Fatal(err)}
 id:=fmt.Sprintf("cap-ci-%d",time.Now().UnixNano());issuer:="https://auth.example.com";subject:=id+"-alice"
 defer func(){_,_=p.pool.Exec(context.Background(),"DELETE FROM devices WHERE id=$1",id)}()
 pair:=func(suffix string)[]byte{
  code:=sha256.Sum256([]byte(id+suffix+"code"));cred:=sha256.Sum256([]byte(id+suffix+"cred"))
  info:=device.Info{ID:id,Name:"Test",CredentialHash:cred[:]}
  if err:=p.CreatePairing(ctx,code[:],time.Now().Add(time.Minute));err!=nil{t.Fatal(err)}
  if err:=p.RedeemPairing(ctx,code[:],info,cred[:]);err!=nil{t.Fatal(err)}
  if _,err:=p.UpsertDevice(ctx,info,time.Now());err!=nil{t.Fatal(err)}
  return cred[:]
 }
 generation:=pair("first")
 check:=func(iss,sub,cap string,want bool){t.Helper();got,err:=p.HasDeviceCapabilityGeneration(ctx,iss,sub,id,generation,cap);if err!=nil||got!=want{t.Fatalf("capability=%s got=%v want=%v err=%v",cap,got,want,err)}}
 if err:=p.GrantDeviceCapability(ctx,issuer,subject,id,CapabilityRuntimeRead);err!=ErrDeviceNotFound{t.Fatalf("base grant required: %v",err)}
 if err:=p.GrantDeviceRead(ctx,issuer,subject,id);err!=nil{t.Fatal(err)}
 check(issuer,subject,CapabilityRuntimeRead,false)
 if err:=p.GrantDeviceCapability(ctx,issuer,subject,id,CapabilityRuntimeRead);err!=nil{t.Fatal(err)}
 check(issuer,subject,CapabilityRuntimeRead,true);check(issuer,subject,CapabilityFileRead,false);check(issuer,subject,CapabilityCatalogRead,false);check(issuer,subject+"-bob",CapabilityRuntimeRead,false);check(issuer+"/other",subject,CapabilityRuntimeRead,false)
 if err:=p.GrantDeviceCapability(ctx,issuer,subject,id,CapabilityFileRead);err!=nil{t.Fatal(err)}
 check(issuer,subject,CapabilityFileRead,true);check(issuer,subject,CapabilityTreeRead,false)
 if err:=p.GrantDeviceCapability(ctx,issuer,subject,id,CapabilityTreeRead);err!=nil{t.Fatal(err)}
 check(issuer,subject,CapabilityTreeRead,true)
 if err:=p.RevokeDeviceCapability(ctx,issuer,subject,id,CapabilityTreeRead);err!=nil{t.Fatal(err)}
 check(issuer,subject,CapabilityTreeRead,false)
 if err:=p.RevokeDeviceCapability(ctx,issuer,subject,id,CapabilityFileRead);err!=nil{t.Fatal(err)}
 check(issuer,subject,CapabilityFileRead,false)
 if err:=p.RevokeDeviceCapability(ctx,issuer,subject,id,CapabilityRuntimeRead);err!=nil{t.Fatal(err)}
 check(issuer,subject,CapabilityRuntimeRead,false)
 if err:=p.GrantDeviceCapability(ctx,issuer,subject,id,CapabilityRuntimeRead);err!=nil{t.Fatal(err)}
 if err:=p.RevokeDevice(ctx,id);err!=nil{t.Fatal(err)}
 generation=pair("second")
 if err:=p.GrantDeviceRead(ctx,issuer,subject,id);err!=nil{t.Fatal(err)}
 check(issuer,subject,CapabilityRuntimeRead,false)
 if err:=p.GrantDeviceCapability(ctx,issuer,subject,id,CapabilityRuntimeRead);err!=nil{t.Fatal(err)}
 check(issuer,subject,CapabilityRuntimeRead,true)
 if err:=p.RevokeDeviceRead(ctx,issuer,subject,id);err!=nil{t.Fatal(err)}
 if err:=p.GrantDeviceRead(ctx,issuer,subject,id);err!=nil{t.Fatal(err)}
 check(issuer,subject,CapabilityRuntimeRead,false)
}
