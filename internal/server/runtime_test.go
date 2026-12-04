package server

import (
 "context"
 "crypto/sha256"
 "fmt"
 "os"
 "testing"
 "time"
 "net/http/httptest"
 "github.com/hctty27/remote-commander/internal/agent"
 "github.com/hctty27/remote-commander/internal/device"
 "github.com/hctty27/remote-commander/internal/store"
)

func TestRuntimeAgentEndToEnd(t *testing.T){
 url:=os.Getenv("TEST_DATABASE_URL");if url==""{t.Skip("TEST_DATABASE_URL not configured")}
 ctx,cancel:=context.WithTimeout(context.Background(),30*time.Second);defer cancel()
 p,err:=store.Open(ctx,url);if err!=nil{t.Fatal(err)};defer p.Close()
 if err:=p.Migrate(ctx);err!=nil{t.Fatal(err)}
 id:=fmt.Sprintf("runtime-ci-%d",time.Now().UnixNano())
 token:=id+"-test-device-token-with-extra-length"
 pairing:=sha256.Sum256([]byte(id+"pair"));credential:=sha256.Sum256([]byte(token))
 if err:=p.CreatePairing(ctx,pairing[:],time.Now().Add(time.Minute));err!=nil{t.Fatal(err)}
 if err:=p.RedeemPairing(ctx,pairing[:],device.Info{ID:id,Name:"CI runtime"},credential[:]);err!=nil{t.Fatal(err)}
 cfg:=testConfig();cfg.OAuthIssuer="https://auth.example.com"
 if err:=p.GrantDeviceRead(ctx,cfg.OAuthIssuer,"alice",id);err!=nil{t.Fatal(err)}
 defer p.RevokeDevice(context.Background(),id)
 s:=New(cfg,p)
 server:=httptest.NewServer(s.Handler());defer server.Close()
 agentCtx,stop:=context.WithCancel(ctx)
 done:=make(chan error,1)
 go func(){done<-agent.Run(agentCtx,agent.Config{ServerURL:server.URL,DeviceID:id,Token:token,HeartbeatInterval:5*time.Second,EnableRuntimeInfo:true},nil)}()
 defer func(){stop();<-done}()
 deadline:=time.Now().Add(8*time.Second)
 for {
  sid,_,ok:=s.devices.CurrentSession(id)
  if ok{if _,ready:=s.rpcSessions.Load(sid);ready{break}}
  if time.Now().After(deadline){t.Fatal("agent did not connect")}
  time.Sleep(20*time.Millisecond)
 }
 principal:=func(subject string)context.Context{return context.WithValue(ctx,accountContextKey{},accountIdentity{Issuer:cfg.OAuthIssuer,Subject:subject})}
 if _,err:=s.runtimeInfo(principal("bob"),id);err==nil{t.Fatal("ungranted account read runtime")}
 result,err:=s.runtimeInfo(principal("alice"),id)
 if err!=nil||result==nil||result.LogicalCPU<=0{t.Fatalf("runtime result=%v err=%v",result,err)}
 if err:=p.RevokeDeviceRead(ctx,cfg.OAuthIssuer,"alice",id);err!=nil{t.Fatal(err)}
 if _,err:=s.runtimeInfo(principal("alice"),id);err==nil{t.Fatal("revoked grant accepted")}
}

## Release gates

The CI workflow now builds and smoke-tests the control-plane container using an isolated PostgreSQL container. Tagged main commits publish versioned agent artifacts and GHCR server images after checks pass. The release overlay requires an explicitly pinned image. See docs/release-checklist.md for remaining production gates. No automatic server deployment occurs.
