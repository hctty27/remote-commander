//go:build linux

package server

import (
 "context"
 "crypto/sha256"
 "fmt"
 "net/http/httptest"
 "os"
 "path/filepath"
 "testing"
 "time"

 "github.com/hctty27/remote-commander/internal/agent"
 "github.com/hctty27/remote-commander/internal/device"
 "github.com/hctty27/remote-commander/internal/protocol"
 "github.com/hctty27/remote-commander/internal/store"
)

func TestSharedTreeAgentEndToEnd(t *testing.T){
 db:=os.Getenv("TEST_DATABASE_URL");if db==""{t.Skip("TEST_DATABASE_URL not configured")}
 ctx,cancel:=context.WithTimeout(context.Background(),30*time.Second);defer cancel()
 p,err:=store.Open(ctx,db);if err!=nil{t.Fatal(err)};defer p.Close()
 if err=p.Migrate(ctx);err!=nil{t.Fatal(err)}
 id:=fmt.Sprintf("tree-ci-%d",time.Now().UnixNano())
 token:=id+"-test-agent-token-with-extra-length"
 code:=sha256.Sum256([]byte(id+"pair"));credential:=sha256.Sum256([]byte(token))
 if err:=p.CreatePairing(ctx,code[:],time.Now().Add(time.Minute));err!=nil{t.Fatal(err)}
 if err:=p.RedeemPairing(ctx,code[:],device.Info{ID:id,Name:"CI tree"},credential[:]);err!=nil{t.Fatal(err)}
 defer p.RevokeDevice(context.Background(),id)
 cfg:=testConfig();cfg.OAuthIssuer="https://auth.example.com"
 if err:=p.GrantDeviceRead(ctx,cfg.OAuthIssuer,"alice",id);err!=nil{t.Fatal(err)}
 if err:=p.GrantDeviceCapability(ctx,cfg.OAuthIssuer,"alice",id,store.CapabilityFileRead);err!=nil{t.Fatal(err)}
 dir:=t.TempDir()
 if err:=os.Mkdir(filepath.Join(dir,"docs"),0700);err!=nil{t.Fatal(err)}
 if err:=os.WriteFile(filepath.Join(dir,"docs","readme.txt"),[]byte("Hello 世界"),0600);err!=nil{t.Fatal(err)}
 s:=New(cfg,p);server:=httptest.NewServer(s.Handler());defer server.Close()
 agentCtx,stop:=context.WithCancel(ctx);done:=make(chan error,1)
 go func(){done<-agent.Run(agentCtx,agent.Config{ServerURL:server.URL,DeviceID:id,Token:token,HeartbeatInterval:5*time.Second,FileTreeDirectory:dir},nil)}()
 defer func(){stop();<-done}()
 deadline:=time.Now().Add(8*time.Second)
 for {
  sid,_,ok:=s.devices.CurrentSession(id)
  if ok{if _,ready:=s.rpcSessions.Load(sid);ready{break}}
  if time.Now().After(deadline){t.Fatal("agent did not connect")}
  time.Sleep(20*time.Millisecond)
 }
 principal:=func(subject string,tree bool)context.Context{
  c:=context.WithValue(ctx,accountContextKey{},accountIdentity{Issuer:cfg.OAuthIssuer,Subject:subject})
  c=context.WithValue(c,sharedFileScopeKey{},time.Now().Add(time.Minute))
  if tree{c=context.WithValue(c,sharedTreeScopeKey{},time.Now().Add(time.Minute))}
  return c
 }
 read:=func(c context.Context)(*protocol.RPCResponse,error){return s.sharedTreeRPC(c,id,protocol.MethodTreeRead,"docs/readme.txt","","mcp.read_file")}
 if _,err:=read(principal("alice",true));err==nil{t.Fatal("leaf capability enabled tree")}
 if err:=p.GrantDeviceCapability(ctx,cfg.OAuthIssuer,"alice",id,store.CapabilityTreeRead);err!=nil{t.Fatal(err)}
 if _,err:=read(principal("alice",false));err==nil{t.Fatal("missing tree scope accepted")}
 if _,err:=read(principal("bob",true));err==nil{t.Fatal("foreign account accepted")}
 alice:=principal("alice",true)
 result,err:=read(alice);if err!=nil||result.File==nil||result.File.Text!="Hello 世界"{t.Fatalf("read failed: %+v %v",result,err)}
 list,err:=s.sharedTreeRPC(alice,id,protocol.MethodTreeList,"docs","","mcp.list_directory")
 if err!=nil||list.Tree==nil||len(list.Tree.Entries)!=1{t.Fatalf("list failed: %+v %v",list,err)}
 found,err:=s.sharedTreeRPC(alice,id,protocol.MethodTreeSearch,"","hello","mcp.search_file_contents")
 if err!=nil||found.Tree==nil||len(found.Tree.Entries)!=1||found.Tree.Entries[0].Path!="docs/readme.txt"{t.Fatalf("search failed: %+v %v",found,err)}
 if err:=p.RevokeDeviceCapability(ctx,cfg.OAuthIssuer,"alice",id,store.CapabilityTreeRead);err!=nil{t.Fatal(err)}
 if _,err:=read(alice);err==nil{t.Fatal("revoked tree capability accepted")}
}
