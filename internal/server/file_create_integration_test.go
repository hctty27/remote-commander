//go:build linux

package server
import(
 "context"
 "crypto/sha256"
 "encoding/json"
 "fmt"
 "net/http"
 "net/http/httptest"
 "os"
 "path/filepath"
 "strings"
 "sync"
 "testing"
 "time"

 "github.com/hctty27/remote-commander/internal/agent"
 "github.com/hctty27/remote-commander/internal/device"
 "github.com/hctty27/remote-commander/internal/store"
)
func TestFileCreateApprovalEndToEnd(t *testing.T){
 db:=os.Getenv("TEST_DATABASE_URL");if db==""{t.Skip("TEST_DATABASE_URL not configured")}
 ctx,cancel:=context.WithTimeout(context.Background(),45*time.Second);defer cancel()
 p,err:=store.Open(ctx,db);if err!=nil{t.Fatal(err)};defer p.Close()
 if err=p.Migrate(ctx);err!=nil{t.Fatal(err)}
 id:=fmt.Sprintf("create-ci-%d",time.Now().UnixNano())
 token:=id+"-test-agent-token-with-extra-length"
 code:=sha256.Sum256([]byte(id+"pair"));credential:=sha256.Sum256([]byte(token))
 if err=p.CreatePairing(ctx,code[:],time.Now().Add(time.Minute));err!=nil{t.Fatal(err)}
 if err=p.RedeemPairing(ctx,code[:],device.Info{ID:id,Name:"CI create"},credential[:]);err!=nil{t.Fatal(err)}
 defer p.RevokeDevice(context.Background(),id)
 cfg:=testConfig();cfg.OAuthIssuer="https://auth.example.com";cfg.FileCreateEnabled=true;cfg.ApprovalReviewerSubjects=[]string{"reviewer"}
 issuer:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  if err:=r.ParseForm();err!=nil{http.Error(w,"bad form",400);return}
  sub:="reviewer";aud:=strings.TrimRight(cfg.PublicBaseURL,"/")+"/api/approval-review"
  switch r.Form.Get("token"){case "reviewer":case "other":sub="other";case "mcp":aud=strings.TrimRight(cfg.PublicBaseURL,"/")+"/mcp";default:sub="unauthorized"}
  _=json.NewEncoder(w).Encode(map[string]any{"active":true,"iss":cfg.OAuthIssuer,"sub":sub,"aud":aud,"scope":"approvals:review","exp":time.Now().Add(time.Minute).Unix()})
 }));defer issuer.Close()
 cfg.OAuthIntrospectionURL=issuer.URL
 if err=p.GrantDeviceRead(ctx,cfg.OAuthIssuer,"alice",id);err!=nil{t.Fatal(err)}
 if err=p.GrantDeviceCapability(ctx,cfg.OAuthIssuer,"alice",id,store.CapabilityTreeRead);err!=nil{t.Fatal(err)}
 dir:=t.TempDir();s:=New(cfg,p);handler:=s.Handler();server:=httptest.NewServer(handler);defer server.Close()
 agentCtx,stop:=context.WithCancel(ctx);done:=make(chan error,1)
 go func(){done<-agent.Run(agentCtx,agent.Config{ServerURL:server.URL,DeviceID:id,Token:token,HeartbeatInterval:5*time.Second,FileCreateDirectory:dir},nil)}()
 defer func(){stop();<-done}()
 deadline:=time.Now().Add(8*time.Second)
 for {
  sid,_,ok:=s.devices.CurrentSession(id)
  if ok{if _,ready:=s.rpcSessions.Load(sid);ready{break}}
  if time.Now().After(deadline){t.Fatal("agent not ready")}
  time.Sleep(20*time.Millisecond)
 }
 principal:=func(sub string,scope bool)context.Context{
  c:=context.WithValue(ctx,accountContextKey{},accountIdentity{Issuer:cfg.OAuthIssuer,Subject:sub})
  if scope{c=context.WithValue(c,sharedCreateScopeKey{},time.Now().Add(time.Minute))}
  return c
 }
 alice:=principal("alice",true)
 if _,err=s.requestFileCreate(alice,id,"note.txt","hello");err==nil{t.Fatal("read grant allowed write")}
 if err=p.GrantDeviceCapability(ctx,cfg.OAuthIssuer,"alice",id,store.CapabilityFileCreate);err!=nil{t.Fatal(err)}
 if _,err=s.requestFileCreate(principal("alice",false),id,"note.txt","hello");err==nil{t.Fatal("missing scope")}
 record,err:=s.requestFileCreate(alice,id,"note.txt","hello 世界");if err!=nil{t.Fatal(err)}
 if _,err=s.executeFileCreate(alice,record.ID);err==nil{t.Fatal("unapproved operation executed")}
 if _,err=s.ownFileCreate(principal("bob",true),record.ID);err==nil{t.Fatal("foreign record visible")}
 call:=func(method,path,token,body string)*httptest.ResponseRecorder{
  r:=httptest.NewRequest(method,path,strings.NewReader(body));if token!=""{r.Header.Set("Authorization","Bearer "+token)}
  w:=httptest.NewRecorder();handler.ServeHTTP(w,r);return w
 }
 route:="/api/approval-review/file-create"
 preview:=func(id string)string{
  t.Helper();w:=call("GET",route+"?id="+id,"reviewer","")
  if w.Code!=200{t.Fatalf("preview status %d",w.Code)}
  var draft struct{Name,Text,Fingerprint string}
  if err:=json.Unmarshal(w.Body.Bytes(),&draft);err!=nil||draft.Name==""||len(draft.Fingerprint)!=64{t.Fatal("bad preview")}
  return draft.Fingerprint
 }
 for _,token:=range []string{"","other","mcp"}{if w:=call("GET",route+"?id="+record.ID,token,"");w.Code==200{t.Fatal("unauthorized preview")}}
 fp:=preview(record.ID)
 decide:=func(id,fingerprint string,allow bool)int{return call("POST",route,"reviewer",fmt.Sprintf("{\"id\":%q,\"fingerprint\":%q,\"allow\":%t}",id,fingerprint,allow)).Code}
 if status:=decide(record.ID,strings.Repeat("0",64),true);status!=409{t.Fatalf("wrong fingerprint status %d",status)}
 if status:=decide(record.ID,fp,true);status!=204{t.Fatalf("approve status %d",status)}
 var wg sync.WaitGroup
 results:=make(chan createOutcome,2)
 for i:=0;i<2;i++{wg.Add(1);go func(){defer wg.Done();r,e:=s.executeFileCreate(alice,record.ID);if e==nil{results<-r}}()}
 wg.Wait();close(results)
 count:=0;for r:=range results{if r.Status!="created"{t.Fatalf("unexpected outcome %+v",r)};count++}
 if count!=1{t.Fatalf("executed %d times",count)}
 data,err:=os.ReadFile(filepath.Join(dir,"note.txt"));if err!=nil||string(data)!="hello 世界"{t.Fatalf("wrong content %q %v",data,err)}
 if _,err=s.executeFileCreate(alice,record.ID);err==nil{t.Fatal("approval replay")}
 rejected,err:=s.requestFileCreate(alice,id,"reject.txt","reject");if err!=nil{t.Fatal(err)}
 if status:=decide(rejected.ID,preview(rejected.ID),false);status!=204{t.Fatalf("reject status %d",status)}
 if _,err=s.executeFileCreate(alice,rejected.ID);err==nil{t.Fatal("rejected operation executed")}
 revoked,err:=s.requestFileCreate(alice,id,"revoked.txt","revoked");if err!=nil{t.Fatal(err)}
 if status:=decide(revoked.ID,preview(revoked.ID),true);status!=204{t.Fatalf("approve status %d",status)}
 if err=p.RevokeDeviceCapability(ctx,cfg.OAuthIssuer,"alice",id,store.CapabilityFileCreate);err!=nil{t.Fatal(err)}
 if _,err=s.executeFileCreate(alice,revoked.ID);err==nil{t.Fatal("revoked grant allowed write")}
 for _,name:=range []string{"reject.txt","revoked.txt"}{if _,err=os.Stat(filepath.Join(dir,name));!os.IsNotExist(err){t.Fatalf("unexpected file %s",name)}}
}
