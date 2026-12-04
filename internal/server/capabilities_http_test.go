package server

import (
 "context"
 "encoding/json"
 "net/http"
 "net/http/httptest"
 "strings"
 "testing"
 "github.com/hctty27/remote-commander/internal/store"
)
type fakeCapabilityLookup struct{*fakePairing; reads int; issuer,subject,id string}
func(p *fakeCapabilityLookup) GetDeviceCapabilities(_ context.Context,issuer,subject,id string)(store.DeviceCapabilities,error){
 p.reads++;p.issuer=issuer;p.subject=subject;p.id=id
 return store.DeviceCapabilities{DeviceRead:true,Capabilities:[]string{store.CapabilityRuntimeRead}},nil
}
func TestCapabilityLookupHTTP(t *testing.T){
 cfg:=testConfig();cfg.OAuthIssuer="https://auth.example.com"
 p:=&fakeCapabilityLookup{fakePairing:newFakePairing()}
 h:=New(cfg,p).Handler()
 path:="/api/capability-grants?subject=alice&device_id=work-win"
 for _,tc:=range []struct{path,token,origin string; status int}{
  {path,"","",401},{path,cfg.MCPAccessToken,"",401},{path,cfg.AdminAPIToken,"https://evil.example",403},
  {"/api/capability-grants?subject=alice",cfg.AdminAPIToken,"",400},
  {path+"&subject=bob",cfg.AdminAPIToken,"",400},
  {path+"&extra=1",cfg.AdminAPIToken,"",400},
  {path,cfg.AdminAPIToken,"",200},
 }{
  req:=httptest.NewRequest(http.MethodGet,tc.path,nil)
  if tc.token!=""{req.Header.Set("Authorization","Bearer "+tc.token)}
  if tc.origin!=""{req.Header.Set("Origin",tc.origin)}
  rec:=httptest.NewRecorder();h.ServeHTTP(rec,req)
  if rec.Code!=tc.status{t.Fatalf("status=%d want=%d body=%s",rec.Code,tc.status,rec.Body.String())}
  if rec.Code==200{var state store.DeviceCapabilities;if err:=json.Unmarshal(rec.Body.Bytes(),&state);err!=nil||!state.DeviceRead||len(state.Capabilities)!=1||state.Capabilities[0]!=store.CapabilityRuntimeRead{t.Fatalf("unexpected state: %+v err=%v",state,err)}}
 }
 if p.reads!=1||p.issuer!=cfg.OAuthIssuer||p.subject!="alice"||p.id!="work-win"{t.Fatalf("unexpected lookup: %+v",p)}
 rec:=httptest.NewRecorder();h.ServeHTTP(rec,httptest.NewRequest("GET","/admin",nil))
 if rec.Code!=200||!strings.Contains(rec.Body.String(),`id="capability-form"`)||!strings.Contains(rec.Body.String(),"/api/capability-grants"){t.Fatal("missing capability form")}
 if !strings.Contains(rec.Header().Get("Content-Security-Policy"),"script-src 'nonce-"){t.Fatal("missing script nonce")}
}
