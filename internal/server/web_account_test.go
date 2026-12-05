package server

import (
 "encoding/json"
 "net/http"
 "net/http/httptest"
 "strings"
 "sync/atomic"
 "testing"
 "time"
)

func TestWebDeviceInventory(t *testing.T){
 cfg:=testConfig();cfg.PublicBaseURL="https://rc.example";cfg.OAuthIssuer="https://auth.example.com";cfg.WebClientID="web-client"
 var inactive atomic.Bool
 provider:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  if err:=r.ParseForm();err!=nil{http.Error(w,"bad form",400);return}
  token:=r.Form.Get("token")
  subject,scope,aud:="alice","web:login devices:read",cfg.PublicBaseURL+"/web"
  switch token{
  case "bob":subject="bob"
  case "limited":scope="web:login"
  case "mcp":aud=cfg.PublicBaseURL+"/mcp"
  }
  _=json.NewEncoder(w).Encode(map[string]any{"active":!inactive.Load(),"iss":cfg.OAuthIssuer,"sub":subject,"aud":aud,"scope":scope,"exp":time.Now().Add(time.Minute).Unix()})
 }));defer provider.Close()
 cfg.OAuthIntrospectionURL=provider.URL
 p:=&testAccessStore{fakePairing:newFakePairing(),granted:true}
 s:=New(cfg,p);h:=s.Handler()
 sessions:=map[string]string{}
 for _,token:=range []string{"alice","bob","limited","mcp"}{
  key,err:=newSecret();if err!=nil{t.Fatal(err)}
  sub:="alice";if token=="bob"{sub="bob"}
  if !s.webSessions.save(key,webSession{token:token,subject:sub,expires:time.Now().Add(time.Minute)},time.Now()){t.Fatal("save failed")}
  sessions[token]=key
 }
 call:=func(method,path,token,origin string)*httptest.ResponseRecorder{
  r:=httptest.NewRequest(method,path,nil)
  if key:=sessions[token];key!=""{r.AddCookie(&http.Cookie{Name:webSessionCookie,Value:key})}
  if origin!=""{r.Header.Set("Origin",origin)}
  w:=httptest.NewRecorder();h.ServeHTTP(w,r);return w
 }
 for _,tc:=range []struct{method,path,token,origin string;status int;contains bool}{
  {"GET","/api/web/devices","","",401,false},
  {"GET","/api/web/devices","alice","https://evil.example",403,false},
  {"POST","/api/web/devices","alice","",405,false},
  {"GET","/api/web/devices?subject=alice","bob","",400,false},
  {"GET","/api/web/devices","alice","",200,true},
  {"GET","/api/web/devices","bob","",200,false},
  {"GET","/api/web/devices","limited","",403,false},
  {"GET","/api/web/devices","mcp","",401,false},
  {"GET","/api/devices","alice","",401,false},
 }{
  w:=call(tc.method,tc.path,tc.token,tc.origin)
  if w.Code!=tc.status||strings.Contains(w.Body.String(),"work-win")!=tc.contains{t.Fatalf("%s %s got %d %s",tc.method,tc.token,w.Code,w.Body.String())}
 }
 p.granted=false
 if w:=call("GET","/api/web/devices","alice","");w.Code!=200||strings.Contains(w.Body.String(),"work-win"){t.Fatal("revoked grant visible")}
 inactive.Store(true)
 if w:=call("GET","/api/web/devices","alice","");w.Code!=401{t.Fatal("revoked token accepted")}
 w:=call("GET","/web","","")
 if w.Code!=200||!strings.Contains(w.Body.String(),"/api/web/devices")||!strings.Contains(w.Header().Get("Content-Security-Policy"),"script-src 'nonce-"){t.Fatal("missing protected page script")}
}
