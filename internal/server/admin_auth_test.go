package server

import (
 "encoding/json"
 "net/http"
 "net/http/httptest"
 "strings"
 "testing"
 "time"
)

func TestNamedAdminAuthorization(t *testing.T){
 cfg:=testConfig()
 cfg.OAuthIssuer="https://auth.example.com"
 cfg.AdminSubjects=[]string{"administrator"}
 provider:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  if err:=r.ParseForm();err!=nil{http.Error(w,"bad request",400);return}
  claims:=map[string]any{"active":true,"iss":cfg.OAuthIssuer,"sub":"administrator","aud":strings.TrimRight(cfg.PublicBaseURL,"/")+"/admin","scope":"admin:manage","exp":time.Now().Add(time.Minute).Unix()}
  switch r.Form.Get("token"){
  case "admin":
  case "other":claims["sub"]="other"
  case "mcp":claims["aud"]=strings.TrimRight(cfg.PublicBaseURL,"/")+"/mcp"
  case "review":claims["scope"]="approvals:review"
  case "no-exp":delete(claims,"exp")
  default:claims["active"]=false
  }
  _=json.NewEncoder(w).Encode(claims)
 }))
 defer provider.Close()
 cfg.OAuthIntrospectionURL=provider.URL
 p:=&testAuditStore{fakePairing:newFakePairing()}
 h:=New(cfg,p).Handler()
 for _,tc:=range []struct{token,origin string;want int}{
  {"","",401},{cfg.AdminAPIToken,"",401},{"other","",403},{"mcp","",401},{"review","",403},{"no-exp","",401},{"admin","https://evil.example",403},{"admin","",200},
 }{
  r:=httptest.NewRequest("GET","/api/devices",nil)
  if tc.token!=""{r.Header.Set("Authorization","Bearer "+tc.token)}
  if tc.origin!=""{r.Header.Set("Origin",tc.origin)}
  w:=httptest.NewRecorder();h.ServeHTTP(w,r)
  if w.Code!=tc.want{t.Errorf("%s got %d want %d",tc.token,w.Code,tc.want)}
 }
 if len(p.events)!=1||p.events[0].Subject!="administrator"{t.Fatal("missing named audit actor")}
 p.fail=true
 r:=httptest.NewRequest("GET","/api/devices",nil);r.Header.Set("Authorization","Bearer admin")
 w:=httptest.NewRecorder();h.ServeHTTP(w,r)
 if w.Code!=503{t.Fatal("audit failure must deny admin request")}
}
