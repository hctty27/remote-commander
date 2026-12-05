package server

import (
 "encoding/json"
 "net/http"
 "net/http/httptest"
 "net/url"
 "strings"
 "testing"
 "time"
)

func TestAdminBrowserSession(t *testing.T){
 cfg:=testConfig()
 cfg.PublicBaseURL="https://rc.example";cfg.OAuthIssuer="https://auth.example.com"
 cfg.WebClientID="ordinary";cfg.WebClientSecret="ordinary-secret"
 cfg.AdminWebClientID="admin-browser";cfg.AdminWebClientSecret="admin-secret"
 cfg.AdminSubjects=[]string{"administrator"}
 provider:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  if err:=r.ParseForm();err!=nil{http.Error(w,"bad form",400);return}
  if r.URL.Path=="/token"{
   id,secret,ok:=r.BasicAuth()
   if !ok||id!=cfg.AdminWebClientID||secret!=cfg.AdminWebClientSecret||r.Form.Get("resource")!=cfg.PublicBaseURL+"/admin"||r.Form.Get("redirect_uri")!=cfg.PublicBaseURL+"/admin/auth/callback"{http.Error(w,"bad exchange",400);return}
   _=json.NewEncoder(w).Encode(map[string]string{"access_token":"admin-token","token_type":"Bearer"});return
  }
  _=json.NewEncoder(w).Encode(map[string]any{"active":true,"iss":cfg.OAuthIssuer,"sub":"administrator","aud":cfg.PublicBaseURL+"/admin","scope":"admin:manage","exp":time.Now().Add(time.Minute).Unix()})
 }));defer provider.Close()
 cfg.WebAuthorizationURL=provider.URL+"/authorize";cfg.WebTokenURL=provider.URL+"/token";cfg.OAuthIntrospectionURL=provider.URL+"/introspect"
 p:=&testAuditStore{fakePairing:newFakePairing()}
 s:=New(cfg,p);h:=s.Handler()
 call:=func(method,path,origin,auth string,cookie *http.Cookie)*httptest.ResponseRecorder{
  r:=httptest.NewRequest(method,path,nil);if origin!=""{r.Header.Set("Origin",origin)};if auth!=""{r.Header.Set("Authorization",auth)};if cookie!=nil{r.AddCookie(cookie)}
  w:=httptest.NewRecorder();h.ServeHTTP(w,r);return w
 }
 start:=call("POST","/admin/login",cfg.PublicBaseURL,"",nil);if start.Code!=303{t.Fatal(start.Code)}
 loc,err:=url.Parse(start.Header().Get("Location"));if err!=nil{t.Fatal(err)}
 q:=loc.Query();if q.Get("resource")!=cfg.PublicBaseURL+"/admin"||q.Get("scope")!="admin:manage"||q.Get("client_id")!=cfg.AdminWebClientID{t.Fatal("incorrect admin authorization request")}
 cookie:=start.Result().Cookies()[0];if cookie.Name!="__Host-rc-admin-login"{t.Fatal("admin login state not isolated")}
 path:="/admin/auth/callback?code=test-code&state="+url.QueryEscape(q.Get("state"))
 if w:=call("GET","/auth/callback?code=test-code&state="+url.QueryEscape(q.Get("state")),"","",cookie);w.Code!=400{t.Fatal("cross-flow callback accepted")}
 finish:=call("GET",path,"","",cookie);if finish.Code!=303{t.Fatalf("callback %d %s",finish.Code,finish.Body.String())}
 var admin *http.Cookie
 for _,c:=range finish.Result().Cookies(){if c.Name=="__Host-rc-admin-session"{admin=c}}
 if admin==nil||!admin.HttpOnly||!admin.Secure||strings.Contains(admin.Value,"admin-token"){t.Fatal("unsafe admin session")}
 ordinaryKey,err:=newSecret();if err!=nil{t.Fatal(err)}
 if !s.webSessions.save(ordinaryKey,webSession{token:"ordinary-token",subject:"administrator",expires:time.Now().Add(time.Minute)},time.Now()){t.Fatal("ordinary session save failed")}
 if w:=call("GET","/api/devices","","",&http.Cookie{Name:webSessionCookie,Value:ordinaryKey});w.Code!=401{t.Fatal("ordinary account cookie authorized administrator")}
 if w:=call("GET","/api/devices","","",admin);w.Code!=200{t.Fatalf("admin inventory %d",w.Code)}
 if w:=call("GET","/api/session","","",admin);w.Code!=401{t.Fatal("admin cookie accepted by ordinary session API")}
 if w:=call("GET","/api/devices","","invalid",admin);w.Code!=401{t.Fatal("malformed explicit authorization fell back to cookie")}
 if w:=call("POST","/api/pairings","","",admin);w.Code!=403{t.Fatal("missing Origin accepted")}
 if w:=call("POST","/api/pairings","https://evil.example","",admin);w.Code!=403{t.Fatal("foreign Origin accepted")}
 if w:=call("POST","/admin/logout",cfg.PublicBaseURL,"",admin);w.Code!=204{t.Fatal("logout failed")}
 if w:=call("GET","/api/devices","","",admin);w.Code!=401{t.Fatal("logged-out cookie accepted")}
}
