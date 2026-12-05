package server

import (
 "crypto/sha256"
 "encoding/base64"
 "encoding/json"
 "net/http"
 "net/http/httptest"
 "net/url"
 "strings"
 "testing"
 "time"
 "sync/atomic"
)

func TestWebLoginFlow(t *testing.T){
 cfg:=testConfig();cfg.PublicBaseURL="https://rc.example";cfg.OAuthIssuer="https://auth.example";cfg.WebClientID="web-client";cfg.WebClientSecret="web-secret"
 var challenge string
 var active atomic.Bool;active.Store(true)
 provider:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  if err:=r.ParseForm();err!=nil{t.Error(err);http.Error(w,"bad form",400);return}
  if r.URL.Path=="/token"{
   id,secret,ok:=r.BasicAuth();sum:=sha256.Sum256([]byte(r.Form.Get("code_verifier")))
   if !ok||id!=cfg.WebClientID||secret!=cfg.WebClientSecret||r.Form.Get("code")!="test-code"||r.Form.Get("resource")!=cfg.PublicBaseURL+"/web"||r.Form.Get("redirect_uri")!=cfg.PublicBaseURL+"/auth/callback"||base64.RawURLEncoding.EncodeToString(sum[:])!=challenge{t.Error("invalid exchange");http.Error(w,"bad request",400);return}
   _=json.NewEncoder(w).Encode(map[string]string{"access_token":"test-web-token","token_type":"Bearer"})
   return
  }
  _=json.NewEncoder(w).Encode(map[string]any{"active":active.Load(),"iss":cfg.OAuthIssuer,"sub":"alice","aud":cfg.PublicBaseURL+"/web","scope":"web:login","exp":time.Now().Add(time.Minute).Unix()})
 }));defer provider.Close()
 cfg.WebAuthorizationURL=provider.URL+"/authorize";cfg.WebTokenURL=provider.URL+"/token";cfg.OAuthIntrospectionURL=provider.URL+"/introspect"
 h:=New(cfg).Handler()
 call:=func(method,path,origin string,cookie *http.Cookie)*httptest.ResponseRecorder{
  r:=httptest.NewRequest(method,path,nil);if origin!=""{r.Header.Set("Origin",origin)};if cookie!=nil{r.AddCookie(cookie)}
  w:=httptest.NewRecorder();h.ServeHTTP(w,r);return w
 }
 if call("POST","/login","https://evil.example",nil).Code!=403{t.Fatal("cross-origin login allowed")}
 start:=call("POST","/login",cfg.PublicBaseURL,nil);if start.Code!=303{t.Fatal(start.Code)}
 loc,err:=url.Parse(start.Header().Get("Location"));if err!=nil{t.Fatal(err)}
 q:=loc.Query();challenge=q.Get("code_challenge")
 if q.Get("code_challenge_method")!="S256"||challenge==""{t.Fatal("missing PKCE")}
 cookie:=start.Result().Cookies()[0];if !cookie.HttpOnly||!cookie.Secure||cookie.SameSite!=http.SameSiteLaxMode{t.Fatal("insecure login cookie")}
 if call("GET","/auth/callback?code=test-code&state="+strings.Repeat("a",43),"",cookie).Code!=400{t.Fatal("wrong state allowed")}
 path:="/auth/callback?code=test-code&state="+url.QueryEscape(q.Get("state"))
 finish:=call("GET",path,"",cookie);if finish.Code!=303{t.Fatalf("callback %d %s",finish.Code,finish.Body.String())}
 var session *http.Cookie
 for _,c:=range finish.Result().Cookies(){if c.Name==webSessionCookie{session=c}}
 if session==nil||!session.Secure||!session.HttpOnly||strings.Contains(session.Value,"test-web-token"){t.Fatal("invalid session cookie")}
 if call("GET",path,"",cookie).Code!=400{t.Fatal("state replay allowed")}
 result:=call("GET","/api/session","",session);if result.Code!=200||!strings.Contains(result.Body.String(),"alice")||strings.Contains(result.Body.String(),"test-web-token"){t.Fatal("unexpected identity response")}
 if call("GET","/api/devices","",session).Code!=401{t.Fatal("web login granted admin access")}
 if call("POST","/logout","https://evil.example",session).Code!=403{t.Fatal("cross-origin logout allowed")}
 active.Store(false)
 if call("GET","/api/session","",session).Code!=401{t.Fatal("revoked token accepted")}
 if call("POST","/logout",cfg.PublicBaseURL,session).Code!=204{t.Fatal("logout failed")}
 if call("GET","/api/session","",session).Code!=401{t.Fatal("logged-out session accepted")}
}
func TestWebStateExpiry(t *testing.T){
 var s webSessionStore;now:=time.Now()
 if !s.start("binding",webPending{state:"state",expires:now.Add(time.Second)},now){t.Fatal("start failed")}
 if _,ok:=s.take("binding","state",now.Add(2*time.Second));ok{t.Fatal("expired state accepted")}
}

func TestWebRegistrationOptIn(t *testing.T){
 cfg:=testConfig();cfg.PublicBaseURL="https://rc.example";cfg.OAuthIssuer="https://auth.example";cfg.WebAuthorizationURL="https://auth.example/authorize";cfg.WebClientID="ordinary";cfg.WebClientSecret="test";cfg.AdminWebClientID="admin"
 call:=func(s *Server,method,path,origin string)*httptest.ResponseRecorder{
  r:=httptest.NewRequest(method,path,nil);if origin!=""{r.Header.Set("Origin",origin)}
  w:=httptest.NewRecorder();s.Handler().ServeHTTP(w,r);return w
 }
 if w:=call(New(cfg),"GET","/register","");w.Code!=404{t.Fatal("registration enabled by default")}
 cfg.WebRegistrationEnabled=true;s:=New(cfg)
 if w:=call(s,"GET","/login","");w.Code!=200||!strings.Contains(w.Body.String(),"/register"){t.Fatal("registration link missing")}
 if w:=call(s,"GET","/admin/login","");w.Code!=200||strings.Contains(w.Body.String(),"/register"){t.Fatal("registration exposed in admin flow")}
 if w:=call(s,"GET","/register","");w.Code!=200||!strings.Contains(w.Body.String(),"Create account"){t.Fatal("registration page missing")}
 if w:=call(s,"POST","/register","https://evil.example");w.Code!=403{t.Fatal("cross-origin registration accepted")}
 w:=call(s,"POST","/register",cfg.PublicBaseURL);if w.Code!=303{t.Fatalf("registration start %d",w.Code)}
 u,err:=url.Parse(w.Header().Get("Location"));if err!=nil{t.Fatal(err)};q:=u.Query()
 if q.Get("prompt")!="create"||q.Get("client_id")!="ordinary"||q.Get("resource")!=cfg.PublicBaseURL+"/web"||q.Get("redirect_uri")!=cfg.PublicBaseURL+"/auth/callback"||q.Get("code_challenge_method")!="S256"||!strings.Contains(q.Get("scope"),"openid")||strings.Contains(q.Get("scope"),"admin:manage"){t.Fatal("invalid registration authorization")}
 cookies:=w.Result().Cookies();if len(cookies)!=1||cookies[0].Name!=webStateCookie||!cookies[0].Secure||!cookies[0].HttpOnly{t.Fatal("registration must use ordinary protected state")}
 if w:=call(s,"POST","/login",cfg.PublicBaseURL);w.Code!=303||strings.Contains(w.Header().Get("Location"),"prompt=create"){t.Fatal("normal login changed")}
}
