package server

import (
 "net/http"
 "net/http/httptest"
 "os"
 "testing"
)

// This integration test is invoked by the disposable Keycloak lab only.
// Normal tests skip it. The HTTP issuer is fixed loopback; production
// configuration and its HTTPS checks are deliberately unchanged.
func TestRealOAuthLabMiddleware(t *testing.T){
 token:=os.Getenv("RC_LAB_ACCESS_TOKEN")
 if token==""{t.Skip("isolated OAuth lab not configured")}
 secret:=os.Getenv("RC_LAB_CLIENT_SECRET")
 if secret==""{t.Fatal("missing lab introspection credential")}
 cfg:=testConfig()
 cfg.PublicBaseURL="https://rc-lab.example.invalid"
 cfg.OAuthIssuer="http://127.0.0.1:18080/realms/rc-lab"
 cfg.OAuthIntrospectionURL=cfg.OAuthIssuer+"/protocol/openid-connect/token/introspect"
 cfg.OAuthClientID=cfg.PublicBaseURL+"/mcp"
 cfg.OAuthClientSecret=secret
 for _,tc:=range []struct{base,bearer string;status int}{
  {cfg.PublicBaseURL,token,204},
  {"https://wrong.example.invalid",token,401},
  {cfg.PublicBaseURL,"invalid-lab-token",401},
 }{
  candidate:=cfg;candidate.PublicBaseURL=tc.base
  h:=New(candidate).mcpAuthorization(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
   identity,ok:=r.Context().Value(accountContextKey{}).(accountIdentity)
   if !ok||identity.Issuer!=cfg.OAuthIssuer||!validSubject(identity.Subject){t.Error("missing authenticated account")}
   w.WriteHeader(204)
  }))
  req:=httptest.NewRequest(http.MethodPost,"/mcp",nil)
  req.Header.Set("Authorization","Bearer "+tc.bearer)
  rec:=httptest.NewRecorder();h.ServeHTTP(rec,req)
  if rec.Code!=tc.status{t.Fatalf("lab authorization status=%d want=%d",rec.Code,tc.status)}
 }
}
