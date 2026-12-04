package authcheck

import (
 "context"
 "encoding/json"
 "net/http"
 "net/http/httptest"
 "strings"
 "testing"
)

func goodMetadata(issuer string)Metadata{
 return Metadata{Issuer:issuer,AuthorizationEndpoint:issuer+"/authorize",TokenEndpoint:issuer+"/token",IntrospectionEndpoint:issuer+"/introspect",CodeChallengeMethods:[]string{"S256"},ResponseTypes:[]string{"code"},GrantTypes:[]string{"authorization_code","refresh_token"},IntrospectionAuthMethods:[]string{"client_secret_basic"}}
}
func TestDiscoveryURLs(t *testing.T){
 got,err:=discoveryURLs("https://auth.example/realms/rc")
 if err!=nil||len(got)!=3||got[0]!="https://auth.example/.well-known/oauth-authorization-server/realms/rc"||got[1]!="https://auth.example/.well-known/openid-configuration/realms/rc"||got[2]!="https://auth.example/realms/rc/.well-known/openid-configuration"{t.Fatalf("unexpected URLs: %v %v",got,err)}
 for _,bad:=range []string{"http://auth.example","https://user:pass@auth.example","https://auth.example?x=1","https://auth.example#x"}{if _,err:=discoveryURLs(bad);err==nil{t.Fatalf("invalid issuer accepted: %s",bad)}}
}
func TestDiscoveryValidation(t *testing.T){
 issuer:="https://auth.example/realms/rc";endpoint:=issuer+"/introspect"
 cases:=[]struct{name string; change func(*Metadata)}{
  {"issuer",func(m *Metadata){m.Issuer=issuer+"/wrong"}},
  {"pkce",func(m *Metadata){m.CodeChallengeMethods=[]string{"plain"}}},
  {"code",func(m *Metadata){m.ResponseTypes=[]string{"token"}}},
  {"grant",func(m *Metadata){m.GrantTypes=[]string{"client_credentials"}}},
  {"introspection",func(m *Metadata){m.IntrospectionEndpoint=issuer+"/other"}},
  {"http endpoint",func(m *Metadata){m.TokenEndpoint="http://auth.example/token"}},
  {"auth method",func(m *Metadata){m.IntrospectionAuthMethods=[]string{"none"}}},
 }
 if _,err:=validate(goodMetadata(issuer),issuer,endpoint);err!=nil{t.Fatal(err)}
 for _,tc:=range cases{t.Run(tc.name,func(t *testing.T){m:=goodMetadata(issuer);tc.change(&m);if _,err:=validate(m,issuer,endpoint);err==nil{t.Fatal("invalid metadata accepted")}})}
}
func TestDiscoveryTLS(t *testing.T){
 var issuer string
 requests:=0
 server:=httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  requests++
  if r.Header.Get("Authorization")!=""{t.Error("credentials sent")}
  switch r.URL.Path{
  case "/.well-known/oauth-authorization-server/realms/rc","/.well-known/openid-configuration/realms/rc":http.NotFound(w,r)
  case "/realms/rc/.well-known/openid-configuration":_ = json.NewEncoder(w).Encode(goodMetadata(issuer))
  default:t.Errorf("unexpected path %s",r.URL.Path);http.NotFound(w,r)
  }
 }))
 defer server.Close()
 issuer=server.URL+"/realms/rc"
 result,err:=check(context.Background(),issuer,issuer+"/introspect",server.Client().Transport)
 if err!=nil||result.Metadata.Issuer!=issuer||requests!=3{t.Fatalf("unexpected result: %+v %v, requests=%d",result,err,requests)}
}
func TestNoRedirectOrOversizedMetadata(t *testing.T){
 for _,mode:=range []string{"redirect","oversized"}{t.Run(mode,func(t *testing.T){
  server:=httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
   if r.URL.Path!="/.well-known/oauth-authorization-server"{t.Error("unexpected follow-up")}
   if mode=="redirect"{http.Redirect(w,r,"/forbidden",302);return}
   _,_=w.Write([]byte(strings.Repeat("x",257<<10)))
  }))
  defer server.Close()
  if _,err:=check(context.Background(),server.URL,server.URL+"/introspect",server.Client().Transport);err==nil{t.Fatal("invalid discovery accepted")}
 })}
}
