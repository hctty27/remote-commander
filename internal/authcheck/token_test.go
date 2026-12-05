package authcheck

import (
 "context"
 "encoding/json"
 "net/http"
 "net/http/httptest"
 "testing"
 "time"
)
func TestTokenProbe(t *testing.T){
 issuer:="https://auth.example/realm";resource:="https://rc.example/mcp"
 for _,mode:=range []string{"valid","wrong audience","missing expiry","wrong issuer","inactive","missing subject","wrong scope","future","redirect","oversized"}{t.Run(mode,func(t *testing.T){
  server:=httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
   if r.URL.Path!="/introspect"{t.Error("unexpected endpoint");http.NotFound(w,r);return}
   id,secret,ok:=r.BasicAuth()
   if !ok||id!="client"||secret!="secret"||r.Method!="POST"{t.Error("bad introspection authentication")}
   if err:=r.ParseForm();err!=nil||r.Form.Get("token")!="test-token"{t.Error("bad introspection form")}
   c:=map[string]any{"active":true,"iss":issuer,"aud":[]string{resource,"client"},"sub":"alice","scope":"devices:read files:catalog","exp":time.Now().Add(time.Minute).Unix()}
   switch mode{
   case "wrong audience":c["aud"]="https://other.example/mcp"
   case "missing expiry":delete(c,"exp")
   case "wrong issuer":c["iss"]="https://other.example"
   case "inactive":c["active"]=false
   case "missing subject":delete(c,"sub")
   case "wrong scope":c["scope"]="devices:write"
   case "future":c["nbf"]=time.Now().Add(time.Minute).Unix()
   case "redirect":http.Redirect(w,r,"/forbidden",307);return
   case "oversized":_,_=w.Write(make([]byte,65537));return
   }
   _=json.NewEncoder(w).Encode(c)
  }))
  defer server.Close()
  report,err:=checkToken(context.Background(),issuer,server.URL+"/introspect",resource,"devices:read","client","secret","test-token",server.Client().Transport)
  if (err==nil)!=(mode=="valid"){t.Fatalf("mode %s: %+v %v",mode,report,err)}
 })}
}
