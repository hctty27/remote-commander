package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
 "time"
	"github.com/hctty27/remote-commander/internal/device"
)
type testAccessStore struct {*fakePairing; granted bool}
func (p *testAccessStore) ListGrantedDevices(_ context.Context,issuer,subject string)([]device.Device,error){
	if p.granted && issuer=="https://auth.example.com" && subject=="alice" {return []device.Device{{ID:"work-win"}},nil}
	return []device.Device{},nil
}
func (p *testAccessStore) GrantDeviceRead(context.Context,string,string,string)error{p.granted=true;return nil}
func (p *testAccessStore) RevokeDeviceRead(context.Context,string,string,string)error{p.granted=false;return nil}
func TestAccountAccessDefaultDeny(t *testing.T){
	cfg:=testConfig();cfg.OAuthIssuer="https://auth.example.com"
	p:=&testAccessStore{fakePairing:newFakePairing()}
	s:=New(cfg,p)
	if _,err:=s.visibleDevices(context.Background());err==nil{t.Fatal("missing account identity must fail closed")}
	account:=func(sub string)context.Context{return context.WithValue(context.Background(),accountContextKey{},accountIdentity{Issuer:cfg.OAuthIssuer,Subject:sub})}
	check:=func(sub string,want bool){_,ok,err:=s.visibleDevice(account(sub),"work-win");if err!=nil||ok!=want{t.Fatalf("visible=%v want=%v err=%v",ok,want,err)}}
	request:=func(method,token string,want int){
		req:=httptest.NewRequest(method,"/api/access-grants",strings.NewReader("{\"subject\":\"alice\",\"device_id\":\"work-win\"}"))
		req.Header.Set("Authorization","Bearer "+token);rec:=httptest.NewRecorder();s.Handler().ServeHTTP(rec,req)
		if rec.Code!=want{t.Fatalf("got %d want %d",rec.Code,want)}
	}
	check("alice",false)
	request(http.MethodPut,cfg.MCPAccessToken,401)
	request(http.MethodPut,cfg.AdminAPIToken,204)
	check("alice",true);check("bob",false)
	request(http.MethodDelete,cfg.AdminAPIToken,204);check("alice",false)
}

func TestOAuthMCPAccountIsolationOverHTTP(t *testing.T) {
	cfg:=testConfig()
	cfg.OAuthIssuer="https://auth.example.com"
	cfg.OAuthClientID="test"
	cfg.OAuthClientSecret="test"
	issuer:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
		if err:=r.ParseForm();err!=nil{http.Error(w,"bad request",400);return}
		sub:=r.Form.Get("token")
		_ = json.NewEncoder(w).Encode(map[string]any{"active":true,"aud":strings.TrimRight(cfg.PublicBaseURL,"/")+"/mcp","iss":cfg.OAuthIssuer,"sub":sub,"scope":"devices:read","exp":time.Now().Add(time.Minute).Unix()})
	}))
	defer issuer.Close()
	cfg.OAuthIntrospectionURL=issuer.URL
	p:=&testAccessStore{fakePairing:newFakePairing(),granted:true}
	handler:=New(cfg,p).Handler()
	call:=func(token,tool,args string)(string,bool){
		body:=fmt.Sprintf("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":%q,\"arguments\":%s}}",tool,args)
		req:=httptest.NewRequest("POST","/mcp",strings.NewReader(body))
		req.Header.Set("Authorization","Bearer "+token)
		req.Header.Set("Content-Type","application/json")
		req.Header.Set("Accept","application/json, text/event-stream")
		req.Header.Set("MCP-Protocol-Version","2025-11-25")
		rec:=httptest.NewRecorder()
		handler.ServeHTTP(rec,req)
		if rec.Code!=200{t.Fatalf("MCP HTTP %d: %s",rec.Code,rec.Body.String())}
		var reply struct {Result struct {Content []struct {Text string} ; IsError bool } ; Error json.RawMessage}
		if err:=json.Unmarshal(rec.Body.Bytes(),&reply);err!=nil{t.Fatalf("decode MCP reply: %v; %s",err,rec.Body.String())}
		if len(reply.Error)>0 && string(reply.Error)!="null"{t.Fatalf("MCP protocol error: %s",reply.Error)}
		if len(reply.Result.Content)==0{t.Fatal("missing tool result")}
		return reply.Result.Content[0].Text,reply.Result.IsError
	}
	for _,token:=range []string{"alice","bob"}{
		body,failed:=call(token,"list_devices","{}")
		if failed{t.Fatalf("list failed: %s",body)}
		var list []device.Device
		if err:=json.Unmarshal([]byte(body),&list);err!=nil{t.Fatal(err)}
		if token=="alice" && (len(list)!=1 || list[0].ID!="work-win"){t.Fatal("authorized account must see its device")}
		if token=="bob" && len(list)!=0{t.Fatal("ungranted account must not see devices")}
	}
	if _,failed:=call("bob","get_device_status","{\"device_id\":\"work-win\"}");!failed{t.Fatal("ungranted account must not query another device")}
	if _,failed:=call("alice","get_device_status","{\"device_id\":\"work-win\"}");failed{t.Fatal("authorized account should query device")}
}
