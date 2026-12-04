package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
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
