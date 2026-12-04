package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestOAuthAuthorizationClaims(t *testing.T) {
	now:=time.Now()
	resource:="https://remote-commander.hcsi.cc/mcp"
	issuer:="https://auth.example.com"
	for _,tc:=range []struct{
		name string
		claims introspectionResponse
		valid, scoped bool
	}{
		{"active",introspectionResponse{Active:true,Audience:json.RawMessage("[\""+resource+"\"]"),Issuer:issuer,Scope:"devices:read",Expires:now.Unix()+60},true,true},
		{"inactive",introspectionResponse{Audience:json.RawMessage("\""+resource+"\""),Scope:"devices:read"},false,false},
		{"wrong audience",introspectionResponse{Active:true,Audience:json.RawMessage("\"https://other.example.com/mcp\""),Scope:"devices:read"},false,false},
		{"missing audience",introspectionResponse{Active:true,Scope:"devices:read"},false,false},
		{"wrong issuer",introspectionResponse{Active:true,Audience:json.RawMessage("\""+resource+"\""),Issuer:"https://other.example.com",Scope:"devices:read"},false,false},
		{"expired",introspectionResponse{Active:true,Audience:json.RawMessage("\""+resource+"\""),Expires:now.Unix()-1,Scope:"devices:read"},false,false},
		{"future",introspectionResponse{Active:true,Audience:json.RawMessage("\""+resource+"\""),NotBefore:now.Unix()+60,Scope:"devices:read"},false,false},
		{"missing issuer",introspectionResponse{Active:true,Audience:json.RawMessage("\""+resource+"\""),Scope:"devices:read",Expires:now.Unix()+60},false,false},
		{"missing expiration",introspectionResponse{Active:true,Audience:json.RawMessage("\""+resource+"\""),Issuer:issuer,Scope:"devices:read"},false,false},
		{"wrong scope",introspectionResponse{Active:true,Audience:json.RawMessage("\""+resource+"\""),Issuer:issuer,Expires:now.Unix()+60,Scope:"devices:write"},true,false},
	}{
		t.Run(tc.name,func(t *testing.T){
			valid,scoped:=tc.claims.authorized(resource,issuer,now)
			if valid!=tc.valid || scoped!=tc.scoped {t.Fatalf("got %v,%v, want %v,%v",valid,scoped,tc.valid,tc.scoped)}
		})
	}
}

func TestOAuthDiscoveryAndChallenge(t *testing.T){
	cfg:=testConfig()
	cfg.OAuthIssuer="https://auth.example.com"
	cfg.PublicBaseURL="https://remote-commander.hcsi.cc"
	s:=New(cfg).Handler()
	rec:=httptest.NewRecorder()
	s.ServeHTTP(rec,httptest.NewRequest("GET","/.well-known/oauth-protected-resource/mcp",nil))
	if rec.Code!=200 || !strings.Contains(rec.Body.String(),cfg.OAuthIssuer) {t.Fatalf("metadata: %d %s",rec.Code,rec.Body.String())}
	rec=httptest.NewRecorder()
	s.ServeHTTP(rec,httptest.NewRequest("POST","/mcp",nil))
	if rec.Code!=401 || !strings.Contains(rec.Header().Get("WWW-Authenticate"),"resource_metadata="){t.Fatalf("challenge: %d %v",rec.Code,rec.Header())}
}

func TestAdminDeviceInventoryAuth(t *testing.T){
	cfg:=testConfig()
	s:=New(cfg).Handler()
	for _,tc:=range []struct{ token string; status int }{{"",401},{cfg.MCPAccessToken,401},{cfg.AdminAPIToken,200}}{
		rec:=httptest.NewRecorder()
		req:=httptest.NewRequest(http.MethodGet,"/api/devices",nil)
		if tc.token!="" {req.Header.Set("Authorization","Bearer "+tc.token)}
		s.ServeHTTP(rec,req)
		if rec.Code!=tc.status{t.Fatalf("expected %d got %d",tc.status,rec.Code)}
	}
}
