package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"sync/atomic"
	"time"
)

func TestMCPOrigin(t *testing.T) {
	cfg := testConfig()
	cfg.PublicBaseURL = "https://remote-commander.hcsi.cc"
	handler := New(cfg).requireMCPOrigin(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	for _, tc := range []struct {
		name string
		origins []string
		status int
	}{
		{"native client", nil, 204},
		{"same origin", []string{cfg.PublicBaseURL}, 204},
		{"untrusted browser", []string{"https://evil.example"}, 403},
		{"null origin", []string{"null"}, 403},
		{"multiple origins", []string{cfg.PublicBaseURL,cfg.PublicBaseURL}, 403},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest("POST","/mcp",nil)
			for _, origin := range tc.origins { req.Header.Add("Origin",origin) }
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec,req)
			if rec.Code != tc.status { t.Fatalf("got %d, want %d",rec.Code,tc.status) }
		})
	}
}

func TestOAuthIntrospectionMiddleware(t *testing.T) {
	cfg := testConfig()
	cfg.PublicBaseURL = "https://remote-commander.hcsi.cc"
	cfg.OAuthIssuer = "https://auth.example.com"
	cfg.OAuthClientID = "resource-client"
	cfg.OAuthClientSecret = "test-only-secret"
	resource := cfg.PublicBaseURL + "/mcp"
	var forwarded atomic.Int64
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		forwarded.Add(1)
		w.WriteHeader(200)
	}))
	defer target.Close()
	issuer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request) {
		id, secret, ok := r.BasicAuth()
		if !ok || id != cfg.OAuthClientID || secret != cfg.OAuthClientSecret || r.Method != "POST" {
			http.Error(w,"bad introspection request",400); return
		}
		if err := r.ParseForm(); err != nil { http.Error(w,"bad form",400); return }
		claims := map[string]any{"active":true,"aud":resource,"scope":"devices:read","iss":cfg.OAuthIssuer,"sub":"account-alice","exp":time.Now().Add(time.Minute).Unix()}
		switch r.Form.Get("token") {
		case "good":
		case "wrong-audience": claims["aud"]="https://other.example/mcp"
		case "wrong-scope": claims["scope"]="devices:write"
		case "missing-subject": delete(claims,"sub")
		case "missing-issuer": delete(claims,"iss")
		case "wrong-issuer": claims["iss"]="https://other.example"
		case "missing-expiration": delete(claims,"exp")
		case "expired": claims["exp"]=time.Now().Add(-time.Minute).Unix()
		case "unavailable": http.Error(w,"unavailable",503); return
		case "redirect": http.Redirect(w,r,target.URL,http.StatusTemporaryRedirect); return
		case "malformed": _,_ = w.Write([]byte("invalid JSON")); return
		default: claims["active"]=false
		}
		_ = json.NewEncoder(w).Encode(claims)
	}))
	defer issuer.Close()
	// Loopback HTTP is used only by the in-process test, not by Config.Validate.
	cfg.OAuthIntrospectionURL = issuer.URL
	handler := New(cfg).mcpAuthorization(http.HandlerFunc(func(w http.ResponseWriter,_ *http.Request){w.WriteHeader(204)}))
	for _, tc := range []struct{token string; status int}{
		{"",401},{"good",204},{"wrong-audience",401},{"wrong-scope",403},{"missing-subject",401},{"missing-issuer",401},{"wrong-issuer",401},{"missing-expiration",401},{"expired",401},
		{cfg.MCPAccessToken,401},{"unavailable",503},{"redirect",503},{"malformed",503},
	} {
		req := httptest.NewRequest("POST","/mcp",nil)
		if tc.token!="" {req.Header.Set("Authorization","Bearer "+tc.token)}
		rec:=httptest.NewRecorder()
		handler.ServeHTTP(rec,req)
		if rec.Code!=tc.status {t.Errorf("token case %q: got %d want %d",tc.token,rec.Code,tc.status)}
		if tc.status==401 && !strings.Contains(rec.Header().Get("WWW-Authenticate"),"resource_metadata=") {t.Error("missing OAuth discovery challenge")}
	}
	if forwarded.Load()!=0 {t.Fatal("introspection credentials must not be forwarded through redirects")}
}
