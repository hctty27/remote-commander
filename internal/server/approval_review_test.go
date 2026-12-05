package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/hctty27/remote-commander/internal/store"
)

type testReviewStore struct{*testAuditStore}
func(p *testReviewStore)ListApprovals(context.Context,int)([]store.ApprovalRecord,error){
	return []store.ApprovalRecord{{ID:"test",Subject:"requester",DeviceID:"work-win",Kind:"example.review",State:"pending"}},nil
}

func TestApprovalReviewerIsolation(t *testing.T){
	cfg:=testConfig()
	cfg.OAuthIssuer="https://auth.example.com"
	cfg.ApprovalReviewerSubjects=[]string{"reviewer"}
	resource:=strings.TrimRight(cfg.PublicBaseURL,"/")+"/api/approval-review"
	issuer:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
		if err:=r.ParseForm();err!=nil{http.Error(w,"bad request",400);return}
		claims:=map[string]any{"active":true,"iss":cfg.OAuthIssuer,"sub":"reviewer","aud":resource,"scope":"approvals:review","exp":time.Now().Add(time.Minute).Unix()}
		switch r.Form.Get("token"){
		case "reviewer":
		case "other-account":claims["sub"]="other"
		case "mcp":claims["aud"]=strings.TrimRight(cfg.PublicBaseURL,"/")+"/mcp"
		case "wrong-scope":claims["scope"]="devices:read"
		case "missing-issuer":delete(claims,"iss")
		case "missing-expiry":delete(claims,"exp")
		default:claims["active"]=false
		}
		_ = json.NewEncoder(w).Encode(claims)
	}))
	defer issuer.Close()
	cfg.OAuthIntrospectionURL=issuer.URL
	p:=&testReviewStore{testAuditStore:&testAuditStore{fakePairing:newFakePairing()}}
	h:=New(cfg,p).Handler()
	for _,tc:=range []struct{token,method,path string;status int}{
		{"","GET","/api/approval-review",401},
		{cfg.AdminAPIToken,"GET","/api/approval-review",401},
		{"mcp","GET","/api/approval-review",401},
		{"other-account","GET","/api/approval-review",403},
		{"wrong-scope","GET","/api/approval-review",403},
		{"missing-issuer","GET","/api/approval-review",401},
		{"missing-expiry","GET","/api/approval-review",401},
		{"reviewer","POST","/api/approval-review",405},
		{"reviewer","GET","/api/approval-review?limit=101",400},
		{"reviewer","GET","/api/approval-review",200},
	}{
		r:=httptest.NewRequest(tc.method,tc.path,nil);if tc.token!=""{r.Header.Set("Authorization","Bearer "+tc.token)}
		w:=httptest.NewRecorder();h.ServeHTTP(w,r)
		if w.Code!=tc.status{t.Errorf("case %s %s: got %d want %d",tc.token,tc.method,w.Code,tc.status)}
		if tc.status==200&&!strings.Contains(w.Body.String(),"example.review"){t.Fatal("missing approval summary")}
	}
	if len(p.events)!=1||p.events[0].Subject!="reviewer"||p.events[0].Action!="approval.list"{t.Fatal("named audit actor missing")}
	p.fail=true
	r:=httptest.NewRequest("GET","/api/approval-review",nil);r.Header.Set("Authorization","Bearer reviewer");w:=httptest.NewRecorder();h.ServeHTTP(w,r)
	if w.Code!=503{t.Fatal("review must fail closed if audit unavailable")}
	cfg.ApprovalReviewerSubjects=nil
	w=httptest.NewRecorder();New(cfg,p).Handler().ServeHTTP(w,r)
	if w.Code!=404{t.Fatal("review must be disabled without explicit reviewers")}
}
