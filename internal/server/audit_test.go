package server

import (
	"context"
	"errors"
	"net/http/httptest"
	"testing"
	"github.com/hctty27/remote-commander/internal/store"
)
type testAuditStore struct{*fakePairing; events []store.AuditEvent; fail bool}
func(a *testAuditStore)RecordAudit(_ context.Context,e store.AuditEvent)error{if a.fail{return errors.New("unavailable")};a.events=append(a.events,e);return nil}
func(a *testAuditStore)ListAudit(context.Context,int64,int)([]store.AuditEvent,error){return a.events,nil}
func TestAuditAuthorizationAndRedaction(t *testing.T){
	cfg:=testConfig();p:=&testAuditStore{fakePairing:newFakePairing()};s:=New(cfg,p)
	ctx:=context.WithValue(context.Background(),accountContextKey{},accountIdentity{Issuer:"https://auth.example.com",Subject:"alice"})
	if err:=s.auditRead(ctx,"mcp.get_device_status","bad input with secret","denied");err!=nil{t.Fatal(err)}
	if len(p.events)!=1||p.events[0].DeviceID!=""||p.events[0].Subject!="alice"{t.Fatal("audit redaction failed")}
	for _,tc:=range []struct{token,path string;code int}{{cfg.MCPAccessToken,"/api/audit",401},{cfg.AdminAPIToken,"/api/audit",200},{cfg.AdminAPIToken,"/api/audit?limit=999",400}}{
		r:=httptest.NewRequest("GET",tc.path,nil);r.Header.Set("Authorization","Bearer "+tc.token);w:=httptest.NewRecorder();s.Handler().ServeHTTP(w,r);if w.Code!=tc.code{t.Fatalf("status %d want %d",w.Code,tc.code)}
	}
	p.fail=true;if err:=s.auditRead(ctx,"mcp.list_devices","","success");err==nil{t.Fatal("audit write failure must be surfaced")}
}
