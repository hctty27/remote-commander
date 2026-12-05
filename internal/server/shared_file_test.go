package server
import (
 "context"
 "testing"
 "time"
)
func TestSharedFileScopeAndGrant(t *testing.T){
 cfg:=testConfig();cfg.OAuthIssuer="https://auth.example.com";s:=New(cfg)
 ctx:=context.WithValue(context.Background(),accountContextKey{},accountIdentity{Issuer:cfg.OAuthIssuer,Subject:"alice"})
 if _,err:=s.readSharedFile(ctx,"work-win","ok.txt");err==nil{t.Fatal("missing scope accepted")}
 ctx=context.WithValue(ctx,sharedFileScopeKey{},time.Now().Add(time.Minute))
 if _,err:=s.readSharedFile(ctx,"work-win","ok.txt");err==nil{t.Fatal("scope alone allowed file read")}
 if _,err:=s.readSharedFile(ctx,"work-win","../secret");err==nil{t.Fatal("path accepted")}
}
