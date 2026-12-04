package server
import (
 "context"
 "testing"
)
func TestCatalogRequiresIndependentScope(t *testing.T){
 cfg:=testConfig()
 cfg.OAuthIssuer="https://auth.example.com"
 s:=New(cfg)
 ctx:=context.WithValue(context.Background(),accountContextKey{},accountIdentity{Issuer:cfg.OAuthIssuer,Subject:"alice"})
 if _,err:=s.sharedCatalog(ctx,"work-win");err==nil{t.Fatal("catalog scope missing")}
 ctx=context.WithValue(ctx,sharedCatalogScopeKey{},true)
 if _,err:=s.sharedCatalog(ctx,"work-win");err==nil{t.Fatal("scope alone must not allow access")}
}
