package server
import (
 "context"
 "testing"
 "time"
 "github.com/hctty27/remote-commander/internal/protocol"
)
func TestTreeRequiresSeparateAuthorization(t *testing.T){
 cfg:=testConfig();cfg.OAuthIssuer="https://auth.example.com";s:=New(cfg)
 ctx:=context.WithValue(context.Background(),accountContextKey{},accountIdentity{Issuer:cfg.OAuthIssuer,Subject:"alice"})
 ctx=context.WithValue(ctx,sharedFileScopeKey{},time.Now().Add(time.Minute))
 if _,err:=s.sharedTreeRPC(ctx,"work-win",protocol.MethodTreeRead,"docs/readme.txt","","mcp.read_file");err==nil{t.Fatal("leaf scope enabled tree")}
 ctx=context.WithValue(ctx,sharedTreeScopeKey{},time.Now().Add(time.Minute))
 if _,err:=s.sharedTreeRPC(ctx,"work-win",protocol.MethodTreeRead,"docs/readme.txt","","mcp.read_file");err==nil{t.Fatal("scope alone enabled tree")}
}
