package protocol
import "testing"
func TestTreePathsAndResponseBinding(t *testing.T){
 for _,p:=range []string{"/etc/passwd","../secret","a/../b","a//b","a/","a/.hidden","a/C:\\x","a/COM1.txt","a/b/c/d/e/f/g/h/i"}{if ValidTreePath(p,false){t.Errorf("accepted %q",p)}}
 for _,p:=range []string{"docs/readme.txt","中文/日志.txt"}{if !ValidTreePath(p,false){t.Errorf("rejected %q",p)}}
 q:=RPCRequest{ID:"0123456789abcdef0123456789abcdef",Method:MethodTreeList,Name:"docs"}
 response:=RPCResponse{ID:q.ID,Tree:&SharedTree{Base:"docs",Entries:[]TreeEntry{{Path:"docs/a.txt"}},Scanned:1}}
 if !response.MatchesRequest(q){t.Fatal("valid listing rejected")}
 response.Tree.Entries[0].Path="other/a.txt";if response.MatchesRequest(q){t.Fatal("foreign path accepted")}
 response.Tree.Entries[0].Path="docs/nested/a.txt";if response.MatchesRequest(q){t.Fatal("recursive list reply accepted")}
}
