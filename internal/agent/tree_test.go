//go:build linux || windows

package agent
import (
 "os"
 "path/filepath"
 "strings"
 "testing"
 "github.com/hctty27/remote-commander/internal/protocol"
)
func TestSharedTreeOperations(t *testing.T){
 dir:=t.TempDir()
 if err:=os.MkdirAll(filepath.Join(dir,"docs","nested"),0700);err!=nil{t.Fatal(err)}
 for p,content:=range map[string]string{"docs/readme.txt":"Hello World","docs/nested/notes.txt":"世界 Hello","docs/large.txt":strings.Repeat("x",protocol.MaxSharedFileBytes+1),"docs/.hidden":"Hello"}{if err:=os.WriteFile(filepath.Join(dir,filepath.FromSlash(p)),[]byte(content),0600);err!=nil{t.Fatal(err)}}
 id:="0123456789abcdef0123456789abcdef"
 cfg:=Config{FileTreeDirectory:dir}
 call:=func(method,path,query string)protocol.RPCResponse{t.Helper();q:=protocol.RPCRequest{ID:id,Method:method,Name:path,Query:query};r:=localRPC(cfg,q);if !r.MatchesRequest(q)||r.Error!=""{t.Fatalf("invalid response %s: %+v",method,r)};return r}
 if r:=localRPC(Config{FileReadDirectory:dir},protocol.RPCRequest{ID:id,Method:protocol.MethodTreeRead,Name:"docs/readme.txt"});r.Error!="unsupported_method"{t.Fatal("leaf grant enabled tree")}
 if r:=call(protocol.MethodTreeRead,"docs/nested/notes.txt","");r.File.Text!="世界 Hello"{t.Fatal("wrong contents")}
 if r:=call(protocol.MethodTreeList,"docs","");len(r.Tree.Entries)!=3{t.Fatalf("wrong listing: %+v",r.Tree)}
 if r:=call(protocol.MethodTreeFind,"docs","notes");len(r.Tree.Entries)!=1||r.Tree.Entries[0].Path!="docs/nested/notes.txt"{t.Fatalf("wrong find: %+v",r.Tree)}
 if r:=call(protocol.MethodTreeSearch,"docs","hello");len(r.Tree.Entries)!=2||!r.Tree.Truncated{t.Fatalf("wrong search: %+v",r.Tree)}
 if _,err:=readTreeText(dir,"docs/../docs/readme.txt");err==nil{t.Fatal("traversal")}
}
