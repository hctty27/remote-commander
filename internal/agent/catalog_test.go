package agent

import (
 "os"
 "path/filepath"
 "testing"
 "github.com/hctty27/remote-commander/internal/protocol"
)

func TestSharedCatalogOptIn(t *testing.T){
 root:=t.TempDir()
 if err:=os.WriteFile(filepath.Join(root,"visible.txt"),[]byte("not returned"),0600);err!=nil{t.Fatal(err)}
 if err:=os.WriteFile(filepath.Join(root,".hidden"),nil,0600);err!=nil{t.Fatal(err)}
 if err:=os.Mkdir(filepath.Join(root,"folder"),0700);err!=nil{t.Fatal(err)}
 _=os.Symlink(t.TempDir(),filepath.Join(root,"outside"))
 req:=protocol.RPCRequest{ID:"0123456789abcdef0123456789abcdef",Method:protocol.MethodSharedCatalog}
 if r:=localRPC(Config{},req);r.Error!="unsupported_method"{t.Fatal("catalog enabled by default")}
 r:=localRPC(Config{SharedDirectory:root},req)
 if !r.Matches(req.Method)||r.Catalog==nil||len(r.Catalog.Entries)!=2{t.Fatalf("unexpected catalog: %+v",r)}
 for _,entry:=range r.Catalog.Entries{if entry.Name!="visible.txt"&&entry.Name!="folder"{t.Fatal("unexpected entry")}}
 if r:=localRPC(Config{SharedDirectory:"relative"},req);r.Error!="catalog_unavailable"{t.Fatal("relative root accepted")}
 if r:=localRPC(Config{SharedDirectory:root},protocol.RPCRequest{ID:req.ID,Method:protocol.MethodRuntimeInfo});r.Error!="unsupported_method"{t.Fatal("catalog enabled runtime")}
}
