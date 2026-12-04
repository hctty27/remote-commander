package agent

import (
 "os"
 "path/filepath"
 "testing"
 "github.com/hctty27/remote-commander/internal/protocol"
)

func TestCatalogMetadata(t *testing.T){
 root:=t.TempDir()
 if err:=os.WriteFile(filepath.Join(root,"notes.txt"),[]byte("hello"),0600);err!=nil{t.Fatal(err)}
 if err:=os.Mkdir(filepath.Join(root,"folder"),0700);err!=nil{t.Fatal(err)}
 r,err:=sharedCatalog(root)
 if err!=nil{t.Fatal(err)}
 if len(r.Entries)!=2{t.Fatalf("unexpected entries: %+v",r)}
 for _,e:=range r.Entries{
  if e.ModifiedUnix==nil{t.Fatal("missing modification time")}
  if e.Directory {if e.SizeBytes!=nil{t.Fatal("directory size exposed")}} else if e.SizeBytes==nil||*e.SizeBytes!=5{t.Fatal("incorrect file size")}
 }
 response:=protocol.RPCResponse{ID:"0123456789abcdef0123456789abcdef",Catalog:r}
 if !response.Matches(protocol.MethodSharedCatalog){t.Fatal("metadata response invalid")}
}
