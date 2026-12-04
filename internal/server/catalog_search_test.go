package server

import (
 "context"
 "testing"
 "github.com/hctty27/remote-commander/internal/protocol"
)

func TestCatalogSearch(t *testing.T){
 c:=&protocol.SharedCatalog{Truncated:true,Entries:[]protocol.CatalogEntry{{Name:"README.md"},{Name:"readme-old.txt"},{Name:"folder",Directory:true}}}
 got:=filterCatalog(c,"README")
 if len(got.Entries)!=2||!got.Truncated||len(c.Entries)!=3{t.Fatalf("unexpected filter: %+v",got)}
 got=filterCatalog(c,".MD")
 if len(got.Entries)!=1||got.Entries[0].Name!="README.md"{t.Fatalf("unexpected extension search: %+v",got)}
 for _,q:=range []string{""," ","../file","C:\\file","a\n",string([]byte{255})}{if validCatalogQuery(q){t.Fatalf("invalid query accepted: %q",q)}}
 if !validCatalogQuery("中文.txt"){t.Fatal("valid Unicode fragment rejected")}
 cfg:=testConfig();cfg.OAuthIssuer="https://auth.example.com";s:=New(cfg)
 if _,err:=s.searchSharedDirectory(context.Background(),"work-win","readme");err==nil{t.Fatal("anonymous search accepted")}
 ctx:=context.WithValue(context.Background(),sharedCatalogScopeKey{},true)
 if _,err:=s.searchSharedDirectory(ctx,"work-win","readme");err==nil{t.Fatal("scope alone allowed search")}
}
