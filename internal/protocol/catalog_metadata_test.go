package protocol

import (
 "strings"
 "testing"
)

func TestCatalogMetadataValidation(t *testing.T){
 neg:=int64(-1);size:=int64(4)
 r:=RPCResponse{ID:"0123456789abcdef0123456789abcdef",Catalog:&SharedCatalog{Entries:[]CatalogEntry{{Name:"file",SizeBytes:&size}}}}
 if !r.Valid(){t.Fatal("metadata rejected")}
 r.Catalog.Entries[0].SizeBytes=&neg
 if r.Valid(){t.Fatal("negative size accepted")}
 r.Catalog.Entries[0].SizeBytes=&size;r.Catalog.Entries[0].Directory=true
 if r.Valid(){t.Fatal("directory size accepted")}
 r.Catalog.Entries[0]=CatalogEntry{Name:"legacy"}
 if !r.Valid(){t.Fatal("old catalog rejected")}
 r.Catalog.Entries=make([]CatalogEntry,MaxCatalogEntries)
 for i:=range r.Catalog.Entries{r.Catalog.Entries[i]=CatalogEntry{Name:strings.Repeat("&",255)}}
 if r.Valid(){t.Fatal("oversized encoded catalog accepted")}
}
