package agent

import (
 "encoding/json"
 "io"
 "os"
 "path/filepath"
 "github.com/hctty27/remote-commander/internal/protocol"
)

// localRPC exposes only the explicit capabilities selected on this host.
// Directory catalog is metadata only, with no remote path parameter.
func localRPC(cfg Config,r protocol.RPCRequest)protocol.RPCResponse{
 if !r.Valid(){return protocol.RPCResponse{ID:r.ID,Error:"unsupported_method"}}
 switch r.Method{
 case protocol.MethodRuntimeInfo:
  if cfg.EnableRuntimeInfo{return runtimeRPC(r)}
 case protocol.MethodSharedFile:
  if cfg.FileReadDirectory!="" {
   if text,err:=readSharedText(cfg.FileReadDirectory,r.Name);err==nil{return protocol.RPCResponse{ID:r.ID,File:&protocol.SharedFile{Name:r.Name,Text:text}}}
   return protocol.RPCResponse{ID:r.ID,Error:"file_unavailable"}
  }
 case protocol.MethodFileCreate:
  if cfg.FileCreateDirectory!=""{return createSharedTextRPC(cfg.FileCreateDirectory,r)}
 case protocol.MethodTreeRead:
  if cfg.FileTreeDirectory!=""{
   if text,err:=readTreeText(cfg.FileTreeDirectory,r.Name);err==nil{return protocol.RPCResponse{ID:r.ID,File:&protocol.SharedFile{Name:r.Name,Text:text}}}
   return protocol.RPCResponse{ID:r.ID,Error:"file_unavailable"}
  }
 case protocol.MethodTreeList,protocol.MethodTreeFind,protocol.MethodTreeSearch:
  if cfg.FileTreeDirectory!=""{
   if tree,err:=scanSharedTree(cfg.FileTreeDirectory,r.Name,r.Query,r.Method);err==nil{return protocol.RPCResponse{ID:r.ID,Tree:tree}}
   return protocol.RPCResponse{ID:r.ID,Error:"tree_unavailable"}
  }
 case protocol.MethodSharedCatalog:
  if cfg.SharedDirectory!="" {
   if catalog,err:=sharedCatalog(cfg.SharedDirectory);err==nil{return protocol.RPCResponse{ID:r.ID,Catalog:catalog}}
   return protocol.RPCResponse{ID:r.ID,Error:"catalog_unavailable"}
  }
 }
 return protocol.RPCResponse{ID:r.ID,Error:"unsupported_method"}
}

func sharedCatalog(directory string)(*protocol.SharedCatalog,error){
 if !filepath.IsAbs(directory)||filepath.Clean(directory)==filepath.VolumeName(directory)+string(os.PathSeparator){return nil,os.ErrInvalid}
 root,err:=os.OpenRoot(directory);if err!=nil{return nil,err};defer root.Close()
 file,err:=root.Open(".");if err!=nil{return nil,err};defer file.Close()
 // Limit scanned entries as well as output; no recursion or file contents.
 entries,err:=file.ReadDir(protocol.MaxCatalogEntries+1)
 if err!=nil&&err!=io.EOF{return nil,err}
 result:=&protocol.SharedCatalog{Entries:make([]protocol.CatalogEntry,0),Truncated:len(entries)>protocol.MaxCatalogEntries}
 if len(entries)>protocol.MaxCatalogEntries{entries=entries[:protocol.MaxCatalogEntries]}
 budget:=protocol.MaxCatalogJSONBytes-128
 for _,e:=range entries{
  if !protocol.ValidCatalogName(e.Name())||(!e.IsDir()&&!e.Type().IsRegular()){continue}
  info,err:=e.Info()
  if err!=nil||(!info.IsDir()&&!info.Mode().IsRegular()){continue}
  modified:=info.ModTime().Unix()
  entry:=protocol.CatalogEntry{Name:e.Name(),Directory:info.IsDir(),ModifiedUnix:&modified}
  if info.Mode().IsRegular(){size:=info.Size();if size<0{continue};entry.SizeBytes=&size}
  encoded,err:=json.Marshal(entry);if err!=nil{continue}
  if len(encoded)+1>budget{result.Truncated=true;break}
  budget-=len(encoded)+1
  result.Entries=append(result.Entries,entry)
 }
 return result,nil
}
