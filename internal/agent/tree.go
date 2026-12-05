package agent

import (
 "encoding/json"
 "io"
 "os"
 "sort"
 "strings"
 "time"

 "github.com/hctty27/remote-commander/internal/protocol"
)
func splitTreePath(path string)(string,string){
 i:=strings.LastIndexByte(path,'/');if i<0{return "",path};return path[:i],path[i+1:]
}
func joinTreePath(base,name string)string{if base==""{return name};return base+"/"+name}

// Scan a bounded directory tree with no regex, unbounded recursion or output
// snippets. The operator must keep the dedicated share free of untrusted writers.
func scanSharedTree(directory,base,query,method string)(*protocol.SharedTree,error){
 if method!=protocol.MethodTreeList&&method!=protocol.MethodTreeFind&&method!=protocol.MethodTreeSearch{return nil,os.ErrInvalid}
 if !(protocol.RPCRequest{ID:"00000000000000000000000000000000",Method:method,Name:base,Query:query}).Valid(){return nil,os.ErrInvalid}
 result:=&protocol.SharedTree{Base:base,Entries:make([]protocol.TreeEntry,0)}
 deadline:=time.Now().Add(4*time.Second)
 queue:=[]string{base};visited:=0;textReads:=0
 budget:=protocol.MaxCatalogJSONBytes-2048
 needle:=strings.ToLower(query)
 for len(queue)>0{
  if visited>=protocol.MaxTreeDirectories||result.Scanned>=protocol.MaxTreeScanned||time.Now().After(deadline){result.Truncated=true;break}
  path:=queue[0];queue=queue[1:];visited++
  dir,closeDir,err:=openTreeDirectory(directory,path)
  if err!=nil{if visited==1{return nil,err};result.Truncated=true;continue}
  remaining:=protocol.MaxTreeScanned-result.Scanned
  entries,err:=dir.ReadDir(remaining+1)
  if err!=nil&&err!=io.EOF{closeDir();if visited==1{return nil,err};result.Truncated=true;continue}
  if len(entries)>remaining{entries=entries[:remaining];result.Truncated=true}
  result.Scanned+=len(entries)
  sort.Slice(entries,func(i,j int)bool{return entries[i].Name()<entries[j].Name()})
  for _,e:=range entries{
   if time.Now().After(deadline){result.Truncated=true;break}
   name:=e.Name();child:=joinTreePath(path,name)
   if !protocol.ValidSharedFileName(name)||(!e.IsDir()&&!e.Type().IsRegular()){continue}
   if !protocol.ValidTreePath(child,false){result.Truncated=true;continue}
   if !treeChildAllowed(dir,name,e.IsDir()){continue}
   if method!=protocol.MethodTreeList&&e.IsDir(){
    if strings.Count(child,"/")+1<protocol.MaxTreeDepth{queue=append(queue,child)}else{result.Truncated=true}
   }
   match:=method==protocol.MethodTreeList||(method==protocol.MethodTreeFind&&strings.Contains(strings.ToLower(name),needle))
   if method==protocol.MethodTreeSearch&&!e.IsDir(){
    if textReads>=protocol.MaxTreeTextReads{result.Truncated=true;continue}
    textReads++
    text,err:=readTreeText(directory,child)
    if err!=nil{result.Truncated=true;continue}
    match=strings.Contains(strings.ToLower(text),needle)
   }
   if match{
    entry:=protocol.TreeEntry{Path:child,Directory:e.IsDir()}
    raw,err:=json.Marshal(entry)
    if err!=nil||len(raw)+1>budget{result.Truncated=true;continue}
    budget-=len(raw)+1;result.Entries=append(result.Entries,entry)
   }
  }
  closeDir()
  if method==protocol.MethodTreeList{break}
 }
 return result,nil
}
