package protocol

import (
 "encoding/json"
 "strings"
 "unicode"
 "unicode/utf8"
)
const (
 MethodTreeRead="tree.read"
 MethodTreeList="tree.list"
 MethodTreeFind="tree.find"
 MethodTreeSearch="tree.search"
 MaxTreeDepth=8
 MaxTreePathBytes=512
 MaxTreeScanned=100
 MaxTreeDirectories=16
 MaxTreeTextReads=16
)
func ValidTreePath(path string,allowRoot bool)bool{
 if path==""{return allowRoot}
 if len(path)>MaxTreePathBytes{return false}
 parts:=strings.Split(path,"/")
 if len(parts)>MaxTreeDepth{return false}
 for _,part:=range parts{if !ValidSharedFileName(part){return false}}
 return true
}
func ValidTreeQuery(query string)bool{
 return len(query)>0&&len(query)<=128&&utf8.ValidString(query)&&strings.TrimSpace(query)!=""&&strings.IndexFunc(query,unicode.IsControl)<0
}
type TreeEntry struct{
 Path string `json:"path"`
 Directory bool `json:"directory"`
}
type SharedTree struct{
 Base string `json:"base"`
 Entries []TreeEntry `json:"entries"`
 Scanned int `json:"scanned"`
 Truncated bool `json:"truncated"`
}
func(t *SharedTree)valid()bool{
 if !ValidTreePath(t.Base,true)||t.Scanned<0||t.Scanned>MaxTreeScanned||len(t.Entries)>t.Scanned{return false}
 seen:=make(map[string]bool)
 for _,e:=range t.Entries{
  if !ValidTreePath(e.Path,false)||e.Path==t.Base||(t.Base!=""&&!strings.HasPrefix(e.Path,t.Base+"/"))||seen[e.Path]{return false}
  seen[e.Path]=true
 }
 raw,err:=json.Marshal(t);return err==nil&&len(raw)<=MaxCatalogJSONBytes
}
// Bind every response to the exact dispatched request, not just its RPC ID.
func(r RPCResponse) MatchesRequest(q RPCRequest)bool{
 if r.ID!=q.ID||!q.Valid()||!r.Matches(q.Method){return false}
 if r.Creation!=nil{return q.Create!=nil&&r.Creation.Name==q.Create.Name&&r.Creation.Bytes==len(q.Create.Text)&&r.Creation.SHA256==TextSHA256(q.Create.Text)}
 if r.File!=nil{return r.File.Name==q.Name}
 if r.Tree!=nil{
  if r.Tree.Base!=q.Name{return false}
  for _,e:=range r.Tree.Entries{
   relative:=e.Path;if q.Name!=""{relative=strings.TrimPrefix(relative,q.Name+"/")}
   if q.Method==MethodTreeList&&strings.Contains(relative,"/"){return false}
   if q.Method==MethodTreeSearch&&e.Directory{return false}
  }
 }
 return true
}
