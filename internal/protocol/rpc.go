package protocol

import ("encoding/hex"; "encoding/json"; "math"; "strings"; "unicode"; "unicode/utf8")

const MethodRuntimeInfo="runtime.info"
const MethodSharedCatalog="shared.catalog"
const MethodSharedFile="shared.file.read"
const MaxSharedFileBytes=8<<10
const MaxCatalogEntries=100
// Leave room for RPC envelope overhead within the 64 KiB WebSocket frame limit.
const MaxCatalogJSONBytes=48<<10

type RPCRequest struct {
 ID string `json:"id"`
 Method string `json:"method"`
 Name string `json:"name,omitempty"`
 Query string `json:"query,omitempty"`
 Create *FileCreateRequest `json:"create,omitempty"`
}

type RuntimeInfo struct {
 OS string `json:"os"`
 Architecture string `json:"architecture"`
 LogicalCPU int `json:"logical_cpu"`
 GoVersion string `json:"go_version"`
 Metrics *SystemMetrics `json:"metrics,omitempty"`
}

type RPCResponse struct {
 ID string `json:"id"`
 Runtime *RuntimeInfo `json:"runtime,omitempty"`
 Catalog *SharedCatalog `json:"catalog,omitempty"`
 File *SharedFile `json:"file,omitempty"`
 Tree *SharedTree `json:"tree,omitempty"`
 Creation *FileCreationReceipt `json:"creation,omitempty"`
 Error string `json:"error,omitempty"`
}

func ValidRequestID(id string)bool{
 if len(id)!=32{return false}
 _,err:=hex.DecodeString(id)
 return err==nil
}

func(r RPCResponse) Valid()bool{
 if !ValidRequestID(r.ID){return false}
 if r.Error!=""{return r.Runtime==nil && r.Catalog==nil && r.File==nil && r.Tree==nil && r.Creation==nil && (r.Error=="unsupported_method"||r.Error=="catalog_unavailable"||r.Error=="file_unavailable"||r.Error=="tree_unavailable"||r.Error=="create_not_committed"||r.Error=="create_unknown")}
 if r.Creation!=nil{return r.Runtime==nil&&r.Catalog==nil&&r.File==nil&&r.Tree==nil&&r.Creation.valid()}
 if r.Tree!=nil{return r.Runtime==nil&&r.Catalog==nil&&r.File==nil&&r.Tree.valid()}
 if r.File!=nil{return r.Runtime==nil&&r.Catalog==nil&&r.File.valid()}
 if r.Catalog!=nil{return r.Runtime==nil && r.Catalog.valid()}
 return r.Runtime!=nil && len(r.Runtime.OS)>0 && len(r.Runtime.OS)<=32 &&
 len(r.Runtime.Architecture)>0 && len(r.Runtime.Architecture)<=32 &&
 r.Runtime.LogicalCPU>0 && r.Runtime.LogicalCPU<=1048576 &&
 len(r.Runtime.GoVersion)>0 && len(r.Runtime.GoVersion)<=128 && r.Runtime.Metrics.valid()
}

type Capacity struct {
 TotalBytes uint64 `json:"total_bytes"`
 AvailableBytes uint64 `json:"available_bytes"`
}
type SystemMetrics struct {
 CPUPercent *float64 `json:"cpu_percent,omitempty"`
 Memory *Capacity `json:"memory,omitempty"`
 SystemVolume *Capacity `json:"system_volume,omitempty"`
 UptimeSeconds *uint64 `json:"uptime_seconds,omitempty"`
}
func (m *SystemMetrics) valid()bool {
 if m==nil{return true}
 if m.CPUPercent!=nil && (math.IsNaN(*m.CPUPercent)||math.IsInf(*m.CPUPercent,0)||*m.CPUPercent<0||*m.CPUPercent>100){return false}
 for _,v:=range []*Capacity{m.Memory,m.SystemVolume}{if v!=nil&&(v.TotalBytes==0||v.AvailableBytes>v.TotalBytes){return false}}
 return true
}

type CatalogEntry struct{
 Name string `json:"name"`
 Directory bool `json:"directory"`
 SizeBytes *int64 `json:"size_bytes,omitempty"`
 ModifiedUnix *int64 `json:"modified_unix,omitempty"`
}
type SharedCatalog struct{
 Entries []CatalogEntry `json:"entries"`
 Truncated bool `json:"truncated"`
}
func ValidCatalogName(name string)bool{
 return name!=""&&name!="."&&name!=".."&&len(name)<=255&&utf8.ValidString(name)&&!strings.HasPrefix(name,".")&&!strings.ContainsAny(name,"/\\:")&&strings.IndexFunc(name,unicode.IsControl)<0
}
func(c *SharedCatalog)valid()bool{
 if len(c.Entries)>MaxCatalogEntries{return false}
 for _,e:=range c.Entries{if !ValidCatalogName(e.Name)|| (e.SizeBytes!=nil&&(e.Directory||*e.SizeBytes<0)){return false}}
 data,err:=json.Marshal(c)
 return err==nil&&len(data)<=MaxCatalogJSONBytes
}
func(r RPCResponse)Matches(method string)bool{
 if !r.Valid(){return false}
 if r.Error=="unsupported_method"{return true}
 switch method {
 case MethodRuntimeInfo:return r.Error==""&&r.Runtime!=nil
 case MethodSharedCatalog:return r.Error=="catalog_unavailable"||r.Catalog!=nil
 case MethodSharedFile,MethodTreeRead:return r.Error=="file_unavailable"||r.File!=nil
 case MethodFileCreate:return r.Error=="create_not_committed"||r.Error=="create_unknown"||r.Creation!=nil
 case MethodTreeList,MethodTreeFind,MethodTreeSearch:return r.Error=="tree_unavailable"||r.Tree!=nil
 }
 return false
}

// A single visible leaf name, never a path. Conservative portable spelling.
func ValidSharedFileName(name string)bool{
 if !ValidCatalogName(name)||strings.TrimSpace(name)!=name||strings.HasSuffix(name,".")||strings.ContainsAny(name,"<>\"|?*"){return false}
 // Windows device aliases are prohibited on every platform, including extensions.
 stem,_,_:=strings.Cut(name,".")
 stem=strings.ToUpper(strings.TrimRight(stem," "))
 switch stem {case "CON","PRN","AUX","NUL","CONIN$","CONOUT$":return false}
 for _,prefix:=range []string{"COM","LPT"}{
  if suffix,ok:=strings.CutPrefix(stem,prefix);ok {
   switch suffix {case "0","1","2","3","4","5","6","7","8","9","¹","²","³":return false}
  }
 }
 return true
}
type SharedFile struct{ Name string `json:"name"`; Text string `json:"text"` }
func ValidSharedText(text string)bool{
 if len(text)>MaxSharedFileBytes||!utf8.ValidString(text){return false}
 for _,r:=range text{if unicode.IsControl(r)&&r!='\n'&&r!='\r'&&r!='\t'{return false}}
 return true
}
func(f *SharedFile)valid()bool{return ValidTreePath(f.Name,false)&&ValidSharedText(f.Text)}
func(r RPCRequest)Valid()bool{
 if !ValidRequestID(r.ID){return false}
 if r.Method==MethodFileCreate{return r.Name==""&&r.Query==""&&r.Create!=nil&&r.Create.valid()}
 if r.Create!=nil{return false}
 switch r.Method{case MethodRuntimeInfo,MethodSharedCatalog:return r.Name==""&&r.Query=="";case MethodSharedFile:return ValidSharedFileName(r.Name)&&r.Query=="";case MethodTreeRead:return ValidTreePath(r.Name,false)&&r.Query=="";case MethodTreeList:return ValidTreePath(r.Name,true)&&r.Query=="";case MethodTreeFind,MethodTreeSearch:return ValidTreePath(r.Name,true)&&ValidTreeQuery(r.Query)}
 return false
}
