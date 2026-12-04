package protocol

import ("encoding/hex"; "math"; "strings"; "unicode")

const MethodRuntimeInfo="runtime.info"
const MethodSharedCatalog="shared.catalog"
const MaxCatalogEntries=100

type RPCRequest struct {
 ID string `json:"id"`
 Method string `json:"method"`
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
 Error string `json:"error,omitempty"`
}

func ValidRequestID(id string)bool{
 if len(id)!=32{return false}
 _,err:=hex.DecodeString(id)
 return err==nil
}

func(r RPCResponse) Valid()bool{
 if !ValidRequestID(r.ID){return false}
 if r.Error!=""{return r.Runtime==nil && r.Catalog==nil && (r.Error=="unsupported_method"||r.Error=="catalog_unavailable")}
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
}
type SharedCatalog struct{
 Entries []CatalogEntry `json:"entries"`
 Truncated bool `json:"truncated"`
}
func ValidCatalogName(name string)bool{
 return name!=""&&name!="."&&name!=".."&&len(name)<=255&&!strings.HasPrefix(name,".")&&!strings.ContainsAny(name,"/\\:")&&strings.IndexFunc(name,unicode.IsControl)<0
}
func(c *SharedCatalog)valid()bool{
 if len(c.Entries)>MaxCatalogEntries{return false}
 for _,e:=range c.Entries{if !ValidCatalogName(e.Name){return false}}
 return true
}
func(r RPCResponse)Matches(method string)bool{
 if !r.Valid(){return false}
 if r.Error=="unsupported_method"{return true}
 switch method {
 case MethodRuntimeInfo:return r.Error==""&&r.Runtime!=nil
 case MethodSharedCatalog:return r.Error=="catalog_unavailable"||r.Catalog!=nil
 }
 return false
}
