package protocol

import ("encoding/hex"; "math")

const MethodRuntimeInfo="runtime.info"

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
 Error string `json:"error,omitempty"`
}

func ValidRequestID(id string)bool{
 if len(id)!=32{return false}
 _,err:=hex.DecodeString(id)
 return err==nil
}

func(r RPCResponse) Valid()bool{
 if !ValidRequestID(r.ID){return false}
 if r.Error!=""{return r.Runtime==nil && r.Error=="unsupported_method"}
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
