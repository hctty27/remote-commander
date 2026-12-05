package protocol

import (
 "math"
 "testing"
)
func TestRuntimeMetricsValidation(t *testing.T){
 good:=float64(25)
 r:=RPCResponse{ID:"0123456789abcdef0123456789abcdef",Runtime:&RuntimeInfo{OS:"linux",Architecture:"amd64",LogicalCPU:2,GoVersion:"test",Metrics:&SystemMetrics{CPUPercent:&good,Memory:&Capacity{TotalBytes:100,AvailableBytes:50}}}}
 if !r.Valid(){t.Fatal("valid response rejected")}
 for _,bad:=range []float64{-1,101,math.NaN(),math.Inf(1)}{r.Runtime.Metrics.CPUPercent=&bad;if r.Valid(){t.Fatal("invalid CPU accepted")}}
 r.Runtime.Metrics.CPUPercent=&good
 r.Runtime.Metrics.Memory.AvailableBytes=101
 if r.Valid(){t.Fatal("invalid memory capacity accepted")}
 r.Runtime.Metrics=nil
 if !r.Valid(){t.Fatal("legacy response rejected")}
}
